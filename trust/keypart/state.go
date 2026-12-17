package keypart

// state is what MemStore and FileStore share: every store's data,
// under one mutex, changed by mutate. FileStore's save writes the whole
// state (writeAtomic) inside mutate; a save that fails restores the
// state as it was, so memory and the file never disagree (trust's
// FileStore's rule).

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"
)

// MaxWraps bounds one person's wraps (iodesystems/trust's maxWraps).
const MaxWraps = 32

// MaxPasskeys bounds one person's passkeys (iodesystems/trust's maxPasskeys).
const MaxPasskeys = 8

type keyRecord struct {
	Public   Public    `json:"public"`
	Part1    []byte    `json:"part1"` // part 1: this is why the file is 0600
	Product  string    `json:"product,omitempty"`
	Comments []string  `json:"comments,omitempty"`
	Mode     string    `json:"mode"`
	Created  time.Time `json:"created"`
	By       string    `json:"by,omitempty"`
	Active   bool      `json:"active"`
}

// wrapRecord is iodesystems/trust's wrapSecret, field for field.
type wrapRecord struct {
	Secret  []byte    `json:"secret"`
	Created time.Time `json:"created"`
}

type enrollRecord struct {
	Hash    []byte    `json:"hash"`
	Expires time.Time `json:"expires"`
}

// stateData is the file's content.
type stateData struct {
	V        int                              `json:"v"`
	Keys     map[string]keyRecord             `json:"keys"`
	Passkeys map[string][]Passkey             `json:"passkeys"`
	Wraps    map[string]map[string]wrapRecord `json:"wraps"`
	Enroll   map[string]enrollRecord          `json:"enroll,omitempty"`
}

type state struct {
	mu   sync.Mutex
	d    stateData
	save func([]byte) error // nil: memory only
	now  func() time.Time
}

func newState() *state {
	return &state{d: emptyData(), now: time.Now}
}

func emptyData() stateData {
	return stateData{V: 1, Keys: map[string]keyRecord{}, Passkeys: map[string][]Passkey{}, Wraps: map[string]map[string]wrapRecord{}, Enroll: map[string]enrollRecord{}}
}

func (s *state) encode() ([]byte, error) { return json.MarshalIndent(s.d, "", " ") }

// decodeState reads a saved state strictly and checks every entry: a
// damaged file is refused, never half-read.
func decodeState(b []byte) (stateData, error) {
	d := emptyData()
	if err := strictJSON(b, &d); err != nil {
		return d, err
	}
	if d.V != 1 {
		return d, fmt.Errorf("version %d: this keypart reads version 1", d.V)
	}
	for _, m := range []bool{d.Keys == nil, d.Passkeys == nil, d.Wraps == nil} {
		if m {
			return d, fmt.Errorf("a section is null")
		}
	}
	if d.Enroll == nil {
		d.Enroll = map[string]enrollRecord{}
	}
	for id, k := range d.Keys {
		if id != k.Public.KeyID() {
			return d, fmt.Errorf("key %s is filed under %s", k.Public.KeyID(), id)
		}
		if _, err := AcceptHostPart(k.Public, k.Part1); err != nil {
			return d, fmt.Errorf("key %s: %v", id, err)
		}
	}
	for sub, ws := range d.Wraps {
		for id, w := range ws {
			if _, err := ParseMinisignID(id); err != nil || len(w.Secret) != 32 {
				return d, fmt.Errorf("wrap of %s for key %s: not 32 bytes", sub, id)
			}
		}
	}
	for sub, ps := range d.Passkeys {
		for _, p := range ps {
			if len(p.CredentialID) == 0 || len(p.PublicKey) == 0 {
				return d, fmt.Errorf("passkey %q of %s: no credential", p.Name, sub)
			}
		}
	}
	return d, nil
}

// mutate runs f on the state under the lock, then saves; f's error, or a
// save's, leaves the state as it was.
func (s *state) mutate(f func(d *stateData) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	before, err := s.encode()
	if err != nil {
		return err
	}
	restore := func() {
		d, _ := decodeState(before)
		s.d = d
	}
	if err := f(&s.d); err != nil {
		restore()
		return err
	}
	if s.save == nil {
		return nil
	}
	after, err := s.encode()
	if err == nil {
		err = s.save(after)
	}
	if err != nil {
		restore()
		return fmt.Errorf("keypart: saving the store: %w", err)
	}
	return nil
}

func (s *state) read(f func(d *stateData)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.d)
}

// ── KeyStore ──

func (s *state) Keys(context.Context) ([]HostKey, error) {
	var out []HostKey
	var err error
	s.read(func(d *stateData) {
		for _, k := range d.Keys {
			h, e := AcceptHostPart(k.Public, k.Part1)
			if e != nil {
				err = e
				return
			}
			out = append(out, HostKey{Public: k.Public, Part: h, Product: k.Product, Comments: slices.Clone(k.Comments),
				Mode: k.Mode, Created: k.Created, By: k.By, Active: k.Active})
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].KeyID() < out[j].KeyID() })
	return out, err
}

func (s *state) PutKey(_ context.Context, k HostKey) error {
	if k.Part == nil {
		return invalid("PutKey: no host part")
	}
	if _, err := AcceptHostPart(k.Public, k.Part.share[:]); err != nil {
		return err
	}
	return s.mutate(func(d *stateData) error {
		d.Keys[k.KeyID()] = keyRecord{Public: k.Public, Part1: k.Part.Secret(), Product: k.Product, Comments: slices.Clone(k.Comments),
			Mode: k.Mode, Created: k.Created, By: k.By, Active: k.Active}
		return nil
	})
}

func (s *state) DeleteKey(_ context.Context, keyID string) error {
	return s.mutate(func(d *stateData) error {
		if _, ok := d.Keys[keyID]; !ok {
			return fmt.Errorf("%w: key %s", ErrNotFound, keyID)
		}
		delete(d.Keys, keyID)
		return nil
	})
}

// ── PasskeySource, PasskeyRegistry ──

func clonePasskeys(ps []Passkey) []Passkey {
	b, _ := json.Marshal(ps)
	var out []Passkey
	_ = json.Unmarshal(b, &out)
	return out
}

func (s *state) Passkeys(_ context.Context, sub string) ([]Passkey, error) {
	var out []Passkey
	s.read(func(d *stateData) { out = clonePasskeys(d.Passkeys[sub]) })
	return out, nil
}

// Used is the counter's compare-and-swap, under the state's lock.
func (s *state) Used(_ context.Context, sub string, credID []byte, count uint32, at time.Time) error {
	return s.mutate(func(d *stateData) error {
		ps := d.Passkeys[sub]
		for i := range ps {
			if !bytes.Equal(ps[i].CredentialID, credID) {
				continue
			}
			if ps[i].SignCount != 0 && count <= ps[i].SignCount {
				return fmt.Errorf("%w: passkey %q's counter is %d, not above %d: refused", ErrConflict, ps[i].Name, count, ps[i].SignCount)
			}
			ps[i].SignCount, ps[i].LastUsed = count, at.UTC()
			return nil
		}
		return fmt.Errorf("%w: no such passkey of %s", ErrNotFound, sub)
	})
}

func (s *state) AddPasskey(_ context.Context, sub string, p Passkey) error {
	if sub == "" || len(p.CredentialID) == 0 {
		return invalid("AddPasskey: a person and a credential")
	}
	if len(p.PublicKey) == 0 {
		cose, err := coseKey(p.Key)
		if err != nil {
			return err
		}
		p.PublicKey = cose
	}
	return s.mutate(func(d *stateData) error {
		ps := d.Passkeys[sub]
		for i := range ps {
			if bytes.Equal(ps[i].CredentialID, p.CredentialID) {
				return fmt.Errorf("%w: that passkey is registered already", ErrConflict)
			}
			if ps[i].Name == p.Name {
				return fmt.Errorf("%w: there is a passkey named %q already", ErrConflict, p.Name)
			}
		}
		if len(ps) >= MaxPasskeys {
			return fmt.Errorf("%w: %d passkeys already: remove one first", ErrConflict, MaxPasskeys)
		}
		d.Passkeys[sub] = append(ps, clonePasskeys([]Passkey{p})...)
		return nil
	})
}

func (s *state) RemovePasskey(_ context.Context, sub, name string) error {
	return s.mutate(func(d *stateData) error {
		ps := d.Passkeys[sub]
		for i := range ps {
			if ps[i].Name == name {
				d.Passkeys[sub] = slices.Delete(ps, i, i+1)
				if len(d.Passkeys[sub]) == 0 {
					delete(d.Passkeys, sub)
				}
				return nil
			}
		}
		return fmt.Errorf("%w: no passkey named %q", ErrNotFound, name)
	})
}

// ── WrapStore ──

func (s *state) Wrap(_ context.Context, sub, minisignID string, create bool) ([]byte, bool, error) {
	if _, err := ParseMinisignID(minisignID); err != nil || sub == "" {
		return nil, false, invalid("a wrap is for a person and a minisign key ID")
	}
	var secret []byte
	var made bool
	err := s.mutate(func(d *stateData) error {
		if w, ok := d.Wraps[sub][minisignID]; ok {
			secret = bytes.Clone(w.Secret)
			return nil
		}
		if !create {
			return fmt.Errorf("%w: no wrap for key %s", ErrNotFound, minisignID)
		}
		if len(d.Wraps[sub]) >= MaxWraps {
			return fmt.Errorf("%w: %d keys are remembered on devices already: forget one first", ErrConflict, MaxWraps)
		}
		secret, made = make([]byte, 32), true
		if _, err := rand.Read(secret); err != nil {
			return err
		}
		if d.Wraps[sub] == nil {
			d.Wraps[sub] = map[string]wrapRecord{}
		}
		d.Wraps[sub][minisignID] = wrapRecord{Secret: bytes.Clone(secret), Created: s.now().UTC()}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return secret, made, nil
}

func (s *state) Wraps(_ context.Context, sub string) ([]WrapInfo, error) {
	out := []WrapInfo{}
	s.read(func(d *stateData) {
		for id, w := range d.Wraps[sub] {
			out = append(out, WrapInfo{MinisignID: id, Created: w.Created})
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].MinisignID < out[j].MinisignID })
	return out, nil
}

func (s *state) ForgetWrap(_ context.Context, sub, minisignID string) error {
	return s.mutate(func(d *stateData) error {
		delete(d.Wraps[sub], minisignID)
		if len(d.Wraps[sub]) == 0 {
			delete(d.Wraps, sub)
		}
		return nil
	})
}

// ── EnrollStore ──

func (s *state) PutEnrollCode(_ context.Context, sub string, hash [32]byte, expires time.Time) error {
	return s.mutate(func(d *stateData) error {
		d.Enroll[sub] = enrollRecord{Hash: hash[:], Expires: expires.UTC()}
		return nil
	})
}

func (s *state) EnrollCodeValid(_ context.Context, sub string, hash [32]byte, now time.Time) (bool, error) {
	ok := false
	s.read(func(d *stateData) {
		e, has := d.Enroll[sub]
		ok = has && bytes.Equal(e.Hash, hash[:]) && now.Before(e.Expires)
	})
	return ok, nil
}

func (s *state) TakeEnrollCode(_ context.Context, sub string, hash [32]byte, now time.Time) (bool, error) {
	ok := false
	err := s.mutate(func(d *stateData) error {
		e, has := d.Enroll[sub]
		if !has || !bytes.Equal(e.Hash, hash[:]) || !now.Before(e.Expires) {
			return nil
		}
		delete(d.Enroll, sub)
		ok = true
		return nil
	})
	return ok, err
}
