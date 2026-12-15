package trust

// The Authority's side of key lists (keylist.go) and the two-phase
// rotation guard.
//
// The lesson (iodesystems/trust, 2026-12-14): trust started a new external
// root key and, at the same restart, denied root to the old key. hz still
// pinned only the old key, so the first grant the new key signed (the
// re-pin itself) was "not pinned", and no root run reached hz until
// break-glass. One phase is a lockout; it takes two:
//
//	(a) publish a list ADDING the new key, signed while the hosts' current
//	    pins still accept the signer;
//	(b) once the hosts that claim have reported pins holding the new key,
//	    narrow or drop the old one (a list without it, a restart with it
//	    narrowed or gone, a switch of signing to the new key).
//
// So every claim reports the host's effective pins (PinReport), trust
// records them per host (RotationStore), and the Authority REFUSES a step
// (b) while a host that claimed within Hooks.RotationWindow has not
// reported pins that hold what it would need:
//
//   - PublishKeyList of a list that drops a key of the current list or
//     changes its scope or expiry: every recent host that pins some key
//     for a kind the changed key could sign must already pin, for that
//     kind, every OTHER key of the new list that may sign it. A key the
//     new list adds is on no host yet, so an add-and-drop in one list is
//     refused: the addition goes alone first. And every recent host that
//     takes lists at all (pins a key for keys) must pin the new list's
//     signer for keys, or the list could never reach it.
//   - NewAuthority, when its signing keys differ from those it last
//     started with (Signing): a key it now has that it did not (a switch
//     of signing to a new key) must be pinned by every recent host that
//     pins some key for a kind the new key may sign; and a key removed, or
//     whose scope changed, needs every recent host that pinned some key
//     for one of its kinds to pin every other current key that may sign
//     that kind.
//
// A recent host that claimed with no report (an exec from before key
// lists, the vouched claim of the cut-over) has pins trust cannot see:
// it blocks every step (b) but none of (a). Break-glass is an override,
// audited: PublishKeyList's Override, Hooks.RotationOverride at start.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultRotationWindow is Hooks.RotationWindow's default: a host that
// claimed in the last 30 days is one the guard waits for.
const DefaultRotationWindow = 30 * 24 * time.Hour

// HostPins is what trust knows of one host's pins: its last claim, and its
// last report (nil: it never sent one).
type HostPins struct {
	Host     string     `json:"host"`
	Claimed  time.Time  `json:"claimed,omitzero"`
	Reported time.Time  `json:"reported,omitzero"`
	Report   *PinReport `json:"report,omitempty"`
}

// RotationStore keeps the newest key list, the hosts' reported pins, and
// the signing keys the Authority last started with. Hooks.Rotation;
// NewMemRotation when nil (lost at a restart, which forgets the guard's
// memory too: an embedder that rotates keeps it where it keeps requests).
type RotationStore interface {
	// KeyList is the newest list, or ErrNotFound.
	KeyList(ctx context.Context) (SignedKeyList, error)
	// PutKeyList stores s, of version, as the newest, iff version is above
	// the stored list's, as one compare-and-swap under the store's lock:
	// else ErrRollback, storing nothing. Two publishes racing cannot both
	// win.
	PutKeyList(ctx context.Context, s SignedKeyList, version uint64) error
	// UpdateHost changes host's record under the store's lock (a new one
	// starts as HostPins{Host: host}).
	UpdateHost(ctx context.Context, host string, f func(*HostPins)) error
	// Hosts is every host's record.
	Hosts(ctx context.Context) ([]HostPins, error)
	// Signing is the signing keys (their pins) the Authority last started
	// with (false: never), and PutSigning records them.
	Signing(ctx context.Context) (Pins, bool, error)
	PutSigning(ctx context.Context, p Pins) error
}

// NewMemRotation is an in-memory RotationStore.
func NewMemRotation() RotationStore { return &memRotation{hosts: map[string]HostPins{}} }

type memRotation struct {
	mu      sync.Mutex
	list    *SignedKeyList
	version uint64
	hosts   map[string]HostPins
	signing Pins
	hasSign bool
}

func (m *memRotation) KeyList(context.Context) (SignedKeyList, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.list == nil {
		return SignedKeyList{}, fmt.Errorf("%w: %v", ErrNotFound, errNoList)
	}
	return *m.list, nil
}

func (m *memRotation) PutKeyList(_ context.Context, s SignedKeyList, version uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if version <= m.version {
		return fmt.Errorf("%w: version %d; version %d is published", ErrRollback, version, m.version)
	}
	c := SignedKeyList{List: slices.Clone(s.List), Signature: slices.Clone(s.Signature)}
	m.list, m.version = &c, version
	return nil
}

func (m *memRotation) UpdateHost(_ context.Context, host string, f func(*HostPins)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.hosts[host]
	if !ok {
		h = HostPins{Host: host}
	}
	f(&h)
	h.Host = host
	m.hosts[host] = h
	return nil
}

func (m *memRotation) Hosts(context.Context) ([]HostPins, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]HostPins, 0, len(m.hosts))
	for _, h := range m.hosts {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out, nil
}

func (m *memRotation) Signing(context.Context) (Pins, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.signing), m.hasSign, nil
}

func (m *memRotation) PutSigning(_ context.Context, p Pins) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.signing, m.hasSign = slices.Clone(p), true
	return nil
}

// ── the Authority's list ──

func (a *Authority) rotation() RotationStore { return a.rot }

func (a *Authority) rotationWindow() time.Duration {
	if a.h.RotationWindow > 0 {
		return a.h.RotationWindow
	}
	return DefaultRotationWindow
}

// KeyList is the newest published list (false: none).
func (a *Authority) KeyList(ctx context.Context) (SignedKeyList, KeyList, bool, error) {
	s, err := a.rot.KeyList(ctx)
	if errors.Is(err, ErrNotFound) {
		return SignedKeyList{}, KeyList{}, false, nil
	}
	if err != nil {
		return SignedKeyList{}, KeyList{}, false, err
	}
	l, err := ParseKeyList(s.List)
	if err != nil {
		return SignedKeyList{}, KeyList{}, false, fmt.Errorf("the stored key list: %w", err)
	}
	return s, l, true, nil
}

// listPins is the pins a new list's signature is checked by, and the
// version it must exceed: the current list's keys (what every host on it
// checks by), else trust's own keys and scopes (no list yet: the first
// list's signer must be a key of trust's that may sign keys, and each host
// checks it against its bootstrap pins).
func (a *Authority) listPins(ctx context.Context) (Pins, uint64, error) {
	_, cur, ok, err := a.KeyList(ctx)
	if err != nil {
		return nil, 0, err
	}
	if !ok {
		return a.Pins(), 0, nil
	}
	return cur.Keys, cur.Version, nil
}

// KeyListDraft is the list of keys trust would publish next: version one
// above the current (1: none yet), issued now, naming the key that must
// sign it, a key of trust's whose scope signs keys and, once a list is
// published, whose pin in that list does too (what the hosts on it check).
// An external key's ceremony signs Draft.Domain‖Draft.Canon and the owner
// submits it (PublishKeyList); a server-held one signs with SignKeyList.
// No such key: ErrNoKey. The owner's call.
func (a *Authority) KeyListDraft(ctx context.Context, keys Pins) (Draft, error) {
	if len(keys) == 0 {
		return Draft{}, fmt.Errorf("%w: a key list needs keys", ErrInvalid)
	}
	pins, after, err := a.listPins(ctx)
	if err != nil {
		return Draft{}, err
	}
	now := a.now()
	l := NewKeyList(after+1, keys, now)
	var signer *heldKey
	for i := range a.keys {
		k := &a.keys[i]
		if k.Scope.covers(l.subject()) != nil {
			continue
		}
		if p, ok := pins.At(now).find(k.id); !ok || p.Scope.covers(l.subject()) != nil {
			continue
		}
		signer = k
		break
	}
	if signer == nil {
		return Draft{}, fmt.Errorf("%w: no key of trust's may sign a key list (scope kind keys, which * does not cover; once a list is published, in that list's pin of it too): add an external device key with {\"allow\":[{\"kind\":\"keys\"}]}", ErrNoKey)
	}
	l.Key = signer.id
	if err := l.check(); err != nil {
		return Draft{}, err
	}
	return Draft{Kind: KindKeys, Key: signer.id, Domain: DomainKeys, Canon: l.Canonical()}, nil
}

// SignKeyList signs a drafted list with the server-held key it names
// (ErrExternal for an external one: its ceremony signs it). The owner's
// call; the docs say a keys key belongs on a device.
func (a *Authority) SignKeyList(ctx context.Context, canon []byte) ([]byte, error) {
	l, err := ParseKeyList(canon)
	if err != nil {
		return nil, err
	}
	k, ok := a.key(l.Key)
	if !ok {
		return nil, fmt.Errorf("%w: the list names key %s, not one of trust's", ErrNoKey, l.Key)
	}
	if err := k.Scope.covers(l.subject()); err != nil {
		return nil, fmt.Errorf("%w: key %s: %v", ErrNoKey, k.id, err)
	}
	return k.sign(DomainKeys, canon)
}

// Override is break-glass for the rotation guard: Reason non-empty takes
// the step though hosts lag, and the Audit records it (action
// "rotation.override", the reason, who, and the hosts left behind).
type Override struct {
	Reason string `json:"reason,omitempty"`
	By     string `json:"by,omitempty"`
}

// PublishKeyList makes canon (signed sig) the list trust serves: checked
// as a host on the current list would check it (Pins.Accept: the signer's
// pin there lets it sign keys, a strict list, a version above the
// current: ErrRollback), then by the rotation guard (ErrRotation, naming
// the hosts not on it; ov overrides, audited), then stored by one
// compare-and-swap. The owner's call. It is served from then on by
// trust.keylist and with every run claim.
func (a *Authority) PublishKeyList(ctx context.Context, canon, sig []byte, ov Override) (KeyList, error) {
	pins, after, err := a.listPins(ctx)
	if err != nil {
		return KeyList{}, err
	}
	now := a.now()
	l, _, err := pins.Accept(canon, sig, after, now)
	if err != nil {
		return KeyList{}, err
	}
	var cur Pins
	if after > 0 {
		cur = pins
	}
	lag, err := a.lagging(ctx, a.listNeeds(cur, l))
	if err != nil {
		return KeyList{}, err
	}
	if len(lag) > 0 {
		if ov.Reason == "" {
			return KeyList{}, rotationErr(fmt.Sprintf("publishing key list version %d", l.Version), lag)
		}
		a.auditRotation(ctx, "rotation.override", fmt.Sprintf("key list version %d published though: %s; reason: %s", l.Version, strings.Join(lag, "; "), ov.Reason), ov.By)
	}
	if err := a.rot.PutKeyList(ctx, SignedKeyList{List: canon, Signature: sig}, l.Version); err != nil {
		return KeyList{}, err
	}
	a.auditRotation(ctx, "keylist.published", fmt.Sprintf("version %d signed by %s: %s", l.Version, l.Key, keyIDs(l.Keys)), ov.By)
	return l, nil
}

func keyIDs(p Pins) string {
	var ids []string
	for _, k := range sortedPins(p) {
		ids = append(ids, KeyID(k.Pub)+" "+strings.Join(k.Scope.kinds(), ","))
	}
	return strings.Join(ids, "; ")
}

func (a *Authority) auditRotation(ctx context.Context, action, reason, by string) {
	_ = a.h.Audit.Record(ctx, Event{Kind: KindKeys, Action: action, Reason: reason, By: by, Time: a.now()})
}

// ReportPins records h's pins as it states them (PinReport), now. The run
// claim and its report do it on the link; an embedder serving its own
// claim calls it. A failure to record is the embedder's store's, and is
// returned.
func (a *Authority) ReportPins(ctx context.Context, h HostRecord, r PinReport) error {
	if err := r.check(); err != nil {
		return err
	}
	now := a.now()
	return a.rot.UpdateHost(ctx, h.Name, func(p *HostPins) {
		c := r
		c.Keys = slices.Clone(r.Keys)
		p.Report, p.Reported = &c, now
	})
}

// noteClaim records that host claimed now (claimRun, after the claim).
func (a *Authority) noteClaim(ctx context.Context, host string) {
	now := a.now()
	if err := a.rot.UpdateHost(ctx, host, func(p *HostPins) { p.Claimed = now }); err != nil {
		a.recordInternal(ctx, Requester{Kind: RequesterHost, Name: host}, "recording a claim for the rotation guard", err)
	}
}

// claimList is the list a claim hands out (nil: none, or the store could
// not answer: the claim goes on, the failure is audited).
func (a *Authority) claimList(ctx context.Context, who Requester) *SignedKeyList {
	s, err := a.rot.KeyList(ctx)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			a.recordInternal(ctx, who, "reading the key list for a claim", err)
		}
		return nil
	}
	return &s
}

// KeyStatus is the rotation's state as the owner reads it (`trust keys
// status`).
type KeyStatus struct {
	// Version is the published list's (0: none); Hash its keys' PinsHash.
	Version uint64         `json:"version"`
	Hash    string         `json:"hash,omitempty"`
	List    *SignedKeyList `json:"list,omitempty"`
	Hosts   []HostStatus   `json:"hosts"`
	// Window is Hooks.RotationWindow: a host that claimed within it is one
	// the guard waits for (Recent).
	Window time.Duration `json:"window"`
}

// HostStatus is one host's record and what it means now.
type HostStatus struct {
	HostPins
	Recent bool `json:"recent"`
	// Current: its last report is the published list (version and hash).
	Current bool `json:"current"`
}

// KeyStatus is the list served and every host's reported pins. The
// owner's call.
func (a *Authority) KeyStatus(ctx context.Context) (KeyStatus, error) {
	st := KeyStatus{Window: a.rotationWindow(), Hosts: []HostStatus{}}
	s, l, ok, err := a.KeyList(ctx)
	if err != nil {
		return st, err
	}
	if ok {
		st.Version, st.List, st.Hash = l.Version, &s, PinsHash(l.Keys.At(a.now()))
	}
	hs, err := a.rot.Hosts(ctx)
	if err != nil {
		return st, err
	}
	for _, h := range hs {
		cur := ok && h.Report != nil && h.Report.Version == l.Version && h.Report.Hash == st.Hash
		st.Hosts = append(st.Hosts, HostStatus{HostPins: h, Recent: a.recent(h), Current: cur})
	}
	return st, nil
}

func (a *Authority) recent(h HostPins) bool {
	since := a.now().Add(-a.rotationWindow())
	return h.Claimed.After(since) || h.Reported.After(since)
}

// ── the guard ──

// need is one thing a recent host must hold: a pin of key for kind, when
// it pins some key for kind at all (a host that verifies no runs needs no
// run key). Unknown pins (no report) fail a need unless it is soft (the
// signer check: a host with no report takes no list anyway).
type need struct {
	kind, key, why string
	soft           bool
}

// listNeeds is what publishing l over the current list cur needs.
func (a *Authority) listNeeds(cur Pins, l KeyList) []need {
	var out []need
	// Every host that takes lists must be able to take this one.
	out = append(out, need{kind: ScopeKeys, key: l.Key, why: "the new list's signer", soft: true})
	for _, old := range cur {
		id := KeyID(old.Pub)
		nw, kept := l.Keys.find(id)
		if kept && nw.Scope.String() == old.Scope.String() && nw.NotAfter.Equal(old.NotAfter) {
			continue
		}
		out = append(out, replacements(id, old.Scope.kinds(), l.Keys, "a list that narrows or drops "+id)...)
	}
	return out
}

// replacements is, for each kind the changed key old could sign, every
// other key of now that may sign it.
func replacements(old string, kinds []string, now Pins, why string) []need {
	var out []need
	for _, k := range kinds {
		for _, p := range now {
			if id := KeyID(p.Pub); id != old && p.Scope.MaySign(k) {
				out = append(out, need{kind: k, key: id, why: why})
			}
		}
	}
	return out
}

// signingNeeds is what starting with the signing keys now, after last,
// needs.
func signingNeeds(last, now Pins) []need {
	var out []need
	for _, p := range now {
		id := KeyID(p.Pub)
		if _, had := last.find(id); !had {
			for _, k := range p.Scope.kinds() {
				out = append(out, need{kind: k, key: id, why: "signing with new key " + id})
			}
		}
	}
	for _, old := range last {
		id := KeyID(old.Pub)
		if nw, kept := now.find(id); kept && nw.Scope.String() == old.Scope.String() {
			continue
		}
		out = append(out, replacements(id, old.Scope.kinds(), now, "narrowing or dropping signing key "+id)...)
	}
	return out
}

// lagging is each recent host that fails a need, with why.
func (a *Authority) lagging(ctx context.Context, needs []need) ([]string, error) {
	if len(needs) == 0 {
		return nil, nil
	}
	hs, err := a.rot.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, h := range hs {
		if !a.recent(h) {
			continue
		}
		if h.Report == nil {
			if slices.ContainsFunc(needs, func(n need) bool { return !n.soft }) {
				out = append(out, fmt.Sprintf("%s (claimed %s with no pin report: an exec from before key lists; its pins are unknown)", h.Host, h.Claimed.UTC().Format(time.RFC3339)))
			}
			continue
		}
		var miss []string
		for _, n := range needs {
			if h.Report.any(n.kind) && !h.Report.pins(n.key, n.kind) {
				miss = append(miss, fmt.Sprintf("%s for %s (%s)", n.key, n.kind, n.why))
			}
		}
		if len(miss) > 0 {
			slices.Sort(miss)
			out = append(out, fmt.Sprintf("%s (on key list version %d: pins no %s)", h.Host, h.Report.Version, strings.Join(slices.Compact(miss), ", ")))
		}
	}
	return out, nil
}

func rotationErr(step string, lag []string) error {
	return fmt.Errorf("%w: %s would lock out %d host(s) that claimed recently: %s. Rotate in two phases: publish a list that ADDS the new key (signed while the hosts' pins still accept the signer), wait until `trust keys status` shows these hosts on it (their next claim), then narrow or drop the old key. Break-glass: an override, audited",
		ErrRotation, step, len(lag), strings.Join(lag, "; "))
}

// checkSigningChange is NewAuthority's guard: the signing keys against
// those it last started with.
func (a *Authority) checkSigningChange(ctx context.Context) error {
	last, ok, err := a.rot.Signing(ctx)
	if err != nil {
		return fmt.Errorf("trust: NewAuthority: the rotation store: %w", err)
	}
	now := a.Pins()
	if ok {
		lag, err := a.lagging(ctx, signingNeeds(last, now))
		if err != nil {
			return fmt.Errorf("trust: NewAuthority: the rotation store: %w", err)
		}
		if len(lag) > 0 {
			if a.h.RotationOverride == "" {
				return fmt.Errorf("trust: NewAuthority: %w", rotationErr("starting with these signing keys", lag))
			}
			a.auditRotation(ctx, "rotation.override", fmt.Sprintf("started with signing keys %s though: %s; reason: %s", keyIDs(now), strings.Join(lag, "; "), a.h.RotationOverride), "")
		}
	}
	if !ok || PinsHash(last) != PinsHash(now) {
		return a.rot.PutSigning(ctx, now)
	}
	return nil
}
