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
	"maps"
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

// DefaultKeyListHistory is Hooks.KeyListHistory's default: trust keeps
// the newest 256 lists, so a host up to 255 versions behind can follow the
// chain forward (keylist.go "following the chain").
const DefaultKeyListHistory = 256

// RotationStore keeps the published key lists (the newest and the history
// before it), the hosts' reported pins, and the signing keys the
// Authority last started with. Hooks.Rotation; NewMemRotation when nil
// (lost at a restart, which forgets the guard's memory too: an embedder
// that rotates keeps it where it keeps requests, or in NewFileRotation).
type RotationStore interface {
	// KeyList is the newest list, or ErrNotFound.
	KeyList(ctx context.Context) (SignedKeyList, error)
	// KeyLists is the stored lists of a version above after, oldest first,
	// at most limit of them (none: an empty slice, no error).
	KeyLists(ctx context.Context, after uint64, limit int) ([]SignedKeyList, error)
	// PutKeyList stores s, of version, as the newest, iff version is above
	// the stored list's, as one compare-and-swap under the store's lock:
	// else ErrRollback, storing nothing. Two publishes racing cannot both
	// win. It then drops every stored list but the newest keep (keep >= 1:
	// Hooks.KeyListHistory). The guard counts on exactly that: a host whose
	// next list the drop would remove is judged as one that cannot follow
	// the chain.
	PutKeyList(ctx context.Context, s SignedKeyList, version uint64, keep int) error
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
	lists   []storedList // oldest first
	version uint64
	hosts   map[string]HostPins
	signing Pins
	hasSign bool
	// save, when set (FileRotation), persists the state after a change,
	// under mu; a failed save undoes the change (commit).
	save func() error
}

// commit runs change under m.mu (held by the caller) and, with a save,
// saves the result, restoring the state before it if the save fails: the
// store in memory never holds what the file does not.
func (m *memRotation) commit(change func() error) error {
	if m.save == nil {
		return change()
	}
	lists, version, hosts, signing, hasSign := slices.Clone(m.lists), m.version, maps.Clone(m.hosts), slices.Clone(m.signing), m.hasSign
	if err := change(); err != nil {
		return err
	}
	if err := m.save(); err != nil {
		m.lists, m.version, m.hosts, m.signing, m.hasSign = lists, version, hosts, signing, hasSign
		return err
	}
	return nil
}

type storedList struct {
	version uint64
	s       SignedKeyList
}

func (m *memRotation) KeyList(context.Context) (SignedKeyList, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.lists) == 0 {
		return SignedKeyList{}, fmt.Errorf("%w: %v", ErrNotFound, errNoList)
	}
	return m.lists[len(m.lists)-1].s, nil
}

func (m *memRotation) KeyLists(_ context.Context, after uint64, limit int) ([]SignedKeyList, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []SignedKeyList{}
	for _, l := range m.lists {
		if l.version > after && len(out) < limit {
			out = append(out, l.s)
		}
	}
	return out, nil
}

func (m *memRotation) PutKeyList(_ context.Context, s SignedKeyList, version uint64, keep int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if version <= m.version {
		return fmt.Errorf("%w: version %d; version %d is published", ErrRollback, version, m.version)
	}
	c := SignedKeyList{List: slices.Clone(s.List), Signature: slices.Clone(s.Signature)}
	return m.commit(func() error {
		m.lists, m.version = append(m.lists, storedList{version, c}), version
		if keep < 1 {
			keep = 1
		}
		if n := len(m.lists) - keep; n > 0 {
			m.lists = slices.Delete(m.lists, 0, n)
		}
		return nil
	})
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
	return m.commit(func() error { m.hosts[host] = h; return nil })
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
	return m.commit(func() error { m.signing, m.hasSign = slices.Clone(p), true; return nil })
}

// ── the Authority's list ──

func (a *Authority) rotation() RotationStore { return a.rot }

func (a *Authority) keyListHistory() int {
	if a.h.KeyListHistory > 0 {
		return a.h.KeyListHistory
	}
	return DefaultKeyListHistory
}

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

// KeyLists is the published lists of a version above after, oldest first,
// at most MaxKeyListChain (More: there are more; ask after the last). The
// history held is Hooks.KeyListHistory lists: a verifier behind it gets a
// chain that starts above its version + 1, and follows it only if a list
// of it is signed by a key it still pins (else ErrKeyListGap, on its
// side). Any enrolled host's (trust.keylist); it is a KeySource.
func (a *Authority) KeyLists(ctx context.Context, after uint64) (KeyChain, error) {
	ls, err := a.rot.KeyLists(ctx, after, MaxKeyListChain+1)
	if err != nil {
		return KeyChain{}, err
	}
	ch := KeyChain{Lists: ls}
	if len(ls) > MaxKeyListChain {
		ch.Lists, ch.More = ls[:MaxKeyListChain], true
	}
	return ch, nil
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
//
// signer, set, is the KeyID of the key to sign with, as Decision.Key is
// for a run: the owner's choice when two devices each hold a keys key.
// Exactly that key, or ErrNoKey if it is not one of trust's or does not
// pass the same rules (its scope signs keys, the current list's pin of it
// in force does too). Empty: the first such key in trust's list.
func (a *Authority) KeyListDraft(ctx context.Context, keys Pins, signer string) (Draft, error) {
	if a.noKeyLists != nil {
		return Draft{}, a.noKeyLists
	}
	if len(keys) == 0 {
		return Draft{}, fmt.Errorf("%w: a key list needs keys", ErrInvalid)
	}
	pins, after, err := a.listPins(ctx)
	if err != nil {
		return Draft{}, err
	}
	now := a.now()
	l := NewKeyList(after+1, keys, now)
	var key *heldKey
	held := a.held()
	for i := range held {
		k := &held[i]
		if signer != "" && k.id != signer {
			continue
		}
		if err := k.Scope.covers(l.subject()); err != nil {
			if signer != "" {
				return Draft{}, fmt.Errorf("%w: key %s may not sign a key list: %v", ErrNoKey, signer, err)
			}
			continue
		}
		if p, ok := pins.At(now).find(k.id); !ok || p.Scope.covers(l.subject()) != nil {
			if signer != "" {
				return Draft{}, fmt.Errorf("%w: key %s is not pinned in force for kind keys by the current list (version %d)", ErrNoKey, signer, after)
			}
			continue
		}
		key = k
		break
	}
	if key == nil && signer != "" {
		return Draft{}, fmt.Errorf("%w: key %s is not one of trust's (trust holds %s)", ErrNoKey, signer, keyIDs(a.Pins()))
	}
	if key == nil {
		return Draft{}, fmt.Errorf("%w: no key of trust's may sign a key list (scope kind keys, which * does not cover; once a list is published, in that list's pin of it too): add an external device key with {\"allow\":[{\"kind\":\"keys\"}]}", ErrNoKey)
	}
	l.Key = key.id
	if err := l.check(); err != nil {
		return Draft{}, err
	}
	var cur Pins
	if after > 0 {
		cur = pins
	}
	if err := a.heldCover(cur, l.Keys, now); err != nil {
		return Draft{}, err
	}
	return Draft{Kind: KindKeys, Key: key.id, Domain: DomainKeys, Canon: l.Canonical()}, nil
}

// SignKeyList signs a drafted list with the server-held key it names
// (ErrExternal for an external one: its ceremony signs it). The owner's
// call; the docs say a keys key belongs on a device.
func (a *Authority) SignKeyList(ctx context.Context, canon []byte) ([]byte, error) {
	if a.noKeyLists != nil {
		return nil, a.noKeyLists
	}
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
	if a.noKeyLists != nil {
		return KeyList{}, a.noKeyLists
	}
	pins, after, err := a.listPins(ctx)
	if err != nil {
		return KeyList{}, err
	}
	now := a.now()
	l, _, err := pins.Accept(canon, sig, after, now)
	if err != nil {
		return KeyList{}, err
	}
	// One version at a time: the chain a lagging host walks has no holes
	// but the ones pruning makes, and a host can tell those apart.
	if l.Version != after+1 {
		return KeyList{}, fmt.Errorf("%w: key list version %d: the next version is %d", ErrInvalid, l.Version, after+1)
	}
	var cur Pins
	if after > 0 {
		cur = pins
	}
	// Not the guard's, and no override: a list that leaves a kind trust
	// signs with no key trust holds locks out every host that takes it,
	// and the claim delivering it first (exec accepts the list, then
	// checks the grant by it).
	if err := a.heldCover(cur, l.Keys, now); err != nil {
		return KeyList{}, err
	}
	follow, err := a.followers(ctx, l, now)
	if err != nil {
		return KeyList{}, err
	}
	lag, err := a.lagging(ctx, a.listNeeds(cur, l), follow)
	if err != nil {
		return KeyList{}, err
	}
	if len(lag) > 0 {
		if ov.Reason == "" {
			return KeyList{}, rotationErr(fmt.Sprintf("publishing key list version %d", l.Version), lag)
		}
		a.auditRotation(ctx, "rotation.override", fmt.Sprintf("key list version %d published though: %s; reason: %s", l.Version, strings.Join(lag, "; "), ov.Reason), ov.By)
	}
	if err := a.rot.PutKeyList(ctx, SignedKeyList{List: canon, Signature: sig}, l.Version, a.keyListHistory()); err != nil {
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

// claimList is the chain a claim hands out: the lists after the version
// the host last reported (ReportPins: the link records the claim's report
// before the claim), at most MaxKeyListChain (More: the rest come with the
// next claim, or trust.keylist). nil: the host never reported (it keeps no
// ring, so it takes no list), nothing is newer, or the store could not
// answer (the claim goes on, the failure is audited).
func (a *Authority) claimList(ctx context.Context, who Requester) *KeyChain {
	hs, err := a.rot.Hosts(ctx)
	if err != nil {
		a.recordInternal(ctx, who, "reading the host's pin report for a claim", err)
		return nil
	}
	i := slices.IndexFunc(hs, func(h HostPins) bool { return h.Host == who.Name })
	if i < 0 || hs[i].Report == nil {
		return nil
	}
	ch, err := a.KeyLists(ctx, hs[i].Report.Version)
	if err != nil {
		a.recordInternal(ctx, who, "reading the key lists for a claim", err)
		return nil
	}
	if len(ch.Lists) == 0 {
		return nil
	}
	return &ch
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
// signer check: a host with no report takes no list anyway). A soft need
// is also met by a host that can follow the chain to the new list
// (followers): it never needs the signer pinned, only each step's.
type need struct {
	kind, key, why string
	soft           bool
}

// followers is, for the list l about to be published, whether a host with
// a given report can walk the chain from its version to l, now: every
// list after its version is still held AFTER l's publish prunes the
// history (the newest Hooks.KeyListHistory, l included), its report pins
// the first step's signer for keys, and each later step (l included) is
// accepted by the keys of the one before it at now (a key that expired
// since it signed breaks the step). A host on the current version has no
// chain to walk: l is its one step, the signer rule as before.
//
// This is what lets the signer rule relax without a lockout: a host that
// passes it gets, at its next claim or refresh, a chain that it accepts
// step by step. A host whose next list the history no longer holds (idle
// past the retention, or about to be by this publish) is judged by the
// old rule: it must pin l's signer itself.
func (a *Authority) followers(ctx context.Context, l KeyList, now time.Time) (func(PinReport) bool, error) {
	// The history after this publish's prune: the newest keep lists, l
	// included, so the stored ones of version l.Version-keep+1 and up.
	keep := a.keyListHistory()
	var after uint64
	if l.Version > uint64(keep) {
		after = l.Version - uint64(keep)
	}
	held, err := a.rot.KeyLists(ctx, after, keep-1)
	if err != nil {
		return nil, err
	}
	type step struct {
		version uint64
		signer  string
		keys    Pins
		s       SignedKeyList
		ok      bool // a host that takes this step can walk on to l
	}
	steps := make([]step, 0, len(held)+1)
	for _, s := range held {
		pl, err := ParseKeyList(s.List)
		if err != nil {
			return nil, fmt.Errorf("a stored key list: %w", err)
		}
		steps = append(steps, step{version: pl.Version, signer: pl.Key, keys: pl.Keys, s: s})
	}
	steps = append(steps, step{version: l.Version, signer: l.Key, ok: true})
	for i := len(steps) - 2; i >= 0; i-- {
		next := steps[i+1]
		switch {
		case next.version != steps[i].version+1 || !next.ok:
		case i+1 == len(steps)-1:
			// l: PublishKeyList checked it by the current list, this one.
			steps[i].ok = true
		default:
			_, _, err := steps[i].keys.Accept(next.s.List, next.s.Signature, steps[i].version, now)
			steps[i].ok = err == nil
		}
	}
	return func(r PinReport) bool {
		i := slices.IndexFunc(steps, func(s step) bool { return s.version == r.Version+1 })
		return i >= 0 && steps[i].ok && r.pins(steps[i].signer, ScopeKeys)
	}, nil
}

// heldCover refuses a list keys that would leave a kind trust signs today
// with no key in it that trust holds: for every kind some key of trust's
// may sign (its own scope) and today's pins let it sign (cur, the current
// list; no list yet: trust's own pins, the bootstrap hosts were given),
// keys must pin, at now, a key trust holds whose own scope and pin both
// let it sign that kind, and that pick would choose for it (holdsFor: a
// device key does not count for a kind signed server-held only).
//
// Why no override, unlike the guard: the guard is about hosts trust has
// seen, and break-glass accepts leaving some behind. This one is about
// trust itself: every host that took the list would refuse every object
// of that kind trust signs from then on, the claim that delivered the
// list first (2026-12-14). The way through is never "publish anyway": it
// is to start trust holding the new key (NewAuthority's guard decides
// that one, with its own override), then publish.
func (a *Authority) heldCover(cur, keys Pins, now time.Time) error {
	today := cur
	if today == nil {
		today = a.Pins()
	}
	today, keys = today.At(now), keys.At(now)
	var miss []string
	for _, kind := range scopeKinds {
		if a.holdsFor(today, kind) && !a.holdsFor(keys, kind) {
			miss = append(miss, kind)
		}
	}
	if len(miss) == 0 {
		return nil
	}
	return fmt.Errorf("%w: the list pins no key trust holds that may sign %s, which trust signs today: every host that took it would refuse those from then on, the claim delivering it first. "+
		"No override: keep a key of trust's for each kind in the list, or start trust holding the new key first, then publish (trust holds %s)",
		ErrRotation, strings.Join(miss, ", "), keyIDs(a.Pins()))
}

// holdsFor reports whether p pins, for kind, a key trust holds that pick
// would choose for that kind under p: its own scope and its pin in p both
// may sign kind, and, for a kind signed by server-held keys only
// (serverOnlyKind: permits and profile grants), it is server-held. A
// device key pinned for permit is no key trust signs permits with: a list
// whose only permit key is one would leave every permit unsignable, so it
// counts for neither today nor the new list.
func (a *Authority) holdsFor(p Pins, kind string) bool {
	return slices.ContainsFunc(a.held(), func(k heldKey) bool {
		if k.ext && serverOnlyKind(kind) {
			return false
		}
		pin, ok := p.find(k.id)
		return ok && k.Scope.MaySign(kind) && pin.Scope.MaySign(kind)
	})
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
func (a *Authority) lagging(ctx context.Context, needs []need, follow func(PinReport) bool) ([]string, error) {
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
			if h.Report.any(n.kind) && !h.Report.pins(n.key, n.kind) && !(n.soft && follow != nil && follow(*h.Report)) {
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

// checkSigningChange is NewAuthority's guard (and ReloadKeys'): the
// signing keys now against those it last started with.
func (a *Authority) checkSigningChange(ctx context.Context, now Pins, who, step string) error {
	last, ok, err := a.rot.Signing(ctx)
	if err != nil {
		return fmt.Errorf("trust: %s: the rotation store: %w", who, err)
	}
	if ok {
		lag, err := a.lagging(ctx, signingNeeds(last, now), nil)
		if err != nil {
			return fmt.Errorf("trust: %s: the rotation store: %w", who, err)
		}
		if len(lag) > 0 {
			if a.h.RotationOverride == "" {
				return fmt.Errorf("trust: %s: %w", who, rotationErr(step+" with these signing keys", lag))
			}
			a.auditRotation(ctx, "rotation.override", fmt.Sprintf("%s with signing keys %s though: %s; reason: %s", step, keyIDs(now), strings.Join(lag, "; "), a.h.RotationOverride), "")
		}
	}
	if !ok || PinsHash(last) != PinsHash(now) {
		return a.rot.PutSigning(ctx, now)
	}
	return nil
}
