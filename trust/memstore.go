package trust

// In-memory Store and Hosts: the local agent's (a restart of `trust
// unlock` drops waiting requests, as trust's own run store does), and the
// tests'. An embedder that needs pending decisions to survive a restart
// supplies a Store that persists, or uses FileStore (filestore.go): this
// store with a save.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"sort"
	"strings"
	"sync"
)

// MemStore is a Store in memory. Every request is kept as a deep copy, so
// a caller holding one cannot change the store's.
type MemStore struct {
	mu sync.Mutex
	rs map[string]Request
	// save, when set (FileStore), persists the next state before it
	// replaces the live one: a failed save changes nothing (commit).
	save func(map[string]Request) error
}

// commit applies change to the store's map, under m.mu. With a save, the
// change is made on a copy, saved, and only then made live, so the store
// in memory never holds what the file does not.
func (m *MemStore) commit(change func(map[string]Request)) error {
	if m.save == nil {
		change(m.rs)
		return nil
	}
	next := maps.Clone(m.rs)
	change(next)
	if err := m.save(next); err != nil {
		return err
	}
	m.rs = next
	return nil
}

// NewMemStore is an empty MemStore.
func NewMemStore() *MemStore { return &MemStore{rs: map[string]Request{}} }

// clone deep-copies r through JSON: the shape the Store contract promises
// (no aliasing), and what a persisting store would round-trip.
func clone(r Request) Request {
	b, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	var out Request
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

func (m *MemStore) CreateIf(_ context.Context, r Request, check func([]Request) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.rs[r.ID]; ok {
		return fmt.Errorf("%w: request %s exists", ErrConflict, r.ID)
	}
	if r.ResubmitOf != "" {
		if _, ok := m.rs[r.ResubmitOf]; !ok {
			return fmt.Errorf("%w: resubmit_of %s: no such request", ErrNotFound, r.ResubmitOf)
		}
	}
	if check != nil {
		var pending []Request
		for _, w := range m.rs {
			if w.State == StatePending {
				pending = append(pending, clone(w))
			}
		}
		sort.Slice(pending, func(i, j int) bool { return pending[i].Created.Before(pending[j].Created) })
		if err := check(pending); err != nil {
			return err
		}
	}
	r.Version = 1
	stored := clone(r)
	return m.commit(func(rs map[string]Request) { rs[r.ID] = stored })
}

// Import seeds an EMPTY store with rs, all of them or none, in one
// change (a FileStore: one save): the migration from an embedder's own
// store. Each request keeps its Version (one below 1 is set to 1), so a
// caller holding a version from the old store still matches.
//
// It is idempotent: a store that already holds EXACTLY these requests (a
// crash between Import and removing the old file, then the same Import
// at the next start) answers nil and writes nothing. Exactly is the same
// ids, no more and no fewer, each with the same content as Import would
// store it (the Version normalised as above), compared by its JSON
// encoding: any field differing, Version included, is not the same. So a
// request changed after the import (decided: a newer Version and a
// decision) makes the repeat ErrConflict, and an Import never overwrites
// what the store has moved on to. Any other non-empty store is
// ErrConflict too: Import is a seed, not a merge. Refused as well, storing nothing (ErrInvalid): a request with no
// id, one id twice, or a resubmit_of naming a request not in rs (the
// rule CreateIf keeps; re-point a dangling one, OriginalRemoved, first).
func (m *MemStore) Import(_ context.Context, rs []Request) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := make(map[string]Request, len(rs))
	for i, r := range rs {
		if r.ID == "" {
			return fmt.Errorf("%w: Import: request %d has no id", ErrInvalid, i)
		}
		if _, dup := next[r.ID]; dup {
			return fmt.Errorf("%w: Import: request %s twice", ErrInvalid, r.ID)
		}
		if r.Version < 1 {
			r.Version = 1
		}
		next[r.ID] = clone(r)
	}
	for _, r := range next {
		if _, ok := next[r.ResubmitOf]; r.ResubmitOf != "" && !ok {
			return fmt.Errorf("%w: Import: request %s refines %s, which is not imported", ErrInvalid, r.ID, r.ResubmitOf)
		}
	}
	if n := len(m.rs); n > 0 {
		if sameRequests(m.rs, next) {
			return nil // this import, done already (a crash before the old file went): nothing to write
		}
		return fmt.Errorf("%w: the store holds %d request(s) that are not exactly these %d: Import seeds an empty store only (or repeats an import that is still exactly as it stored it)", ErrConflict, n, len(next))
	}
	return m.commit(func(rs map[string]Request) { maps.Copy(rs, next) })
}

// sameRequests reports whether have and want hold the same ids with the
// same content, each compared as its JSON encoding (the form the store
// keeps and a FileStore saves), Version included.
func sameRequests(have, want map[string]Request) bool {
	if len(have) != len(want) {
		return false
	}
	for id, w := range want {
		h, ok := have[id]
		if !ok {
			return false
		}
		hb, err1 := json.Marshal(h)
		wb, err2 := json.Marshal(w)
		if err1 != nil || err2 != nil || !bytes.Equal(hb, wb) {
			return false
		}
	}
	return true
}

func (m *MemStore) Get(_ context.Context, id string) (Request, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rs[id]
	if !ok {
		return Request{}, ErrNotFound
	}
	return clone(r), nil
}

func (m *MemStore) Update(_ context.Context, id string, f func(*Request) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rs[id]
	if !ok {
		return ErrNotFound
	}
	c := clone(r)
	if err := f(&c); err != nil {
		return err
	}
	c.ID, c.Version = id, r.Version+1
	stored := clone(c) // f may keep its pointer: the store's is a copy
	return m.commit(func(rs map[string]Request) { rs[id] = stored })
}

func (m *MemStore) DeleteMany(_ context.Context, ids []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	gone := make(map[string]bool, len(ids))
	for _, id := range ids {
		gone[id] = true
	}
	for id, r := range m.rs {
		if !gone[id] && r.ResubmitOf != "" && gone[r.ResubmitOf] {
			return fmt.Errorf("%w: request %s refines %s", ErrConflict, id, r.ResubmitOf)
		}
	}
	return m.commit(func(rs map[string]Request) {
		for _, id := range ids {
			delete(rs, id)
		}
	})
}

func (m *MemStore) List(_ context.Context, f Filter) ([]Request, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Request
	for _, r := range m.rs {
		if f.match(r) {
			out = append(out, clone(r))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}

// MemHosts is Hosts in memory, keyed by name (a name has one key).
type MemHosts struct {
	mu sync.Mutex
	hs map[string]HostRecord
	// OnPut, when set, sees every Put (the vault persists hosts with it).
	OnPut func([]HostRecord) error
}

// NewMemHosts is a MemHosts holding hs.
func NewMemHosts(hs ...HostRecord) *MemHosts {
	m := &MemHosts{hs: map[string]HostRecord{}}
	for _, h := range hs {
		m.hs[h.Name] = h
	}
	return m
}

func (m *MemHosts) Lookup(_ context.Context, pub [32]byte) (HostRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, h := range m.hs {
		if h.Pub == pub {
			return h, nil
		}
	}
	return HostRecord{}, ErrUnknown
}

func (m *MemHosts) LookupName(_ context.Context, name string) (HostRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h, ok := m.hs[name]; ok {
		return h, nil
	}
	for _, h := range m.hs {
		if h.answersTo(name) {
			return h, nil
		}
	}
	return HostRecord{}, ErrUnknown
}

// Put is a compare-and-swap (PutConflict under the lock), and all or
// nothing: the new set of hosts is built aside, OnPut saves it, and only a
// save that succeeded replaces the live map. Mutating in place and undoing
// on failure is what lost a host: a rename from "hz" to "HZ" deletes the
// old spelling's record, and an undo that only knew the new name could not
// bring it back, so a failed save left neither.
func (m *MemHosts) Put(_ context.Context, h HostRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := PutConflict(m.all(), h); err != nil {
		return err
	}
	next := make(map[string]HostRecord, len(m.hs)+1)
	for name, r := range m.hs {
		if name != h.Name && strings.EqualFold(name, h.Name) {
			continue // the replaced record, under its old spelling
		}
		next[name] = r
	}
	next[h.Name] = h
	if m.OnPut != nil {
		if err := m.OnPut(sortedHosts(next)); err != nil {
			return err
		}
	}
	m.hs = next
	return nil
}

// All is every host, by name.
func (m *MemHosts) All() []HostRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.all()
}

func (m *MemHosts) all() []HostRecord { return sortedHosts(m.hs) }

func sortedHosts(hs map[string]HostRecord) []HostRecord {
	out := make([]HostRecord, 0, len(hs))
	for _, h := range hs {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
