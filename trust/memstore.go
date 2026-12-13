package trust

// In-memory Store and Hosts: the local agent's (a restart of `trust
// unlock` drops waiting requests, as trust's own run store does), and the
// tests'. An embedder that needs pending decisions to survive a restart
// supplies a Store that persists.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// MemStore is a Store in memory. Every request is kept as a deep copy, so
// a caller holding one cannot change the store's.
type MemStore struct {
	mu sync.Mutex
	rs map[string]Request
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
	m.rs[r.ID] = clone(r)
	return nil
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
	m.rs[id] = clone(c)
	return nil
}

func (m *MemStore) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.rs[id]; !ok {
		return ErrNotFound
	}
	delete(m.rs, id)
	return nil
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

// Put is a compare-and-swap (PutConflict under the lock).
func (m *MemHosts) Put(_ context.Context, h HostRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := PutConflict(m.all(), h); err != nil {
		return err
	}
	for name := range m.hs {
		if name != h.Name && strings.EqualFold(name, h.Name) {
			delete(m.hs, name) // the replaced record, under its old spelling
		}
	}
	prev, had := m.hs[h.Name]
	m.hs[h.Name] = h
	if m.OnPut != nil {
		if err := m.OnPut(m.all()); err != nil {
			if had {
				m.hs[h.Name] = prev
			} else {
				delete(m.hs, h.Name)
			}
			return err
		}
	}
	return nil
}

// All is every host, by name.
func (m *MemHosts) All() []HostRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.all()
}

func (m *MemHosts) all() []HostRecord {
	out := make([]HostRecord, 0, len(m.hs))
	for _, h := range m.hs {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
