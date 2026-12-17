package trust

// Durable stores on one file each: FileStore (a Store) and FileRotation
// (a RotationStore), for an embedder with no database whose pending
// decisions, published key lists and the rotation guard's memory must
// survive a restart (dun's host trust; the local agent stays in memory,
// by design). They are MemStore and NewMemRotation with a save: the
// same semantics exactly (deep copies, compare-and-swap Update, CreateIf's
// check under the lock, DeleteMany's all-or-nothing refusal), and every
// change is on disk before the call returns.
//
//   - The save is the whole state as JSON, written with writeAtomic (a
//     0600 temp file in the same directory, fsync, rename, fsync the
//     directory): a crash leaves the old file or the new one, never half.
//     A save that fails changes nothing in memory either, so the store
//     and the file never disagree. Whole-file writes are O(requests) per
//     change; Sweep keeps that bounded, and a trust whose traffic outgrows
//     it wants a database Store, not a smarter file.
//   - ONE process owns a file. Open takes an exclusive flock on a lock
//     file beside it (path + ".lock", 0600) and holds it until Close; a
//     second opener, in this process or another, is REFUSED at once, not
//     queued. Serializing several processes would mean re-reading the
//     file under the lock before every call (each holds its own copy in
//     memory), and a second trust process sharing one store is a mistake
//     to report, not a load to balance. A crashed owner's lock dies with
//     its process (flock), so a restart is never locked out. Unix only
//     (flock); elsewhere Open is an error.
//   - It loads at open and refuses a damaged file (not JSON, a version it
//     does not know, an entry with no id or one id twice) with an error
//     naming the file: trust does not start on a store it cannot read,
//     and does not overwrite it. A missing file is an empty store, written
//     at once (so an unwritable directory fails at open, not at the first
//     ask).
//   - A store moving from an embedder's own file is seeded with Import
//     (memstore.go: an empty store only, all or nothing, one save).
//   - Another process READS the file with OpenFileStoreReadOnly, taking
//     no lock (writeAtomic means a reader sees a whole save), each read
//     from the file as it is then.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
)

// ErrStoreBusy is NewFileStore's and NewFileRotation's refusal of a file
// another opener holds (its lock file is flocked).
var ErrStoreBusy = errors.New("trust: this store file is open elsewhere (its lock file is held): one process owns it")

// stateFile is one locked JSON state file.
type stateFile struct {
	path string
	lock *os.File
}

// openStateFile locks path's lock file and reads path into v (false: it
// does not exist). kind names the store in errors.
func openStateFile(path, kind string, v any) (*stateFile, bool, error) {
	if path == "" {
		return nil, false, fmt.Errorf("%w: %s: no path", ErrInvalid, kind)
	}
	lf, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("trust: %s %s: %w", kind, path, err)
	}
	if err := lockExclusive(lf); err != nil {
		lf.Close()
		if errors.Is(err, errWouldBlock) {
			return nil, false, fmt.Errorf("%w: %s %s", ErrStoreBusy, kind, path)
		}
		return nil, false, fmt.Errorf("trust: %s %s: locking %s.lock: %w", kind, path, path, err)
	}
	f := &stateFile{path: path, lock: lf}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return f, false, nil
	}
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	if err != nil {
		f.close()
		return nil, false, fmt.Errorf("trust: %s %s is damaged (%v): refused, and left as it is; restore it from a backup or move it aside", kind, path, err)
	}
	return f, true, nil
}

// save writes v as the file's whole content; after close it is refused
// (the lock is gone: another process may own the file now).
func (f *stateFile) save(v any) error {
	if f.lock == nil {
		return fmt.Errorf("%w: %s: the store is closed", ErrGone, f.path)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	return writeAtomic(f.path, b.Bytes(), 0o600)
}

func (f *stateFile) close() error {
	if f.lock == nil {
		return nil
	}
	err := f.lock.Close() // releases the flock
	f.lock = nil
	return err
}

// ── FileStore ──

// FileStore is a Store on one JSON file: MemStore's semantics, each
// change saved before it returns, one process per file (filestore.go).
type FileStore struct {
	MemStore
	f *stateFile
}

// fileStoreV is the file's format version.
const fileStoreV = 1

type fileStoreJSON struct {
	V        int       `json:"v"`
	Requests []Request `json:"requests"`
}

// NewFileStore opens (or creates) the store at path, locking path+".lock"
// until Close. Held by another opener: ErrStoreBusy. A damaged file is
// refused, left as it is.
func NewFileStore(path string) (*FileStore, error) {
	var in fileStoreJSON
	f, exists, err := openStateFile(path, "FileStore", &in)
	if err != nil {
		return nil, err
	}
	rs := map[string]Request{}
	if exists {
		if rs, err = in.requests(path); err != nil {
			f.close()
			return nil, err
		}
	}
	s := &FileStore{MemStore: MemStore{rs: rs}, f: f}
	s.save = s.write
	if !exists {
		if err := s.write(rs); err != nil {
			f.close()
			return nil, fmt.Errorf("trust: FileStore %s: %w", path, err)
		}
	}
	return s, nil
}

// requests is the file's requests by id, checked: the format version,
// an id on each, no id twice. A failure names path as damaged.
func (in fileStoreJSON) requests(path string) (map[string]Request, error) {
	if in.V != fileStoreV {
		return nil, fmt.Errorf("trust: FileStore %s is damaged (format version %d, not %d): refused, and left as it is", path, in.V, fileStoreV)
	}
	rs := make(map[string]Request, len(in.Requests))
	for i, r := range in.Requests {
		if r.ID == "" {
			return nil, fmt.Errorf("trust: FileStore %s is damaged (request %d has no id): refused, and left as it is", path, i)
		}
		if _, dup := rs[r.ID]; dup {
			return nil, fmt.Errorf("trust: FileStore %s is damaged (request %s twice): refused, and left as it is", path, r.ID)
		}
		rs[r.ID] = r
	}
	return rs, nil
}

func (s *FileStore) write(rs map[string]Request) error {
	out := fileStoreJSON{V: fileStoreV, Requests: make([]Request, 0, len(rs))}
	for _, id := range slices.Sorted(maps.Keys(rs)) {
		out.Requests = append(out.Requests, rs[id])
	}
	return s.f.save(out)
}

// Close releases the lock. After it every change is refused (ErrGone);
// reads still answer from memory.
func (s *FileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.close()
}

// ── FileRotation ──

// FileRotation is a RotationStore on one JSON file: NewMemRotation's
// semantics, each change saved before it returns, one process per file
// (filestore.go).
type FileRotation struct {
	memRotation
	f *stateFile
}

const fileRotationV = 1

type fileRotationJSON struct {
	V       int              `json:"v"`
	Version uint64           `json:"version"`
	Lists   []fileStoredList `json:"lists"`
	Hosts   []HostPins       `json:"hosts"`
	Signing Pins             `json:"signing,omitempty"`
	HasSign bool             `json:"has_signing,omitempty"`
}

type fileStoredList struct {
	Version uint64        `json:"version"`
	List    SignedKeyList `json:"list"`
}

// NewFileRotation opens (or creates) the rotation store at path, as
// NewFileStore does (lock, ErrStoreBusy, a damaged file refused).
func NewFileRotation(path string) (*FileRotation, error) {
	var in fileRotationJSON
	f, exists, err := openStateFile(path, "FileRotation", &in)
	if err != nil {
		return nil, err
	}
	r := &FileRotation{memRotation: memRotation{hosts: map[string]HostPins{}}, f: f}
	m := &r.memRotation
	if exists {
		if in.V != fileRotationV {
			f.close()
			return nil, fmt.Errorf("trust: FileRotation %s is damaged (format version %d, not %d): refused, and left as it is", path, in.V, fileRotationV)
		}
		for i, l := range in.Lists {
			if l.Version == 0 || l.Version > in.Version || i > 0 && l.Version <= in.Lists[i-1].Version {
				f.close()
				return nil, fmt.Errorf("trust: FileRotation %s is damaged (list %d: version %d out of order): refused, and left as it is", path, i, l.Version)
			}
			m.lists = append(m.lists, storedList{l.Version, l.List})
		}
		for _, h := range in.Hosts {
			if _, dup := m.hosts[h.Host]; h.Host == "" || dup {
				f.close()
				return nil, fmt.Errorf("trust: FileRotation %s is damaged (host %q empty or twice): refused, and left as it is", path, h.Host)
			}
			m.hosts[h.Host] = h
		}
		m.version, m.signing, m.hasSign = in.Version, in.Signing, in.HasSign
	}
	r.save = r.write
	if !exists {
		if err := r.write(); err != nil {
			f.close()
			return nil, fmt.Errorf("trust: FileRotation %s: %w", path, err)
		}
	}
	return r, nil
}

// write saves the live state (memRotation calls it under its lock, after
// a change it undoes if the save fails).
func (r *FileRotation) write() error {
	out := fileRotationJSON{V: fileRotationV, Version: r.version, Signing: r.signing, HasSign: r.hasSign,
		Lists: make([]fileStoredList, 0, len(r.lists)), Hosts: make([]HostPins, 0, len(r.hosts))}
	for _, l := range r.lists {
		out.Lists = append(out.Lists, fileStoredList{l.version, l.s})
	}
	for _, h := range r.hosts {
		out.Hosts = append(out.Hosts, h)
	}
	sort.Slice(out.Hosts, func(i, j int) bool { return out.Hosts[i].Host < out.Hosts[j].Host })
	return r.f.save(out)
}

// Close releases the lock. After it every change is refused (ErrGone).
func (r *FileRotation) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.f.close()
}

// ── read-only ──

// ErrReadOnly is a ReadOnlyFileStore's answer to every change. It is
// ErrForbidden too.
var ErrReadOnly = fmt.Errorf("%w: this store was opened read-only (OpenFileStoreReadOnly): changes go through the process that owns it", ErrForbidden)

// ReadOnlyFileStore is a FileStore's file read by another process (an
// inspection command, `trust pending` beside a running host trust)
// while the owner holds its lock.
//
// It takes NO lock, shared or exclusive. The owner writes the file only
// with writeAtomic (temp file, fsync, rename), so a reader opening the
// path sees one whole save, the one before a rename or the one after,
// never half of one; a lock would add nothing, and a shared flock beside
// the owner's exclusive one could not be taken without waiting for the
// owner to close. So a reader never delays the owner, and the owner
// never refuses a reader.
//
// Every Get and List READS THE FILE AGAIN (no snapshot at open): it sees
// every change the owner acknowledged before the read began (the owner
// saves before its call returns), and nothing in flight. Its staleness
// is one call's: a request it listed may have moved by the time the
// caller acts on it, as with any Store read. The cost is a whole-file
// read and parse per call, fine for a command, wrong for a hot loop.
// Every change (CreateIf, Update, DeleteMany) is ErrReadOnly. It is a
// Store, so an Authority can be built on it for its read calls (Get,
// View, List); any call of that Authority that writes fails.
type ReadOnlyFileStore struct {
	path string
}

// OpenFileStoreReadOnly opens the FileStore file at path for reading.
// The file must exist (it is never created) and be whole: a missing one
// is an error wrapping os.ErrNotExist, a damaged one is refused.
func OpenFileStoreReadOnly(path string) (*ReadOnlyFileStore, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: OpenFileStoreReadOnly: no path", ErrInvalid)
	}
	r := &ReadOnlyFileStore{path: path}
	if _, err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

// load is the file now, as a MemStore whose reads are MemStore's (deep
// copies, List's filter and order).
func (r *ReadOnlyFileStore) load() (*MemStore, error) {
	b, err := os.ReadFile(r.path)
	if err != nil {
		return nil, fmt.Errorf("trust: FileStore %s: %w", r.path, err)
	}
	var in fileStoreJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, fmt.Errorf("trust: FileStore %s is damaged (%v)", r.path, err)
	}
	rs, err := in.requests(r.path)
	if err != nil {
		return nil, err
	}
	return &MemStore{rs: rs}, nil
}

func (r *ReadOnlyFileStore) Get(ctx context.Context, id string) (Request, error) {
	m, err := r.load()
	if err != nil {
		return Request{}, err
	}
	return m.Get(ctx, id)
}

func (r *ReadOnlyFileStore) List(ctx context.Context, f Filter) ([]Request, error) {
	m, err := r.load()
	if err != nil {
		return nil, err
	}
	return m.List(ctx, f)
}

func (r *ReadOnlyFileStore) CreateIf(context.Context, Request, func([]Request) error) error {
	return ErrReadOnly
}

func (r *ReadOnlyFileStore) Update(context.Context, string, func(*Request) error) error {
	return ErrReadOnly
}

func (r *ReadOnlyFileStore) DeleteMany(context.Context, []string) error { return ErrReadOnly }

var _ Store = (*FileStore)(nil)
var _ Store = (*ReadOnlyFileStore)(nil)
var _ RotationStore = (*FileRotation)(nil)
