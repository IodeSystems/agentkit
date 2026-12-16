package trust

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// storeImpls is every Store the package ships, each fresh per test: the
// conformance suite runs against all of them.
func storeImpls() map[string]func(t *testing.T) Store {
	return map[string]func(t *testing.T) Store{
		"MemStore": func(*testing.T) Store { return NewMemStore() },
		"FileStore": func(t *testing.T) Store {
			s, err := NewFileStore(filepath.Join(t.TempDir(), "requests.json"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			return s
		},
	}
}

var storeT0 = time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)

func storeReq(id string, n int, st State) Request {
	return Request{ID: id, Kind: KindRun, State: st, Requester: Requester{ID: "host:" + id[:1]}, Created: storeT0.Add(time.Duration(n) * time.Minute),
		Run: &RunSpec{Host: "hz", Args: []string{"a"}}}
}

func TestStoreConformance(t *testing.T) {
	for name, mk := range storeImpls() {
		t.Run(name, func(t *testing.T) {
			t.Run("CreateIfStoresVersionOneAndRefusesADuplicateOrADanglingResubmit", func(t *testing.T) {
				s, ctx := mk(t), t.Context()
				if err := s.CreateIf(ctx, storeReq("a1", 0, StatePending), nil); err != nil {
					t.Fatal(err)
				}
				if r, err := s.Get(ctx, "a1"); err != nil || r.Version != 1 || r.Run.Host != "hz" {
					t.Fatalf("%+v %v", r, err)
				}
				if err := s.CreateIf(ctx, storeReq("a1", 1, StatePending), nil); !errors.Is(err, ErrConflict) {
					t.Fatalf("a duplicate: %v", err)
				}
				r := storeReq("a2", 1, StatePending)
				r.ResubmitOf = "nope"
				if err := s.CreateIf(ctx, r, nil); !errors.Is(err, ErrNotFound) {
					t.Fatalf("a dangling resubmit_of: %v", err)
				}
				if _, err := s.Get(ctx, "a2"); !errors.Is(err, ErrNotFound) {
					t.Fatalf("a refused CreateIf stored: %v", err)
				}
			})
			t.Run("CreateIfsCheckSeesThePendingOldestFirstAndItsErrorStoresNothing", func(t *testing.T) {
				s, ctx := mk(t), t.Context()
				for _, r := range []Request{storeReq("b2", 2, StatePending), storeReq("b1", 1, StatePending), storeReq("b3", 3, StateApproved)} {
					if err := s.CreateIf(ctx, r, nil); err != nil {
						t.Fatal(err)
					}
				}
				var seen []string
				no := errors.New("over the limit")
				err := s.CreateIf(ctx, storeReq("b4", 4, StatePending), func(p []Request) error {
					for _, r := range p {
						seen = append(seen, r.ID)
					}
					p[0].Run.Args[0] = "changed" // a copy: the store's is untouched
					return no
				})
				if err != no || len(seen) != 2 || seen[0] != "b1" || seen[1] != "b2" {
					t.Fatalf("%v %v", seen, err)
				}
				if _, err := s.Get(ctx, "b4"); !errors.Is(err, ErrNotFound) {
					t.Fatal("a refused check stored")
				}
				if r, _ := s.Get(ctx, "b1"); r.Run.Args[0] != "a" {
					t.Fatal("check's slice aliases the store")
				}
			})
			t.Run("UpdateIsCompareAndSwapAndAnErrorWritesNothing", func(t *testing.T) {
				s, ctx := mk(t), t.Context()
				if err := s.CreateIf(ctx, storeReq("c1", 0, StatePending), nil); err != nil {
					t.Fatal(err)
				}
				var kept *Request
				if err := s.Update(ctx, "c1", func(r *Request) error {
					r.State, r.ID = StateApproved, "renamed"
					kept = r
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				kept.Run.Args[0] = "after" // f's request is not the store's
				r, err := s.Get(ctx, "c1")
				if err != nil || r.State != StateApproved || r.Version != 2 || r.Run.Args[0] != "a" {
					t.Fatalf("%+v %v", r, err)
				}
				no := errors.New("no")
				if err := s.Update(ctx, "c1", func(r *Request) error { r.State = StateFailed; return no }); err != no {
					t.Fatal(err)
				}
				if r, _ := s.Get(ctx, "c1"); r.State != StateApproved || r.Version != 2 {
					t.Fatalf("a failed Update wrote: %+v", r)
				}
				if err := s.Update(ctx, "zz", func(*Request) error { return nil }); !errors.Is(err, ErrNotFound) {
					t.Fatal(err)
				}
				got, _ := s.Get(ctx, "c1")
				got.Run.Args[0] = "mutated"
				if r, _ := s.Get(ctx, "c1"); r.Run.Args[0] != "a" {
					t.Fatal("Get aliases the store")
				}
			})
			t.Run("DeleteManyIsAllOrNothingAndRefusesOrphaningARefinement", func(t *testing.T) {
				s, ctx := mk(t), t.Context()
				orig, ref := storeReq("d1", 0, StateResubmit), storeReq("d2", 1, StatePending)
				ref.ResubmitOf = "d1"
				for _, r := range []Request{orig, ref, storeReq("d3", 2, StateOK)} {
					if err := s.CreateIf(ctx, r, nil); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.DeleteMany(ctx, []string{"d1", "d3"}); !errors.Is(err, ErrConflict) {
					t.Fatalf("deleting a kept refinement's original: %v", err)
				}
				for _, id := range []string{"d1", "d3"} {
					if _, err := s.Get(ctx, id); err != nil {
						t.Fatalf("a refused DeleteMany deleted %s", id)
					}
				}
				if err := s.DeleteMany(ctx, []string{"d1", "d2", "d3", "absent"}); err != nil {
					t.Fatal(err)
				}
				if all, _ := s.List(ctx, Filter{}); len(all) != 0 {
					t.Fatalf("%d left", len(all))
				}
			})
			t.Run("ListFiltersAndSortsByCreated", func(t *testing.T) {
				s, ctx := mk(t), t.Context()
				for _, r := range []Request{storeReq("e3", 3, StatePending), storeReq("e1", 1, StatePending), storeReq("f2", 2, StateOK)} {
					if err := s.CreateIf(ctx, r, nil); err != nil {
						t.Fatal(err)
					}
				}
				all, _ := s.List(ctx, Filter{})
				if len(all) != 3 || all[0].ID != "e1" || all[1].ID != "f2" || all[2].ID != "e3" {
					t.Fatalf("%v", ids(all))
				}
				if p, _ := s.List(ctx, Filter{State: StatePending, Requester: "host:e"}); len(p) != 2 {
					t.Fatalf("%v", ids(p))
				}
				if p, _ := s.List(ctx, Filter{Requester: "host:f", Kind: KindRun}); len(p) != 1 || p[0].ID != "f2" {
					t.Fatalf("%v", ids(p))
				}
			})
		})
	}
}

func ids(rs []Request) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.ID)
	}
	return out
}

func TestAFileStoreKeepsEveryChangeAcrossAReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")
	ctx := t.Context()
	s, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	ref := storeReq("a2", 1, StatePending)
	ref.ResubmitOf = "a1"
	for _, r := range []Request{storeReq("a1", 0, StateResubmit), ref, storeReq("a3", 2, StateOK)} {
		if err := s.CreateIf(ctx, r, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Update(ctx, "a2", func(r *Request) error { r.State = StateApproved; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteMany(ctx, []string{"a3"}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi.Mode(), err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, "a2", func(*Request) error { return nil }); !errors.Is(err, ErrGone) {
		t.Fatalf("a change after Close: %v", err)
	}
	s2, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	all, _ := s2.List(ctx, Filter{})
	if len(all) != 2 || all[1].ID != "a2" || all[1].State != StateApproved || all[1].Version != 2 || all[1].ResubmitOf != "a1" || all[1].Run.Args[0] != "a" {
		t.Fatalf("%+v", all)
	}
	// The kept rule holds after a reload too.
	if err := s2.DeleteMany(ctx, []string{"a1"}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
}

func TestASecondOpenerOfAFileStoreIsRefusedUntilTheFirstCloses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")
	s, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	// flock is per open file: a second open in this process conflicts as
	// one in another process would.
	if _, err := NewFileStore(path); !errors.Is(err, ErrStoreBusy) {
		t.Fatalf("a second opener: %v", err)
	}
	if _, err := NewFileRotation(path); !errors.Is(err, ErrStoreBusy) {
		t.Fatalf("a rotation store on the same file: %v", err)
	}
	s.Close()
	s2, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("after Close: %v", err)
	}
	s2.Close()
}

func TestADamagedFileStoreIsRefusedAndLeftAsItIs(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":        `{"v":1,"requests":[`,
		"another version": `{"v":2,"requests":[]}`,
		"no id":           `{"v":1,"requests":[{"kind":"run"}]}`,
		"an id twice":     `{"v":1,"requests":[{"id":"x"},{"id":"x"}]}`,
	} {
		path := filepath.Join(t.TempDir(), "requests.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := NewFileStore(path)
		if err == nil || !bytes.Contains([]byte(err.Error()), []byte("damaged")) {
			t.Errorf("%s: %v", name, err)
		}
		if b, _ := os.ReadFile(path); string(b) != body {
			t.Errorf("%s: the damaged file was rewritten", name)
		}
		// The refusal released the lock: a fixed file opens.
		os.WriteFile(path, []byte(`{"v":1,"requests":[]}`), 0o600)
		s, err := NewFileStore(path)
		if err != nil {
			t.Errorf("%s: after the fix: %v", name, err)
			continue
		}
		s.Close()
	}
}

func TestAFileStoreWhoseSaveFailsChangesNothing(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "requests.json")
	s, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	if err := s.CreateIf(ctx, storeReq("a1", 0, StatePending), nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if err := s.CreateIf(ctx, storeReq("a2", 1, StatePending), nil); err == nil {
		t.Fatal("a save into a read-only directory succeeded")
	}
	if err := s.Update(ctx, "a1", func(r *Request) error { r.State = StateApproved; return nil }); err == nil {
		t.Fatal("an Update's failed save returned nil")
	}
	if err := s.DeleteMany(ctx, []string{"a1"}); err == nil {
		t.Fatal("a DeleteMany's failed save returned nil")
	}
	all, _ := s.List(ctx, Filter{})
	if len(all) != 1 || all[0].State != StatePending || all[0].Version != 1 {
		t.Fatalf("memory moved past the file: %+v", all)
	}
}

// The Authority on a FileStore: a request filed before a restart is
// decided after it, by a new Authority on the reopened file.
func TestAPendingRequestOnAFileStoreSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")
	w := newWorld(t)
	fs, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	h := w.a.Hooks()
	h.Store = fs
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, "")
	if err != nil || p.ID == "" {
		t.Fatal(p, err)
	}
	w.note(t)
	fs.Close()

	fs2, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fs2.Close()
	h.Store = fs2
	a2, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := a2.Decide(t.Context(), p.ID, Decision{Verdict: Approve, By: "carl"}); err != nil {
		t.Fatal(err)
	}
	sec, _, err := a2.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, p.ID)
	if err != nil || sec.Values["token"] != w.sec["GITHUB"]["token"] {
		t.Fatalf("%+v %v", sec, err)
	}
}

func TestAFileRotationKeepsListsHostsAndSigningAcrossAReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rotation.json")
	ctx := context.Background()
	r, err := NewFileRotation(path)
	if err != nil {
		t.Fatal(err)
	}
	for v := uint64(1); v <= 3; v++ {
		if err := r.PutKeyList(ctx, SignedKeyList{List: []byte{byte(v)}, Signature: []byte("s")}, v, 2); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.PutKeyList(ctx, SignedKeyList{List: []byte("old")}, 3, 2); !errors.Is(err, ErrRollback) {
		t.Fatal(err)
	}
	if err := r.UpdateHost(ctx, "hz", func(h *HostPins) { h.Claimed = storeT0 }); err != nil {
		t.Fatal(err)
	}
	pins := Pins{{Pub: pubOf(newKey(t)), Scope: KindScope(ScopeRun)}}
	if err := r.PutSigning(ctx, pins); err != nil {
		t.Fatal(err)
	}
	r.Close()
	if err := r.PutSigning(ctx, pins); !errors.Is(err, ErrGone) {
		t.Fatalf("a change after Close: %v", err)
	}
	if _, _, err := r.Signing(ctx); err != nil {
		t.Fatal(err)
	}

	r2, err := NewFileRotation(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	l, err := r2.KeyList(ctx)
	if err != nil || !bytes.Equal(l.List, []byte{3}) {
		t.Fatalf("%+v %v", l, err)
	}
	if ls, _ := r2.KeyLists(ctx, 0, 10); len(ls) != 2 {
		t.Fatalf("kept %d lists, want 2", len(ls))
	}
	if err := r2.PutKeyList(ctx, SignedKeyList{List: []byte("old")}, 3, 2); !errors.Is(err, ErrRollback) {
		t.Fatalf("the version was not kept: %v", err)
	}
	hs, _ := r2.Hosts(ctx)
	if len(hs) != 1 || hs[0].Host != "hz" || !hs[0].Claimed.Equal(storeT0) {
		t.Fatalf("%+v", hs)
	}
	got, ok, _ := r2.Signing(ctx)
	if !ok || len(got) != 1 || !got[0].Pub.Equal(pins[0].Pub) {
		t.Fatalf("%v %v", got, ok)
	}
}

func TestADamagedFileRotationIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rotation.json")
	body := `{"v":1,"version":1,"lists":[{"version":2,"list":{"list":"AQ==","signature":"cw=="}}]}`
	os.WriteFile(path, []byte(body), 0o600)
	if _, err := NewFileRotation(path); err == nil || !bytes.Contains([]byte(err.Error()), []byte("damaged")) {
		t.Fatalf("a list above the stored version: %v", err)
	}
}

func TestImportSeedsAnEmptyFileStoreInOneSaveAndKeepsVersions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")
	ctx := t.Context()
	s, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	orig, ref := storeReq("a1", 0, StateResubmit), storeReq("a2", 1, StatePending)
	orig.Version, ref.ResubmitOf, ref.Version = 4, "a1", 0
	// Refused whole, storing nothing: a dangling resubmit_of, no id, an id twice.
	dangling := ref
	dangling.ResubmitOf = "gone"
	for name, rs := range map[string][]Request{
		"dangling": {orig, dangling}, "no id": {orig, {}}, "twice": {orig, orig},
	} {
		if err := s.Import(ctx, rs); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if all, _ := s.List(ctx, Filter{}); len(all) != 0 {
		t.Fatalf("a refused Import stored %d", len(all))
	}
	before, _ := os.ReadFile(path)
	if err := s.Import(ctx, []Request{ref, orig}); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(path); bytes.Equal(before, after) {
		t.Fatal("Import was not saved")
	}
	if err := s.Import(ctx, []Request{storeReq("b1", 2, StatePending)}); !errors.Is(err, ErrConflict) {
		t.Fatalf("an Import into a store that holds requests: %v", err)
	}
	s.Close()
	s2, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	a1, _ := s2.Get(ctx, "a1")
	a2, _ := s2.Get(ctx, "a2")
	if a1.Version != 4 || a2.Version != 1 || a2.ResubmitOf != "a1" {
		t.Fatalf("versions %d %d, resubmit_of %q", a1.Version, a2.Version, a2.ResubmitOf)
	}
	// The CAS goes on from the imported version.
	if err := s2.Update(ctx, "a1", func(r *Request) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if r, _ := s2.Get(ctx, "a1"); r.Version != 5 {
		t.Fatalf("version %d after an Update", r.Version)
	}
}

func TestAReadOnlyFileStoreReadsBesideTheOwnerAndSeesEachSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")
	ctx := t.Context()
	if _, err := OpenFileStoreReadOnly(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing file: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a read-only open created the file")
	}
	owner, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	ro, err := OpenFileStoreReadOnly(path) // the owner holds the lock: no matter
	if err != nil {
		t.Fatal(err)
	}
	if all, err := ro.List(ctx, Filter{}); err != nil || len(all) != 0 {
		t.Fatal(all, err)
	}
	if err := owner.CreateIf(ctx, storeReq("a1", 0, StatePending), nil); err != nil {
		t.Fatal(err)
	}
	// No snapshot: the next read sees the owner's save.
	r, err := ro.Get(ctx, "a1")
	if err != nil || r.State != StatePending {
		t.Fatal(r, err)
	}
	owner.Update(ctx, "a1", func(r *Request) error { r.State = StateApproved; return nil })
	if p, _ := ro.List(ctx, Filter{State: StateApproved}); len(p) != 1 {
		t.Fatalf("%v", ids(p))
	}
	if _, err := ro.Get(ctx, "zz"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// Every change is ErrReadOnly (and ErrForbidden), and the file is untouched.
	b, _ := os.ReadFile(path)
	for name, err := range map[string]error{
		"CreateIf":   ro.CreateIf(ctx, storeReq("b1", 1, StatePending), nil),
		"Update":     ro.Update(ctx, "a1", func(r *Request) error { r.State = StateFailed; return nil }),
		"DeleteMany": ro.DeleteMany(ctx, []string{"a1"}),
	} {
		if !errors.Is(err, ErrReadOnly) || !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(b, after) {
		t.Fatal("a read-only change reached the file")
	}
	// The owner is still the owner: a reader took no lock from it.
	if _, err := NewFileStore(path); !errors.Is(err, ErrStoreBusy) {
		t.Fatal(err)
	}
	// A damaged file is refused at the read, not served as empty.
	os.WriteFile(path, []byte(`{"v":1,"requests":[{"id":"x"},{"id":"x"}]}`), 0o600)
	if _, err := ro.List(ctx, Filter{}); err == nil {
		t.Fatal("a damaged file read as a store")
	}
}

func TestAnAuthorityOnAReadOnlyFileStoreAnswersReadsAndRefusesDecisions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")
	w := newWorld(t)
	owner, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	h := w.a.Hooks()
	h.Store = owner
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, "")
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	ro, err := OpenFileStoreReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	h.Store = ro
	inspect, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := inspect.Get(t.Context(), p.ID); err != nil || r.State != StatePending {
		t.Fatal(r, err)
	}
	if err := inspect.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("a decision through a read-only store: %v", err)
	}
}

type importer interface {
	Store
	Import(context.Context, []Request) error
}

func TestImportRepeatedExactlyIsANoOpAndAnythingElseIsAConflict(t *testing.T) {
	for name, mk := range storeImpls() {
		t.Run(name, func(t *testing.T) {
			s, ctx := mk(t).(importer), t.Context()
			orig, ref := storeReq("a1", 0, StateResubmit), storeReq("a2", 1, StatePending)
			orig.Version, ref.ResubmitOf, ref.Version = 4, "a1", 0 // a2's Version normalises to 1
			seed := []Request{orig, ref}
			if err := s.Import(ctx, seed); err != nil {
				t.Fatal(err)
			}
			var before os.FileInfo
			if fs, ok := s.(*FileStore); ok {
				before, _ = os.Stat(fs.f.path)
			}
			// The same import again (a crash before the old file went), in
			// another order and with the Version as given: nothing to do.
			if err := s.Import(ctx, []Request{ref, orig}); err != nil {
				t.Fatalf("the same import again: %v", err)
			}
			if fs, ok := s.(*FileStore); ok {
				if after, _ := os.Stat(fs.f.path); !os.SameFile(before, after) {
					t.Fatal("a repeated import wrote the file")
				}
			}
			// Not exactly: fewer, more, other content.
			changed := ref
			changed.Reason = "other"
			for what, rs := range map[string][]Request{
				"fewer":         {orig},
				"more":          {orig, ref, storeReq("a3", 2, StatePending)},
				"other content": {orig, changed},
			} {
				if err := s.Import(ctx, rs); !errors.Is(err, ErrConflict) {
					t.Errorf("%s: %v", what, err)
				}
			}
			// Decided after the import: the repeat is a conflict, and the
			// decision stays.
			if err := s.Update(ctx, "a2", func(r *Request) error { r.State = StateApproved; return nil }); err != nil {
				t.Fatal(err)
			}
			if err := s.Import(ctx, seed); !errors.Is(err, ErrConflict) {
				t.Fatalf("a re-import after a decision: %v", err)
			}
			if r, _ := s.Get(ctx, "a2"); r.State != StateApproved || r.Version != 2 {
				t.Fatalf("the re-import overwrote: %s v%d", r.State, r.Version)
			}
		})
	}
}

// A FileStore reopened after the crash: the loaded requests compare equal
// to the same import.
func TestImportRepeatedAfterAReopenIsANoOp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")
	ctx := t.Context()
	s, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	r := storeReq("a1", 0, StatePending)
	r.Ctx = ctxBox
	r.Expires = storeT0.Add(30 * time.Minute)
	if err := s.Import(ctx, []Request{r}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if err := s2.Import(ctx, []Request{r}); err != nil {
		t.Fatalf("the same import after a restart: %v", err)
	}
}
