package isolation

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// returnsWithin runs f and fails the test if it has not returned by d: a hang is
// the failure these tests guard, and a hung test tells nobody which one.
func returnsWithin(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not return in %v", what, d)
	}
}

// The review's PoC2: a changed file swapped for a FIFO between Changes'
// lstat and its open made the open wait for a writer that never comes, and
// with it Release(Apply), forever. The open is O_NONBLOCK and the fd must
// be the regular file lstat saw.
func TestAChangedFileSwappedForAFIFOIsLeftOutNotWaitedOn(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	os.WriteFile(p, []byte("x"), 0o644)
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	// Swapped after the lstat: addChanged's open is the next step.
	os.Remove(p)
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	returnsWithin(t, 10*time.Second, "addChanged on a FIFO", func() {
		if err := addChangedStat(tw, dir, "f", fi); err != nil {
			t.Error(err)
		}
	})
	tw.Close()
	if n := len(tarNames(t, &b)); n != 0 {
		t.Errorf("a FIFO was carried: %d entries", n)
	}
	// A directory swapped for one: the walk's open does not wait either.
	returnsWithin(t, 10*time.Second, "readDirNoFollow on a FIFO", func() {
		if _, err := readDirNoFollow(p); err == nil {
			t.Error("a FIFO read as a directory")
		}
	})
}

// The same race, run as the PoC ran it: 64 files kept flipping between a
// file and a FIFO while Changes reads them. Every call returns.
func TestChangesReturnsWhileTheBoxSwapsFilesForFIFOs(t *testing.T) {
	dir := t.TempDir()
	f := &localFS{}
	files := map[string]string{}
	for i := range 32 {
		files[string(rune('a'+i%26))+strings.Repeat("x", i/26)] = "1"
	}
	if err := f.PushTree(t.Context(), dir, tarOf(t, files, nil)); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	var wg sync.WaitGroup
	defer func() { stop.Store(true); wg.Wait() }() // before TempDir's cleanup
	for name := range files {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, tf, tp := filepath.Join(dir, name), filepath.Join(dir, "."+name+".t"), filepath.Join(dir, "."+name+".p")
			for !stop.Load() {
				_ = os.WriteFile(tf, []byte("changed"), 0o644)
				_ = os.Rename(tf, p)
				_ = syscall.Mkfifo(tp, 0o644)
				_ = os.Rename(tp, p)
			}
		}()
	}
	returnsWithin(t, 60*time.Second, "Changes under a FIFO swap", func() {
		for range 50 {
			if _, err := f.Changes(context.Background(), dir, io.Discard); err != nil {
				t.Errorf("Changes: %v", err)
				return
			}
		}
	})
}

// A file the box grows while it is copied broke the tar ("write too long")
// and so the whole Changes: the entry is the size fstat gave, cut there.
func TestAFileGrowingDuringChangesDoesNotBreakTheTar(t *testing.T) {
	dir := t.TempDir()
	f := &localFS{}
	if err := f.PushTree(t.Context(), dir, tarOf(t, map[string]string{"log": "x"}, nil)); err != nil {
		t.Fatal(err)
	}
	w, err := os.OpenFile(filepath.Join(dir, "log"), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.Write([]byte("grown")) // changed before the first Changes, growing during the rest
	// The writer stops at 16 MiB: a bound on the disk the test uses, and
	// Changes runs until it has.
	done := make(chan struct{})
	go func() {
		defer close(done)
		chunk := bytes.Repeat([]byte("y"), 16<<10)
		for range 1024 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}()
	for n := 0; ; n++ {
		var b bytes.Buffer
		if _, err := f.Changes(t.Context(), dir, &b); err != nil {
			t.Fatalf("Changes of a growing file: %v", err)
		}
		if names := tarNames(t, &b); !slices.Equal(names, []string{"log"}) {
			t.Fatalf("entries %v", names)
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

// The same, deterministically: the file grew between Changes' lstat and its
// open. The entry is what the open saw, and the tar is whole.
func TestAFileThatGrewAfterItsLstatIsCarriedWhole(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "log")
	os.WriteFile(p, []byte("x"), 0o644)
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, bytes.Repeat([]byte("y"), 1<<20), 0o644)
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := addChangedStat(tw, dir, "log", fi); err != nil {
		t.Fatalf("a file that grew: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if names := tarNames(t, &b); !slices.Equal(names, []string{"log"}) {
		t.Errorf("entries %v", names)
	}
}

// A directory the box made unreadable (chmod 000) failed every Changes, so
// every Release(Apply): the walk goes on, and what is under it is neither
// changed nor deleted.
func TestAnUnreadableDirectoryDoesNotFailChangesOrDeleteWhatIsInIt(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads a 000 directory")
	}
	dir := t.TempDir()
	f := &localFS{}
	if err := f.PushTree(t.Context(), dir, tarOf(t, map[string]string{"a": "1", "hid/b": "2"}, nil)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "a"), []byte("changed"), 0o644)
	os.Chmod(filepath.Join(dir, "hid"), 0)
	defer os.Chmod(filepath.Join(dir, "hid"), 0o755)
	var b bytes.Buffer
	deleted, err := f.Changes(t.Context(), dir, &b)
	if err != nil {
		t.Fatalf("Changes with a 000 directory: %v", err)
	}
	if len(deleted) != 0 {
		t.Errorf("what the box hid came back deleted: %v", deleted)
	}
	if names := tarNames(t, &b); !slices.Equal(names, []string{"a"}) {
		t.Errorf("entries %v", names)
	}
}

// The review's PoC5: Apply landed whatever the box's tar named. A symlink
// out of the tree (bin/app -> ~/.bashrc: the next write to bin/app is the
// owner's shell rc), anything in a .git (hooks run on the host's next
// commit), a nested repository's config, and a deletion of the tree root
// are refused; everything else lands, and the refusals are the error.
func TestApplyRefusesWhatWouldRunOrReachOutsideAndLandsTheRest(t *testing.T) {
	dir := t.TempDir()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	reg := func(name, body string, mode int64) {
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(body))})
		tw.Write([]byte(body))
	}
	link := func(name, target string) {
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777})
	}
	link("bin/app", "/home/victim/.bashrc")
	link("bin/up", "../../outside")
	link("bin/cfg", "../.git/config")
	link("bin/ok", "../src/main.go")
	reg(".git/hooks/pre-commit", "#!/bin/sh\n", 0o755)
	reg(".git/config", "[core]\n\tfsmonitor = x\n", 0o644)
	reg("vendor/lib/.git/config", "[core]\n\tfsmonitor = x\n", 0o644)
	reg("sub/.GIT", "gitdir: /x\n", 0o644)
	reg("src/main.go", "package main\n", 0o644)
	tw.Close()
	err := ApplyChanges(dir, &b, []string{".", "../x", ".git/index", "gone"})
	var re *RefusedChangesError
	if !errors.As(err, &re) || !errors.Is(err, ErrDenied) {
		t.Fatalf("got %v, want a RefusedChangesError", err)
	}
	var refused []string
	for _, r := range re.Refused {
		refused = append(refused, r.Path)
	}
	slices.Sort(refused)
	want := []string{".", "../x", ".git/config", ".git/hooks/pre-commit", ".git/index", "bin/app", "bin/cfg", "bin/up", "sub/.GIT", "vendor/lib/.git/config"}
	if !slices.Equal(refused, want) {
		t.Errorf("refused %q\nwant    %q", refused, want)
	}
	for _, p := range []string{"bin/app", "bin/up", "bin/cfg", ".git", "vendor/lib/.git", "sub/.GIT"} {
		if exists(filepath.Join(dir, p)) {
			t.Errorf("%s landed", p)
		}
	}
	if l, _ := os.Readlink(filepath.Join(dir, "bin/ok")); l != "../src/main.go" {
		t.Errorf("an in-tree symlink did not land: %q", l)
	}
	if body, _ := os.ReadFile(filepath.Join(dir, "src/main.go")); string(body) != "package main\n" {
		t.Errorf("a plain file did not land: %q", body)
	}
	if !exists(dir) {
		t.Error("deleted [\".\"] removed the tree")
	}
	// An empty tree, as the PoC had it: "." alone.
	empty := t.TempDir()
	if err := ApplyChanges(empty, bytes.NewReader(emptyTar()), []string{"."}); !errors.Is(err, ErrDenied) || !exists(empty) {
		t.Errorf("deleted [\".\"] on an empty tree: %v, still there %v", err, exists(empty))
	}
}

// The opt-ins: Git lets a .git in (an engine that pushed the repository
// and wants the box's commits), OnRefused takes the refusals instead of an
// error. Neither lets a link out of the tree in.
func TestApplyOptionsLetGitInAndTakeRefusalsQuietly(t *testing.T) {
	dir := t.TempDir()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: ".git/refs/heads/main", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3})
	tw.Write([]byte("abc"))
	tw.WriteHeader(&tar.Header{Name: "out", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	tw.Close()
	var told []string
	err := ApplyChangesWith(dir, &b, nil, ApplyOptions{Git: true, OnRefused: func(p, why string) { told = append(told, p) }})
	if err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(dir, ".git/refs/heads/main")) {
		t.Error("Git: true kept .git out")
	}
	if !slices.Equal(told, []string{"out"}) || exists(filepath.Join(dir, "out")) {
		t.Errorf("told %v; out landed %v", told, exists(filepath.Join(dir, "out")))
	}
}

func emptyTar() []byte {
	var b bytes.Buffer
	tar.NewWriter(&b).Close()
	return b.Bytes()
}

func tarNames(t *testing.T, r io.Reader) []string {
	t.Helper()
	var names []string
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names
		}
		if err != nil {
			t.Fatalf("the tar is broken: %v", err)
		}
		names = append(names, h.Name)
	}
}

// What a workspace rendered into its dir (a lease's .env.local with a DSN)
// is the host's: a tree pushed into the dir never carries it back.
func TestALeasesRenderedFileNeverComesBackThroughApply(t *testing.T) {
	d := registerProc(t, false)
	log := &leaseLog{}
	db := fakeLeases{name: "db", log: log, grant: func(LeaseRequest) (*Grant, error) {
		return &Grant{Files: []RenderedFile{{Path: ".env.local", Content: []byte("DATABASE_URL=postgres://secret\n")}}}, nil
	}}
	h, _ := procHost(t, d, db)
	b, _, err := h.Acquire(t.Context(), procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o", Leases: []Lease{{Name: "pg", Provider: "db", Mode: Exclusive}}}))
	if err != nil {
		t.Fatal(err)
	}
	w, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.PushTree(t.Context(), "", tarOf(t, map[string]string{"a.txt": "one\n"}, nil)); err != nil {
		t.Fatal(err)
	}
	runIn(t, w, "echo two > a.txt; echo MORE=1 >> .env.local")
	var names []string
	_, err = h.Release(t.Context(), b.ID(), ReleaseOptions{Apply: func(_ TreeRef, r io.Reader, del []string) error {
		names = tarNames(t, r)
		names = append(names, del...)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, []string{"a.txt"}) {
		t.Errorf("came back: %v", names)
	}
}

// The spool of a tree's changes is under the host's scratch, not the
// host's /tmp, where up to the link's tree limit sat outside every floor.
func TestTheChangesSpoolIsUnderTheScratchDir(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	b, _, err := h.Acquire(t.Context(), procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := b.PushTree(t.Context(), dir, tarOf(t, map[string]string{"a": "1"}, nil)); err != nil {
		t.Fatal(err)
	}
	var spool string
	_, err = h.Release(t.Context(), b.ID(), ReleaseOptions{Apply: func(_ TreeRef, r io.Reader, _ []string) error {
		if f, ok := r.(*os.File); ok {
			spool = f.Name()
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if spool == "" || !within(spool, h.scratchRoot) {
		t.Errorf("spooled at %q, not under the scratch root %s", spool, h.scratchRoot)
	}
}
