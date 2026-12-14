package isolation

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPutStreamsAndReturnsTheSHAOfWhatLanded(t *testing.T) {
	f := &localFS{}
	p := filepath.Join(t.TempDir(), "sub", "big")
	data := bytes.Repeat([]byte("0123456789"), 300000) // 3 MB, never one buffer here
	sum, err := f.Put(t.Context(), p, bytes.NewReader(data), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(data)
	if sum.SHA256 != hex.EncodeToString(want[:]) || sum.Size != int64(len(data)) {
		t.Errorf("%+v", sum)
	}
	var got bytes.Buffer
	gsum, err := f.Get(t.Context(), p, &got)
	if err != nil || gsum != sum || !bytes.Equal(got.Bytes(), data) {
		t.Errorf("get: %+v %v", gsum, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
}

func TestAPathTheScopeMayNotWriteIsDeniedWhetherOrNotItExists(t *testing.T) {
	root := t.TempDir()
	f := &localFS{allow: func(p string, write bool) error {
		if write && !within(p, root) {
			return ErrDenied
		}
		return nil
	}}
	if _, err := f.Put(t.Context(), "/etc/nope", strings.NewReader("x"), 0); !errors.Is(err, ErrDenied) {
		t.Errorf("got %v", err)
	}
	if _, err := f.Put(t.Context(), "relative", strings.NewReader("x"), 0); !errors.Is(err, ErrDenied) {
		t.Errorf("relative: %v", err)
	}
	if _, err := f.Stat(t.Context(), filepath.Join(root, "missing")); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}

func TestEditRefusesAStaleSHAAndKeepsTheMode(t *testing.T) {
	f := &localFS{}
	p := filepath.Join(t.TempDir(), "a.go")
	os.WriteFile(p, []byte("one\ntwo\nthree\n"), 0o750)
	orig := sha256.Sum256([]byte("one\ntwo\nthree\n"))
	res, err := f.Edit(t.Context(), p, []Edit{{Old: "two", New: "TWO"}}, hex.EncodeToString(orig[:]))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "one\nTWO\nthree\n" {
		t.Errorf("%q", b)
	}
	if !strings.Contains(res.Diff, "-two\n+TWO\n") {
		t.Errorf("diff:\n%s", res.Diff)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o750 {
		t.Errorf("mode %v", fi.Mode())
	}
	// A second editor holding the original sha is refused, with the new one.
	_, err = f.Edit(t.Context(), p, []Edit{{Old: "one", New: "1"}}, hex.EncodeToString(orig[:]))
	var ce *ConflictError
	if !errors.As(err, &ce) || ce.CurrentSHA != res.SHA256 {
		t.Errorf("got %v", err)
	}
}

func TestEditByLinesAndAnAmbiguousOldIsRefused(t *testing.T) {
	f := &localFS{}
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, []byte("a\nb\na\n"), 0o644)
	if _, err := f.Edit(t.Context(), p, []Edit{{Old: "a", New: "z"}}, ""); err == nil {
		t.Error("an ambiguous old was applied")
	}
	if _, err := f.Edit(t.Context(), p, []Edit{{Lines: &LineRange{Start: 2, End: 2}, New: "B\nB2\n"}}, ""); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "a\nB\nB2\na\n" {
		t.Errorf("%q", b)
	}
}

func TestWatchReportsACreateAndAWrite(t *testing.T) {
	f := &localFS{}
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "sub"), 0o755)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	evs := make(chan FileEvent, 16)
	ready := make(chan struct{})
	ended := make(chan error, 1)
	go func() {
		// The watch is armed once Watch has added its watches; a file made
		// before then may be missed, so the test writes after a marker.
		close(ready)
		ended <- f.Watch(ctx, dir, func(e FileEvent) { evs <- e })
	}()
	<-ready
	// Watch has no "armed" signal, so a write before its watches are added
	// is missed: rewrite on a tick until one is seen.
	target := filepath.Join(dir, "sub", "new")
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		os.WriteFile(target, []byte("x"), 0o644)
		select {
		case e := <-evs:
			if e.Path == target {
				return
			}
		case <-tick.C:
		case err := <-ended:
			if errors.Is(err, ErrNotImplemented) {
				t.Skipf("no watch on %s: %v", runtime.GOOS, err)
			}
			t.Fatalf("watch ended early: %v", err)
		case <-ctx.Done():
			t.Fatal("no event")
		}
	}
}

func tarOf(t *testing.T, files map[string]string, links map[string]string) io.Reader {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	for name, target := range links {
		tw.WriteHeader(&tar.Header{Name: name, Linkname: target, Typeflag: tar.TypeSymlink})
	}
	tw.Close()
	return &b
}

func TestChangesAreWhatDiffersFromThePushedTree(t *testing.T) {
	f := &localFS{}
	dir := t.TempDir()
	if err := f.PushTree(t.Context(), dir, tarOf(t, map[string]string{"a": "1", "d/b": "2", "c": "3"}, nil)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "a"), []byte("changed"), 0o644)
	os.WriteFile(filepath.Join(dir, "new"), []byte("n"), 0o644)
	os.Remove(filepath.Join(dir, "c"))
	var out bytes.Buffer
	deleted, err := f.Changes(t.Context(), dir, &out)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	tr := tar.NewReader(&out)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, h.Name)
	}
	if !slices.Equal(names, []string{"a", "new"}) || !slices.Equal(deleted, []string{"c"}) {
		t.Errorf("changed %v deleted %v", names, deleted)
	}
	// ApplyChanges carries them into another copy.
	dst := t.TempDir()
	f.PushTree(t.Context(), dst, tarOf(t, map[string]string{"a": "1", "d/b": "2", "c": "3"}, nil))
	var again bytes.Buffer
	f.Changes(t.Context(), dir, &again)
	if err := ApplyChanges(dst, &again, deleted); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "a")); string(b) != "changed" {
		t.Errorf("a = %q", b)
	}
	if _, err := os.Stat(filepath.Join(dst, "c")); err == nil {
		t.Error("c was not deleted")
	}
}

func TestATarCannotEscapeTheTreeByPathOrBySymlink(t *testing.T) {
	f := &localFS{}
	outside := t.TempDir()
	for name, r := range map[string]io.Reader{
		"dotdot":  tarOf(t, map[string]string{"../escape": "x"}, nil),
		"symlink": tarOf(t, map[string]string{"l/escape": "x"}, map[string]string{"l": outside}),
	} {
		// The symlink entry must come first for the second case.
		if name == "symlink" {
			var b bytes.Buffer
			tw := tar.NewWriter(&b)
			tw.WriteHeader(&tar.Header{Name: "l", Linkname: outside, Typeflag: tar.TypeSymlink})
			tw.WriteHeader(&tar.Header{Name: "l/escape", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
			tw.Write([]byte("x"))
			tw.Close()
			r = &b
		}
		err := f.PushTree(t.Context(), t.TempDir(), r)
		if !errors.Is(err, ErrDenied) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "escape")); err == nil {
		t.Error("a file was written outside the tree")
	}
}

// The path policy is asked about the path really touched: a symlink the
// scope's own processes made (ln -s /etc /ws/l) must not carry a write or
// a read out of the allowed tree.
func TestASymlinkInsideTheAllowedTreeCannotCarryAnOpOutOfIt(t *testing.T) {
	// Resolved: allow sees resolved paths (on macOS t.TempDir is under /var,
	// a link to /private/var), so its roots must be resolved too.
	ws, outside := resolvedTemp(t), resolvedTemp(t)
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o644)
	os.Symlink(outside, filepath.Join(ws, "l"))
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(ws, "f"))
	f := &localFS{allow: func(p string, write bool) error {
		if !within(p, ws) {
			return ErrDenied
		}
		return nil
	}}
	ctx := t.Context()
	if _, err := f.Put(ctx, filepath.Join(ws, "l", "x"), strings.NewReader("x"), 0o644); !errors.Is(err, ErrDenied) {
		t.Errorf("put through a dir link: %v", err)
	}
	if _, err := f.Put(ctx, filepath.Join(ws, "l", "new", "deep", "x"), strings.NewReader("x"), 0o644); !errors.Is(err, ErrDenied) {
		t.Errorf("put through a dir link into new dirs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "x")); err == nil {
		t.Error("the write landed outside")
	}
	if _, err := f.ReadFile(ctx, filepath.Join(ws, "l", "secret"), 0, 0); !errors.Is(err, ErrDenied) {
		t.Errorf("read through a dir link: %v", err)
	}
	if _, err := f.ReadFile(ctx, filepath.Join(ws, "f"), 0, 0); !errors.Is(err, ErrDenied) {
		t.Errorf("read through a file link: %v", err)
	}
	if _, err := f.Edit(ctx, filepath.Join(ws, "f"), []Edit{{Old: "s", New: "t"}}, ""); !errors.Is(err, ErrDenied) {
		t.Errorf("edit through a file link: %v", err)
	}
	if err := f.Remove(ctx, filepath.Join(ws, "l", "secret"), false); !errors.Is(err, ErrDenied) {
		t.Errorf("remove through a dir link: %v", err)
	}
	// The link itself is in the tree: lstat and unlink act on it.
	if fi, err := f.Stat(ctx, filepath.Join(ws, "f")); err != nil || fi.Link == "" {
		t.Errorf("stat of the link: %+v %v", fi, err)
	}
	if err := f.Remove(ctx, filepath.Join(ws, "f"), false); err != nil {
		t.Errorf("remove the link: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "secret")); string(b) != "s" {
		t.Errorf("outside changed: %q", b)
	}
}

func TestReadFileHonoursOffsetLimitAndRemoveRecursive(t *testing.T) {
	d := t.TempDir()
	f := &localFS{}
	ctx := t.Context()
	p := filepath.Join(d, "a")
	if err := f.WriteFile(ctx, p, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := f.ReadFile(ctx, p, 3, 4); err != nil || string(b) != "3456" {
		t.Errorf("%q %v", b, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	os.MkdirAll(filepath.Join(d, "t", "u"), 0o755)
	os.WriteFile(filepath.Join(d, "t", "u", "v"), nil, 0o644)
	if es, err := f.ReadDir(ctx, d); err != nil || len(es) != 2 {
		t.Errorf("readdir %v %v", es, err)
	}
	if err := f.Remove(ctx, filepath.Join(d, "t"), false); err == nil {
		t.Error("a non-recursive remove deleted a full directory")
	}
	if err := f.Remove(ctx, filepath.Join(d, "t"), true); err != nil {
		t.Error(err)
	}
	if _, err := f.ReadFile(ctx, filepath.Join(d, "gone"), 0, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
	if _, err := f.ReadFile(ctx, "relative", 0, 0); !errors.Is(err, ErrDenied) {
		t.Errorf("relative: %v", err)
	}
}

// resolvedTemp is t.TempDir with its symlinks resolved.
func resolvedTemp(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}
