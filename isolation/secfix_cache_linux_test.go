//go:build linux

package isolation

// Regression tests for the security review's budget-evasion finding (M6):
// what a box writes is measured and trimmable whatever mode, name or mtime
// it gives it (cachefs_linux.go, cachetrim.go).

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeBig(t *testing.T, path string, n int) {
	t.Helper()
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// The review's PoC: a directory made 000 by its writer hid its bytes from
// ScratchMax (dirBytes) and its go-build entry from the trimmer.
func TestAMode000DirectoryIsStillMeasuredAndTrimmed(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads a 000 directory anyway")
	}
	const size = 4 << 20
	dir := t.TempDir()
	hid := filepath.Join(dir, "hid")
	os.Mkdir(hid, 0o755)
	writeBig(t, filepath.Join(hid, "big"), size)
	os.Chmod(hid, 0)
	defer os.Chmod(hid, 0o755)
	if n := dirBytes(dir); n < size {
		t.Errorf("dirBytes with a 000 directory holding %d bytes: %d", size, n)
	}
	if fi, _ := os.Stat(hid); fi.Mode().Perm() != 0 {
		t.Errorf("measuring changed the directory's mode to %v", fi.Mode().Perm())
	}

	c := t.TempDir()
	shard := filepath.Join(c, "ab")
	os.Mkdir(shard, 0o755)
	e := filepath.Join(shard, "deadbeef-d")
	os.Mkdir(e, 0o755)
	writeBig(t, filepath.Join(e, "blob"), size)
	old := time.Now().Add(-48 * time.Hour)
	os.Chtimes(filepath.Join(e, "blob"), old, old)
	os.Chtimes(e, old, old)
	os.Chmod(e, 0)
	defer os.Chmod(e, 0o755)
	root, err := openCacheRoot(c)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := measureEntries(CacheGoBuild, root, time.Now(), nil)
	if m.bytes < size || m.entries != 1 {
		t.Errorf("a 000 -d entry of %d bytes measured as %d bytes, %d entries", size, m.bytes, m.entries)
	}
	r := trimEntries(CacheGoBuild, root, time.Now(), hourOf(time.Now()), 0, 0, nil)
	root.close()
	if _, err := os.Lstat(e); err == nil || r.freedBytes < size {
		t.Errorf("a 000 -d entry was not trimmed: freed %d, errs %v", r.freedBytes, r.errs)
	}
}

// Bytes outside the entry pattern count against the budget, and a future
// mtime no longer makes an entry young for ever.
func TestJunkAndFutureMtimesDoNotHideFromTheBudget(t *testing.T) {
	const size = 1 << 20
	c := t.TempDir()
	shard := filepath.Join(c, "ab")
	os.Mkdir(shard, 0o755)
	writeBig(t, filepath.Join(c, "junk"), size)
	writeBig(t, filepath.Join(shard, "not-an-entry"), size)
	fut := filepath.Join(shard, "cafe-a")
	writeBig(t, fut, size)
	ft := time.Now().Add(1000 * 24 * time.Hour)
	os.Chtimes(fut, ft, ft)
	now := time.Now()
	root, err := openCacheRoot(c)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := measureEntries(CacheGoBuild, root, now, nil)
	if m.other < 2*size {
		t.Errorf("bytes outside the go-build entries: %d counted, %d written", m.other, 2*size)
	}
	for h := range m.hours {
		if h > hourOf(now) {
			t.Errorf("an entry is in a future hour %d", h)
		}
	}
	// Everything older than an hour from now: the future entry, clamped
	// to now, is in the cut of a trim run an hour later.
	later := now.Add(2 * time.Hour)
	r := trimEntries(CacheGoBuild, root, later, hourOf(later), time.Hour, 0, nil)
	root.close()
	if _, err := os.Lstat(fut); err == nil {
		t.Errorf("a future-mtime entry outlived a trim of everything (kept young %d)", r.keptYoung)
	}
}

// A name in the trimmer's own trash prefix, in a per-entry cache, is a
// box's: counted, and cleared by the measure.
func TestAForeignTrashNameIsClearedAndCounted(t *testing.T) {
	const size = 1 << 20
	c := t.TempDir()
	trash := filepath.Join(c, trashPrefix+"mine")
	os.Mkdir(trash, 0o755)
	writeBig(t, filepath.Join(trash, "big"), size)
	root, err := openCacheRoot(c)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := measureEntries(CacheGenericLRU, root, time.Now(), nil)
	if m.other < size {
		t.Errorf("a trash-named directory was not counted: %d", m.other)
	}
	if _, err := emptyTrash(root); err != nil {
		t.Fatal(err)
	}
	root.close()
	if _, err := os.Lstat(trash); err == nil {
		t.Error("a trash-named directory survived emptyTrash")
	}
}

// The sweep's measure of a per-entry cache clears a box's trash-named
// entry (no per-entry kind makes one) and counts the rest of the
// instance, outside the entry pattern, against MaxBytes.
func TestTheMeasureClearsForeignTrashAndCountsTheWholeInstance(t *testing.T) {
	root := t.TempDir()
	writeAt(t, filepath.Join(root, trashPrefix+"x", "big"), 1<<20, diskNow.Add(-time.Hour))
	td := newTestDisk(t, storeCfg(root, CacheBudget{Kind: CacheGenericLRU, MaxBytes: 1 << 30}))
	td.measure(td.caches[0])
	if lexists(filepath.Join(root, trashPrefix+"x")) {
		t.Error("a trash-named entry in a generic-lru cache survived the measure")
	}
	src := t.TempDir()
	c := filepath.Join(src, keyOf("me"))
	writeAt(t, filepath.Join(c, "junk"), 1<<20, diskNow.Add(-time.Hour))
	td = newTestDisk(t, goBuildMount(src, CacheBudget{Kind: CacheGoBuild, MaxBytes: 1 << 30}))
	gc := td.caches[0]
	td.measure(gc)
	gc.mu.Lock()
	defer gc.mu.Unlock()
	if gc.bytes < 1<<20 {
		t.Errorf("a go-build instance's junk is not counted: %d bytes", gc.bytes)
	}
}
