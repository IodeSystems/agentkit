package isolation

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// deepChain makes a chain of n directories "d" under dir, fd-relative (no
// PATH_MAX in the way, as a box makes one), with a file at the bottom.
func deepChain(t *testing.T, dir string, n int) {
	t.Helper()
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	for range n {
		if err := syscall.Mkdirat(fd, "d", 0o755); err != nil {
			t.Fatal(err)
		}
		nfd, err := syscall.Openat(fd, "d", syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
		syscall.Close(fd)
		if err != nil {
			t.Fatal(err)
		}
		fd = nfd
	}
	if f, err := syscall.Openat(fd, "bottom", syscall.O_CREAT|syscall.O_WRONLY, 0o644); err == nil {
		syscall.Close(f)
	}
	syscall.Close(fd)
}

// lowFDs runs f with RLIMIT_NOFILE at n, restoring it after.
func lowFDs(t *testing.T, n uint64, f func()) {
	t.Helper()
	var lim syscall.Rlimit
	syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim)
	old := lim
	lim.Cur = n
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Skipf("setrlimit: %v", err)
	}
	defer syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old)
	f()
}

// The walk holds one fd whatever the depth: a chain thousands deep used one
// per level.
func TestStampTreeHoldsOneFDOnADeepChain(t *testing.T) {
	dir := t.TempDir()
	const depth = 600
	deepChain(t, dir, depth)
	var werr error
	lowFDs(t, 64, func() { _, _, werr = stampTree(dir) })
	if werr != nil {
		t.Fatalf("a %d-deep chain under 64 fds: %v", depth, werr)
	}
}

// A box scratch with a chain deeper than the fds the host agent has, a
// 000 directory, and a link out of the scratch: removed whole, in bounded
// fds, and the link's target is neither entered nor chmod'ed.
func TestRemoveTreeTakesADeepChainAndA000DirInBoundedFDs(t *testing.T) {
	root := t.TempDir()
	scratch := filepath.Join(root, "box-x")
	os.Mkdir(scratch, 0o755)
	deepChain(t, scratch, 1500)
	locked := filepath.Join(scratch, "locked")
	os.MkdirAll(filepath.Join(locked, "in"), 0o755)
	os.WriteFile(filepath.Join(locked, "in", "f"), []byte("x"), 0o644)
	victim := filepath.Join(root, "victim")
	os.Mkdir(victim, 0o500)
	defer os.Chmod(victim, 0o755)
	os.Symlink(victim, filepath.Join(scratch, "link"))
	os.Chmod(filepath.Join(locked, "in"), 0)
	os.Chmod(locked, 0)
	var err error
	lowFDs(t, 128, func() { err = removeTree(scratch, true) })
	if err != nil {
		t.Fatalf("removeTree: %v", err)
	}
	if exists(scratch) {
		t.Error("the scratch is still there")
	}
	if fi, err := os.Stat(victim); err != nil || fi.Mode().Perm() != 0o500 {
		t.Errorf("the link's target was touched: %v %v", fi.Mode(), err)
	}
}

// With the box's processes still alive nothing is made writable: a 000
// directory stays, and the removal says so.
func TestRemoveTreeWithoutChmodLeavesA000Dir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root enters a 000 directory")
	}
	scratch := filepath.Join(t.TempDir(), "box-x")
	os.MkdirAll(filepath.Join(scratch, "locked", "in"), 0o755)
	os.Chmod(filepath.Join(scratch, "locked"), 0)
	defer os.Chmod(filepath.Join(scratch, "locked"), 0o755)
	if err := removeTree(scratch, false); err == nil {
		t.Error("a 000 directory was removed with chmod off")
	}
}

// dirBytes (treeStat) on a chain deeper than the fds it has: it returns,
// holding at most cacheMaxDepth, where it held one per level.
func TestDirBytesOnADeepChainStaysWithinItsFDs(t *testing.T) {
	dir := t.TempDir()
	deepChain(t, dir, 1200)
	var n int64
	lowFDs(t, uint64(cacheMaxDepth+64), func() { n = dirBytes(dir) })
	if n == 0 {
		t.Error("nothing counted")
	}
	// Under the fd bound the walk got to its depth bound: proven by the
	// trimmer's remove, which reports the chain rather than failing on fds.
	root, err := openCacheRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.close()
	var rerr error
	lowFDs(t, uint64(cacheMaxDepth+64), func() { _, _, rerr = root.remove("d") })
	if !errors.Is(rerr, errTooDeep) {
		t.Errorf("remove of a deep chain: %v, want errTooDeep", rerr)
	}
}
