package isolation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Every test here works in t.TempDir(): no real cache, scratch or state
// dir is ever measured, trimmed or reaped (main_test.go points the default
// scratch root at the run's own temp dir).

// The clock the trimmer reads in these tests: fixed, so every mtime is an
// explicit distance from it.
var diskNow = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

func writeAt(t *testing.T, path string, size int, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func touchTree(t *testing.T, root string, mtime time.Time) {
	t.Helper()
	_ = filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode()&os.ModeSymlink == 0 {
			_ = os.Chtimes(p, mtime, mtime)
		}
		return nil
	})
}

func lexists(p string) bool { _, err := os.Lstat(p); return err == nil }

// testDisk is a disk manager over cfg, its clock diskNow, its events kept,
// and statfs the real one with free and total replaced when set.
type testDisk struct {
	*diskManager
	cfg  LocalHostConfig
	mu   sync.Mutex
	evs  []Event
	free atomic.Int64
	tot  atomic.Int64
}

func newTestDisk(t *testing.T, cfg LocalHostConfig) *testDisk {
	t.Helper()
	td := &testDisk{}
	if cfg.Disk.Sweep == 0 {
		cfg.Disk.Sweep = -1
	}
	d, err := newDiskManager(cfg, t.TempDir(), func(ev Event) { td.mu.Lock(); td.evs = append(td.evs, ev); td.mu.Unlock() })
	if err != nil {
		t.Fatal(err)
	}
	d.now = func() time.Time { return diskNow }
	d.statfs = func(p string) (int64, int64, uint64, error) {
		free, total, dev, err := statfsOf(p)
		if f := td.free.Load(); f > 0 {
			free = f
		}
		if n := td.tot.Load(); n > 0 {
			total = n
		}
		return free, total, dev, err
	}
	td.diskManager, td.cfg = d, cfg
	t.Cleanup(d.close)
	return td
}

// untrimmedHere is the platform's half of a trim test. Where trimming is
// supported it returns false and the caller asserts the trim. Where it is
// not (darwin: package syscall has no fd-relative delete, cachefs.go) it
// asserts what the design promises instead and returns true: every entry
// in keep is still there, no disk.trim event was sent, each cache was
// MEASURED (numbers and a time) with errTrimUnsupported as its Reason, and
// Health warns that caches are measured, never trimmed. Skipping blindly
// would hide a darwin trimmer that deletes by path, or one that stops
// measuring; both would be a regression of the documented behavior.
func (td *testDisk) untrimmedHere(t *testing.T, keep ...string) bool {
	t.Helper()
	if trimSupported {
		return false
	}
	for _, p := range keep {
		if !lexists(p) {
			t.Errorf("%s was deleted on a platform that never trims", p)
		}
	}
	if ev := td.events("disk.trim"); len(ev) != 0 {
		t.Errorf("disk.trim events on a platform that never trims: %+v", ev)
	}
	for _, c := range td.caches {
		c.mu.Lock()
		measured, bytes, reason := c.measured, c.bytes, c.reason
		c.mu.Unlock()
		if measured.IsZero() || bytes <= 0 {
			t.Errorf("cache %s was not measured: %d bytes at %v", c.name, bytes, measured)
		}
		if reason != errTrimUnsupported.Error() {
			t.Errorf("cache %s's reason is %q, want that it is never trimmed here", c.name, reason)
		}
	}
	var hl Health
	(&LocalHost{cfg: td.cfg, disk: td.diskManager}).diskHealth(&hl)
	if !slices.Contains(hl.Warnings, "caches are measured, never trimmed, on this platform") {
		t.Errorf("Health does not warn that caches are never trimmed: %q", hl.Warnings)
	}
	return true
}

func (td *testDisk) events(kind string) []Event {
	td.mu.Lock()
	defer td.mu.Unlock()
	var out []Event
	for _, e := range td.evs {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func storeCfg(root string, b CacheBudget) LocalHostConfig {
	return LocalHostConfig{Disk: DiskPolicy{Stores: map[string]CacheBudget{root: b}}}
}

func goBuildMount(src string, b CacheBudget) LocalHostConfig {
	return LocalHostConfig{Policy: HostPolicy{Mounts: map[string]NamedMount{
		"gocache": {Src: src, RW: true, Scope: ScopeOwner, Cache: &b}}}}
}

// A go-build trim deletes only Go's deletable entries, *-a and *-d in the
// 00..ff shards (a -d DIRECTORY whole), never README, trim.txt, fuzz/ or a
// name that is not an entry.
func TestAGoBuildTrimTouchesOnlyGoBuildEntries(t *testing.T) {
	src := t.TempDir()
	c := filepath.Join(src, keyOf("me"))
	old := diskNow.Add(-48 * time.Hour)
	keep := []string{"README", "trim.txt", "fuzz/x/corpus", "testexpand/y", "00/notanentry", "zz/abc-a", "0g/abc-d"}
	gone := []string{"00/aaaa-a", "00/aaaa-d", "ff/bbbb-a"}
	for _, p := range append(slices.Clone(keep), gone...) {
		writeAt(t, filepath.Join(c, p), 100, old)
	}
	writeAt(t, filepath.Join(c, "01/exe-d/bin/tool"), 100, old) // a cached executable: a -d directory
	touchTree(t, filepath.Join(c, "01/exe-d"), old)
	td := newTestDisk(t, goBuildMount(src, CacheBudget{Kind: CacheGoBuild, MaxAge: time.Hour}))
	td.measure(td.caches[0])
	td.enforce(td.caches[0])
	var all []string
	for _, p := range append(append(slices.Clone(keep), gone...), "01/exe-d") {
		all = append(all, filepath.Join(c, p))
	}
	if td.untrimmedHere(t, all...) {
		return
	}
	for _, p := range keep {
		if !lexists(filepath.Join(c, p)) {
			t.Errorf("%s was deleted: only *-a and *-d in 00..ff are Go's to trim", p)
		}
	}
	for _, p := range append(gone, "01/exe-d") {
		if lexists(filepath.Join(c, p)) {
			t.Errorf("%s (older than MaxAge) was kept", p)
		}
	}
	if ev := td.events("disk.trim"); len(ev) != 1 || ev[0].Disk.Reason != "age" || ev[0].Disk.FreedEntries != 4 {
		t.Errorf("disk.trim events: %+v", ev)
	}
}

// MinAge is absolute: no rule (cap, age or pressure) deletes an entry
// younger.
func TestATrimNeverTouchesAnEntryYoungerThanMinAge(t *testing.T) {
	root := t.TempDir()
	writeAt(t, filepath.Join(root, "old"), 4096, diskNow.Add(-30*24*time.Hour))
	writeAt(t, filepath.Join(root, "young"), 4096, diskNow.Add(-10*time.Minute))
	td := newTestDisk(t, storeCfg(root, CacheBudget{Kind: CacheGenericLRU, MaxBytes: 1, MinAge: time.Hour}))
	c := td.caches[0]
	td.measure(c)
	td.enforce(c)
	if td.untrimmedHere(t, filepath.Join(root, "old"), filepath.Join(root, "young")) {
		return
	}
	if lexists(filepath.Join(root, "old")) {
		t.Error("the old entry was kept over a 1-byte cap")
	}
	if !lexists(filepath.Join(root, "young")) {
		t.Fatal("an entry younger than MinAge was trimmed")
	}
	// Pressure too: the cut reaches every hour, the young entry stays.
	l := lowFS{path: root, dev: c.dev, free: 0, total: 1 << 40, floor: 1 << 30}
	td.measure(c)
	td.trimPressure(l)
	if !lexists(filepath.Join(root, "young")) {
		t.Fatal("a pressure trim deleted an entry younger than MinAge")
	}
	var young int
	for _, e := range td.events("disk.trim") {
		young += e.Disk.KeptYoung
	}
	if young == 0 {
		t.Error("no disk.trim event counted the entry kept young")
	}
}

// No symlink in a cache redirects a delete out of it: a link at a shard's
// place is skipped (never entered), a link named as an entry is removed
// itself, and the directory they name is untouched.
func TestASymlinkInACacheNeverRedirectsADelete(t *testing.T) {
	if !trimSupported {
		t.Skip("not trimmed on this platform")
	}
	canary := t.TempDir()
	writeAt(t, filepath.Join(canary, "aaaa-a"), 10, diskNow.Add(-1000*time.Hour))
	writeAt(t, filepath.Join(canary, "keep"), 10, diskNow.Add(-1000*time.Hour))
	src := t.TempDir()
	c := filepath.Join(src, keyOf("me"))
	writeAt(t, filepath.Join(c, "00/real-a"), 10, diskNow.Add(-1000*time.Hour))
	if err := os.Symlink(canary, filepath.Join(c, "0a")); err != nil { // a shard that is a link
		t.Fatal(err)
	}
	if err := os.Symlink(canary, filepath.Join(c, "00/link-d")); err != nil { // an entry that is a link
		t.Fatal(err)
	}
	lru := t.TempDir()
	if err := os.Symlink(canary, filepath.Join(lru, "top")); err != nil {
		t.Fatal(err)
	}
	// The links' own mtimes, old (touch -h: never the target's).
	for _, l := range []string{filepath.Join(c, "00/link-d"), filepath.Join(lru, "top")} {
		if out, err := exec.Command("touch", "-h", "-d", "@"+fmt.Sprint(diskNow.Add(-1000*time.Hour).Unix()), l).CombinedOutput(); err != nil {
			t.Skipf("touch -h: %v %s", err, out)
		}
	}
	for _, cfg := range []LocalHostConfig{
		goBuildMount(src, CacheBudget{Kind: CacheGoBuild, MaxBytes: 1}),
		storeCfg(lru, CacheBudget{Kind: CacheGenericLRU, MaxBytes: 1}),
	} {
		td := newTestDisk(t, cfg)
		for _, cc := range td.caches {
			td.measure(cc)
			td.trim(cc, hourOf(diskNow), 0, "cap")
		}
	}
	for _, f := range []string{"aaaa-a", "keep"} {
		if !lexists(filepath.Join(canary, f)) {
			t.Fatalf("%s outside the cache was deleted through a symlink", f)
		}
	}
	if lexists(filepath.Join(c, "00/real-a")) {
		t.Error("the real entry was kept")
	}
	if !lexists(filepath.Join(c, "0a")) {
		t.Error("a link in a shard's place was removed: it is skipped")
	}
	if lexists(filepath.Join(c, "00/link-d")) || lexists(filepath.Join(lru, "top")) {
		t.Error("a link named as an entry was kept: it is removed itself")
	}
}

// A directory on another file system inside a cache is never entered.
func TestTheTrimmerNeverCrossesAFileSystem(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/proc is Linux's")
	}
	root, err := openCacheRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.close()
	if _, err := root.child("proc"); !errors.Is(err, errCrossDevice) {
		t.Fatalf("opening /proc from / is %v, want errCrossDevice", err)
	}
	size, _, _, _ := treeStat(root, "proc")
	if size > 1<<20 {
		t.Errorf("treeStat counted %d bytes across a file system", size)
	}
}

// mkModcache makes a read-only module cache instance (Go's modcache is
// 0555 dirs, 0444 files), with two modules of different ages.
func mkModcache(t *testing.T, dir string, oldest, newest time.Time) {
	t.Helper()
	writeAt(t, filepath.Join(dir, "example.com/a@v1.0.0/a.go"), 4096, oldest)
	writeAt(t, filepath.Join(dir, "cache/download/example.com/a/@v/v1.0.0.zip"), 4096, oldest)
	writeAt(t, filepath.Join(dir, "example.com/b@v1.0.0/b.go"), 4096, newest)
	touchTree(t, dir, newest)
	touchTree(t, filepath.Join(dir, "example.com/a@v1.0.0"), oldest)
	touchTree(t, filepath.Join(dir, "cache"), oldest)
	_ = filepath.Walk(filepath.Join(dir, "example.com"), func(p string, fi os.FileInfo, err error) error {
		if err == nil {
			if fi.IsDir() {
				_ = os.Chmod(p, 0o555)
			} else {
				_ = os.Chmod(p, 0o444)
			}
		}
		return nil
	})
	t.Cleanup(func() { _ = removeScratch(dir) })
}

func modMount(src string, scope MountScope, b CacheBudget) LocalHostConfig {
	return LocalHostConfig{Policy: HostPolicy{Mounts: map[string]NamedMount{
		"gomod": {Src: src, Scope: scope, Overlay: scope == ScopeShared, RW: scope != ScopeShared, Cache: &b}}}}
}

// go-mod is cleared WHOLE or not at all: over its cap, an instance with an
// old module and a newer one loses both (read-only files included), never
// the old one alone; under the cap, nothing.
func TestAGoModCacheIsNeverDeletedFileByFile(t *testing.T) {
	if !trimSupported {
		t.Skip("not trimmed on this platform")
	}
	src := t.TempDir()
	inst := filepath.Join(src, keyOf("me"))
	mkModcache(t, inst, diskNow.Add(-90*24*time.Hour), diskNow.Add(-2*time.Hour))
	td := newTestDisk(t, modMount(src, ScopeOwner, CacheBudget{Kind: CacheGoMod, MaxBytes: 1 << 40, MinAge: time.Hour}))
	c := td.caches[0]
	td.measure(c)
	td.enforce(c)
	td.trimPressure(lowFS{path: src, dev: c.dev, total: 1 << 40, floor: 1 << 30})
	if !lexists(filepath.Join(inst, "example.com/a@v1.0.0/a.go")) {
		t.Fatal("under its cap (and under pressure alone) a go-mod cache lost a module")
	}
	c.budget.MaxBytes = 4096 * 2 // under the total: over budget
	td.measure(c)
	td.enforce(c)
	a, b := lexists(filepath.Join(inst, "example.com/a@v1.0.0/a.go")), lexists(filepath.Join(inst, "example.com/b@v1.0.0/b.go"))
	if a != b {
		t.Fatalf("go-mod partially deleted: old module kept=%v, new module kept=%v", a, b)
	}
	if a {
		t.Fatal("an over-budget go-mod instance with no box on it was not cleared")
	}
	ents, _ := os.ReadDir(src)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), trashPrefix) {
			t.Errorf("the clear left %s behind", e.Name())
		}
	}
}

// A go-mod instance a live box mounts is never cleared: Health shows it
// over budget, "busy: mounted by 1 boxes"; once the box is gone, it goes.
func TestAGoModCacheIsNeverClearedWhileABoxMountsIt(t *testing.T) {
	if !trimSupported {
		t.Skip("not trimmed on this platform")
	}
	src := t.TempDir()
	mkModcache(t, src, diskNow.Add(-90*24*time.Hour), diskNow.Add(-80*24*time.Hour))
	td := newTestDisk(t, modMount(src, ScopeShared, CacheBudget{Kind: CacheGoMod, MaxAge: 30 * 24 * time.Hour}))
	c := td.caches[0]
	hold, err := td.hold([]string{src}, []bool{true})
	if err != nil {
		t.Fatal(err)
	}
	td.measure(c)
	td.enforce(c)
	if !lexists(filepath.Join(src, "example.com/a@v1.0.0/a.go")) {
		t.Fatal("a go-mod cache was cleared while a box mounts it")
	}
	u := td.cacheUsage(c)
	if !u.OverBudget || u.Reason != "busy: mounted by 1 boxes" {
		t.Errorf("Health: over=%v reason=%q", u.OverBudget, u.Reason)
	}
	td.unhold(hold)
	td.enforce(c)
	if lexists(filepath.Join(src, "example.com")) {
		t.Fatal("with no box on it, an aged go-mod cache was not cleared")
	}
	if !lexists(src) {
		t.Fatal("the clear removed the owner's Src itself")
	}
}

// A keyed go-mod mount is cleared one instance at a time, the oldest
// first, until under its cap.
func TestAKeyedGoModCacheClearsTheOldestInstanceFirst(t *testing.T) {
	if !trimSupported {
		t.Skip("not trimmed on this platform")
	}
	src := t.TempDir()
	oldI, newI := filepath.Join(src, keyOf("a")), filepath.Join(src, keyOf("b"))
	mkModcache(t, oldI, diskNow.Add(-90*24*time.Hour), diskNow.Add(-60*24*time.Hour))
	mkModcache(t, newI, diskNow.Add(-5*24*time.Hour), diskNow.Add(-4*24*time.Hour))
	td := newTestDisk(t, modMount(src, ScopeOwner, CacheBudget{Kind: CacheGoMod, MaxBytes: 1}))
	c := td.caches[0]
	td.measure(c)
	// The cap is the newer instance's measured size (allocated blocks, so
	// directories count on ext4 and not on tmpfs): both together are over
	// it, the newer alone is not.
	for _, in := range c.instances {
		if in.name == filepath.Base(newI) {
			c.budget.MaxBytes = in.bytes
		}
	}
	if c.budget.MaxBytes <= 1 || c.bytes <= c.budget.MaxBytes {
		t.Fatalf("measure: instances %+v, total %d", c.instances, c.bytes)
	}
	td.enforce(c)
	if lexists(oldI) || !lexists(filepath.Join(newI, "example.com/b@v1.0.0/b.go")) {
		t.Fatalf("old instance kept=%v, new instance intact=%v", lexists(oldI), lexists(newI))
	}
}

// mkPnpmStore is a pnpm store's layout under dir: content-addressed files
// in v10/files/<2 hex>/ (one old, one new), their index, and the store's
// own top-level files. No pnpm binary: the trimmer reads only names,
// sizes and mtimes.
func mkPnpmStore(t *testing.T, dir string, oldest, newest time.Time) {
	t.Helper()
	writeAt(t, filepath.Join(dir, "v10/files/0a/1b2c3d-exec"), 4096, oldest)
	writeAt(t, filepath.Join(dir, "v10/index/0a/1b2c3d-left-pad@1.3.0.json"), 512, oldest)
	writeAt(t, filepath.Join(dir, "v10/files/ff/9e8d7c"), 4096, newest)
	writeAt(t, filepath.Join(dir, "v10/index/ff/9e8d7c-react@19.0.0.json"), 512, newest)
	writeAt(t, filepath.Join(dir, "v10/projects/abc"), 64, newest)
	touchTree(t, dir, newest)
	for _, p := range []string{"v10/files/0a", "v10/index/0a"} {
		touchTree(t, filepath.Join(dir, p), oldest)
	}
}

func pnpmMount(src string, scope MountScope, b CacheBudget) LocalHostConfig {
	return LocalHostConfig{Policy: HostPolicy{Mounts: map[string]NamedMount{
		"pnpm": {Src: src, Scope: scope, RW: true, Cache: &b}}}}
}

// pnpmFiles is which of the store's two content files are left.
func pnpmFiles(dir string) (old, new bool) {
	return lexists(filepath.Join(dir, "v10/files/0a/1b2c3d-exec")), lexists(filepath.Join(dir, "v10/files/ff/9e8d7c"))
}

// A pnpm store is go-mod's rule, not go-build's: never trimmed file by
// file (a store missing half its content files fails pnpm's integrity
// check, it is not a smaller store). Under its cap, and under file-system
// pressure alone, nothing goes; over the cap it is cleared WHOLE, but not
// while a live box mounts it, and not while it holds an entry younger
// than MinAge; the clear leaves no trash and keeps the owner's Src.
func TestAPnpmStoreIsClearedWholeOrNotAtAll(t *testing.T) {
	if !trimSupported {
		t.Skip("not trimmed on this platform")
	}
	src := t.TempDir()
	inst := filepath.Join(src, keyOf("me"))
	mkPnpmStore(t, inst, diskNow.Add(-90*24*time.Hour), diskNow.Add(-2*time.Hour))
	td := newTestDisk(t, pnpmMount(src, ScopeOwner, CacheBudget{Kind: CachePnpmStore, MaxBytes: 1 << 40, MinAge: time.Hour}))
	c := td.caches[0]
	td.measure(c)
	td.enforce(c)
	td.trimPressure(lowFS{path: src, dev: c.dev, total: 1 << 40, floor: 1 << 30})
	if o, n := pnpmFiles(inst); !o || !n {
		t.Fatalf("under its cap (and under pressure alone) a pnpm store lost content: old kept=%v, new kept=%v", o, n)
	}
	c.budget.MaxBytes = 4096 // under the store's total: over budget
	hold, err := td.hold([]string{inst}, []bool{false})
	if err != nil {
		t.Fatal(err)
	}
	td.measure(c)
	td.enforce(c)
	if o, n := pnpmFiles(inst); !o || !n {
		t.Fatalf("a pnpm store was cleared (old kept=%v, new kept=%v) while a box mounts it", o, n)
	}
	if u := td.cacheUsage(c); !u.OverBudget || u.Reason != "busy: mounted by 1 boxes" {
		t.Errorf("Health while held: over=%v reason=%q", u.OverBudget, u.Reason)
	}
	td.unhold(hold)
	// Its newest entry younger than MinAge: kept, and said so.
	c.budget.MinAge = 3 * time.Hour
	td.enforce(c)
	if o, n := pnpmFiles(inst); !o || !n {
		t.Fatalf("a pnpm store with an entry younger than MinAge was cleared: old kept=%v, new kept=%v", o, n)
	}
	if ev := td.events("disk.trim"); len(ev) == 0 || ev[len(ev)-1].Disk.KeptYoung != 1 || ev[len(ev)-1].Disk.FreedEntries != 0 {
		t.Errorf("the young store's disk.trim: %+v", ev)
	}
	c.budget.MinAge = time.Hour
	td.enforce(c)
	o, n := pnpmFiles(inst)
	if o != n {
		t.Fatalf("pnpm store partially deleted: old content kept=%v, new content kept=%v", o, n)
	}
	if o || lexists(filepath.Join(inst, "v10")) {
		t.Fatal("an over-budget pnpm store with no box on it was not cleared")
	}
	if !lexists(src) {
		t.Fatal("the clear removed the owner's Src itself")
	}
	ents, _ := os.ReadDir(src)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), trashPrefix) {
			t.Errorf("the clear left %s behind", e.Name())
		}
	}
}

// A pnpm store the host owner keeps (DiskPolicy.Stores, not a box's
// mount) past MaxAge is cleared whole too, its root kept; a store whose
// newest entry is inside MaxAge is not, however old its other files.
func TestAPnpmStorePastMaxAgeIsClearedWholeAndAFreshOneIsKept(t *testing.T) {
	if !trimSupported {
		t.Skip("not trimmed on this platform")
	}
	aged, fresh := t.TempDir(), t.TempDir()
	mkPnpmStore(t, aged, diskNow.Add(-90*24*time.Hour), diskNow.Add(-40*24*time.Hour))
	mkPnpmStore(t, fresh, diskNow.Add(-90*24*time.Hour), diskNow.Add(-2*24*time.Hour))
	b := CacheBudget{Kind: CachePnpmStore, MaxAge: 30 * 24 * time.Hour}
	td := newTestDisk(t, LocalHostConfig{Disk: DiskPolicy{Stores: map[string]CacheBudget{aged: b, fresh: b}}})
	for _, c := range td.caches {
		td.measure(c)
		td.enforce(c)
	}
	if o, n := pnpmFiles(aged); o || n || lexists(filepath.Join(aged, "v10")) || !lexists(aged) {
		t.Errorf("the aged store: old kept=%v, new kept=%v, root kept=%v", o, n, lexists(aged))
	}
	if o, n := pnpmFiles(fresh); !o || !n {
		t.Errorf("a store with a fresh entry lost content by age: old kept=%v, new kept=%v", o, n)
	}
	ents, _ := os.ReadDir(aged)
	for _, e := range ents {
		t.Errorf("the clear left %s in the store's root", e.Name())
	}
}

func TestAnUnknownCacheKindIsAConfigError(t *testing.T) {
	src := t.TempDir()
	_, err := NewLocalHost(LocalHostConfig{Disk: DiskPolicy{Sweep: -1}, Policy: HostPolicy{Mounts: map[string]NamedMount{
		"x": {Src: src, RW: true, Scope: ScopeOwner, Cache: &CacheBudget{Kind: "npm-ish"}}}}})
	if err == nil || !strings.Contains(err.Error(), "an unknown kind is never trimmed") {
		t.Fatalf("an unknown kind: %v", err)
	}
}

// A root the trimmer could delete what is not a cache in is refused at
// NewLocalHost, naming why.
func TestACacheRootThatCouldHoldWhatIsNotACacheIsRefused(t *testing.T) {
	home, _ := os.UserHomeDir()
	state := filepath.Join(t.TempDir(), "state")
	scratch := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	_ = os.Symlink(t.TempDir(), link)
	file := filepath.Join(t.TempDir(), "f")
	writeAt(t, file, 1, diskNow)
	for root, want := range map[string]string{
		"/":                        "never a cache",
		home:                       "$HOME",
		filepath.Dir(home):         "$HOME",
		filepath.Dir(state):        "state dir",
		scratch:                    "scratch dir",
		"relative/x":               "absolute",
		filepath.Dir(state) + "/.": "clean",
		link:                       "symlink",
		file:                       "not a directory",
	} {
		cfg := storeCfg(root, CacheBudget{Kind: CacheGenericLRU})
		cfg.StateDir = state
		cfg.ScratchDir = scratch
		cfg.Disk.Sweep = -1
		h, err := NewLocalHost(cfg)
		if err == nil {
			h.Close()
			t.Errorf("root %q accepted", root)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("root %q: %v (want %q)", root, err, want)
		}
	}
	for _, key := range []string{"scratch", "state", "docker"} {
		_, err := NewLocalHost(LocalHostConfig{Disk: DiskPolicy{Sweep: -1, Stores: map[string]CacheBudget{key: {Kind: CacheGenericLRU}}}})
		if err == nil || !strings.Contains(err.Error(), "the library's own store") {
			t.Errorf("Stores[%s]: %v", key, err)
		}
	}
}

// Below a floor an Acquire is refused AT ONCE (statfs only), naming the
// path and saying what to do, while the trim runs in the background over
// a slow walk; once statfs shows the floor met, it is admitted again.
func TestBelowTheFloorAcquireIsRefusedAtOnceNamingThePath(t *testing.T) {
	src := t.TempDir()
	for i := range 200 {
		writeAt(t, filepath.Join(src, keyOf("me"), fmt.Sprintf("%02x/e%d-a", i%256, i)), 10, diskNow.Add(-48*time.Hour))
	}
	b := CacheBudget{Kind: CacheGoBuild}
	scratch := t.TempDir()
	h, err := NewLocalHost(LocalHostConfig{AgentPath: os.Args[0], ScratchDir: scratch, Disk: DiskPolicy{Sweep: -1},
		Policy: HostPolicy{Mounts: map[string]NamedMount{"gocache": {Src: src, RW: true, Scope: ScopeOwner, Cache: &b}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	release := make(chan struct{})
	walked := make(chan struct{}, 1)
	h.disk.pause = func() error { // a walker slower than any Acquire may wait on
		select {
		case walked <- struct{}{}:
		default:
		}
		<-release
		return nil
	}
	defer close(release)
	var free atomic.Int64
	free.Store(1 << 20)
	h.disk.statfs = func(p string) (int64, int64, uint64, error) {
		_, _, dev, err := statfsOf(p)
		return free.Load(), 100 << 30, dev, err
	}
	start := time.Now()
	_, _, err = h.Acquire(WithIdentity(t.Context(), me), Spec{Kind: KindBwrap})
	took := time.Since(start)
	var ac *AtCapacityError
	if !errors.As(err, &ac) || !errors.Is(err, ErrAtCapacity) {
		t.Fatalf("Acquire below the floor: %v", err)
	}
	if took > 500*time.Millisecond {
		t.Errorf("the refusal took %s: an Acquire never waits on a walk", took)
	}
	if !strings.HasPrefix(ac.Name, "disk:") || ac.RetryAfter <= 0 {
		t.Errorf("AtCapacityError %+v", ac)
	}
	if !strings.Contains(err.Error(), "has 0% free (floor 5%); free space or set Disk.MinFreePct") {
		t.Errorf("the message does not say what to do: %v", err)
	}
	select {
	case <-walked: // the pressure trim runs
	case <-time.After(10 * time.Second):
		t.Fatal("no pressure trim started")
	}
	_, _, err = h.Acquire(WithIdentity(t.Context(), me), Spec{Kind: KindBwrap})
	if !errors.Is(err, ErrAtCapacity) {
		t.Fatalf("a second Acquire, trim in flight: %v", err)
	}
	free.Store(50 << 30)
	if err := h.disk.admit(); err != nil {
		t.Fatalf("with the floor met: %v", err)
	}
}

// A MinFree floor names bytes, and Disk.MinFree.
func TestAMinFreeFloorNamesBytes(t *testing.T) {
	td := newTestDisk(t, LocalHostConfig{Disk: DiskPolicy{MinFree: 10 << 30}})
	td.free.Store(1 << 30)
	td.tot.Store(1 << 40)
	err := td.admit()
	if err == nil || !strings.Contains(err.Error(), "has 1.0 GiB free (floor 10.0 GiB); free space or set Disk.MinFree") {
		t.Fatalf("%v", err)
	}
}

// Under pressure the oldest HOURS go first, across every cache on the
// file system, down to one cut: the newer hours stay.
func TestPressureTrimsTheOldestHoursAcrossCaches(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	h1, h2, h3 := diskNow.Add(-50*time.Hour), diskNow.Add(-40*time.Hour), diskNow.Add(-30*time.Hour)
	writeAt(t, filepath.Join(a, "x"), 64<<10, h1)
	writeAt(t, filepath.Join(b, "y"), 64<<10, h2)
	writeAt(t, filepath.Join(a, "z"), 64<<10, h3)
	td := newTestDisk(t, LocalHostConfig{Disk: DiskPolicy{Stores: map[string]CacheBudget{
		a: {Kind: CacheGenericLRU}, b: {Kind: CacheGenericLRU}}}})
	for _, c := range td.caches {
		td.measure(c)
	}
	need := td.caches[0].hours[hourOf(h1)].bytes + td.caches[1].hours[hourOf(h2)].bytes
	total := int64(1 << 40)
	floor := td.floorOf(total)
	td.tot.Store(total)
	td.free.Store(floor - need)
	td.trimPressure(lowFS{path: a, dev: td.caches[0].dev, total: total, floor: floor})
	if td.untrimmedHere(t, filepath.Join(a, "x"), filepath.Join(b, "y"), filepath.Join(a, "z")) {
		return
	}
	if lexists(filepath.Join(a, "x")) || lexists(filepath.Join(b, "y")) {
		t.Error("the two oldest hours were kept under pressure")
	}
	if !lexists(filepath.Join(a, "z")) {
		t.Error("a newer hour went: the cut is the oldest hours that cover the shortfall")
	}
}

// A measure keeps hours, not entries: tens of thousands of entries in a
// few hours retain a few buckets.
func TestAMeasureKeepsHoursNotEntries(t *testing.T) {
	if testing.Short() {
		t.Skip("makes 30000 files")
	}
	src := t.TempDir()
	c := filepath.Join(src, keyOf("me"))
	const n = 30000
	for i := range n {
		p := filepath.Join(c, fmt.Sprintf("%02x/%08x-a", i%256, i))
		if i%256 == i {
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
		}
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		mt := diskNow.Add(-time.Duration(1+i%3) * time.Hour)
		_ = os.Chtimes(p, mt, mt)
	}
	td := newTestDisk(t, goBuildMount(src, CacheBudget{Kind: CacheGoBuild}))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	td.measure(td.caches[0])
	runtime.GC()
	runtime.ReadMemStats(&after)
	if td.caches[0].entries != n {
		t.Fatalf("measured %d entries, want %d", td.caches[0].entries, n)
	}
	if len(td.caches[0].hours) > 4 {
		t.Errorf("%d buckets for 3 hours", len(td.caches[0].hours))
	}
	if grew := int64(after.HeapInuse) - int64(before.HeapInuse); grew > 2<<20 {
		t.Errorf("the measure retained %d bytes for %d entries: memory is per hour, not per entry", grew, n)
	}
}

// The guarantee: a Spec's Tree, plain Mounts and Overlays are never
// trimmed, so a Spec whose own path overlaps a budgeted root is refused.
func TestPlainMountsAndTheTreeAreNeverTrimmed(t *testing.T) {
	src := t.TempDir()
	b := CacheBudget{Kind: CacheGoBuild}
	h, err := NewLocalHost(LocalHostConfig{AgentPath: os.Args[0], Disk: DiskPolicy{Sweep: -1},
		Policy: HostPolicy{Mounts: map[string]NamedMount{"gocache": {Src: src, RW: true, Scope: ScopeOwner, Cache: &b}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	inside := filepath.Join(src, "proj")
	_ = os.MkdirAll(inside, 0o755)
	for _, spec := range []Spec{
		{Kind: KindBwrap, Tree: inside},
		{Kind: KindBwrap, Tree: filepath.Dir(src)},
		{Kind: KindBwrap, Mounts: []Mount{{Src: src, RW: true}}},
		{Kind: KindBwrap, Overlays: []Overlay{{Lower: inside, Dst: "/x"}}},
	} {
		_, _, err := h.Acquire(WithIdentity(t.Context(), me), spec)
		var pe *HostPolicyError
		if !errors.As(err, &pe) || pe.Rule != "Disk" {
			t.Errorf("Acquire %+v: %v", spec, err)
		}
		if _, err := h.Resolve(WithIdentity(t.Context(), me), spec); !errors.As(err, &pe) {
			t.Errorf("Resolve %+v: %v", spec, err)
		}
	}
}

// Health shows each file system, each cache's numbers and budget, and a
// warning for a writable named mount with no Cache.
func TestHealthShowsTheDiskNumbersAndWarnings(t *testing.T) {
	src, bare := t.TempDir(), t.TempDir()
	writeAt(t, filepath.Join(src, "a"), 8192, diskNow.Add(-time.Hour))
	h, err := NewLocalHost(LocalHostConfig{Disk: DiskPolicy{Sweep: -1, Stores: map[string]CacheBudget{src: {Kind: CacheGenericLRU, MaxBytes: 1, MinAge: 24 * time.Hour}}},
		Policy: HostPolicy{Mounts: map[string]NamedMount{"bare": {Src: bare, RW: true, Scope: ScopeOwner}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	// The entry is an hour old by diskNow; on the real clock it ages past
	// MinAge a day after diskNow and the sweep evicts it.
	h.disk.now = func() time.Time { return diskNow }
	hl, _ := h.Health(t.Context())
	if !slices.ContainsFunc(hl.Warnings, func(w string) bool {
		return strings.Contains(w, "Mounts[bare]") && strings.Contains(w, "no Cache budget")
	}) {
		t.Errorf("warnings %q", hl.Warnings)
	}
	var cu *CacheUsage
	for _, du := range hl.Disk {
		if du.Total <= 0 || du.Free < 0 {
			t.Errorf("disk %+v", du)
		}
		for i := range du.Caches {
			if du.Caches[i].Name == src {
				cu = &du.Caches[i]
			}
		}
	}
	if cu == nil || !cu.Measured.IsZero() || !strings.Contains(cu.Reason, "not measured") {
		t.Fatalf("before a sweep: %+v", cu)
	}
	h.disk.sweepOnce()
	hl, _ = h.Health(t.Context())
	for _, du := range hl.Disk {
		for _, c := range du.Caches {
			if c.Name == src {
				if c.Bytes < 8192 || c.Entries != 1 || c.Budget == nil || c.Budget.MaxBytes != 1 || !c.OverBudget {
					t.Errorf("after a sweep: %+v", c)
				}
				return
			}
		}
	}
	t.Fatal("the cache is not in Health after a sweep")
}

// A leaked scratch whose holder is dead (its lock free) is reaped, with a
// disk.reap event counting it; a live box's (lock held) and one with no
// lock (an older version's) are kept.
func TestALeakedScratchOfADeadBoxIsReapedAndALiveOnesIsKept(t *testing.T) {
	root := t.TempDir()
	dead, dlock, err := makeScratch(root)
	if err != nil {
		t.Fatal(err)
	}
	writeAt(t, filepath.Join(dead, "tmp/big"), 1<<20, diskNow)
	dlock.Close() // its holder died: the kernel drops the flock
	live, llock, err := makeScratch(root)
	if err != nil {
		t.Fatal(err)
	}
	defer llock.Close()
	legacy := filepath.Join(root, "box-123")
	writeAt(t, filepath.Join(legacy, "tmp/x"), 10, diskNow)
	h, evs := func() (*LocalHost, *hostEvents) {
		evs := newHostEvents()
		h, err := NewLocalHost(LocalHostConfig{ScratchDir: root, OnEvent: evs.add, Disk: DiskPolicy{Sweep: -1}})
		if err != nil {
			t.Fatal(err)
		}
		return h, evs
	}()
	defer h.Close()
	r := h.reapScratchNow()
	if lexists(dead) || r.dirs != 1 || r.bytes < 1<<20 {
		t.Errorf("dead scratch: exists=%v, reap %+v", lexists(dead), r)
	}
	if !lexists(live) {
		t.Fatal("a live box's scratch was reaped")
	}
	if !lexists(legacy) || r.unowned != 1 {
		t.Errorf("a scratch with no lock: exists=%v unowned=%d", lexists(legacy), r.unowned)
	}
	ev := evs.waitFor(t, "disk.reap", "")
	if ev.Disk == nil || ev.Disk.Dirs != 1 || ev.Disk.Bytes < 1<<20 {
		t.Errorf("disk.reap %+v", ev.Disk)
	}
}

// ScratchDir is the operator's config: a path through a symlinked parent
// (macOS's /tmp is /private/tmp, so every t.TempDir there is one) is
// taken, resolved once, and the host works under the resolved path. A
// link BELOW it, where a box could plant one, is still never followed:
// the reaper leaves a box-* link and what it names alone.
func TestAScratchDirThroughASymlinkedParentIsResolvedAndALinkBelowItIsNot(t *testing.T) {
	real := t.TempDir()
	parent := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, parent); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	want = filepath.Join(want, "scratch")
	for name, dir := range map[string]string{"a symlinked parent": filepath.Join(parent, "scratch"), "itself a symlink": ""} {
		if dir == "" {
			if err := os.MkdirAll(want, 0o700); err != nil {
				t.Fatal(err)
			}
			dir = filepath.Join(t.TempDir(), "scratch-link")
			if err := os.Symlink(want, dir); err != nil {
				t.Fatal(err)
			}
		}
		h, err := NewLocalHost(LocalHostConfig{ScratchDir: dir, Disk: DiskPolicy{Sweep: -1}})
		if err != nil {
			t.Fatalf("%s: a ScratchDir the operator gave through a symlink was refused: %v", name, err)
		}
		if h.scratchRoot != want {
			t.Errorf("%s: the host works under %s, want the resolved %s", name, h.scratchRoot, want)
		}
		// Below it: a box-* link to a dead-looking scratch elsewhere.
		victim := filepath.Join(t.TempDir(), "box-victim")
		writeAt(t, filepath.Join(victim, "tmp/keep"), 10, diskNow)
		planted := filepath.Join(want, "box-planted-"+strings.ReplaceAll(name, " ", "-"))
		if err := os.Symlink(victim, planted); err != nil {
			t.Fatal(err)
		}
		h.reapScratchNow()
		if !lexists(filepath.Join(victim, "tmp/keep")) || !lexists(planted) {
			t.Errorf("%s: the reaper followed a link below the scratch root", name)
		}
		h.Close()
	}
}

// A one-shot below the floor is an environment gap: it matches
// ErrUnavailable (Command's documented test; matching only ErrAtCapacity
// made a caller read a full disk as the command failing) AND ErrAtCapacity
// with the *AtCapacityError reachable for its RetryAfter, never a
// bootstrap failure, naming the path; a ScratchMax is refused (no host
// samples it).
func TestACommandBelowTheFloorIsUnavailableAndAtCapacityNotTheCommandsFailure(t *testing.T) {
	needBwrap(t, NetNone)
	defer func(f func(string) (int64, int64, uint64, error)) { oneShotStatfs = f }(oneShotStatfs)
	oneShotStatfs = func(p string) (int64, int64, uint64, error) { return 1 << 20, 100 << 30, 1, nil }
	_, err := Command(context.Background(), Spec{Kind: KindBwrap, Network: NetNone}, ExecSpec{Argv: []string{"true"}})
	var ac *AtCapacityError
	var ue *UnavailableError
	if !errors.As(err, &ac) || !errors.Is(err, ErrAtCapacity) || !errors.As(err, &ue) || !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrBootstrap) {
		t.Fatalf("Command below the floor: %v", err)
	}
	if ac.RetryAfter <= 0 || strings.Count(err.Error(), "isolation: ") != 1 {
		t.Errorf("the wrapped refusal lost its hint or doubled its prefix: %v (%+v)", err, ac)
	}
	var be *BootstrapError
	if errors.As(err, &be) || !strings.Contains(ac.Name, scratchRootOf(Spec{})) {
		t.Errorf("%+v", ac)
	}
	oneShotStatfs = func(p string) (int64, int64, uint64, error) { return 50 << 30, 100 << 30, 1, nil }
	_, err = Command(context.Background(), Spec{Kind: KindBwrap, Network: NetNone, ScratchMax: 1 << 20}, ExecSpec{Argv: []string{"true"}})
	if !errors.As(err, &ue) || !strings.Contains(err.Error(), "ScratchMax") {
		t.Fatalf("a one-shot's ScratchMax: %v", err)
	}
}

// A scratch the host cannot make (its root under a regular file here; a
// full or read-only disk in the field) is an environment gap from Command,
// ErrUnavailable with the os error kept, not a bare error a caller reads
// as the command failing.
func TestACommandWhoseScratchCannotBeMadeIsUnavailable(t *testing.T) {
	needBwrap(t, NetNone)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	spec := Spec{Kind: KindBwrap, Network: NetNone}
	spec.scratchRoot = filepath.Join(file, "scratch")
	_, err := Command(context.Background(), spec, ExecSpec{Argv: []string{"true"}})
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, syscall.ENOTDIR) || errors.Is(err, ErrBootstrap) {
		t.Fatalf("Command with a scratch root under a file: %v", err)
	}
}

// The typed cause survives the wrap both ways and the message names it
// once, so a host that waits on ErrAtCapacity and one that tests only
// ErrUnavailable both see what they test for. Runs without bwrap.
func TestAnUnavailableErrorWrappingAtCapacityMatchesBothSentinels(t *testing.T) {
	ac := &AtCapacityError{Name: "disk:/x", RetryAfter: time.Minute, Reason: "disk /x is below its floor"}
	err := error(&UnavailableError{Kind: KindBwrap, Err: ac})
	var got *AtCapacityError
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrAtCapacity) || !errors.As(err, &got) || got.RetryAfter != time.Minute {
		t.Fatalf("%v", err)
	}
	if want := "isolation: bwrap cannot run here: disk /x is below its floor, retry after 1m0s"; err.Error() != want {
		t.Errorf("message %q, want %q", err.Error(), want)
	}
	if errors.Is(&UnavailableError{Kind: KindBwrap, Reason: "r"}, ErrAtCapacity) {
		t.Error("an UnavailableError with no cause matched ErrAtCapacity")
	}
}

// A box that writes past its tmpfs size gets ENOSPC, and the host is
// unaffected (nothing reached the host's $HOME).
func TestABoxWritingPastItsTmpfsSizeGetsENOSPC(t *testing.T) {
	needBwrap(t, NetNone)
	if !bwrapHasSize() {
		t.Skip("this bwrap has no --size")
	}
	name := "isolation-tmpfs-" + marker(t)
	out, _, code := box(t, Spec{Kind: KindBwrap, Network: NetNone, TmpfsMax: 1 << 20},
		`dd if=/dev/zero of="$HOME/`+name+`" bs=64k count=64 2>&1; echo rc=$?`, "HOME="+os.Getenv("HOME"))
	if !strings.Contains(out, "No space left on device") || code != 0 {
		t.Fatalf("a 4 MiB write into a 1 MiB $HOME: %q (exit %d)", out, code)
	}
	home, _ := os.UserHomeDir()
	if lexists(filepath.Join(home, name)) {
		t.Fatal("the box's write reached the host's $HOME")
	}
}

// bwrap's /dev takes no --size: in a sized box its /dev/shm is a tmpfs of
// the box's size (a write past it is ENOSPC, not the host's RAM), /dev
// itself takes no new file, and its nodes and ptys still work.
func TestABoxsDevIsReadOnlyAndItsDevShmIsSized(t *testing.T) {
	needBwrap(t, NetNone)
	if !bwrapHasSize() {
		t.Skip("this bwrap has no --size")
	}
	out, _, code := box(t, Spec{Kind: KindBwrap, Network: NetNone, TmpfsMax: 1 << 20},
		`dd if=/dev/zero of=/dev/shm/fill bs=64k count=64 2>&1; echo shm=$?; `+
			`: > /dev/planted 2>&1; echo dev=$?; echo x > /dev/null; echo null=$?; test -c /dev/pts/ptmx; echo pts=$?`)
	if code != 0 || !strings.Contains(out, "No space left on device") || !strings.Contains(out, "shm=1") ||
		strings.Contains(out, "dev=0") || !strings.Contains(out, "null=0") || !strings.Contains(out, "pts=0") {
		t.Fatalf("a 4 MiB /dev/shm write, a new /dev file, /dev/null, /dev/pts in a 1 MiB box: %q (exit %d)", out, code)
	}
}

// ScratchMax is measured: a box found over it is released (disk.scratch-
// over), and the release reports the scratch's bytes.
func TestABoxOverItsScratchMaxIsReleasedAndItsBytesReported(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{ScratchMax: 1 << 20, ScratchDir: t.TempDir(), Disk: DiskPolicy{Sweep: -1}})
	h.scratchEvery = time.Hour // the test samples it itself
	bx := acquire(t, h, Spec{Network: NetNone})
	runIn(t, bx, "dd if=/dev/zero of=/tmp/fill bs=64k count=48 2>/dev/null; sync")
	b := h.box(bx.ID())
	if b == nil {
		t.Fatal("no box")
	}
	if !h.checkScratch(b, 1<<20) {
		t.Fatal("a box 3 MiB into a 1 MiB ScratchMax was not found over it")
	}
	over := evs.waitFor(t, "disk.scratch-over", bx.ID())
	if over.Disk.Bytes < 3<<20 || over.Disk.Max != 1<<20 {
		t.Errorf("disk.scratch-over %+v", over.Disk)
	}
	rel := evs.waitFor(t, "box.release", bx.ID())
	if rel.Cleanup == nil || rel.Cleanup.ScratchBytes < 3<<20 || !rel.Cleanup.ScratchRemoved {
		t.Errorf("release report %+v", rel.Cleanup)
	}
}
