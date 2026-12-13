package isolation

// Disk budgets (design §15): isolation owns the disk build-up its boxes
// cause (Carl, v0.50.0). Measured on a consumer's desktop: the Go build
// caches mounted into boxes had grown to ~800 GB (the shared go-build cache
// alone 555 GB), remote hosts held 16-19 GB of untrimmed caches, and box
// scratch directories had leaked.
//
// What is trimmed: ONLY a NamedMount with a Cache budget and a
// DiskPolicy.Stores entry. A Spec's plain Mounts, Overlays and its Tree
// are never trimmed: a consumer's tree holds the build a live production
// server runs from, and an Acquire whose Tree or plain mount overlaps a
// budgeted root is refused rather than ever trimmed (refuseOverlap).
//
// Cost: an Acquire never walks a cache. Its disk check is statfs only
// (admit); a measure or a trim runs in the background, single-flight per
// cache, on the sweep and when a floor is crossed. Below a floor, Acquire
// starts (or joins) the pressure trim of that file system and refuses AT
// ONCE with *AtCapacityError{Name: "disk:<path>"}; it admits again when a
// statfs shows the floor met.
//
// Where every persistent thing a box causes lives (the store inventory):
//   - a box's scratch (bwrap: <ScratchDir>/box-*/: its /tmp, overlay
//     uppers, workspaces at /tmp/ws, pushed trees): dies with the box
//     (Release removes it), bounded by ScratchMax while it lives, and a
//     leaked one (its host died) is reaped by its lock (scratch.go).
//   - a box's tmpfs ($HOME, /run, the hidden dirs, Spec.Hide, bwrap's
//     /dev/shm; docker's /run/isolation; a memory scratch, medium.go):
//     RAM, dies with the box's mount namespace, sized by TmpfsMax
//     (ScratchMax). bwrap's /dev, which bwrap cannot size, is read-only
//     in a sized box (bwrapArgv).
//   - named mounts: persist by design; budgeted by NamedMount.Cache, and
//     a writable one without a budget is a Health warning.
//   - StateDir (resource handles, instance locks): small, and never
//     trimmed: a handle deleted is a resource leaked. Watched for its
//     floor only.
//   - docker: containers are --rm; images, stopped containers and volumes
//     labeled by the driver are pruned by DockerConfig.Prune (dockerprune.go).
//   - a lease provider's own directories (a forked worktree) and a
//     resource provider's data: the provider's, released with the box;
//     a host owner that keeps such a store budgets it in DiskPolicy.Stores.
//   - a Release's change spool (os.CreateTemp): removed when Apply returns.

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// CacheBudget bounds one cache (NamedMount.Cache, DiskPolicy.Stores).
type CacheBudget struct {
	Kind CacheKind `json:"kind"`
	// MaxBytes: over it, the sweep trims (per entry, oldest hour first) or
	// clears (go-mod, pnpm-store) back under it. 0: no size cap; it is
	// still trimmed under a file system's floor.
	MaxBytes int64 `json:"max_bytes,omitempty"`
	// MinAge: nothing younger is ever touched, by any rule.
	MinAge time.Duration `json:"min_age,omitempty"`
	// MaxAge: an entry older is trimmed (a whole kind: cleared when its
	// NEWEST entry is older). 0: no age rule.
	MaxAge time.Duration `json:"max_age,omitempty"`
}

// DiskPolicy is LocalHostConfig.Disk.
type DiskPolicy struct {
	// Paths are file systems to keep a floor on beyond those always
	// watched: the scratch dir's, the state dir's, and each budgeted
	// root's.
	Paths []string
	// MinFree (bytes) and MinFreePct (0..100) are the floor: the larger
	// applies. Both 0: 5%.
	MinFree    int64
	MinFreePct float64
	// Stores budgets the host owner's OWN persistent directories, by
	// absolute path (a lease provider's fork root, a store of pushed
	// trees the owner keeps). The library's own stores are not keys here
	// (disk.go lists where each lives): "scratch" dies with its box,
	// "state" is never trimmed, docker is DockerConfig.Prune.
	Stores map[string]CacheBudget
	// Sweep is how often caches are measured and trimmed to their
	// budgets, leaked scratch reaped and docker pruned; 0 = 10 min,
	// negative = never (a test calls the sweep itself).
	Sweep time.Duration
}

// DiskUsage is one watched file system, in Health.
type DiskUsage struct {
	Path   string       `json:"path"`
	Free   int64        `json:"free"`
	Total  int64        `json:"total"`
	Caches []CacheUsage `json:"caches,omitempty"`
	// Medium is memory for the runtime dir's tmpfs (a memory named
	// mount's, medium.go), else "" (disk).
	Medium Medium `json:"medium,omitempty"`
}

// CacheUsage is one budgeted cache, as its last measure left it (a Health
// call never walks).
type CacheUsage struct {
	Name    string       `json:"name"`
	Kind    CacheKind    `json:"kind"`
	Bytes   int64        `json:"bytes"`
	Entries int          `json:"entries"`
	Budget  *CacheBudget `json:"budget,omitempty"`
	// OverBudget: over MaxBytes, or (a whole kind) older than MaxAge, at
	// the last measure.
	OverBudget bool `json:"over_budget,omitempty"`
	// Reason says why an over-budget cache was left as it is ("busy:
	// mounted by 2 boxes", "not measured yet", a walk's error).
	Reason string `json:"reason,omitempty"`
	// Measured is when the numbers were taken (zero: never yet).
	Measured time.Time `json:"measured,omitzero"`
	// Medium is the cache's (NamedMount.Medium): a memory one's bytes are
	// RAM, counted against the host.
	Medium Medium `json:"medium,omitempty"`
}

// DiskNotice is a disk.* event's subject: disk.trim (Cache, Reason "cap",
// "pressure" or "age", FreedBytes, FreedEntries, KeptYoung), disk.reap
// (Path, Dirs, Bytes), disk.scratch-over (Box, Bytes, Max), disk.prune
// (Cache "docker", Objects, FreedBytes).
type DiskNotice struct {
	Cache        string   `json:"cache,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	FreedBytes   int64    `json:"freed_bytes,omitempty"`
	FreedEntries int      `json:"freed_entries,omitempty"`
	KeptYoung    int      `json:"kept_young,omitempty"`
	Path         string   `json:"path,omitempty"`
	Dirs         int      `json:"dirs,omitempty"`
	Bytes        int64    `json:"bytes,omitempty"`
	Box          string   `json:"box,omitempty"`
	Max          int64    `json:"max,omitempty"`
	Objects      []string `json:"objects,omitempty"`
	Errors       []string `json:"errors,omitempty"`
}

// defaultFloorPct is the floor when DiskPolicy sets none.
const defaultFloorPct = 5.0

// diskRetryAfter is an AtCapacityError's hint below a floor.
const diskRetryAfter = 30 * time.Second

func checkCacheBudget(b CacheBudget) error {
	switch {
	case !b.Kind.known():
		return fmt.Errorf("Kind %q is not go-build, go-mod, pnpm-store or generic-lru: an unknown kind is never trimmed", b.Kind)
	case b.MaxBytes < 0 || b.MinAge < 0 || b.MaxAge < 0:
		return errors.New("MaxBytes, MinAge and MaxAge are 0 or positive")
	case b.MaxAge > 0 && b.MinAge > b.MaxAge:
		return errors.New("MinAge is more than MaxAge: the age rule could never act")
	}
	return nil
}

// overlaps: one path is the other or inside it.
func overlaps(a, b string) bool { return within(a, b) || within(b, a) }

// checkCacheRoot refuses a root the trimmer must never be given: relative
// or unclean, /, $HOME or above it, one that holds (or is held by) the
// scratch or state dir, a link, not a directory, or not this uid's.
func checkCacheRoot(root string, protect map[string]string) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return fmt.Errorf("root %q is not an absolute, clean path", root)
	}
	if root == "/" {
		return errors.New("root / is never a cache")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && within(home, root) {
		return fmt.Errorf("root %s is $HOME or holds it: never a cache", root)
	}
	for what, p := range protect {
		if p != "" && overlaps(p, root) {
			return fmt.Errorf("root %s overlaps the %s (%s): a trim there would delete what is not a cache", root, what, p)
		}
	}
	fi, err := os.Lstat(root)
	if err != nil {
		return fmt.Errorf("root %s: %v (the owner provisions it)", root, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("root %s is a symlink: give the directory it names", root)
	}
	if !fi.IsDir() {
		return fmt.Errorf("root %s is not a directory", root)
	}
	if r, err := filepath.EvalSymlinks(root); err != nil || r != root {
		return fmt.Errorf("root %s resolves to %s: give the resolved path", root, r)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("root %s is not owned by this host agent's uid (%d)", root, os.Getuid())
	}
	return nil
}

// diskCache is one budgeted root.
type diskCache struct {
	name   string
	src    string
	keyed  bool // instances are src's 64-hex children (an owner or label scope)
	budget CacheBudget
	rw     bool
	dev    uint64
	// medium: a memory named mount's (medium.go) is in the runtime dir's
	// tmpfs, whose floor is memoryFloorOf.
	medium Medium

	mu      sync.Mutex
	running bool
	// The last measure: per hour for a per-entry kind, per instance for a
	// whole one.
	measured  time.Time
	bytes     int64
	entries   int
	hours     map[int64]hourBucket
	instances []instanceUsage
	reason    string
}

type instanceUsage struct {
	name   string // "" = src itself (a shared scope)
	bytes  int64
	files  int
	newest time.Time
}

func (c *diskCache) path(inst string) string {
	if inst == "" {
		return c.src
	}
	return filepath.Join(c.src, inst)
}

// begin takes c's single flight; false when a walk of c already runs.
func (c *diskCache) begin() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return false
	}
	c.running = true
	return true
}

func (c *diskCache) end() {
	c.mu.Lock()
	c.running = false
	c.mu.Unlock()
}

// diskHold is a live box's (or a starting one's) use of budgeted
// directories: a whole kind is never cleared under one, and a per-entry
// kind held as an overlay lower is not trimmed (overlayfs leaves a lower
// changed under a mount undefined).
type diskHold struct {
	paths   []string
	overlay []bool
}

// diskManager is a LocalHost's disk budgets, floors and sweep.
type diskManager struct {
	caches  []*diskCache
	watch   []string
	minFree int64
	minPct  float64
	sweep   time.Duration
	scratch string
	event   func(Event)

	// Injected by tests: the clock, the file system's free space, and a
	// pause per walked entry (a slow walker).
	now    func() time.Time
	statfs func(string) (free, total int64, dev uint64, err error)
	pause  func() error

	// reap, prune: the sweep's other jobs (scratch.go, dockerprune.go).
	reap  func()
	prune func()

	mu       sync.Mutex
	holds    map[*diskHold]bool
	pressure map[uint64]bool // a pressure trim in flight, by st_dev
	closed   bool
	stop     chan struct{}
	wg       sync.WaitGroup
}

// errDiskStopped ends a walk when the host closes.
var errDiskStopped = errors.New("isolation: the host closed")

// step is called before each walked entry: a closed host ends the walk
// there, and a test's pause (a slow walker) runs.
func (d *diskManager) step() error {
	if d.stopped() {
		return errDiskStopped
	}
	if d.pause != nil {
		return d.pause()
	}
	return nil
}

func newDiskManager(cfg LocalHostConfig, scratch string, event func(Event)) (*diskManager, error) {
	p := cfg.Disk
	bad := func(format string, a ...any) error {
		return fmt.Errorf("isolation: LocalHostConfig.%s", fmt.Sprintf(format, a...))
	}
	if p.MinFree < 0 || p.MinFreePct < 0 || p.MinFreePct >= 100 {
		return nil, bad("Disk: MinFree is 0 or positive, MinFreePct 0 up to (not) 100")
	}
	d := &diskManager{minFree: p.MinFree, minPct: p.MinFreePct, sweep: p.Sweep, scratch: scratch, event: event,
		now: time.Now, statfs: statfsOf, holds: map[*diskHold]bool{}, pressure: map[uint64]bool{}, stop: make(chan struct{})}
	if d.sweep == 0 {
		d.sweep = 10 * time.Minute
	}
	if d.minFree == 0 && d.minPct == 0 {
		d.minPct = defaultFloorPct
	}
	protect := map[string]string{"scratch dir": scratch, "state dir": cfg.StateDir}
	add := func(field, name, src string, b CacheBudget, keyed, rw bool, medium Medium) error {
		if err := checkCacheBudget(b); err != nil {
			return bad("%s: %v", field, err)
		}
		if err := checkCacheRoot(src, protect); err != nil {
			return bad("%s: %v", field, err)
		}
		for _, o := range d.caches {
			if overlaps(o.src, src) {
				return bad("%s: root %s overlaps %s's (%s): one directory has one budget", field, src, o.name, o.src)
			}
		}
		d.caches = append(d.caches, &diskCache{name: name, src: src, keyed: keyed, budget: b, rw: rw, medium: mediumOf(medium)})
		return nil
	}
	names := slices.Sorted(maps.Keys(cfg.Policy.Mounts))
	for _, name := range names {
		m := cfg.Policy.Mounts[name]
		if mediumOf(m.Medium) == MediumMemory {
			if err := prepareMemoryMount(name, m); err != nil {
				return nil, err
			}
		}
		if m.Cache == nil {
			continue
		}
		if err := add("Policy.Mounts["+name+"].Cache", name, m.Src, *m.Cache, m.Scope != ScopeShared, m.RW, m.Medium); err != nil {
			return nil, err
		}
	}
	for _, path := range slices.Sorted(maps.Keys(p.Stores)) {
		switch path {
		case "scratch", "state", "docker":
			return nil, bad("Disk.Stores[%s]: the library's own store is not budgeted here: scratch dies with its box (ScratchMax bounds it), state is never trimmed (a handle deleted is a resource leaked), docker is Docker.Prune", path)
		}
		if err := add("Disk.Stores["+path+"]", path, path, p.Stores[path], false, true, MediumDisk); err != nil {
			return nil, err
		}
	}
	for _, path := range p.Paths {
		if !filepath.IsAbs(path) {
			return nil, bad("Disk.Paths: %q is not absolute", path)
		}
	}
	d.watch = append(d.watch, p.Paths...)
	d.watch = append(d.watch, scratch)
	if cfg.StateDir != "" {
		d.watch = append(d.watch, cfg.StateDir)
	}
	for _, c := range d.caches {
		d.watch = append(d.watch, c.src)
		if _, _, dev, err := statfsOf(c.src); err == nil {
			c.dev = dev
		}
	}
	return d, nil
}

// warnings are the config's gaps Health shows: a writable named mount with
// no budget grows without bound.
func diskWarnings(cfg LocalHostConfig) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(cfg.Policy.Mounts)) {
		m := cfg.Policy.Mounts[name]
		if m.RW && m.Cache == nil {
			out = append(out, fmt.Sprintf("Policy.Mounts[%s] (%s) is writable and has no Cache budget: it grows without bound", name, m.Src))
		}
	}
	return out
}

// floorOf is the free bytes a file system of total bytes must keep.
func (d *diskManager) floorOf(total int64) int64 {
	f := int64(d.minPct / 100 * float64(total))
	return max(f, d.minFree)
}

// floorFor is floorOf for the file system dev: one that holds a memory
// named mount (the runtime dir's tmpfs, shared with the session's
// sockets) keeps memoryFloorOf as well, whatever the caches' MaxBytes.
func (d *diskManager) floorFor(dev uint64, total int64) int64 {
	f := d.floorOf(total)
	if d.memoryDev(dev) {
		f = max(f, memoryFloorOf(total))
	}
	return f
}

func (d *diskManager) memoryDev(dev uint64) bool {
	for _, c := range d.caches {
		if c.dev == dev && c.medium == MediumMemory {
			return true
		}
	}
	return false
}

// lowFS is one watched file system below its floor.
type lowFS struct {
	path               string
	dev                uint64
	free, total, floor int64
	memory             bool // the runtime dir's tmpfs (medium.go)
}

func (l lowFS) err(retry time.Duration, minFree int64) *AtCapacityError {
	if l.memory {
		return &AtCapacityError{Name: "disk:" + l.path, RetryAfter: retry, Reason: fmt.Sprintf(
			"the tmpfs holding %s (memory named mounts, shared with the session's sockets) has %s free (floor %s: max(64 MiB, 25%%)); the trim is cutting its caches back",
			l.path, humanBytes(l.free), humanBytes(l.floor))}
	}
	reason := fmt.Sprintf("the disk holding %s has %d%% free (floor %d%%); free space or set Disk.MinFreePct",
		l.path, pct(l.free, l.total), pct(l.floor, l.total))
	if minFree > 0 && l.floor == minFree {
		reason = fmt.Sprintf("the disk holding %s has %s free (floor %s); free space or set Disk.MinFree",
			l.path, humanBytes(l.free), humanBytes(l.floor))
	}
	return &AtCapacityError{Name: "disk:" + l.path, RetryAfter: retry, Reason: reason}
}

func pct(a, total int64) int64 {
	if total <= 0 {
		return 0
	}
	return a * 100 / total
}

func humanBytes(n int64) string {
	const k = 1024
	switch {
	case n >= k*k*k:
		return fmt.Sprintf("%.1f GiB", float64(n)/(k*k*k))
	case n >= k*k:
		return fmt.Sprintf("%.1f MiB", float64(n)/(k*k))
	}
	return fmt.Sprintf("%d bytes", n)
}

// low is every watched file system below its floor, one per st_dev.
func (d *diskManager) low() []lowFS {
	var out []lowFS
	seen := map[uint64]bool{}
	for _, p := range d.watch {
		free, total, dev, err := d.statfs(p)
		if err != nil || seen[dev] {
			continue
		}
		seen[dev] = true
		if fl := d.floorFor(dev, total); free < fl {
			out = append(out, lowFS{path: p, dev: dev, free: free, total: total, floor: fl, memory: d.memoryDev(dev)})
		}
	}
	return out
}

// admit is Acquire's disk check: statfs only. Below a floor it starts (or
// joins) that file system's pressure trim and refuses at once.
func (d *diskManager) admit() error {
	lows := d.low()
	if len(lows) == 0 {
		return nil
	}
	for _, l := range lows {
		d.startPressure(l)
	}
	return lows[0].err(diskRetryAfter, d.minFree)
}

// startPressure runs l's pressure trim in the background, once at a time
// per file system.
func (d *diskManager) startPressure(l lowFS) {
	d.mu.Lock()
	if d.closed || d.pressure[l.dev] {
		d.mu.Unlock()
		return
	}
	d.pressure[l.dev] = true
	d.wg.Add(1)
	d.mu.Unlock()
	go func() {
		defer d.wg.Done()
		defer func() {
			d.mu.Lock()
			delete(d.pressure, l.dev)
			d.mu.Unlock()
		}()
		d.trimPressure(l)
	}()
}

// trimPressure frees l's shortfall: the per-entry caches on that file
// system, measured if they never were, trimmed together oldest hour first
// down to one cut. A whole kind is not cleared for pressure alone: its own
// rule (over MaxBytes, past MaxAge) still decides it.
func (d *diskManager) trimPressure(l lowFS) {
	var cs []*diskCache
	for _, c := range d.caches {
		if c.dev == l.dev && !c.budget.Kind.wholeKind() {
			cs = append(cs, c)
		}
	}
	for _, c := range d.caches {
		if c.dev == l.dev && c.budget.Kind.wholeKind() {
			d.enforce(c)
		}
	}
	if len(cs) == 0 {
		return
	}
	merged := map[int64]hourBucket{}
	for _, c := range cs {
		c.mu.Lock()
		never := c.measured.IsZero()
		c.mu.Unlock()
		if never {
			d.measure(c)
		}
		c.mu.Lock()
		for h, b := range c.hours {
			m := merged[h]
			m.bytes += b.bytes
			m.entries += b.entries
			merged[h] = m
		}
		c.mu.Unlock()
	}
	free, total, _, err := d.statfs(l.path)
	if err != nil {
		return
	}
	cut, ok := cutoffFor(merged, d.floorFor(l.dev, total)-free)
	if !ok {
		return
	}
	for _, c := range cs {
		d.trim(c, cut, 0, "pressure")
	}
}

// measure walks c (single flight: a walk in progress is not doubled).
func (d *diskManager) measure(c *diskCache) {
	if !c.begin() {
		return
	}
	defer c.end()
	var hours map[int64]hourBucket
	var insts []instanceUsage
	var bytes, other int64
	var entries int
	var errs []string
	for _, inst := range d.instances(c) {
		root, err := d.openInstance(c, inst)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if c.budget.Kind.wholeKind() {
			_, _ = emptyTrash(root) // a crash's renamed-aside entries
			s, n, t, err := wholeMeasure(root, d.now(), d.step)
			root.close()
			if errors.Is(err, errDiskStopped) {
				return
			}
			insts = append(insts, instanceUsage{name: inst, bytes: s, files: n, newest: t})
			bytes += s
			entries += n
			continue
		}
		// A per-entry kind never renames aside: any trash name is a
		// box's, cleared before it is measured (emptyTrash).
		_, _ = emptyTrash(root)
		m, err := measureEntries(c.budget.Kind, root, d.now(), d.step)
		root.close()
		if errors.Is(err, errDiskStopped) {
			return
		}
		if err != nil {
			errs = append(errs, err.Error())
		}
		if hours == nil {
			hours = m.hours
		} else {
			for h, b := range m.hours {
				x := hours[h]
				x.bytes += b.bytes
				x.entries += b.entries
				hours[h] = x
			}
		}
		// The whole instance counts against the budget (MaxBytes, the
		// pressure floor), the bytes the kind never trims included: a box
		// that writes outside the entry pattern still fills the disk.
		bytes += m.bytes + m.other
		entries += m.entries
		other += m.other
	}
	if b := c.budget.MaxBytes; b > 0 && other > b {
		errs = append(errs, fmt.Sprintf("%d bytes outside the %s entries the trimmer may delete: over MaxBytes whatever it trims", other, c.budget.Kind))
	}
	c.mu.Lock()
	c.measured, c.bytes, c.entries, c.hours, c.instances = d.now(), bytes, entries, hours, insts
	c.reason = strings.Join(errs, "; ")
	c.mu.Unlock()
}

// instances are c's cache directories: src itself, or for a keyed scope
// each 64-hex child (keyOf), never anything else in src.
func (d *diskManager) instances(c *diskCache) []string {
	if !c.keyed {
		return []string{""}
	}
	root, err := openCacheRoot(c.src)
	if err != nil {
		return nil
	}
	defer root.close()
	var out []string
	_ = root.names(func(n string) error {
		if isKeyName(n) {
			out = append(out, n)
		}
		return nil
	})
	if c.budget.Kind.wholeKind() {
		_, _ = emptyTrash(root) // a crash's renamed-aside instances
	}
	sort.Strings(out)
	return out
}

// openInstance opens c's instance through src's fd: never by a path a box
// could have turned into a link.
func (d *diskManager) openInstance(c *diskCache, inst string) (cacheDir, error) {
	root, err := openCacheRoot(c.src)
	if err != nil || inst == "" {
		return root, err
	}
	defer root.close()
	return root.child(inst)
}

// heldBy is how many holds overlap path, and how many of them as an
// overlay lower.
func (d *diskManager) heldBy(path string) (all, overlay int) {
	for h := range d.holds {
		for i, p := range h.paths {
			if overlaps(p, path) {
				all++
				if h.overlay[i] {
					overlay++
				}
				break
			}
		}
	}
	return all, overlay
}

// trim deletes c's entries through hour cut (per-entry kinds), aged at
// least MinAge (and, for "age", older than MaxAge), and reports it.
func (d *diskManager) trim(c *diskCache, cut int64, olderThan time.Duration, reason string) {
	if !c.begin() {
		return
	}
	defer c.end()
	if !trimSupported {
		c.mu.Lock()
		c.reason = errTrimUnsupported.Error()
		c.mu.Unlock()
		return
	}
	total := trimResult{gone: map[int64]hourBucket{}}
	var busy int
	for _, inst := range d.instances(c) {
		d.mu.Lock()
		_, ov := d.heldBy(c.path(inst))
		d.mu.Unlock()
		if ov > 0 {
			busy += ov
			continue
		}
		root, err := d.openInstance(c, inst)
		if err != nil {
			total.errs = append(total.errs, err)
			continue
		}
		r := trimEntries(c.budget.Kind, root, d.now(), cut, c.budget.MinAge, olderThan, d.step)
		root.close()
		total.freedBytes += r.freedBytes
		total.freedEntries += r.freedEntries
		total.keptYoung += r.keptYoung
		for h, b := range r.gone {
			x := total.gone[h]
			x.bytes += b.bytes
			x.entries += b.entries
			total.gone[h] = x
		}
		for _, e := range r.errs {
			if !errors.Is(e, errDiskStopped) {
				total.errs = append(total.errs, e)
			}
		}
	}
	c.mu.Lock()
	if c.hours == nil {
		c.hours = map[int64]hourBucket{}
	}
	c.bytes -= total.freedBytes
	c.entries -= total.freedEntries
	for h, b := range total.gone {
		x := c.hours[h]
		x.bytes -= b.bytes
		x.entries -= b.entries
		if x.entries <= 0 {
			delete(c.hours, h)
		} else {
			c.hours[h] = x
		}
	}
	if busy > 0 {
		c.reason = fmt.Sprintf("busy: an overlay lower of %d boxes", busy)
	}
	c.mu.Unlock()
	d.notifyTrim(c, reason, total.freedBytes, total.freedEntries, total.keptYoung, total.errs)
}

func (d *diskManager) notifyTrim(c *diskCache, reason string, freed int64, n, young int, errs []error) {
	if freed == 0 && n == 0 && young == 0 && len(errs) == 0 {
		return
	}
	dn := &DiskNotice{Cache: c.name, Reason: reason, FreedBytes: freed, FreedEntries: n, KeptYoung: young}
	for _, e := range errs {
		dn.Errors = append(dn.Errors, e.Error())
	}
	d.event(Event{Kind: "disk.trim", Disk: dn})
}

// enforce brings c to its budget: a per-entry kind trimmed to MaxBytes and
// MaxAge, a whole kind cleared instance by instance (oldest newest-entry
// first) while over MaxBytes, and any instance past MaxAge, never one a
// live box holds or with an entry younger than MinAge.
func (d *diskManager) enforce(c *diskCache) {
	b := c.budget
	now := d.now()
	if !b.Kind.wholeKind() {
		if b.MaxAge > 0 {
			d.trim(c, hourOf(now.Add(-b.MaxAge)), b.MaxAge, "age")
		}
		c.mu.Lock()
		need := c.bytes - b.MaxBytes
		cut, ok := cutoffFor(c.hours, need)
		c.mu.Unlock()
		if b.MaxBytes > 0 && ok {
			d.trim(c, cut, 0, "cap")
		}
		return
	}
	d.clearWhole(c, now)
}

func (d *diskManager) clearWhole(c *diskCache, now time.Time) {
	b := c.budget
	c.mu.Lock()
	insts := slices.Clone(c.instances)
	total := c.bytes
	c.mu.Unlock()
	sort.SliceStable(insts, func(i, j int) bool { return insts[i].newest.Before(insts[j].newest) })
	var reasons []string
	for _, in := range insts {
		over := b.MaxBytes > 0 && total > b.MaxBytes
		aged := b.MaxAge > 0 && now.Sub(in.newest) > b.MaxAge
		if !over && !aged {
			continue
		}
		why := "cap"
		if !over {
			why = "age"
		}
		if !in.newest.IsZero() && now.Sub(in.newest) < b.MinAge {
			d.notifyTrim(c, why, 0, 0, 1, nil)
			continue
		}
		freed, n, err := d.clearInstance(c, in.name)
		if err != nil {
			reasons = append(reasons, err.Error())
			continue
		}
		total -= in.bytes
		c.mu.Lock()
		c.bytes -= in.bytes
		c.entries -= in.files
		c.instances = slices.DeleteFunc(c.instances, func(x instanceUsage) bool { return x.name == in.name })
		c.mu.Unlock()
		d.notifyTrim(c, why, freed, n, 0, nil)
	}
	c.mu.Lock()
	c.reason = strings.Join(reasons, "; ")
	c.mu.Unlock()
}

// errBusy is a whole clear refused: a live box mounts the instance.
type errBusyCache struct{ boxes int }

func (e errBusyCache) Error() string { return fmt.Sprintf("busy: mounted by %d boxes", e.boxes) }

// clearInstance clears one instance of a whole kind: under d.mu (so no
// Acquire takes a hold between the check and the rename), refused while
// any hold overlaps it, renamed aside in one call per entry, then deleted
// outside the lock. A box that starts after the rename finds an empty
// directory (Acquire makes it again after its hold), never half a cache.
func (d *diskManager) clearInstance(c *diskCache, inst string) (int64, int, error) {
	if !trimSupported {
		return 0, 0, errTrimUnsupported
	}
	if !c.begin() {
		return 0, 0, errors.New("a walk of the cache is in flight")
	}
	defer c.end()
	root, err := openCacheRoot(c.src)
	if err != nil {
		return 0, 0, err
	}
	defer root.close()
	d.mu.Lock()
	if n, _ := d.heldBy(c.path(inst)); n > 0 {
		d.mu.Unlock()
		return 0, 0, errBusyCache{n}
	}
	var moved []string
	var rerr error
	if inst != "" {
		t := trashName(inst)
		if rerr = root.rename(inst, t); rerr == nil {
			moved = append(moved, t)
		}
	} else {
		var ns []string
		_ = root.names(func(n string) error {
			if !strings.HasPrefix(n, trashPrefix) {
				ns = append(ns, n)
			}
			return nil
		})
		for _, n := range ns {
			t := trashName(n)
			if err := root.rename(n, t); err != nil {
				rerr = errors.Join(rerr, err)
				continue
			}
			moved = append(moved, t)
		}
	}
	d.mu.Unlock()
	var freed int64
	var files int
	for _, t := range moved {
		f, k, err := root.remove(t)
		freed += f
		files += k
		if err != nil {
			rerr = errors.Join(rerr, err)
		}
	}
	return freed, files, rerr
}

// hold records a starting box's use of budgeted directories: dirs are
// the named mounts' resolved directories (overlay: as a lower). Acquire
// makes each again after the hold (a clear may have renamed it aside
// between resolveNamed and here).
func (d *diskManager) hold(dirs []string, overlay []bool) (*diskHold, error) {
	if d == nil || len(dirs) == 0 {
		return nil, nil
	}
	h := &diskHold{paths: dirs, overlay: overlay}
	d.mu.Lock()
	d.holds[h] = true
	d.mu.Unlock()
	for _, p := range dirs {
		if err := os.MkdirAll(p, 0o700); err != nil {
			d.unhold(h)
			return nil, err
		}
	}
	return h, nil
}

func (d *diskManager) unhold(h *diskHold) {
	if d == nil || h == nil {
		return
	}
	d.mu.Lock()
	delete(d.holds, h)
	d.mu.Unlock()
}

// refuseOverlap is the guarantee that a Spec's own paths are never
// trimmed: a Tree, plain Mount or Overlay lower that is, holds or sits in
// a budgeted root is refused.
func (d *diskManager) refuseOverlap(spec Spec) error {
	if d == nil {
		return nil
	}
	check := func(what, p string) error {
		if p == "" {
			return nil
		}
		for _, c := range d.caches {
			if overlaps(filepath.Clean(p), c.src) {
				return &HostPolicyError{Rule: "Disk", Reason: fmt.Sprintf("the spec's %s %s overlaps the budgeted cache %s (%s), which is trimmed: a Spec's own paths are never trimmed, so they never share a budgeted root (reach the cache by its name: Spec.Named)", what, p, c.name, c.src)}
			}
		}
		return nil
	}
	if err := check("Tree", spec.Tree); err != nil {
		return err
	}
	for _, m := range spec.Mounts {
		if err := check("mount", m.Src); err != nil {
			return err
		}
	}
	for _, o := range spec.Overlays {
		if err := check("overlay lower", o.Lower); err != nil {
			return err
		}
	}
	return nil
}

// sweepOnce is one sweep: every cache measured and brought to its budget,
// every floor checked (its pressure trim run here, not in the
// background), leaked scratch reaped, docker pruned.
func (d *diskManager) sweepOnce() {
	for _, c := range d.caches {
		if d.stopped() {
			return
		}
		d.measure(c)
		d.enforce(c)
	}
	for _, l := range d.low() {
		d.mu.Lock()
		running := d.pressure[l.dev]
		if !running {
			d.pressure[l.dev] = true
		}
		d.mu.Unlock()
		if running {
			continue
		}
		d.trimPressure(l)
		d.mu.Lock()
		delete(d.pressure, l.dev)
		d.mu.Unlock()
	}
	if d.reap != nil {
		d.reap()
	}
	if d.prune != nil {
		d.prune()
	}
}

func (d *diskManager) stopped() bool {
	select {
	case <-d.stop:
		return true
	default:
		return false
	}
}

// run is the periodic sweep, until close.
func (d *diskManager) run() {
	if d.sweep < 0 {
		return
	}
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		t := time.NewTimer(0) // the first sweep at start: a dead run's leftovers
		defer t.Stop()
		for {
			select {
			case <-d.stop:
				return
			case <-t.C:
				d.sweepOnce()
				t.Reset(d.sweep)
			}
		}
	}()
}

// close stops the sweep and every walk (at their next entry), and waits.
func (d *diskManager) close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	close(d.stop)
	d.mu.Unlock()
	d.wg.Wait()
}

// usage is Health.Disk: each watched file system (one per st_dev) and
// the caches on it, from their last measure.
func (d *diskManager) usage() []DiskUsage {
	var out []DiskUsage
	idx := map[uint64]int{}
	for _, p := range d.watch {
		free, total, dev, err := d.statfs(p)
		if err != nil {
			continue
		}
		if _, ok := idx[dev]; ok {
			continue
		}
		idx[dev] = len(out)
		out = append(out, DiskUsage{Path: p, Free: free, Total: total})
	}
	for _, c := range d.caches {
		_, _, dev, err := d.statfs(c.src)
		i, ok := idx[dev]
		if err != nil || !ok {
			continue
		}
		out[i].Caches = append(out[i].Caches, d.cacheUsage(c))
		if c.medium == MediumMemory {
			out[i].Medium = MediumMemory
		}
	}
	return out
}

// media is Health.Media: each budgeted cache's last measured bytes, by
// its medium; a memory named mount's are the host's.
func (d *diskManager) media() map[Medium]int64 {
	out := map[Medium]int64{}
	for _, c := range d.caches {
		c.mu.Lock()
		out[c.medium] += c.bytes
		c.mu.Unlock()
	}
	return out
}

func (d *diskManager) cacheUsage(c *diskCache) CacheUsage {
	c.mu.Lock()
	b := c.budget
	u := CacheUsage{Name: c.name, Kind: b.Kind, Bytes: c.bytes, Entries: c.entries, Budget: &b, Measured: c.measured, Reason: c.reason, Medium: c.medium}
	insts := slices.Clone(c.instances)
	c.mu.Unlock()
	if u.Measured.IsZero() {
		u.Reason = "not measured yet (the sweep measures it)"
		return u
	}
	u.OverBudget = b.MaxBytes > 0 && u.Bytes > b.MaxBytes
	if b.Kind.wholeKind() {
		now := d.now()
		for _, in := range insts {
			if b.MaxAge > 0 && now.Sub(in.newest) > b.MaxAge {
				u.OverBudget = true
			}
		}
		if u.OverBudget {
			// What keeps it over, now: holds are live state.
			d.mu.Lock()
			n := 0
			for _, in := range insts {
				if k, _ := d.heldBy(c.path(in.name)); k > 0 {
					n = max(n, k)
				}
			}
			d.mu.Unlock()
			if n > 0 {
				u.Reason = errBusyCache{n}.Error()
			}
		}
	}
	return u
}
