package isolation

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Storage media (medium.go, design §16).

// argvHas reports whether want appears in a, in order and adjacent.
func argvHas(a, want []string) bool {
	for i := 0; i+len(want) <= len(a); i++ {
		if slices.Equal(a[i:i+len(want)], want) {
			return true
		}
	}
	return false
}

func memSpec(s Spec) Spec {
	s.Kind = KindBwrap
	s.ScratchMedium = MediumMemory
	if s.Env == nil {
		s.Env = []string{"PATH=/usr/bin:/bin"}
	}
	return s
}

// A memory scratch the kind cannot give is refused, naming the medium:
// never the host's /tmp, never the disk scratch in its place.
func TestAMemoryScratchAKindCannotGiveIsRefusedNotPutOnDisk(t *testing.T) {
	for _, k := range []Kind{KindHost, KindLandlock} {
		err := checkScratchMedium(k, Spec{ScratchMedium: MediumMemory})
		var ue *UnavailableError
		if !errors.As(err, &ue) || !strings.Contains(err.Error(), "medium memory") {
			t.Errorf("%s: %v", k, err)
		}
	}
	if err := checkScratchMedium(KindBwrap, Spec{ScratchMedium: "ram"}); err == nil {
		t.Error("an unknown medium was taken")
	}
	// The default is disk, everywhere: nothing to refuse.
	for _, k := range []Kind{KindHost, KindLandlock, KindBwrap, KindDocker, KindLima} {
		if err := checkScratchMedium(k, Spec{}); err != nil {
			t.Errorf("%s with the default medium: %v", k, err)
		}
	}
}

// bwrap's memory /tmp is a sized tmpfs in its argv, in place of the disk
// scratch's bind; the default keeps the bind.
func TestABwrapMemoryScratchIsATmpfsInPlaceOfTheDiskBind(t *testing.T) {
	needBwrap(t, NetNone)
	if !bwrapHasSize() {
		t.Skip("this bwrap has no --size")
	}
	b, err := bwrapDriver{}.prepare(memSpec(Spec{Network: NetNone, ScratchMax: 64 << 20}), ExecSpec{Argv: []string{"true"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer b.release(false)
	if !argvHas(b.argv, []string{"--size", strconv.Itoa(64 << 20), "--tmpfs", "/tmp"}) {
		t.Errorf("no sized memory /tmp: %q", b.argv)
	}
	if argvHas(b.argv, []string{"--bind", filepath.Join(b.scratch, "tmp"), "/tmp"}) {
		t.Errorf("the disk scratch is still bound at /tmp: %q", b.argv)
	}
	d, err := bwrapDriver{}.prepare(Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"}}, ExecSpec{Argv: []string{"true"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer d.release(false)
	if !argvHas(d.argv, []string{"--bind", filepath.Join(d.scratch, "tmp"), "/tmp"}) {
		t.Errorf("the default lost its disk /tmp: %q", d.argv)
	}
}

// The real thing: a memory /tmp is a tmpfs of exactly ScratchMax, with no
// cgroup at all (no CgroupParent, no Limits), and a full one is ENOSPC.
func TestAMemoryScratchIsSizedWithNoCgroupAndFullIsENOSPC(t *testing.T) {
	needBwrap(t, NetNone)
	if !bwrapHasSize() {
		t.Skip("this bwrap has no --size")
	}
	spec := memSpec(Spec{Network: NetNone, ScratchMax: 8 << 20})
	out, errOut, code := box(t, spec, `stat -f -c '%T %b %S' /tmp; head -c 16777216 /dev/zero > /tmp/fill; echo "exit=$?"`)
	f := strings.Fields(out)
	if len(f) < 4 || f[0] != "tmpfs" {
		t.Fatalf("/tmp is not a tmpfs: %q %q %d", out, errOut, code)
	}
	blocks, _ := strconv.ParseInt(f[1], 10, 64)
	bs, _ := strconv.ParseInt(f[2], 10, 64)
	if blocks*bs != 8<<20 {
		t.Errorf("/tmp is %d bytes, not ScratchMax %d", blocks*bs, 8<<20)
	}
	if !strings.Contains(out, "exit=1") || !strings.Contains(errOut, "No space left") {
		t.Errorf("filling it was not ENOSPC: %q %q", out, errOut)
	}
}

// Every memory tmpfs has a hard size: one that would be unsized
// (TmpfsMax negative, no ScratchMax) is refused, for the scratch and for a
// box's memory dir, cgroup or not; the default size is TmpfsMax's.
func TestAnUnsizedMemoryTmpfsIsRefusedWithOrWithoutACgroup(t *testing.T) {
	for _, cg := range []string{"", "/sys/fs/cgroup/x"} {
		s := Spec{ScratchMedium: MediumMemory, TmpfsMax: -1, CgroupParent: cg}
		if err := checkScratchMedium(KindBwrap, s); err == nil || !strings.Contains(err.Error(), "unsized") {
			t.Errorf("cgroup %q: an unsized memory scratch: %v", cg, err)
		}
		if err := checkScratchMedium(KindDocker, s); err == nil {
			t.Errorf("cgroup %q: docker took an unsized memory scratch", cg)
		}
		if m := boxMemoryOf(KindDocker, Spec{TmpfsMax: -1, CgroupParent: cg}); m.Dir != "" || !strings.Contains(m.Refused, "unsized") {
			t.Errorf("cgroup %q: an unsized memory dir: %+v", cg, m)
		}
	}
	if n := scratchMemSize(Spec{ScratchMedium: MediumMemory}); n != defaultTmpfsMax {
		t.Errorf("a memory scratch with no sizes is %d, not the default tmpfs size", n)
	}
	a, err := dockerCreateArgs(Spec{Kind: KindDocker, Image: testDockerBase, Network: NetNone, ScratchMedium: MediumMemory, ScratchMax: 32 << 20}, "n", "", "/agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(a, "/tmp:rw,exec,nosuid,nodev,mode=1777,size="+strconv.Itoa(32<<20)) {
		t.Errorf("docker's memory /tmp is not sized ScratchMax: %q", a)
	}
}

// A docker box's disk scratch (the default) is a host dir bound at /tmp,
// not the container's tmpfs.
func TestADockerDiskScratchIsAHostBindNotATmpfs(t *testing.T) {
	s := Spec{Kind: KindDocker, Image: testDockerBase, Network: NetNone, hostTmp: "/scratch/box-1/tmp"}
	a, err := dockerCreateArgs(s, "n", "", "/agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !argvHas(a, []string{"--mount", "type=bind,src=/scratch/box-1/tmp,dst=/tmp"}) {
		t.Errorf("no disk /tmp: %q", a)
	}
	for _, x := range a {
		if strings.HasPrefix(x, "/tmp:") {
			t.Errorf("a tmpfs /tmp beside the disk one: %q", a)
		}
	}
}

// With MemoryMax, a memory medium must leave max(256 MiB, 10%): a full
// tmpfs is then ENOSPC before the OOM killer.
func TestAMemoryMediumMustLeaveMemoryMaxItsHeadroom(t *testing.T) {
	const mi = int64(1) << 20
	for _, c := range []struct {
		size, max int64
		ok        bool
	}{
		{768 * mi, 1024 * mi, true},  // 1 GiB - 256 MiB
		{769 * mi, 1024 * mi, false}, // over by a MiB
		{1024 * mi, 1024 * mi, false},
		{2048 * mi, 1024 * mi, false},
		{7372 * mi, 8192 * mi, true}, // 8 GiB - 819.2 MiB (10%)
		{7373 * mi, 8192 * mi, false},
		{1 * mi, 256 * mi, false}, // nothing fits beside 256 MiB
		{100 << 30, 0, true},      // no MemoryMax: the size is the bound
	} {
		if err := memoryFits(c.size, c.max); (err == nil) != c.ok {
			t.Errorf("size %d MiB, MemoryMax %d MiB: %v", c.size/mi, c.max/mi, err)
		}
	}
	s := Spec{ScratchMedium: MediumMemory, ScratchMax: 900 * mi, Limits: Limits{MemoryMax: 1024 * mi}}
	if err := checkScratchMedium(KindBwrap, s); err == nil || !strings.Contains(err.Error(), "medium memory") || !strings.Contains(err.Error(), "OOM") {
		t.Errorf("a memory scratch over the headroom: %v", err)
	}
	if m := boxMemoryOf(KindDocker, Spec{TmpfsMax: 900 * mi, Limits: Limits{MemoryMax: 1024 * mi}}); m.Dir != "" {
		t.Errorf("a memory dir over the headroom: %+v", m)
	}
}

// fakeRuntimeDir points the runtime dir at a temp dir of total bytes.
func fakeRuntimeDir(t *testing.T, total int64, linger string) string {
	t.Helper()
	dir := t.TempDir()
	real := runtimeDir
	runtimeDir = func() (runtimeDirInfo, error) {
		_, _, dev, err := statfsOf(dir)
		return runtimeDirInfo{Path: dir, Total: total, Free: total, Dev: dev, Linger: linger}, err
	}
	t.Cleanup(func() { runtimeDir = real })
	return dir
}

func memMount(src string, max int64) NamedMount {
	return NamedMount{Src: src, RW: true, Scope: ScopeOwner, Medium: MediumMemory, Cache: &CacheBudget{Kind: CacheGenericLRU, MaxBytes: max}}
}

func memHost(t *testing.T, m NamedMount) (*LocalHost, error) {
	t.Helper()
	cfg := LocalHostConfig{AgentPath: agentPath(t), StateDir: t.TempDir(), ScratchDir: t.TempDir(),
		Disk: DiskPolicy{Sweep: -1}, Policy: HostPolicy{Mounts: map[string]NamedMount{"mem": m}}}
	h, err := NewLocalHost(cfg)
	if err == nil {
		t.Cleanup(func() { h.Close() })
	}
	return h, err
}

// A memory named mount's MaxBytes may be at most half the runtime dir's
// tmpfs (it is the session's, shared with its sockets): over it is
// refused, naming the file system and its size.
func TestAMemoryMountOverHalfTheRuntimeDirIsRefusedNamingIt(t *testing.T) {
	rd := fakeRuntimeDir(t, 1<<30, "yes")
	_, err := memHost(t, memMount(filepath.Join(rd, "cache"), 600<<20))
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), rd) || !strings.Contains(err.Error(), "1.0 GiB") || !strings.Contains(err.Error(), "half") {
		t.Fatalf("over half: %v", err)
	}
	h, err := memHost(t, memMount(filepath.Join(rd, "cache"), 512<<20))
	if err != nil {
		t.Fatalf("at half: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(rd, "cache")); err != nil || !fi.IsDir() {
		t.Errorf("the host did not make the memory mount's Src: %v", err)
	}
	hl, _ := h.Health(t.Context())
	if slices.Contains(hl.Warnings, lingerHint) {
		t.Errorf("a linger hint with linger on: %q", hl.Warnings)
	}
	if _, ok := hl.Media[MediumMemory]; !ok {
		t.Errorf("Health has no memory bytes: %+v", hl.Media)
	}
}

// A memory named mount needs a Cache budget with a MaxBytes, a Src under
// the runtime dir, a per-entry kind, and a runtime dir at all: each is
// refused, naming medium memory.
func TestAMemoryMountWithoutItsBoundsIsRefused(t *testing.T) {
	rd := fakeRuntimeDir(t, 1<<30, "yes")
	noCache := memMount(filepath.Join(rd, "a"), 1)
	noCache.Cache = nil
	whole := memMount(filepath.Join(rd, "b"), 1<<20)
	whole.Cache.Kind = CacheGoMod
	for name, m := range map[string]NamedMount{
		"no cache":       noCache,
		"no MaxBytes":    memMount(filepath.Join(rd, "c"), 0),
		"outside":        memMount(t.TempDir(), 1<<20),
		"the dir itself": memMount(rd, 1<<20),
		"a whole kind":   whole,
	} {
		if _, err := memHost(t, m); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "medium memory") && !strings.Contains(err.Error(), "memory") {
			t.Errorf("%s: %v", name, err)
		}
	}
	runtimeDir = func() (runtimeDirInfo, error) { return runtimeDirInfo{}, errors.New("$XDG_RUNTIME_DIR is not set") }
	if _, err := memHost(t, memMount(filepath.Join(rd, "d"), 1<<20)); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "medium memory") {
		t.Errorf("no runtime dir: %v", err)
	}
}

// Linger off: Health says the memory mount lives until logout, and how to
// keep it.
func TestLingerOffIsAHealthHint(t *testing.T) {
	rd := fakeRuntimeDir(t, 1<<30, "no")
	h, err := memHost(t, memMount(filepath.Join(rd, "cache"), 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	hl, _ := h.Health(t.Context())
	if !slices.Contains(hl.Warnings, lingerHint) || !strings.Contains(lingerHint, "loginctl enable-linger") {
		t.Errorf("no linger hint: %q", hl.Warnings)
	}
}

// The trimmer keeps a free floor on the runtime dir's tmpfs, beyond the
// caches' own MaxBytes and the disk floor: under max(64 MiB, 25%) the
// oldest entries go, though the cache is far under its MaxBytes.
func TestTheTrimmerKeepsAFreeFloorOnTheRuntimeDir(t *testing.T) {
	rd := fakeRuntimeDir(t, 1<<40, "yes")
	src := filepath.Join(rd, "cache")
	inst := filepath.Join(src, keyOf("me"))
	old, young := diskNow.Add(-50*time.Hour), diskNow.Add(-2*time.Hour)
	writeAt(t, filepath.Join(inst, "old"), 64<<10, old)
	writeAt(t, filepath.Join(inst, "young"), 64<<10, young)
	td := newTestDisk(t, LocalHostConfig{Policy: HostPolicy{Mounts: map[string]NamedMount{"mem": memMount(src, 1<<39)}}})
	total := int64(1 << 40)
	td.tot.Store(total)
	// 20% free: above the 5% disk floor, under the 25% memory one.
	td.free.Store(total / 5)
	lows := td.low()
	if len(lows) == 0 || !lows[0].memory || lows[0].floor != memoryFloorOf(total) {
		t.Fatalf("the runtime dir at 20%% free is not under its floor: %+v", lows)
	}
	if err := lows[0].err(diskRetryAfter, 0); !strings.Contains(err.Error(), "sockets") {
		t.Errorf("the refusal does not say what the file system is: %v", err)
	}
	td.measure(td.caches[0])
	// The shortfall is one entry's worth: the oldest goes, the young stays.
	td.free.Store(memoryFloorOf(total) - td.caches[0].hours[hourOf(old)].bytes)
	td.trimPressure(lows[0])
	if td.untrimmedHere(t, filepath.Join(inst, "old"), filepath.Join(inst, "young")) {
		return
	}
	if lexists(filepath.Join(inst, "old")) {
		t.Error("the oldest entry was kept under the runtime dir's floor")
	}
	if !lexists(filepath.Join(inst, "young")) {
		t.Error("a newer entry went: the cut is the oldest that covers the shortfall")
	}
	// A disk cache on another file system is not held to the memory floor.
	if f := td.floorFor(^uint64(0), total); f != td.floorOf(total) {
		t.Errorf("a disk file system got the memory floor: %d", f)
	}
}

// Lima refuses a memory named mount: the guest cannot see the Mac's
// runtime dir.
func TestLimaRefusesAMemoryNamedMount(t *testing.T) {
	pol := HostPolicy{Mounts: map[string]NamedMount{"mem": {Medium: MediumMemory}, "disk": {}}}
	err := checkSpecMedia(KindLima, Spec{Named: []string{"disk", "mem"}}, pol)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "mem") || !strings.Contains(err.Error(), "medium memory") {
		t.Fatalf("got %v", err)
	}
	if err := checkSpecMedia(KindBwrap, Spec{Named: []string{"mem"}}, pol); err != nil {
		t.Errorf("bwrap refused it: %v", err)
	}
	if err := checkSpecMedia(KindLima, Spec{Named: []string{"disk"}}, pol); err != nil {
		t.Errorf("lima refused a disk mount: %v", err)
	}
}

// A disk-only provider refuses a caller's memory, naming disk-only; one
// that is not takes it; the default is the provider's.
func TestADiskOnlyProviderRefusesMemory(t *testing.T) {
	durable := &manifestProvider{name: "db", m: Manifest{Where: WhereBox, DataDir: true, DataDiskOnly: true}}
	_, err := dataMedium(Resource{Name: "db", Medium: MediumMemory}, durable)
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "disk-only") {
		t.Fatalf("a disk-only provider took memory: %v", err)
	}
	if m, err := dataMedium(Resource{Name: "db"}, durable); err != nil || m != MediumDisk {
		t.Errorf("its default: %v %v", m, err)
	}
	fast := &manifestProvider{name: "db", m: Manifest{Where: WhereBox, DataDir: true, DataMedium: MediumMemory}}
	if m, err := dataMedium(Resource{Name: "db"}, fast); err != nil || m != MediumMemory {
		t.Errorf("a memory default: %v %v", m, err)
	}
	if m, err := dataMedium(Resource{Name: "db", Medium: MediumDisk}, fast); err != nil || m != MediumDisk {
		t.Errorf("the caller's disk over a memory default: %v %v", m, err)
	}
	none := &manifestProvider{name: "db", m: Manifest{Where: WhereBox}}
	if _, err := dataMedium(Resource{Name: "db", Medium: MediumMemory}, none); err == nil {
		t.Error("a medium for a provider with no data dir was taken")
	}
	if err := checkManifest(Manifest{Where: WhereBox, Verbs: allVerbs(), DataDir: true, DataDiskOnly: true, DataMedium: MediumMemory}); err == nil {
		t.Error("a manifest both disk-only and memory was taken")
	}
}

func allVerbs() map[string][]string {
	v := map[string][]string{}
	for _, n := range ManifestVerbs {
		v[n] = []string{"true"}
	}
	return v
}

// A host provider's memory data dir is refused (the host's only RAM is
// the shared runtime dir); its disk one is made under StateDir, given to
// the provider, and removed after release.
func TestAHostProviderGetsADiskDataDirAndNoMemoryOne(t *testing.T) {
	p := newFakeRes("db")
	dp := &dataRes{fakeRes: p}
	h, d, _ := resHost(t, map[string]ResourceRegistration{"db": {Provider: dp}}, nil)
	b := procBox(t, h, d, Spec{})
	_, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{Medium: MediumMemory})
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "medium memory") {
		t.Fatalf("a host memory data dir: %v", err)
	}
	if p.count("acquire") != 0 {
		t.Error("the provider ran for a refused medium")
	}
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	dir := dp.lastDir()
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() || !within(dir, h.cfg.StateDir) {
		t.Fatalf("data dir %q: %v", dir, err)
	}
	if err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	if lexists(dir) {
		t.Error("the data dir outlived its release")
	}
}

// dataRes is a fakeRes that asks for a data dir and keeps the last one.
type dataRes struct {
	*fakeRes
	dirs []string
}

func (d *dataRes) DataDir() (ResourceData, bool) { return ResourceData{}, true }

func (d *dataRes) Acquire(ctx context.Context, req ResourceRequest) (ResourceHandle, ResourceFacts, error) {
	d.fakeRes.mu.Lock()
	d.dirs = append(d.dirs, req.DataDir)
	d.fakeRes.mu.Unlock()
	return d.fakeRes.Acquire(ctx, req)
}

func (d *dataRes) lastDir() string {
	d.fakeRes.mu.Lock()
	defer d.fakeRes.mu.Unlock()
	if len(d.dirs) == 0 {
		return ""
	}
	return d.dirs[len(d.dirs)-1]
}

// The box agent's own check: a memory dir that is not a tmpfs, or one
// bigger than the host said (an unsized tmpfs is half the RAM), is
// refused before anything is made in it.
func TestTheBoxAgentRefusesAMemoryDirThatIsNotSized(t *testing.T) {
	if err := checkMemDir(t.TempDir(), 1<<20); err == nil && !isTmpfs(os.TempDir()) {
		t.Error("a disk dir passed as memory")
	}
	if !isTmpfs("/dev/shm") {
		t.Skip("no tmpfs at /dev/shm")
	}
	if err := checkMemDir("/dev/shm", 1<<20); err == nil || !strings.Contains(err.Error(), "hard size") {
		t.Errorf("a tmpfs far bigger than the size passed: %v", err)
	}
}

// A memory workspace in a real bwrap box: its Dir is on the box's own
// sized /run tmpfs, and the default stays on the disk scratch.
func TestAMemoryWorkspaceIsOnTheBoxsSizedTmpfs(t *testing.T) {
	needBwrap(t, NetNone)
	if !bwrapHasSize() {
		t.Skip("this bwrap has no --size")
	}
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), StateDir: t.TempDir(), Disk: DiskPolicy{Sweep: -1}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	b, _, err := h.Acquire(mine(t), Spec{Kind: KindBwrap, Network: NetNone, TmpfsMax: 16 << 20, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(mine(t), b.ID(), ReleaseOptions{Discard: true})
	ws, err := b.Workspace(mine(t), WorkspaceSpec{Name: "m", Owner: "o", Medium: MediumMemory})
	if err != nil {
		t.Fatal(err)
	}
	info, _ := b.Workspaces(mine(t))
	var dir string
	for _, i := range info {
		if i.Name == "m" {
			dir = i.Dir
		}
	}
	if !within(dir, boxMemDir) {
		t.Fatalf("the memory workspace's Dir is %q", dir)
	}
	if out := runIn(t, ws, `stat -f -c '%T %b %S' .`); !strings.HasPrefix(out, "tmpfs ") {
		t.Errorf("its Dir is not a tmpfs: %q", out)
	}
	dws, err := b.Workspace(mine(t), WorkspaceSpec{Name: "d", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	if out := runIn(t, dws, `stat -f -c %T .`); strings.HasPrefix(out, "tmpfs") && !isTmpfs(os.TempDir()) {
		t.Errorf("the default workspace is in memory: %q", out)
	}
	// Disk asked of a box whose scratch is memory: refused, not RAM.
	mb, _, err := h.Acquire(mine(t), Spec{Kind: KindBwrap, Network: NetNone, ScratchMedium: MediumMemory, ScratchMax: 16 << 20, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(mine(t), mb.ID(), ReleaseOptions{Discard: true})
	if _, err := mb.Workspace(mine(t), WorkspaceSpec{Name: "x", Owner: "o", Medium: MediumDisk}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a disk workspace in a memory-scratch box: %v", err)
	}
}

// A real docker box: the default /tmp is the host's disk scratch (its
// writes land in <ScratchDir>/box-*/tmp, and Release removes it); a memory
// one is the container's tmpfs of ScratchMax.
func TestADockerBoxsTmpIsDiskByDefaultAndASizedTmpfsInMemory(t *testing.T) {
	env := needDocker(t)
	h := dockerHost(t, env, false, nil)
	b := acquireDocker(t, h, dockerSpec(NetNone))
	out, code := sh(t, b, `stat -f -c %T /tmp; echo hi > /tmp/mark`)
	if code != 0 || strings.HasPrefix(out, "tmpfs") {
		t.Fatalf("the default /tmp: %d %q", code, out)
	}
	marks, _ := filepath.Glob(filepath.Join(h.scratchRoot, "box-*", "tmp", "mark"))
	if len(marks) != 1 {
		t.Fatalf("the box's /tmp write is not in the host scratch: %v", marks)
	}
	if u, _ := b.Usage(t.Context()); u.Media[MediumDisk].Prov != MetricMeasured || u.Media[MediumDisk].Value <= 0 {
		t.Errorf("no disk bytes in Usage: %+v", u.Media)
	}
	rep, err := h.Release(mine(t), b.ID(), ReleaseOptions{Discard: true})
	if err != nil || !rep.ScratchRemoved || lexists(filepath.Dir(filepath.Dir(marks[0]))) {
		t.Errorf("release: %v %+v", err, rep)
	}
	ms := dockerSpec(NetNone)
	ms.ScratchMedium, ms.ScratchMax = MediumMemory, 8<<20
	mb := acquireDocker(t, h, ms)
	out, code = sh(t, mb, `stat -f -c '%T %b %S' /tmp`)
	f := strings.Fields(out)
	if code != 0 || len(f) < 3 || f[0] != "tmpfs" {
		t.Fatalf("the memory /tmp: %d %q", code, out)
	}
	blocks, _ := strconv.ParseInt(f[1], 10, 64)
	bs, _ := strconv.ParseInt(f[2], 10, 64)
	if blocks*bs != 8<<20 {
		t.Errorf("the memory /tmp is not ScratchMax: %q", out)
	}
}

// ResourceAcquireOptions.Medium crosses a link: an option dropped at a hop
// would be the provider's default, silently (aw4's rule for TTL and
// NoWait).
func TestTheResourceMediumCrossesTheWire(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, map[string]ResourceRegistration{"db": {Provider: &dataRes{fakeRes: p}}}, nil)
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		ServeHost(a, Identity{ID: "unix:test", Owner: true}, h, ServeHostConfig{})
		return b, nil
	}
	rh, err := NewRemoteHost(t.Context(), dial, RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	sess := WithSession(t.Context(), "s1")
	b, _, err := rh.Acquire(sess, Spec{Kind: d.kind, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	// Memory for a host provider is refused at the host: it arrived.
	if _, err := b.AcquireResource(sess, "db", ResourceAcquireOptions{Medium: MediumMemory}); err == nil || !strings.Contains(err.Error(), "medium memory") {
		t.Fatalf("the medium did not cross: %v", err)
	}
}
