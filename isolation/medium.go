package isolation

// Storage media (design §16, Carl 2026-12-13): where a box's scratch, a
// workspace, a named mount or a resource's data directory lives, chosen
// per use. Disk is the default EVERYWHERE; memory is always opt-in, and a
// memory medium that cannot be provided as asked fails with an
// *UnavailableError naming the medium, never a quiet fallback to disk (or
// from disk to RAM).
//
// What memory means, per place:
//
//   - Spec.ScratchMedium: the box's /tmp (and, where the driver can size
//     one, its overlay uppers) is a tmpfs of its own, sized ScratchMax
//     (else TmpfsMax). bwrap: `--size N --tmpfs /tmp` (bwrap's only memory
//     overlay upper, --tmp-overlay, takes no size, so a memory-scratch box
//     with Overlays is refused); docker: `--tmpfs /tmp:size=N`; lima: the
//     guest's bwrap does the same, in GUEST RAM (counted against the VM,
//     not the Mac), and refuses there if the guest's bwrap cannot size it.
//     host and landlock have no tmpfs of their own: refused.
//   - WorkspaceSpec.Medium: the workspace's tmp and default Dir go in the
//     box's memory dir (BoxMemory): /tmp of a memory-scratch box, else
//     /run/isolation/mem, on the box's own /run tmpfs sized TmpfsMax. The
//     box agent checks, before it makes anything, that the directory is a
//     tmpfs no bigger than the host said (statfs): a driver that did not
//     size it is caught there, not trusted.
//   - NamedMount.Medium: a directory under $XDG_RUNTIME_DIR (the only RAM
//     an unprivileged host agent can write without mounting). That file
//     system is the login session's: systemd-logind sizes it (typically
//     10% of RAM), REMOVES it at the user's last logout unless linger is
//     on, and shares it with the session's sockets (the user bus,
//     pipewire, ssh and gpg agents): filling it breaks programs that have
//     nothing to do with a box. So a memory named mount must have a Cache
//     budget with a MaxBytes of at most half that file system, the trimmer
//     keeps a free-space floor there (memoryFloorOf), and Health says when
//     linger is off ("lives until logout"; `loginctl enable-linger`).
//     Lima refuses one (the guest cannot see the Mac's runtime dir).
//   - a resource's data directory (Manifest.DataDir, ResourceDataProvider):
//     a box manifest's goes in the box's memory dir, like a workspace's; a
//     HOST provider's memory data dir is refused: the host's only
//     unprivileged RAM is the shared runtime dir, and a provider's data has
//     no budget the trimmer may cut.
//
// Every memory tmpfs has a hard size, cgroup or not: the size is the
// tmpfs's own (ScratchMax, TmpfsMax), never a cgroup's, so a host with no
// CgroupParent still gets ENOSPC at the size. A memory medium that would
// be unsized (TmpfsMax negative and no ScratchMax, a bwrap with no
// --size) is refused.
//
// A full memory medium must be ENOSPC, never the OOM killer: with
// Limits.MemoryMax set, a memory medium's size must leave the box's own
// processes headroom, size <= MemoryMax - max(256 MiB, MemoryMax/10)
// (memoryFits). One tmpfs filled to its size then still leaves the box
// that headroom, and the write fails before the cgroup's limit is
// reached. The rule is per tmpfs: the box's OTHER tmpfs ($HOME, the hidden
// dirs, each TmpfsMax) are not summed, so a box that fills several at once
// can still reach MemoryMax; that is the limits.cgroup basis's stated gap.
//
// Charging: a tmpfs page is charged to the memory cgroup of the process
// that FIRST touched it, and stays charged there after the process (and
// its box) ends: the box's cgroup lingers as a zombie memcg until the
// page is freed. A memory scratch dies with its box's mount namespace, so
// its pages go with it. A memory named mount's do not: they are counted
// against the HOST in Health (Health.Media), never against a box, even
// though the kernel may still bill a dead box's zombie cgroup for them.

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// Medium is where a use's bytes live.
type Medium string

const (
	// MediumDisk is the default ("" means it): a directory on a file
	// system backed by storage.
	MediumDisk Medium = "disk"
	// MediumMemory is a tmpfs: RAM (and swap), gone with its mount, its
	// size a hard limit (ENOSPC).
	MediumMemory Medium = "memory"
)

// mediumOf is m with "" read as disk.
func mediumOf(m Medium) Medium {
	if m == "" {
		return MediumDisk
	}
	return m
}

func checkMedium(what string, m Medium) error {
	switch m {
	case "", MediumDisk, MediumMemory:
		return nil
	}
	return fmt.Errorf("isolation: %s %q is not disk or memory", what, m)
}

// memoryUnavailable is the error for a memory medium that cannot be had.
func memoryUnavailable(kind Kind, what, why string) error {
	return &UnavailableError{Kind: kind, Reason: fmt.Sprintf("%s: medium memory: %s", what, why)}
}

// minMemoryHeadroom is the least a box keeps beside a full memory medium.
const minMemoryHeadroom int64 = 256 << 20

// memoryHeadroom is what a box with MemoryMax max keeps for its own
// processes beside a full memory medium: max(256 MiB, 10% of max).
func memoryHeadroom(memMax int64) int64 { return max(minMemoryHeadroom, memMax/10) }

// memoryFits says whether a memory medium of size bytes leaves a box
// limited to MemoryMax max its headroom (max 0: no limit, it fits).
func memoryFits(size, memMax int64) error {
	if memMax <= 0 {
		return nil
	}
	if limit := memMax - memoryHeadroom(memMax); size > limit {
		return fmt.Errorf("its size %s is over MemoryMax %s less the headroom max(256 MiB, 10%%) = %s: a full tmpfs must be ENOSPC, never the OOM killer (lower ScratchMax/TmpfsMax or raise MemoryMax)",
			humanBytes(size), humanBytes(memMax), humanBytes(max(limit, 0)))
	}
	return nil
}

// memoryLimitBasis is limits.cgroup's basis: the claim the memory rules
// make, and their gap.
const memoryLimitBasis = "memory media: every memory tmpfs (memory scratch, a memory workspace's dir) has a hard size of its own, cgroup or not, and with MemoryMax set it is refused unless size <= MemoryMax - max(256 MiB, 10%), so filling one is ENOSPC before the OOM killer; per tmpfs, not summed over the box's other tmpfs; a tmpfs page is charged to the cgroup that first touched it"

// scratchMemSize is a memory scratch's hard size: ScratchMax, else the
// box's tmpfs size; 0 = unsized (refused).
func scratchMemSize(spec Spec) int64 {
	if spec.ScratchMax > 0 {
		return spec.ScratchMax
	}
	return tmpfsSize(spec)
}

// checkScratchMedium is everything about a Spec's ScratchMedium a host
// decides before the driver runs: a kind that has a tmpfs of its own, a
// size, and the MemoryMax headroom. The driver checks what only it knows
// (bwrap's --size, its overlays).
func checkScratchMedium(kind Kind, spec Spec) error {
	if err := checkMedium("Spec.ScratchMedium", spec.ScratchMedium); err != nil {
		return err
	}
	if mediumOf(spec.ScratchMedium) != MediumMemory {
		return nil
	}
	switch kind {
	case KindBwrap, KindDocker, KindLima:
	default:
		return memoryUnavailable(kind, "Spec.ScratchMedium", "a "+string(kind)+" box has no tmpfs of its own (its /tmp is the host's)")
	}
	size := scratchMemSize(spec)
	if size <= 0 {
		return memoryUnavailable(kind, "Spec.ScratchMedium", "the scratch tmpfs would be unsized (TmpfsMax is negative and no ScratchMax is set): every memory tmpfs has a hard size")
	}
	if err := memoryFits(size, spec.Limits.MemoryMax); err != nil {
		return memoryUnavailable(kind, "Spec.ScratchMedium", err.Error())
	}
	return nil
}

// BoxMemory is where a box's memory-medium uses go (a memory workspace, a
// box manifest's memory data dir), in the box's own namespace, with the
// tmpfs's hard size; or, Dir "", why the box has none.
type BoxMemory struct {
	Dir     string `json:"dir,omitempty"`
	Size    int64  `json:"size,omitempty"`
	Refused string `json:"refused,omitempty"`
}

// boxMemDir is a disk-scratch box's memory dir: on its own /run tmpfs
// (bwrap's hidden /run, docker's /run/isolation), sized TmpfsMax.
const boxMemDir = "/run/isolation/mem"

// boxMemoryOf is a box of kind and spec (as started: the host's defaults
// applied) memory dir: /tmp when its scratch is memory, else its /run
// tmpfs where the host can see that it is sized; with MemoryMax, only one
// that leaves the headroom.
func boxMemoryOf(kind Kind, spec Spec) BoxMemory {
	no := func(why string) BoxMemory { return BoxMemory{Refused: why} }
	var m BoxMemory
	switch {
	case mediumOf(spec.ScratchMedium) == MediumMemory:
		m = BoxMemory{Dir: "/tmp", Size: scratchMemSize(spec)}
	case kind == KindBwrap && !bwrapHasSize():
		return no("bwrap here has no --size, so the box's /run tmpfs is unsized")
	case kind == KindBwrap, kind == KindDocker:
		m = BoxMemory{Dir: boxMemDir, Size: tmpfsSize(spec)}
	case kind == KindLima:
		return no("a lima box's /run is the guest bwrap's, whose size the host cannot see: set Spec.ScratchMedium memory (the guest sizes /tmp itself)")
	default:
		return no("a " + string(kind) + " box has no tmpfs of its own")
	}
	if m.Size <= 0 {
		return no("the box's tmpfs is unsized (TmpfsMax negative): every memory tmpfs has a hard size")
	}
	if err := memoryFits(m.Size, spec.Limits.MemoryMax); err != nil {
		return no(err.Error())
	}
	return m
}

// ---- the runtime dir (memory named mounts) ----

// runtimeDirInfo is $XDG_RUNTIME_DIR as a memory named mount needs it.
type runtimeDirInfo struct {
	Path        string
	Total, Free int64
	Dev         uint64
	// Linger: "yes" (the dir outlives the last logout, until reboot), "no"
	// (logind removes it at the last logout), "unknown".
	Linger string
}

// runtimeDir reads $XDG_RUNTIME_DIR: it must be set, absolute, this uid's,
// and a tmpfs (anything else is not memory). A var: tests fake it.
var runtimeDir = func() (runtimeDirInfo, error) {
	p := os.Getenv("XDG_RUNTIME_DIR")
	if p == "" || !filepath.IsAbs(p) {
		return runtimeDirInfo{}, errors.New("$XDG_RUNTIME_DIR is not set (no logind session runtime dir)")
	}
	p = filepath.Clean(p)
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	if !isTmpfs(p) {
		return runtimeDirInfo{}, fmt.Errorf("$XDG_RUNTIME_DIR %s is not a tmpfs (or not there): it is not memory", p)
	}
	free, total, dev, err := statfsOf(p)
	if err != nil {
		return runtimeDirInfo{}, err
	}
	return runtimeDirInfo{Path: p, Total: total, Free: free, Dev: dev, Linger: lingerOf()}, nil
}

// lingerOf is logind's linger flag for this user: a file in
// /var/lib/systemd/linger named for the user.
func lingerOf() string {
	u, err := user.Current()
	if err != nil {
		return "unknown"
	}
	if _, err := os.Stat("/var/lib/systemd/linger"); err != nil {
		return "unknown"
	}
	if _, err := os.Stat(filepath.Join("/var/lib/systemd/linger", u.Username)); err == nil {
		return "yes"
	}
	return "no"
}

// lingerHint is Health's line when linger is off.
const lingerHint = "memory named mounts live in $XDG_RUNTIME_DIR, which logind removes at this user's last logout (linger is off): run `loginctl enable-linger` to keep them until reboot"

// memoryFloorOf is the free space the trimmer keeps on the runtime dir's
// file system: max(64 MiB, 25% of it). It is the session's, shared with its
// sockets, so a memory cache is cut back well before the file system is
// full, whatever its own MaxBytes says.
func memoryFloorOf(total int64) int64 { return max(64<<20, total/4) }

// checkMemoryMount is a memory NamedMount against the runtime dir: Src
// under it, a Cache budget, MaxBytes set and at most half the file system.
func checkMemoryMount(name string, m NamedMount, rd runtimeDirInfo) error {
	if m.Cache == nil {
		return fmt.Errorf("Mounts[%s]: medium memory needs a Cache budget: it is RAM in %s, shared with the session's sockets", name, rd.Path)
	}
	if !within(m.Src, rd.Path) || filepath.Clean(m.Src) == rd.Path {
		return fmt.Errorf("Mounts[%s]: medium memory: Src %s is not a directory under $XDG_RUNTIME_DIR (%s)", name, m.Src, rd.Path)
	}
	if m.Cache.MaxBytes <= 0 {
		return fmt.Errorf("Mounts[%s]: medium memory needs Cache.MaxBytes: an uncapped cache in %s could fill it", name, rd.Path)
	}
	if half := rd.Total / 2; m.Cache.MaxBytes > half {
		return fmt.Errorf("Mounts[%s]: medium memory: Cache.MaxBytes %s is over half of the tmpfs at %s (%s): it is shared with the session's sockets",
			name, humanBytes(m.Cache.MaxBytes), rd.Path, humanBytes(rd.Total))
	}
	return nil
}

// memoryProbeFacts adds the runtime dir's facts to a probe's Detail.
func memoryProbeFacts(p *Probe) {
	if p.Detail == nil {
		p.Detail = map[string]string{}
	}
	rd, err := runtimeDir()
	if err != nil {
		p.Detail["memory.runtime_dir"] = "none: " + err.Error()
		return
	}
	p.Detail["memory.runtime_dir"] = rd.Path
	p.Detail["memory.runtime_dir_size"] = strconv.FormatInt(rd.Total, 10)
	p.Detail["memory.linger"] = rd.Linger
}

// namedMemory is the memory mounts among names.
func namedMemory(pol HostPolicy, names []string) []string {
	var out []string
	for _, n := range names {
		if m, ok := pol.Mounts[n]; ok && mediumOf(m.Medium) == MediumMemory {
			out = append(out, n)
		}
	}
	return out
}

// checkSpecMedia is a host's Acquire-time check of every medium a Spec
// asks for, for kind (before anything starts).
func checkSpecMedia(kind Kind, spec Spec, pol HostPolicy) error {
	if err := checkScratchMedium(kind, spec); err != nil {
		return err
	}
	if mem := namedMemory(pol, spec.Named); len(mem) > 0 && kind == KindLima {
		return memoryUnavailable(kind, "Named "+strings.Join(mem, ", "), "a memory named mount is the Mac's $XDG_RUNTIME_DIR, which the guest cannot see")
	}
	if spec.Workspace != nil {
		if err := checkMedium("WorkspaceSpec.Medium", spec.Workspace.Medium); err != nil {
			return err
		}
	}
	for _, r := range spec.Resources {
		if err := checkMedium("resource "+r.Name+" Medium", r.Medium); err != nil {
			return err
		}
	}
	return nil
}

// bwrapScratchMem is a bwrap box's memory /tmp size (0: disk), or why it
// cannot have one: the host's checks (checkScratchMedium) again, for
// Command and a lima guest, then what only bwrap knows: a --size to give
// it, and no Overlays (--tmp-overlay, bwrap's only memory upper, takes no
// size).
func bwrapScratchMem(spec Spec) (int64, error) {
	if err := checkScratchMedium(KindBwrap, spec); err != nil {
		return 0, err
	}
	if mediumOf(spec.ScratchMedium) != MediumMemory {
		return 0, nil
	}
	if !bwrapHasSize() {
		return 0, memoryUnavailable(KindBwrap, "Spec.ScratchMedium", "this bwrap has no --size (bubblewrap 0.9+), so a memory /tmp would be an unsized tmpfs")
	}
	if len(spec.Overlays) > 0 {
		return 0, memoryUnavailable(KindBwrap, "Spec.ScratchMedium", "bwrap's only memory overlay upper (--tmp-overlay) takes no size: a box with Overlays keeps its uppers on disk (ScratchMedium disk)")
	}
	return scratchMemSize(spec), nil
}

// dockerScratch makes a docker box's disk scratch on the host: a locked
// <ScratchDir>/box-* (scratch.go) with tmp, mode 1777 like a /tmp (the
// container's root is the host's uid under rootless docker; a box user
// it makes is another).
func dockerScratch(spec Spec) (string, *os.File, error) {
	dir, lock, err := makeScratch(scratchRootOf(spec))
	if err != nil {
		return "", nil, fmt.Errorf("isolation: box scratch: %w", err)
	}
	tmp := filepath.Join(dir, "tmp")
	if err = os.Mkdir(tmp, 0o700); err == nil {
		err = os.Chmod(tmp, 0o777|os.ModeSticky)
	}
	if err == nil && strings.ContainsAny(tmp, ",\"\n:") {
		err = fmt.Errorf("the scratch path %q cannot be a --mount source (a comma, quote, colon or newline)", tmp)
	}
	if err != nil {
		_ = removeScratch(dir)
		lock.Close()
		return "", nil, &UnavailableError{Kind: KindDocker, Reason: "the box's disk scratch: " + err.Error()}
	}
	return dir, lock, nil
}

// prepareMemoryMount checks a memory named mount against the runtime dir
// (NewLocalHost) and makes its Src (0700): the runtime dir is the
// session's, made at login, so the host makes the directory it names.
// Only a per-entry kind: under the floor a whole kind is never cleared for
// pressure alone (disk.go), so the floor could not be kept.
func prepareMemoryMount(name string, m NamedMount) error {
	rd, err := runtimeDir()
	if err != nil {
		return memoryUnavailable(KindHost, "LocalHostConfig.Policy.Mounts["+name+"]", err.Error())
	}
	if err := checkMemoryMount(name, m, rd); err != nil {
		return memoryUnavailable(KindHost, "LocalHostConfig.Policy", err.Error())
	}
	if m.Cache.Kind.wholeKind() {
		return memoryUnavailable(KindHost, "LocalHostConfig.Policy.Mounts["+name+"]", "a "+string(m.Cache.Kind)+" cache is cleared only whole, never per entry under pressure, so the runtime dir's free floor could not be kept: use go-build or generic-lru")
	}
	if err := os.MkdirAll(m.Src, 0o700); err != nil {
		return memoryUnavailable(KindHost, "LocalHostConfig.Policy.Mounts["+name+"]", err.Error())
	}
	return nil
}
