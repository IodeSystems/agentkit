package isolation

// The LocalHost's side of disk budgets (disk.go) and scratch bounds
// (scratch.go): the hooks host.go calls, kept here so the mechanism and
// its wiring read together.

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// defaultScratchEvery is how often a bwrap box's scratch is measured
// against its ScratchMax.
const defaultScratchEvery = 5 * time.Second

// setupDisk makes the host's disk manager (NewLocalHost): its budgets
// checked, the scratch dir made, the sweep started.
func (h *LocalHost) setupDisk() error {
	cfg := h.cfg
	if cfg.ScratchMax < 0 || cfg.TmpfsMax < 0 {
		return fmt.Errorf("isolation: LocalHostConfig.ScratchMax and TmpfsMax are 0 or positive (a Spec's own may be negative: none)")
	}
	if err := checkDockerPrune(cfg.Docker); err != nil {
		return err
	}
	h.scratchRoot = cfg.ScratchDir
	if h.scratchRoot == "" {
		h.scratchRoot = defaultScratchRoot()
	} else {
		if err := os.MkdirAll(h.scratchRoot, 0o700); err != nil {
			return fmt.Errorf("isolation: LocalHostConfig.ScratchDir: %w", err)
		}
		// ScratchDir is the operator's own config, trusted as written:
		// its symlinks (macOS's /tmp → /private/tmp, a /data link) are
		// resolved ONCE, here, and the host works under the resolved
		// path from now on. Only what lies BELOW it is a box's to plant
		// links in, and that is still refused (checkCacheRoot of the
		// resolved root, the scratch code's fd-relative walks). A
		// relative ScratchDir stays relative here and is refused next.
		if filepath.IsAbs(h.scratchRoot) {
			r, err := filepath.EvalSymlinks(h.scratchRoot)
			if err != nil {
				return fmt.Errorf("isolation: LocalHostConfig.ScratchDir: %w", err)
			}
			h.scratchRoot = r
		}
		if err := checkScratchDir(h.scratchRoot); err != nil {
			return err
		}
	}
	d, err := newDiskManager(cfg, h.scratchRoot, h.event)
	if err != nil {
		return err
	}
	d.reap = func() { h.reapScratchNow() }
	if cfg.Docker.Prune != nil {
		d.prune = func() {
			n, _ := h.docker.prune(context.Background(), d.now())
			if n != nil && (len(n.Objects) > 0 || len(n.Errors) > 0) {
				h.event(Event{Kind: "disk.prune", Disk: n})
			}
		}
	}
	h.disk = d
	h.scratchEvery = defaultScratchEvery
	return nil
}

func checkScratchDir(dir string) error {
	if err := checkCacheRoot(dir, nil); err != nil {
		return fmt.Errorf("isolation: LocalHostConfig.ScratchDir: %v", err)
	}
	return nil
}

// reapScratchNow reaps the dead boxes' scratch under the host's root and
// says what it did (event disk.reap).
func (h *LocalHost) reapScratchNow() scratchReap {
	r := reapScratch(h.scratchRoot)
	if r.dirs > 0 || len(r.errs) > 0 {
		h.event(Event{Kind: "disk.reap", Disk: &DiskNotice{Path: h.scratchRoot, Dirs: r.dirs, Bytes: r.bytes, Errors: r.errs}})
	}
	return r
}

// cacheDirs are the resolved directories of spec's budgeted named mounts
// (for the hold), and whether each is an overlay lower.
func (h *LocalHost) cacheDirs(owner string, spec Spec) ([]string, []bool) {
	var dirs []string
	var ov []bool
	for _, name := range spec.Named {
		m, ok := h.cfg.Policy.Mounts[name]
		if !ok || m.Cache == nil {
			continue
		}
		dir, err := namedDir(name, m, owner, spec.Labels)
		if err != nil {
			continue
		}
		dirs = append(dirs, dir)
		ov = append(ov, m.Overlay)
	}
	return dirs, ov
}

// scratchFor sets what a box starts with from the host's scratch config,
// for kind: the scratch root, ScratchMax and TmpfsMax defaults. A
// ScratchMax a kind cannot enforce is refused, never accepted and ignored.
func (h *LocalHost) scratchFor(kind Kind, spec *Spec) error {
	spec.scratchRoot = h.scratchRoot
	if spec.TmpfsMax == 0 {
		spec.TmpfsMax = h.cfg.TmpfsMax
	}
	switch kind {
	case KindBwrap, KindDocker:
		if spec.ScratchMax == 0 {
			spec.ScratchMax = h.cfg.ScratchMax
		}
	case KindLima:
		// A lima box's memory scratch is a tmpfs the guest's bwrap sizes
		// (a hard size, in guest RAM); its disk scratch is not the
		// host's to measure.
		if mediumOf(spec.ScratchMedium) == MediumMemory {
			break
		}
		fallthrough
	default:
		if spec.ScratchMax > 0 {
			return &UnavailableError{Kind: kind, Reason: fmt.Sprintf("Spec.ScratchMax: a %s box's scratch is not the host's to measure or size (bwrap and docker bound it)", kind)}
		}
		spec.ScratchMax = 0
	}
	if spec.ScratchMax < 0 {
		spec.ScratchMax = 0
	}
	return checkSpecMedia(kind, *spec, h.cfg.Policy)
}

// diskScratchOf is a box's disk scratch in its own namespace: its /tmp
// unless that is memory; "" for a kind with none.
func diskScratchOf(kind Kind, spec Spec) string {
	if mediumOf(spec.ScratchMedium) == MediumMemory {
		return ""
	}
	return boxScratchOf(kind)
}

// watchScratch samples b's scratch every scratchEvery while it lives, and
// releases it once over its ScratchMax (scratch.go: measured, not a quota).
func (h *LocalHost) watchScratch(ctx context.Context, b *localBox, max int64) {
	if max <= 0 || b.st.scratchDir == "" {
		return
	}
	go func() {
		t := time.NewTicker(h.scratchEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if h.checkScratch(b, max) {
					return
				}
			}
		}
	}()
}

// checkScratch measures b's scratch once; over max, the box is released
// (true).
func (h *LocalHost) checkScratch(b *localBox, max int64) bool {
	n := dirBytes(b.st.scratchDir)
	if n <= max {
		return false
	}
	h.event(Event{Kind: "disk.scratch-over", Access: &Access{Box: b.id}, Disk: &DiskNotice{Box: b.id, Bytes: n, Max: max, Path: b.st.scratchDir}})
	go func() {
		_, _ = h.release(context.Background(), b, ReleaseOptions{Discard: true}, "scratch over its ScratchMax")
	}()
	return true
}

// diskHealth adds the disk numbers and warnings to hl.
func (h *LocalHost) diskHealth(hl *Health) {
	if h.disk == nil {
		return
	}
	hl.Disk = h.disk.usage()
	hl.Media = h.disk.media()
	hl.Warnings = append(hl.Warnings, diskWarnings(h.cfg)...)
	if len(namedMemory(h.cfg.Policy, slices.Sorted(maps.Keys(h.cfg.Policy.Mounts)))) > 0 {
		if rd, err := runtimeDir(); err != nil {
			hl.Warnings = append(hl.Warnings, "memory named mounts: "+err.Error())
		} else if rd.Linger != "yes" {
			hl.Warnings = append(hl.Warnings, lingerHint)
		}
	}
	if p := probeOf(KindBwrap); p.Available && !bwrapHasSize() {
		hl.Warnings = append(hl.Warnings, "bwrap here has no --size: a bwrap box's $HOME and hidden dirs are UNSIZED tmpfs in RAM (TmpfsMax is not applied; bubblewrap 0.9+ has it)")
	}
	if !trimSupported && len(h.disk.caches) > 0 {
		hl.Warnings = append(hl.Warnings, "caches are measured, never trimmed, on this platform")
	}
}

// oneShotDiskCheck is Command's: a bwrap one-shot makes a scratch under
// the default root, so that file system's default floor applies (statfs
// only), and a ScratchMax is refused (no host samples it).
func oneShotDiskCheck(kind Kind, spec Spec) error {
	if kind != KindBwrap {
		return nil
	}
	if spec.ScratchMax > 0 && mediumOf(spec.ScratchMedium) != MediumMemory {
		return &UnavailableError{Kind: KindBwrap, Reason: "Spec.ScratchMax: a one-shot has no host to measure its scratch (Host.Acquire a box; TmpfsMax applies here)"}
	}
	d := &diskManager{minPct: defaultFloorPct, statfs: oneShotStatfs, watch: []string{scratchRootOf(spec)}}
	if lows := d.low(); len(lows) > 0 {
		return lows[0].err(diskRetryAfter, 0)
	}
	return nil
}

// oneShotStatfs is Command's statfs (a test's fake replaces it). A root
// not made yet is judged by its nearest existing parent.
var oneShotStatfs = func(path string) (int64, int64, uint64, error) {
	for p := path; ; {
		free, total, dev, err := statfsOf(p)
		if err == nil {
			return free, total, dev, nil
		}
		parent := filepath.Dir(p)
		if parent == p {
			return 0, 0, 0, err
		}
		p = parent
	}
}
