package isolation

// A resource's data directory (design §16, medium.go): a provider that
// asks for one (ResourceDataProvider; a manifest's DataDir) gets a
// directory per acquire on a medium, the provider's default
// (ResourceData.Medium) unless the caller's Resource.Medium says
// otherwise, and a disk-only provider refuses memory. The library makes
// and removes it, so a provider never picks a path from a request.
//
//   - a HOST provider's (a registration): disk only, at
//     <StateDir>/resource-data/<key> (0700), persisted with the handle so
//     the reaper removes it after Destroy. Memory is refused: the host's
//     only unprivileged RAM is the shared $XDG_RUNTIME_DIR, and a
//     provider's data has no budget the trimmer may cut.
//   - a BOX manifest's: in the box. Disk: /tmp/.isolation-res/<name> on
//     the box's disk scratch (refused in a memory-scratch box: there is no
//     disk in it). Memory: <BoxMemory.Dir>/res/<name>, on the box's own
//     sized tmpfs, so a database filling it is ENOSPC inside the box and
//     dies with the box (or the lease: it is removed at release). The
//     verb makes the directory itself (box code, in the box); the library
//     removes it.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

// DataDir is the manifest's data directory declaration
// (ResourceDataProvider).
func (p *manifestProvider) DataDir() (ResourceData, bool) {
	return ResourceData{Medium: p.m.DataMedium, DiskOnly: p.m.DataDiskOnly}, p.m.DataDir
}

// dataMedium decides r's data dir medium for prov: "" (no data dir), or
// the caller's (r.Medium), else the provider's default.
func dataMedium(r Resource, prov ResourceProvider) (Medium, error) {
	if err := checkMedium("resource "+r.Name+" Medium", r.Medium); err != nil {
		return "", err
	}
	var d ResourceData
	ok := false
	if dp, is := prov.(ResourceDataProvider); is {
		d, ok = dp.DataDir()
	}
	if !ok {
		if r.Medium != "" {
			return "", fmt.Errorf("isolation: resource %s: Medium %s: the provider asks for no data directory: %w", r.Name, r.Medium, ErrDenied)
		}
		return "", nil
	}
	m := mediumOf(d.Medium)
	if r.Medium != "" {
		m = mediumOf(r.Medium)
	}
	if m == MediumMemory && d.DiskOnly {
		return "", fmt.Errorf("isolation: resource %s: the provider is disk-only (a durable store): medium memory is refused: %w", r.Name, ErrDenied)
	}
	return m, nil
}

// makeDataDir makes r's data dir on medium for t: the path the provider
// is given.
func (h *LocalHost) makeDataDir(t resTarget, r Resource, key string, medium Medium) (string, error) {
	if r.Manifest != nil {
		b := t.b
		if medium == MediumMemory {
			if b.mem.Dir == "" {
				return "", memoryUnavailable(b.spec.Kind, "resource "+r.Name, b.mem.Refused)
			}
			return filepath.Join(b.mem.Dir, "res", r.Name), nil
		}
		if b.diskScratch == "" {
			return "", &UnavailableError{Kind: b.spec.Kind, Reason: fmt.Sprintf("resource %s: medium disk: the box has no disk scratch (Spec.ScratchMedium memory, or a kind without one)", r.Name)}
		}
		return filepath.Join(b.diskScratch, ".isolation-res", r.Name), nil
	}
	if medium == MediumMemory {
		return "", memoryUnavailable(KindHost, "resource "+r.Name, "a host provider's data dir would be in $XDG_RUNTIME_DIR, RAM shared with the login session's sockets and with no budget to cut it back: use a box manifest (its memory data dir is the box's own sized tmpfs), or disk")
	}
	if h.cfg.StateDir == "" {
		return "", fmt.Errorf("isolation: resource %s: a host provider's data dir is under StateDir, and none is set", r.Name)
	}
	dir := filepath.Join(h.cfg.StateDir, "resource-data", key)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("isolation: resource %s: its data dir: %w", r.Name, err)
	}
	return dir, nil
}

// dropData removes hr's data dir once its resource is gone: in the box
// (while its agent lives: else the box's own cleanup took it), or on the
// host.
func (h *LocalHost) dropData(b *localBox, hr *heldRes) {
	if hr.dataDir == "" {
		return
	}
	if hr.boxRun {
		if b != nil && !b.agentGone() {
			_ = b.scope.Remove(context.Background(), hr.dataDir, true)
		}
		return
	}
	_ = removeScratch(hr.dataDir)
}
