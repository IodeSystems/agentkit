package isolation

// The persisted handle and the reaper (design §4b). A host-side resource
// lives on a shared service (a database on the owner's server), so a host
// agent that crashes leaves it there unless someone remembers it. The host
// writes each handle, as the provider's Acquire returned it, to
// <StateDir>/resources/<instance>-<box>.json BEFORE the facts are returned
// (a crash between the two leaves a handle with no box, never a resource
// with no handle), and removes it once Release or Destroy has run.
//
// Liveness is real, never "not my instance" (§4's rule): each LocalHost is
// an INSTANCE (a random id per run) holding an flock on
// <StateDir>/instance-<id>.lock while it lives. The reaper, at
// NewLocalHost, takes each other instance's lock without waiting: taken,
// that instance is dead (the kernel drops a dead process's flock) and
// every handle it left is Destroyed; held, it is alive (two daemons side by
// side during a handover) and only its EXPIRED leases are reclaimed, with
// no liveness guess (the expiry is in the handle). Its file is its own to
// keep: the reaper does not write it.
//
// A Destroy that fails (the reaper's, or one after a failed release)
// leaves the entry marked Left, and the box tainted (cleanup.go): what was
// left is in the taint's ResourcesLeft, and ClearTaint Destroys it first. A
// clear whose Destroy fails stays tainted.
//
// Box-run resources are never persisted: they live in the box, and the
// box's own cleanup checks what it left.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

type resState struct {
	dir      string // <StateDir>/resources
	root     string // <StateDir>
	instance string
	lock     *os.File
	mu       sync.Mutex
}

// resFile is one box's persisted handles.
type resFile struct {
	Instance string            `json:"instance"`
	Box      string            `json:"box"`
	Owner    string            `json:"owner,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
	Handles  []resEntry        `json:"handles"`
}

type resEntry struct {
	Name    string         `json:"name"`
	Reg     string         `json:"reg"`
	Handle  ResourceHandle `json:"handle"`
	Expires time.Time      `json:"expires,omitzero"`
	Phase   string         `json:"phase,omitempty"`
	// DataDir is the library's data dir for it (resourcedata.go): removed
	// after a Destroy, the reaper's included.
	DataDir string `json:"data_dir,omitempty"`
	// Left: a Destroy failed; the box is tainted, and ClearTaint destroys
	// it first.
	Left bool `json:"left,omitempty"`
}

// openResState makes the state directory and takes this instance's lock.
func openResState(stateDir, instance string) (*resState, error) {
	dir := filepath.Join(stateDir, "resources")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("isolation: StateDir: %w", err)
	}
	s := &resState{dir: dir, root: stateDir, instance: instance}
	f, err := os.OpenFile(s.lockPath(s.instance), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("isolation: StateDir: instance lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("isolation: StateDir: instance lock: %w", err)
	}
	fmt.Fprintf(f, "%d\n", os.Getpid())
	s.lock = f
	return s, nil
}

func (s *resState) lockPath(instance string) string {
	return filepath.Join(s.root, "instance-"+instance+".lock")
}

func (s *resState) close() {
	if s == nil || s.lock == nil {
		return
	}
	_ = os.Remove(s.lock.Name())
	_ = s.lock.Close()
	s.lock = nil
}

func (s *resState) path(instance, box string) string {
	return filepath.Join(s.dir, instance+"-"+box+".json")
}

func readResFile(path string) (resFile, error) {
	var f resFile
	b, err := os.ReadFile(path)
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(b, &f)
}

func writeResFile(path string, f resFile) error {
	if len(f.Handles) == 0 {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Dir(path), filepath.Base(path), b)
}

// put records e for box (replacing an entry of the same name).
func (s *resState) put(box, owner string, labels map[string]string, e resEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.path(s.instance, box)
	f, err := readResFile(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f.Instance, f.Box, f.Owner, f.Labels = s.instance, box, owner, labels
	f.Handles = slices.DeleteFunc(f.Handles, func(x resEntry) bool { return x.Name == e.Name })
	f.Handles = append(f.Handles, e)
	return writeResFile(p, f)
}

// update changes box's entry named name; drop removes it.
func (s *resState) update(box, name string, fn func(*resEntry) (keep bool)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.path(s.instance, box)
	f, err := readResFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var out []resEntry
	for _, e := range f.Handles {
		if e.Name == name && !fn(&e) {
			continue
		}
		out = append(out, e)
	}
	f.Handles = out
	return writeResFile(p, f)
}

func (s *resState) drop(box, name string) error {
	if s == nil {
		return nil
	}
	return s.update(box, name, func(*resEntry) bool { return false })
}

func (s *resState) markLeft(box, name string) error {
	if s == nil {
		return nil
	}
	return s.update(box, name, func(e *resEntry) bool { e.Left = true; return true })
}

func (s *resState) setExpires(box, name string, at time.Time) error {
	if s == nil {
		return nil
	}
	return s.update(box, name, func(e *resEntry) bool { e.Expires = at; return true })
}

// files is every persisted box file.
func (s *resState) files() []string {
	ps, _ := filepath.Glob(filepath.Join(s.dir, "*.json"))
	slices.Sort(ps)
	return ps
}

// alive says whether instance still holds its lock. A lock file that is
// not there is a dead instance's (its host closed, or the file went).
func (s *resState) alive(instance string) bool {
	if instance == s.instance {
		return true
	}
	f, err := os.OpenFile(s.lockPath(instance), os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return true
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}

// reapResources is the reaper (NewLocalHost): a dead instance's handles
// destroyed, a live one's expired leases reclaimed. What a Destroy could
// not remove taints the host, its entry kept for ClearTaint.
func (h *LocalHost) reapResources(ctx context.Context) {
	s := h.state
	now := h.clk.Now()
	for _, p := range s.files() {
		f, err := readResFile(p)
		if err != nil || f.Instance == s.instance {
			continue
		}
		alive := s.alive(f.Instance)
		var keep []resEntry
		var rep []ResourceRelease
		var left []string
		newlyLeft := false
		for _, e := range f.Handles {
			expired := !e.Expires.IsZero() && !now.Before(e.Expires)
			if alive && !expired {
				keep = append(keep, e)
				continue
			}
			reg, ok := h.cfg.Policy.Resources[e.Reg]
			var derr error
			if !ok {
				derr = fmt.Errorf("no registration %q on this host to destroy it with", e.Reg)
			} else {
				derr = reg.Provider.Destroy(ctx, e.Handle)
			}
			h.event(Event{Kind: "resource.reaped", Access: &Access{Box: f.Box, Owner: f.Owner}, Resource: &ResourceNotice{Name: e.Name, Labels: f.Labels, Reason: reapReason(alive), Error: errText(derr)}})
			if derr == nil {
				if e.DataDir != "" {
					_ = removeScratch(e.DataDir)
				}
				continue
			}
			if !e.Left {
				newlyLeft = true
			}
			e.Left = true
			keep = append(keep, e)
			rep = append(rep, ResourceRelease{Name: e.Name, Error: "reaped: destroy: " + derr.Error()})
			left = append(left, e.Name)
		}
		if alive {
			// Its file is its own; a reclaimed lease's Release there finds
			// it gone (Destroy is idempotent).
			if newlyLeft {
				h.taintResources(Taint{Box: f.Box, Owner: f.Owner, Labels: f.Labels}, rep, left)
			}
			continue
		}
		s.mu.Lock()
		f.Handles = keep
		_ = writeResFile(p, f)
		s.mu.Unlock()
		if len(keep) == 0 {
			_ = os.Remove(s.lockPath(f.Instance))
		}
		if newlyLeft {
			h.taintResources(Taint{Box: f.Box, Owner: f.Owner, Labels: f.Labels}, rep, left)
		}
	}
}

func reapReason(alive bool) string {
	if alive {
		return "expired"
	}
	return "dead instance"
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// taintResources taints the host for box's resources that could not be
// destroyed.
func (h *LocalHost) taintResources(of Taint, rel []ResourceRelease, left []string) error {
	rep := CleanupReport{Box: of.Box, NotChecked: slices.Clone(AllChecks), Resources: rel, ResourcesLeft: left}
	return h.taint(of, rep)
}

// destroyLeft is ClearTaint's first step: every resource box left (entries
// marked Left, in any instance's file) destroyed. Any failure keeps the
// taint.
func (h *LocalHost) destroyLeft(ctx context.Context, box string) error {
	s := h.state
	if s == nil {
		return nil
	}
	var errs []error
	for _, p := range s.files() {
		s.mu.Lock()
		f, err := readResFile(p)
		s.mu.Unlock()
		if err != nil || f.Box != box {
			continue
		}
		var keep []resEntry
		changed := false
		for _, e := range f.Handles {
			if !e.Left {
				keep = append(keep, e)
				continue
			}
			reg, ok := h.cfg.Policy.Resources[e.Reg]
			var derr error
			if !ok {
				derr = fmt.Errorf("no registration %q on this host to destroy it with", e.Reg)
			} else {
				derr = reg.Provider.Destroy(ctx, e.Handle)
			}
			if derr != nil {
				errs = append(errs, fmt.Errorf("resource %s: destroy: %w", e.Name, derr))
				keep = append(keep, e)
				continue
			}
			if e.DataDir != "" {
				_ = removeScratch(e.DataDir)
			}
			changed = true
		}
		if changed {
			s.mu.Lock()
			// Re-read: a live box's own entries may have changed meanwhile.
			cur, err := readResFile(p)
			if err == nil {
				cur.Handles = slices.DeleteFunc(cur.Handles, func(x resEntry) bool {
					return x.Left && !slices.ContainsFunc(keep, func(k resEntry) bool { return k.Name == x.Name })
				})
				_ = writeResFile(p, cur)
			}
			s.mu.Unlock()
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("isolation: clear taint %s: what it left could not be destroyed, so it stays tainted: %w", box, errors.Join(errs...))
	}
	return nil
}
