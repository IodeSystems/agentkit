package isolation

// The host's own part of a keep-boxes handover (handover.go, design §17):
// what a LocalHost holds for a box beside its driver's processes, written
// down by Handover and taken up again by AdoptLocalHost.
//
//   - The instance. A LocalHost is an instance (resourcestate.go): its id
//     names its persisted resource handles and every ResourceKey, and its
//     flock says it is alive to a peer's reaper. The successor IS the same
//     instance: the id is carried, and the lock's descriptor is dup'd
//     across the exec (an flock belongs to the open file), so there is no
//     moment where the instance looks dead. The docker driver's instance
//     is the same story (its containers carry its id and lock path as
//     labels, and a peer's reapDead rm -f's a dead instance's).
//   - Workspaces: the spec, the agent's answer, and each grant as it was
//     granted. A grant's Release is a closure of the provider's, so a
//     provider whose grants give something back must re-bind one in the
//     successor (LeaseAdopter); one that cannot is refused before anything
//     changes. Grant.Secrets are not carried (never marshaled): they were
//     delivered into the box at the workspace's start, and only the box
//     agent uses them after.
//   - GPU holds: the box's cards, back in the successor's ledger.
//   - Resources: every held resource with its handle, facts (less
//     Secrets, delivered into the box at acquire), TTL and deadline. The
//     timers stop when the link is frozen (no heartbeat or extension can
//     arrive after) and are set again from the same absolute deadlines: an
//     expiry that fell inside the handover runs at once in the successor,
//     never later than it would have. The provider is the registration's
//     (by name, in the successor's config: a registration that is gone
//     there is a box not adopted) or the box's own manifest.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

// LeaseAdopter is optional for a LeaseProvider: it re-binds a grant it
// made, in a keep-boxes handover's successor (the same process, exec'd:
// the grant as it was granted, less Secrets), and returns the grant's
// Release. A provider whose grants have a Release and that is not one
// makes a box with such a workspace refused at CanHandOver.
type LeaseAdopter interface {
	AdoptGrant(ctx context.Context, g Grant) (release func(ctx context.Context) error, err error)
}

// wsCarry is one workspace in a handover.
type wsCarry struct {
	Spec   WorkspaceSpec `json:"spec"`
	Info   WorkspaceInfo `json:"info"`
	Grants []Grant       `json:"grants,omitempty"`
	// HasRelease says which grants had a Release to re-bind.
	HasRelease []bool      `json:"has_release,omitempty"`
	At         []time.Time `json:"at,omitempty"`
}

// resCarry is one held resource in a handover.
type resCarry struct {
	Name      string         `json:"name"`
	Reg       string         `json:"reg,omitempty"`
	Phase     string         `json:"phase,omitempty"`
	BoxRun    bool           `json:"box_run,omitempty"`
	Manifest  *Manifest      `json:"manifest,omitempty"`
	Handle    ResourceHandle `json:"handle"`
	Facts     ResourceFacts  `json:"facts"`
	Ready     bool           `json:"ready"`
	DataDir   string         `json:"data_dir,omitempty"`
	Acquired  time.Time      `json:"acquired"`
	TTL       time.Duration  `json:"ttl,omitempty"`
	Expires   time.Time      `json:"expires,omitzero"`
	OnExpire  string         `json:"on_expire,omitempty"`
	Grace     time.Duration  `json:"grace,omitempty"`
	MaxTTL    time.Duration  `json:"max_ttl,omitempty"`
	LastUsage ResourceUsage  `json:"last_usage"`
	// Frozen is when its timers stopped: a successor that finds the
	// resource.expiring moment passed since says it then.
	Frozen time.Time `json:"frozen"`
}

// freeze stops the box's resource timers (its TTLs and the usage sample)
// and writes the resources down. A thaw (rearm) or the successor sets
// them again.
func (r *boxResHost) freeze(box string) ([]resCarry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sample != nil {
		r.sample()
		r.sample = nil
	}
	var out []resCarry
	var err error
	now := time.Now()
	for _, hr := range r.order {
		for _, stop := range hr.timers {
			stop()
		}
		hr.timers = nil
		if hr.expiring && err == nil {
			err = fmt.Errorf("box %s: resource %s: its expiry has begun", box, hr.name)
		}
		out = append(out, resCarry{Name: hr.name, Reg: hr.reg, Phase: hr.phase, BoxRun: hr.boxRun, Manifest: hr.manifest,
			Handle: hr.handle, Facts: hr.facts, Ready: hr.ready, DataDir: hr.dataDir, Acquired: hr.acquired, TTL: hr.ttl,
			Expires: hr.expires, OnExpire: hr.onExpire, Grace: hr.grace, MaxTTL: hr.maxTTL, LastUsage: hr.lastUsage, Frozen: now})
	}
	return out, err
}

// rearm sets the box's resource timers again (a thaw).
func (h *LocalHost) rearm(b *localBox) {
	b.res.mu.Lock()
	defer b.res.mu.Unlock()
	for _, hr := range b.res.order {
		if !hr.expiring {
			h.armTimers(b, hr)
		}
	}
	if b.res.sample == nil && len(b.res.held) > 0 {
		h.armSample(b)
	}
}

// resourcesAdoptable checks that every resource of bh has its provider
// here: a registration of the successor's config, or the box's manifest.
func (h *LocalHost) resourcesAdoptable(bh BoxHandover) error {
	for _, rc := range bh.Resources {
		switch {
		case rc.BoxRun && rc.Manifest == nil:
			return fmt.Errorf("isolation: box %s: resource %s: a box-run resource with no manifest", bh.ID, rc.Name)
		case !rc.BoxRun:
			if _, ok := h.cfg.Policy.Resources[rc.Reg]; !ok {
				return fmt.Errorf("isolation: box %s: resource %s: no registration %q on this host", bh.ID, rc.Name, rc.Reg)
			}
		}
	}
	return nil
}

// adoptResources takes bh's resources up for b (resourcesAdoptable
// passed): held, their timers set from the carried deadlines, the sample
// running.
func (h *LocalHost) adoptResources(b *localBox, rcs []resCarry) {
	if len(rcs) == 0 {
		return
	}
	var late []resCarry
	b.res.mu.Lock()
	now := h.clk.Now()
	for _, rc := range rcs {
		hr := &heldRes{name: rc.Name, reg: rc.Reg, phase: rc.Phase, boxRun: rc.BoxRun, manifest: rc.Manifest, handle: rc.Handle,
			facts: rc.Facts, ready: rc.Ready, dataDir: rc.DataDir, acquired: rc.Acquired, ttl: rc.TTL, expires: rc.Expires,
			onExpire: rc.OnExpire, grace: rc.Grace, maxTTL: rc.MaxTTL, lastUsage: rc.LastUsage}
		if rc.BoxRun {
			hr.prov = boxManifestProvider(rc.Name, *rc.Manifest, b.scope)
		} else {
			hr.prov = h.cfg.Policy.Resources[rc.Reg].Provider
		}
		b.res.held[hr.name] = hr
		b.res.order = append(b.res.order, hr)
		h.armTimers(b, hr)
		if !rc.Expires.IsZero() {
			// The expiring moment fell inside the handover: say it now.
			lead := rc.Expires.Add(-expiringLead(rc.TTL))
			if rc.Frozen.Before(lead) && !now.Before(lead) && now.Before(rc.Expires) {
				late = append(late, rc)
			}
		}
	}
	h.armSample(b)
	b.res.mu.Unlock()
	for _, rc := range late {
		h.resEvent(b.target(), "resource.expiring", ResourceNotice{Name: rc.Name, At: rc.Expires})
	}
}

// adoptWorkspaces takes bh's workspaces up for b: each grant re-bound by
// its provider (LeaseAdopter). One that cannot be (the provider is gone
// from this host, or AdoptGrant fails) is kept with no Release and said
// as lease.handover-lost: the box and its workspace run on, and the event
// names what this host can no longer give back.
func (h *LocalHost) adoptWorkspaces(b *localBox, wcs []wsCarry) {
	for _, wc := range wcs {
		w := &hostWorkspace{RemoteScope: &RemoteScope{mux: b.scope.mux, parent: b.scope, ws: wc.Spec.Name},
			b: b, spec: wc.Spec, info: wc.Info}
		for i := range wc.Grants {
			g := wc.Grants[i]
			if i < len(wc.HasRelease) && wc.HasRelease[i] {
				var err error
				ad, ok := h.leases[g.Provider].(LeaseAdopter)
				if !ok {
					err = fmt.Errorf("provider %q cannot adopt a grant here", g.Provider)
				} else if g.Release, err = ad.AdoptGrant(context.Background(), g); err == nil && g.Release == nil {
					err = errors.New("AdoptGrant gave no Release")
				}
				if err != nil {
					g.Release = nil
					li := leaseInfos([]*Grant{&g}, nil, wc.Spec.Name, wc.Spec.Owner)[0]
					h.event(Event{Kind: "lease.handover-lost", Access: &Access{Box: b.id, Workspace: wc.Spec.Name, Target: err.Error()},
						Workspace: wc.Spec.Name, Lease: &li})
				}
			}
			w.held.gs = append(w.held.gs, &g)
		}
		w.held.at = slices.Clone(wc.At)
		b.ws[wc.Spec.Name] = w
		b.wsOrder = append(b.wsOrder, w)
	}
}

// rescope points b's workspaces at its scope after a thaw replaced it.
func (b *localBox) rescope(rs *RemoteScope) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, w := range b.wsOrder {
		w.RemoteScope = &RemoteScope{mux: rs.mux, parent: rs, ws: w.spec.Name}
	}
}

// adopt puts a handed-over box's holds back in the ledger.
func (l *gpuLedger) adopt(box string, hs []GPUHold) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.holds == nil {
		l.holds = map[string][]GPUHolder{}
	}
	for _, g := range hs {
		l.holds[g.UUID] = append(l.holds[g.UUID], GPUHolder{Box: box, Exclusive: g.Exclusive})
	}
}

// adoptInstance makes h the handover's instance, its docker instance
// included (on the carried lock).
func (h *LocalHost) adoptInstance(ho *Handover) {
	if ho.Host.Instance != "" {
		h.instance = ho.Host.Instance
	}
	if fd := ho.hostFd(ho.Host.DockerLock); fd >= 0 {
		h.docker.adoptInstance(ho.Host.Docker, ho.Host.DockerPath, os.NewFile(uintptr(fd), ho.Host.DockerPath), ho.Host.DockerSeq)
	}
}

// hostFd takes the host descriptor at index i of Fds, once (-1: none).
func (ho *Handover) hostFd(i int) int {
	if i < 0 || i >= len(ho.Host.Fds) || ho.Host.Fds[i] < 0 {
		return -1
	}
	fd := ho.Host.Fds[i]
	ho.Host.Fds[i] = -1
	syscall.CloseOnExec(fd)
	return fd
}

// openState is the resource state: on the carried lock when the handover
// has one, else a lock of its own.
func (h *LocalHost) openState(stateDir string, ho *Handover) (*resState, error) {
	fd := -1
	if ho != nil {
		fd = ho.hostFd(ho.Host.StateLock)
	}
	if fd < 0 {
		return openResState(stateDir, h.instance)
	}
	s := &resState{dir: filepath.Join(stateDir, "resources"), root: stateDir, instance: h.instance}
	f := os.NewFile(uintptr(fd), s.lockPath(h.instance))
	// The carried lock must be this instance's lock file in this StateDir
	// (the same inode): a successor with another StateDir never keeps an
	// unrelated lock as its own.
	var a, b syscall.Stat_t
	if err := syscall.Fstat(fd, &a); err != nil || syscall.Stat(s.lockPath(h.instance), &b) != nil || a.Ino != b.Ino || a.Dev != b.Dev {
		f.Close()
		return nil, fmt.Errorf("isolation: StateDir: the handed-over instance lock is not %s", s.lockPath(h.instance))
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		f.Close()
		return nil, fmt.Errorf("isolation: StateDir: %w", err)
	}
	s.lock = f
	return s, nil
}
