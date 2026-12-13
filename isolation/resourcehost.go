package isolation

// The host agent's half of box resources (design §4b): providers run HERE,
// never in a client, and a box never reaches a host-side one. This file is
// the lifecycle: the gate, the queue at capacity, Check until ready, the
// delivery into the box (resourceagent.go), TTL and expiry, usage samples,
// the release order, and the Box and Host calls.
//
// Order at Acquire (host.go):
//
//  1. Every registration a Spec names is gated as OpHostResource before
//     anything runs (the caller is the box's holder; the Authorizer, when
//     set, is asked about each).
//  2. PRESTART resources are acquired before the box starts, each Checked
//     until ready (bounded by Acquire's ctx); their facts' Mounts join the
//     box's Spec and the pick runs again, so they pass the same narrowing
//     as Spec.Mounts. Any failure destroys what was made and fails closed.
//  3. The box starts; RUNTIME resources are acquired in Spec order before
//     Acquire returns (so before Main), each Checked until ready (bounded
//     by the provider's ReadyTimeout) and delivered. Any failure releases
//     the box, and everything with it.
//
// Order at Release: runtime resources (newest first; each one's execs
// killed first, as Force), then the box, then prestart resources, so a
// mounted resource is never released while mounted. Each outcome is in the
// report (CleanupReport.Resources); a failed Release makes it dirty and
// Destroy runs at once; what Destroy could not remove is ResourcesLeft.
//
// Every handle of a host-side provider is persisted (resourcestate.go)
// before its facts are returned, and dropped once it is released or
// destroyed.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// resClock is the clock TTLs, retries and samples run on (a test's moves
// by hand).
type resClock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}

// DefaultResourceSample is LocalHostConfig.ResourceSample's 0.
const DefaultResourceSample = 60 * time.Second

// heldRes is one resource a box holds.
type heldRes struct {
	name     string
	reg      string // the registration; "" for a box-run manifest
	phase    string
	prov     ResourceProvider
	boxRun   bool
	manifest *Manifest // a box-run one's (a handover's successor makes its provider again)
	handle   ResourceHandle
	facts    ResourceFacts // Secrets included: delivered into the box only
	ready    bool
	dataDir  string // the library's (resourcedata.go); "" none
	acquired time.Time

	// Under the box's res.mu:
	ttl       time.Duration
	expires   time.Time
	onExpire  string
	grace     time.Duration
	maxTTL    time.Duration
	timers    []func() bool
	lastUsage ResourceUsage
	// expiring is set, once and for good, when the expiry at expires
	// begins (expire): from then an extension is refused (ErrGone), so an
	// Extend that returned success always means the resource lives to the
	// expiry it returned, never "torn down anyway" by an expiry already
	// on its way.
	expiring bool
}

// boxResHost is a box's resources at the host.
type boxResHost struct {
	mu      sync.Mutex
	held    map[string]*heldRes
	order   []*heldRes
	pending map[string]*resWaiter
	locks   map[string]*sync.Mutex
	closed  bool
	sample  func() bool
	// ctx ends at the box's release: a queued acquire on it gives up.
	ctx    context.Context
	cancel context.CancelFunc
}

func newBoxResHost() *boxResHost {
	ctx, cancel := context.WithCancel(context.Background())
	return &boxResHost{held: map[string]*heldRes{}, pending: map[string]*resWaiter{}, locks: map[string]*sync.Mutex{}, ctx: ctx, cancel: cancel}
}

// lock is name's lock: one acquire, release or clean of a name at a time.
func (r *boxResHost) lock(name string) func() {
	r.mu.Lock()
	l := r.locks[name]
	if l == nil {
		l = &sync.Mutex{}
		r.locks[name] = l
	}
	r.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// resTarget is the box a resource is made for (a prestart one's box has not
// started: b is nil).
type resTarget struct {
	id        string
	owner     string
	via       string // the box's fleet manager link (localBox.via)
	labels    map[string]string
	hostPorts []int
	b         *localBox
}

// resQueue is one registration's FIFO of acquires at capacity, and its
// last hold times (EstWait).
type resQueue struct {
	waiters []*resWaiter
	holds   []time.Duration
}

type resWaiter struct {
	box, name  string
	since      time.Time
	wake       chan struct{}
	retryAfter time.Duration
}

const keepHolds = 8

func (h *LocalHost) queue(reg string) *resQueue {
	q := h.rq[reg]
	if q == nil {
		q = &resQueue{}
		h.rq[reg] = q
	}
	return q
}

// poke wakes reg's queue head: a slot may be free.
func (h *LocalHost) poke(reg string) {
	h.rqMu.Lock()
	defer h.rqMu.Unlock()
	if q := h.rq[reg]; q != nil && len(q.waiters) > 0 {
		select {
		case q.waiters[0].wake <- struct{}{}:
		default:
		}
	}
}

// held records a release's hold time for reg's estimate.
func (h *LocalHost) heldFor(reg string, d time.Duration) {
	h.rqMu.Lock()
	q := h.queue(reg)
	q.holds = append(q.holds, d)
	if len(q.holds) > keepHolds {
		q.holds = q.holds[len(q.holds)-keepHolds:]
	}
	h.rqMu.Unlock()
	h.poke(reg)
}

// position is w's place in reg's queue (1 = next) and its estimate: the
// provider's RetryAfter, else the mean of the last holds. Under rqMu.
func (q *resQueue) position(w *resWaiter) (int, time.Duration) {
	pos := slices.Index(q.waiters, w) + 1
	if w.retryAfter > 0 {
		return pos, w.retryAfter
	}
	if len(q.holds) == 0 {
		return pos, 0
	}
	var sum time.Duration
	for _, d := range q.holds {
		sum += d
	}
	return pos, sum / time.Duration(len(q.holds))
}

// resEvent is a resource event: to OnEvent, and into the box's record when
// the box runs.
func (h *LocalHost) resEvent(t resTarget, kind string, n ResourceNotice) {
	if n.Labels == nil {
		n.Labels = maps.Clone(t.labels)
	}
	ev := Event{Kind: kind, Access: &Access{Box: t.id, Owner: t.owner}, Resource: &n, Time: h.clk.Now()}
	h.event(ev)
	if t.b != nil && t.b.scope != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = t.b.scope.Peer().Call(ctx, "res.record", resRecordParams{Event: ev}, nil)
		cancel()
	}
}

// acquireQueued is the provider's Acquire, queued FIFO per registration at
// capacity: only the queue's head asks again, when a holder's Release or
// Destroy frees a slot or at the provider's RetryAfter, until ctx (or the
// box's release) ends. A newcomer finding a queue joins it without asking:
// a freed slot is the head's.
func (h *LocalHost) acquireQueued(ctx context.Context, t resTarget, reg string, prov ResourceProvider, req ResourceRequest, noWait bool) (ResourceHandle, ResourceFacts, error) {
	var w *resWaiter
	var stopRetry func() bool
	done := func(reason string) {
		if w == nil {
			return
		}
		h.rqMu.Lock()
		q := h.queue(reg)
		q.waiters = slices.DeleteFunc(q.waiters, func(x *resWaiter) bool { return x == w })
		h.rqMu.Unlock()
		if t.b != nil {
			t.b.res.mu.Lock()
			delete(t.b.res.pending, t.name(req))
			t.b.res.mu.Unlock()
		}
		h.resEvent(t, "resource.dequeued", ResourceNotice{Name: req.Name, Reason: reason})
		h.poke(reg) // the next head tries now
		w = nil
	}
	boxCtx := context.Background()
	if t.b != nil {
		boxCtx = t.b.res.ctx
	}
	for {
		if stopRetry != nil {
			stopRetry()
			stopRetry = nil
		}
		head := true
		if reg != "" {
			h.rqMu.Lock()
			q := h.queue(reg)
			queued := false
			if w == nil && len(q.waiters) > 0 && !noWait {
				w, queued = h.enqueue(t, q, req, 0), true
			}
			head = w == nil || (len(q.waiters) > 0 && q.waiters[0] == w)
			if w == nil && noWait && len(q.waiters) > 0 {
				pos := len(q.waiters) + 1
				h.rqMu.Unlock()
				return nil, ResourceFacts{}, &AtCapacityError{Name: req.Name, Position: pos}
			}
			var pos int
			var est time.Duration
			if queued {
				pos, est = q.position(w)
			}
			h.rqMu.Unlock()
			if queued {
				h.resEvent(t, "resource.queued", ResourceNotice{Name: req.Name, Position: pos, EstWait: est})
			}
		}
		if head {
			hd, f, err := prov.Acquire(ctx, req)
			var ac *AtCapacityError
			if !errors.As(err, &ac) {
				if err != nil {
					done("refused")
					return nil, ResourceFacts{}, err
				}
				if w != nil {
					done("granted")
					h.resEvent(t, "resource.started", ResourceNotice{Name: req.Name})
				}
				return hd, f, nil
			}
			e := *ac
			e.Name = req.Name
			if noWait || reg == "" {
				if e.Position == 0 {
					e.Position = 1
				}
				return nil, ResourceFacts{}, &e
			}
			h.rqMu.Lock()
			q := h.queue(reg)
			first := w == nil
			if first {
				w = h.enqueue(t, q, req, e.RetryAfter)
			} else {
				w.retryAfter = e.RetryAfter
			}
			pos, est := q.position(w)
			h.rqMu.Unlock()
			if e.RetryAfter > 0 {
				wake := w.wake
				stopRetry = h.clk.AfterFunc(e.RetryAfter, func() {
					select {
					case wake <- struct{}{}:
					default:
					}
				})
			}
			// Said once the retry is set: a watcher that acts on it finds
			// the queue as it says.
			if first {
				h.resEvent(t, "resource.queued", ResourceNotice{Name: req.Name, Position: pos, EstWait: est})
			}
		}
		select {
		case <-w.wake:
		case <-ctx.Done():
			if stopRetry != nil {
				stopRetry()
			}
			done("ctx")
			return nil, ResourceFacts{}, fmt.Errorf("isolation: resource %s: gave up waiting at capacity: %w", req.Name, ctx.Err())
		case <-boxCtx.Done():
			if stopRetry != nil {
				stopRetry()
			}
			done("ctx")
			return nil, ResourceFacts{}, fmt.Errorf("isolation: resource %s: the box was released while it waited: %w", req.Name, ErrGone)
		}
	}
}

func (t resTarget) name(req ResourceRequest) string { return req.Name }

// enqueue joins q (under rqMu); the caller says so (resource.queued, with
// the place and estimate a pending HeldResource shows).
func (h *LocalHost) enqueue(t resTarget, q *resQueue, req ResourceRequest, retryAfter time.Duration) *resWaiter {
	w := &resWaiter{box: t.id, name: req.Name, since: h.clk.Now(), wake: make(chan struct{}, 1), retryAfter: retryAfter}
	q.waiters = append(q.waiters, w)
	if t.b != nil {
		t.b.res.mu.Lock()
		t.b.res.pending[req.Name] = w
		t.b.res.mu.Unlock()
	}
	return w
}

// gateResource is OpHostResource on t: the owner or the box's holder,
// Sideways otherwise (so denied without an Authorizer), the Authorizer
// asked whenever it is set. Recorded, allowed or denied.
func (h *LocalHost) gateResource(ctx context.Context, t resTarget, target string, params map[string]string) error {
	who := IdentityFrom(ctx)
	a := Access{Who: who, Link: linkFrom(ctx), Op: OpHostResource, Box: t.id, Target: target, Owner: t.owner,
		Sideways: !(who.Owner || t.owner == "" || who.ID == t.owner), TargetLabels: t.labels, Params: maps.Clone(params)}
	if t.b != nil {
		a.TargetGuarantees, a.TargetProvided = t.b.pv.Guarantees, t.b.provided()
	}
	err := authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions, a)
	ev := Event{Kind: "access", Access: &a}
	if err != nil {
		ev.Denied = err.Error()
	}
	h.event(ev)
	return err
}

// providerFor is r's provider: its registration's, or its box manifest run
// in the box's scope.
func (h *LocalHost) providerFor(t resTarget, r Resource) (ResourceProvider, *ResourceRegistration, error) {
	if r.Manifest != nil {
		if t.b == nil {
			return nil, nil, fmt.Errorf("isolation: resource %s: a box manifest needs a running box", r.Name)
		}
		return boxManifestProvider(r.Name, *r.Manifest, t.b.scope), nil, nil
	}
	reg, ok := h.cfg.Policy.Resources[r.Name]
	if !ok {
		return nil, nil, fmt.Errorf("isolation: resource %s: no such registration on this host (HostPolicy.Resources): %w", r.Name, ErrNotFound)
	}
	return reg.Provider, &reg, nil
}

// makeResource acquires r for t: the provider's Acquire (queued at
// capacity), the handle persisted, then Check until ready. It does not
// deliver the facts. Every failure after the provider made something
// destroys it.
func (h *LocalHost) makeResource(ctx context.Context, t resTarget, r Resource) (*heldRes, error) {
	prov, reg, err := h.providerFor(t, r)
	if err != nil {
		return nil, err
	}
	if err := checkResourceParams(r, reg, r.Manifest, t.hostPorts); err != nil {
		return nil, err
	}
	ttl, err := resourceTTL(r.Name, r.TTL, reg)
	if err != nil {
		return nil, err
	}
	req := ResourceRequest{Box: t.id, Name: r.Name, Key: ResourceKey(t.owner, h.boxKey(t.id), r.Name),
		Owner: t.owner, Labels: maps.Clone(t.labels), Params: maps.Clone(r.Params)}
	regName := ""
	if reg != nil {
		req.Config = reg.Config
		regName = r.Name
	}
	if req.Medium, err = dataMedium(r, prov); err != nil {
		return nil, err
	}
	if req.Medium != "" {
		if req.DataDir, err = h.makeDataDir(t, r, req.Key, req.Medium); err != nil {
			return nil, err
		}
	}
	gone := &heldRes{boxRun: r.Manifest != nil, dataDir: req.DataDir}
	// A provider that can name its handle before Acquire runs (the
	// manifest provider: its handle is the request) has it persisted
	// first, so an Acquire killed midway, host and all, is a handle the
	// reaper destroys and not a half-made object nobody remembers. An
	// Acquire that fails is destroyed the same way: what it made before it
	// failed is its, keyed by Key.
	var pre ResourceHandle
	if ph, ok := prov.(ResourcePreHandler); ok && r.Manifest == nil && h.state != nil {
		pre = ph.PreHandle(req)
		if err := h.state.put(t.id, t.owner, t.labels, resEntry{Name: r.Name, Reg: regName, Handle: pre, Phase: r.Phase, DataDir: req.DataDir}); err != nil {
			h.dropData(t.b, gone)
			return nil, fmt.Errorf("isolation: resource %s: persist its handle: %w", r.Name, err)
		}
	}
	hd, facts, err := h.acquireQueued(ctx, t, regName, prov, req, r.NoWait)
	if err != nil {
		if pre != nil {
			if derr := prov.Destroy(context.WithoutCancel(ctx), pre); derr != nil {
				_ = h.state.markLeft(t.id, r.Name)
				_ = h.taintResources(Taint{Box: t.id, Owner: t.owner, Labels: t.labels, Via: t.via},
					[]ResourceRelease{{Name: r.Name, Error: err.Error() + "; destroy: " + derr.Error()}}, []string{r.Name})
				return nil, errors.Join(err, fmt.Errorf("isolation: resource %s: destroy: %w", r.Name, derr))
			}
			_ = h.state.drop(t.id, r.Name)
		}
		// Destroyed, or never made (no handle to destroy): its data dir is
		// the library's and goes too. One whose Destroy failed stays, with
		// its Left entry, for the reaper or ClearTaint.
		h.dropData(t.b, gone)
		return nil, err
	}
	hr := &heldRes{name: r.Name, reg: regName, phase: r.Phase, prov: prov, boxRun: r.Manifest != nil, manifest: r.Manifest, handle: hd, facts: facts, dataDir: req.DataDir,
		acquired: h.clk.Now(), ttl: ttl, onExpire: OnExpireTaint, grace: DefaultResourceGrace}
	if reg != nil {
		hr.maxTTL = reg.MaxTTL
		if reg.OnExpire != "" {
			hr.onExpire = reg.OnExpire
		}
		if reg.Grace > 0 {
			hr.grace = reg.Grace
		}
	}
	if ttl > 0 {
		hr.expires = hr.acquired.Add(ttl)
	}
	destroy := func(cause error) error {
		if derr := prov.Destroy(context.WithoutCancel(ctx), hd); derr != nil {
			if !hr.boxRun && h.state != nil {
				_ = h.state.markLeft(t.id, r.Name)
				_ = h.taintResources(Taint{Box: t.id, Owner: t.owner, Labels: t.labels, Via: t.via},
					[]ResourceRelease{{Name: r.Name, Error: cause.Error() + "; destroy: " + derr.Error()}}, []string{r.Name})
			}
			return errors.Join(cause, fmt.Errorf("isolation: resource %s: destroy: %w", r.Name, derr))
		}
		_ = h.state.drop(t.id, r.Name)
		h.dropData(t.b, hr)
		return cause
	}
	if !hr.boxRun {
		// Before anything else: a crash from here leaves a handle the
		// reaper destroys, never a resource nobody remembers.
		if h.state == nil {
			return nil, destroy(fmt.Errorf("isolation: resource %s: no StateDir to persist its handle", r.Name))
		}
		if err := h.state.put(t.id, t.owner, t.labels, resEntry{Name: r.Name, Reg: regName, Handle: hd, Expires: hr.expires, Phase: r.Phase, DataDir: hr.dataDir}); err != nil {
			return nil, destroy(fmt.Errorf("isolation: resource %s: persist its handle: %w", r.Name, err))
		}
	}
	if err := checkFacts(r.Name, facts); err != nil {
		return nil, destroy(err)
	}
	if r.Phase != PhasePrestart && len(facts.Mounts) > 0 {
		return nil, destroy(fmt.Errorf("isolation: resource %s: a runtime resource's facts carry Mounts, and a running box takes no new bind (make it prestart): %w", r.Name, ErrDenied))
	}
	if err := h.waitReady(ctx, prov, hd, r); err != nil {
		return nil, destroy(err)
	}
	hr.ready = true
	hr.facts.TTL, hr.facts.Expires = ttl, hr.expires
	hr.facts.AppliesTo = AppliesToNewExecs
	return hr, nil
}

// boxKey is a box's host-unique identity for its Key (ResourceKey): box ids
// restart at box-1 with every run.
func (h *LocalHost) boxKey(id string) string { return h.instance + "/" + id }

// waitReady is Check until ready: a prestart resource bounded by
// Acquire's ctx, a runtime one by the provider's ReadyTimeout as well.
// Never ready fails with the last reason.
func (h *LocalHost) waitReady(ctx context.Context, prov ResourceProvider, hd ResourceHandle, r Resource) error {
	if r.Phase != PhasePrestart {
		t := DefaultReadyTimeout
		if rt, ok := prov.(interface{ readyTimeout() time.Duration }); ok {
			t = rt.readyTimeout()
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t)
		defer cancel()
	}
	wait := 20 * time.Millisecond
	reason := ""
	for {
		ready, why, err := prov.Check(ctx, hd)
		if err == nil && ready {
			return nil
		}
		if err != nil {
			why = err.Error()
		}
		if why != "" {
			reason = why
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			if reason == "" {
				reason = "never ready"
			}
			return fmt.Errorf("isolation: resource %s is not ready: %s: %w", r.Name, reason, ctx.Err())
		case <-t.C:
		}
		if wait < time.Second {
			wait *= 2
		}
	}
}

// deliver hands hr's facts to the box (res.set) and records it held.
func (h *LocalHost) deliver(ctx context.Context, b *localBox, hr *heldRes) error {
	in := resSetParams{Name: hr.name, Env: hr.facts.Env, Secrets: hr.facts.Secrets}
	if err := b.scope.Peer().Call(ctx, "res.set", in, nil); err != nil {
		return fmt.Errorf("isolation: resource %s: deliver it into the box: %w", hr.name, err)
	}
	return nil
}

// hold makes hr the box's: its timers set, the sampler running.
func (h *LocalHost) hold(b *localBox, hr *heldRes) error {
	b.res.mu.Lock()
	if b.res.closed {
		b.res.mu.Unlock()
		return fmt.Errorf("isolation: box %s: %w", b.id, ErrGone)
	}
	b.res.held[hr.name] = hr
	b.res.order = append(b.res.order, hr)
	h.armTimers(b, hr)
	if b.res.sample == nil {
		h.armSample(b)
	}
	b.res.mu.Unlock()
	h.resEvent(b.target(), "resource.acquire", ResourceNotice{Name: hr.name, At: hr.expires})
	return nil
}

func (b *localBox) target() resTarget {
	return resTarget{id: b.id, owner: b.owner, via: b.via, labels: b.spec.Labels, hostPorts: b.spec.HostPorts, b: b}
}

// acquireRuntime is a runtime acquire on a running box: Spec ones at
// Acquire (gated there already), AcquireResource ones gated here.
func (h *LocalHost) acquireRuntime(ctx context.Context, b *localBox, r Resource) (ResourceFacts, error) {
	unlock := b.res.lock(r.Name)
	defer unlock()
	b.res.mu.Lock()
	if b.res.closed {
		b.res.mu.Unlock()
		return ResourceFacts{}, fmt.Errorf("isolation: box %s: %w", b.id, ErrGone)
	}
	if hr := b.res.held[r.Name]; hr != nil {
		// Idempotent per (box, name): the same facts, whatever was asked.
		f := hr.facts
		b.res.mu.Unlock()
		return publicFacts(f), nil
	}
	b.res.mu.Unlock()
	hr, err := h.makeResource(ctx, b.target(), r)
	if err != nil {
		return ResourceFacts{}, err
	}
	undo := func(cause error) (ResourceFacts, error) {
		// All or none: taken back from the box (it may have half-arrived)
		// and destroyed; a Destroy that fails taints as anywhere.
		_ = b.scope.Peer().Call(context.WithoutCancel(ctx), "res.unset", resUnsetParams{Name: hr.name, Force: true}, nil)
		rr, left := h.finish(b, hr, hr.prov.Destroy)
		if rr.OK {
			return ResourceFacts{}, cause
		}
		var lefts []string
		if left {
			lefts = []string{hr.name}
		}
		_ = h.taintResources(Taint{Box: b.id, Owner: b.owner, Labels: b.spec.Labels, Via: b.via}, []ResourceRelease{rr}, lefts)
		return ResourceFacts{}, errors.Join(cause, errors.New(rr.Error))
	}
	if err := h.deliver(ctx, b, hr); err != nil {
		return undo(err)
	}
	if err := h.hold(b, hr); err != nil {
		return undo(err)
	}
	return publicFacts(hr.facts), nil
}

// finish runs end (the provider's Release, or Destroy) on hr, Destroy at
// once when it fails, and forgets hr: its persisted handle dropped unless
// Destroy failed too (then marked Left, for ClearTaint). It does not
// taint: the caller's report does. OK is end's success.
func (h *LocalHost) finish(b *localBox, hr *heldRes, end func(context.Context, ResourceHandle) error) (ResourceRelease, bool) {
	ctx := context.Background()
	rr := ResourceRelease{Name: hr.name}
	err := end(ctx, hr.handle)
	if err != nil && hr.boxRun && b.agentGone() {
		// It lived in the box, which is gone: what it left is the box's
		// cleanup's to find (its processes, its scratch).
		err = nil
	}
	left := false
	if err != nil {
		rr.Error = err.Error()
		if derr := hr.prov.Destroy(ctx, hr.handle); derr != nil && !(hr.boxRun && b.agentGone()) {
			rr.Error += "; destroy: " + derr.Error()
			left = true
		}
	} else {
		rr.OK = true
	}
	if !hr.boxRun {
		if left {
			_ = h.state.markLeft(b.id, hr.name)
		} else {
			_ = h.state.drop(b.id, hr.name)
		}
	}
	if !left {
		h.dropData(b, hr)
	}
	b.res.mu.Lock()
	if b.res.held[hr.name] == hr {
		delete(b.res.held, hr.name)
		b.res.order = slices.DeleteFunc(b.res.order, func(x *heldRes) bool { return x == hr })
	}
	for _, stop := range hr.timers {
		stop()
	}
	hr.timers = nil
	if len(b.res.held) == 0 && b.res.sample != nil {
		b.res.sample()
		b.res.sample = nil
	}
	b.res.mu.Unlock()
	if hr.reg != "" {
		h.heldFor(hr.reg, h.clk.Now().Sub(hr.acquired))
	}
	h.resEvent(b.target(), "resource.release", ResourceNotice{Name: hr.name, Error: rr.Error})
	return rr, left
}

// agentGone says whether the box agent's link is down (the box ended).
func (b *localBox) agentGone() bool {
	select {
	case <-b.scope.Peer().Done():
		return true
	default:
		return false
	}
}

// releaseOne takes hr back from the box (ErrBusy while an exec that got it
// runs, unless force), samples its usage, and runs the provider's
// Release (Destroy at once when it fails).
func (h *LocalHost) releaseOne(ctx context.Context, b *localBox, hr *heldRes, force bool) (ResourceRelease, bool, error) {
	h.sampleOne(b, hr)
	if hr.phase != PhasePrestart && !b.agentGone() {
		err := b.scope.Peer().Call(ctx, "res.unset", resUnsetParams{Name: hr.name, Force: force}, nil)
		if errors.Is(err, ErrBusy) {
			return ResourceRelease{}, false, err
		}
		if err != nil && !b.agentGone() {
			return ResourceRelease{}, false, fmt.Errorf("isolation: resource %s: take it back from the box: %w", hr.name, err)
		}
	}
	rr, left := h.finish(b, hr, hr.prov.Release)
	return rr, left, nil
}

// releaseResource is Box.ReleaseResource: a failed release taints the box,
// as at Release.
func (h *LocalHost) releaseResource(ctx context.Context, b *localBox, name string, force bool) error {
	unlock := b.res.lock(name)
	defer unlock()
	b.res.mu.Lock()
	hr := b.res.held[name]
	b.res.mu.Unlock()
	if hr == nil {
		return fmt.Errorf("isolation: box %s holds no resource %s: %w", b.id, name, ErrNotFound)
	}
	if hr.phase == PhasePrestart {
		return fmt.Errorf("isolation: resource %s is prestart: its mounts are the box's, so it goes only after the box (Release the box): %w", name, ErrBusy)
	}
	rr, left, err := h.releaseOne(ctx, b, hr, force)
	if err != nil {
		return err
	}
	if rr.OK {
		return nil
	}
	var lefts []string
	if left {
		lefts = []string{name}
	}
	terr := h.taintResources(Taint{Box: b.id, Owner: b.owner, Labels: b.spec.Labels, Via: b.via}, []ResourceRelease{rr}, lefts)
	return errors.Join(fmt.Errorf("isolation: box %s: resource %s: %s: %w", b.id, name, rr.Error, ErrDirty), terr)
}

// cleanResource is Box.CleanResource: Clean, then Check until ready.
func (h *LocalHost) cleanResource(ctx context.Context, b *localBox, name string) error {
	unlock := b.res.lock(name)
	defer unlock()
	b.res.mu.Lock()
	hr := b.res.held[name]
	b.res.mu.Unlock()
	if hr == nil {
		return fmt.Errorf("isolation: box %s holds no resource %s: %w", b.id, name, ErrNotFound)
	}
	if err := hr.prov.Clean(ctx, hr.handle); err != nil {
		return fmt.Errorf("isolation: resource %s: clean: %w", name, err)
	}
	return h.waitReady(ctx, hr.prov, hr.handle, Resource{Name: name})
}

// releaseBoxResources is the box's release of its resources of phase:
// newest first, each forced. It returns their outcomes and what was left.
func (h *LocalHost) releaseBoxResources(b *localBox, phase string) ([]ResourceRelease, []string) {
	b.res.mu.Lock()
	var hs []*heldRes
	for _, hr := range b.res.order {
		if hr.phase == phase {
			hs = append(hs, hr)
		}
	}
	b.res.mu.Unlock()
	var out []ResourceRelease
	var left []string
	for i := len(hs) - 1; i >= 0; i-- {
		hr := hs[i]
		unlock := b.res.lock(hr.name)
		b.res.mu.Lock()
		still := b.res.held[hr.name] == hr
		b.res.mu.Unlock()
		if !still {
			unlock()
			continue
		}
		rr, l, err := h.releaseOne(context.Background(), b, hr, true)
		unlock()
		if err != nil {
			// Not even taken back: destroy it all the same.
			rr, l = h.finish(b, hr, hr.prov.Destroy)
			rr.OK, rr.Error = false, err.Error()+orEmpty(rr.Error)
		}
		out = append(out, rr)
		if l {
			left = append(left, hr.name)
		}
	}
	return out, left
}

func orEmpty(s string) string {
	if s == "" {
		return ""
	}
	return "; " + s
}

// closeResources stops new acquires on b and ends its queued ones.
func (b *localBox) closeResources() {
	b.res.mu.Lock()
	b.res.closed = true
	b.res.mu.Unlock()
	b.res.cancel()
}

// --- TTL --------------------------------------------------------------

// expiringLead is how long before expiry resource.expiring is said: the
// SHORTER of 10% of the TTL and 5 minutes.
func expiringLead(ttl time.Duration) time.Duration {
	return min(ttl/10, 5*time.Minute)
}

// armTimers sets hr's expiring and expired timers from its expires (under
// b.res.mu).
func (h *LocalHost) armTimers(b *localBox, hr *heldRes) {
	for _, stop := range hr.timers {
		stop()
	}
	hr.timers = nil
	if hr.expires.IsZero() {
		return
	}
	now := h.clk.Now()
	at := hr.expires
	lead := expiringLead(hr.ttl)
	if d := at.Sub(now) - lead; d > 0 {
		hr.timers = append(hr.timers, h.clk.AfterFunc(d, func() {
			h.resEvent(b.target(), "resource.expiring", ResourceNotice{Name: hr.name, At: at})
		}))
	}
	hr.timers = append(hr.timers, h.clk.AfterFunc(max(at.Sub(now), 0), func() { go h.expire(b, hr, at) }))
}

// expire is hr's end at its TTL (at: the expiry the timer was set for; an
// extension since moved it). It is released under the ErrBusy rules; with
// execs that got it still running, OnExpire decides: kill them and
// release, or taint the box and destroy it after Grace. A prestart
// resource is mounted: it goes with its box, which is released (kill) or
// tainted and released after Grace.
//
// The check that the expiry is still at and the mark that it has begun
// are one step under res.mu: an extension either lands first (and this
// expiry is not current: nothing happens) or finds the mark and is
// refused. There is no third order.
func (h *LocalHost) expire(b *localBox, hr *heldRes, at time.Time) {
	b.res.mu.Lock()
	current := b.res.held[hr.name] == hr && hr.expires.Equal(at) && !hr.expiring
	if current {
		hr.expiring = true
	}
	b.res.mu.Unlock()
	if !current {
		return
	}
	t := b.target()
	h.resEvent(t, "resource.expired", ResourceNotice{Name: hr.name, At: at})
	if hr.phase == PhasePrestart {
		if hr.onExpire == OnExpireKill {
			// Said before the release, which ends the box's record.
			h.resEvent(t, "resource.expired", ResourceNotice{Name: hr.name, At: at, Reason: "killed"})
			_, _ = h.release(context.Background(), b, ReleaseOptions{Discard: true}, "resource "+hr.name+" expired")
			return
		}
		_ = h.taintResources(Taint{Box: b.id, Owner: b.owner, Labels: b.spec.Labels, Via: b.via},
			[]ResourceRelease{{Name: hr.name, Error: "expired while mounted: the box is released after its grace"}}, nil)
		defer h.resEvent(t, "resource.expired", ResourceNotice{Name: hr.name, At: at, Reason: "tainted"}) // once Grace is set
		h.armGrace(b, hr, func() {
			_, _ = h.release(context.Background(), b, ReleaseOptions{Discard: true}, "resource "+hr.name+" expired")
		})
		return
	}
	unlock := b.res.lock(hr.name)
	b.res.mu.Lock()
	current = b.res.held[hr.name] == hr // a release may have run meanwhile
	b.res.mu.Unlock()
	if !current {
		unlock()
		return
	}
	rr, left, err := h.releaseOne(context.Background(), b, hr, false)
	if errors.Is(err, ErrBusy) {
		if hr.onExpire == OnExpireKill {
			rr, left, err = h.releaseOne(context.Background(), b, hr, true)
			unlock()
			h.expired(b, hr, rr, left, err, "killed")
			return
		}
		unlock()
		_ = h.taintResources(Taint{Box: b.id, Owner: b.owner, Labels: b.spec.Labels, Via: b.via},
			[]ResourceRelease{{Name: hr.name, Error: "expired with execs still running: " + err.Error()}}, nil)
		defer h.resEvent(t, "resource.expired", ResourceNotice{Name: hr.name, At: at, Reason: "tainted"}) // once Grace is set
		h.armGrace(b, hr, func() {
			unlock := b.res.lock(hr.name)
			defer unlock()
			b.res.mu.Lock()
			still := b.res.held[hr.name] == hr
			b.res.mu.Unlock()
			if !still {
				return
			}
			if !b.agentGone() {
				_ = b.scope.Peer().Call(context.Background(), "res.unset", resUnsetParams{Name: hr.name, Force: true}, nil)
			}
			h.sampleOne(b, hr)
			rr, left := h.finish(b, hr, hr.prov.Destroy)
			h.expired(b, hr, rr, left, nil, "destroyed")
		})
		return
	}
	unlock()
	h.expired(b, hr, rr, left, err, "released")
}

// armGrace runs f once hr's Grace has passed.
func (h *LocalHost) armGrace(b *localBox, hr *heldRes, f func()) {
	b.res.mu.Lock()
	defer b.res.mu.Unlock()
	hr.timers = append(hr.timers, h.clk.AfterFunc(hr.grace, func() { go f() }))
}

// expired says how an expiry ended; a failed release there taints as one
// anywhere does.
func (h *LocalHost) expired(b *localBox, hr *heldRes, rr ResourceRelease, left bool, err error, reason string) {
	n := ResourceNotice{Name: hr.name, Reason: reason, Error: rr.Error}
	if err != nil {
		n.Error = err.Error()
	}
	h.resEvent(b.target(), "resource.expired", n)
	if err == nil && !rr.OK {
		var lefts []string
		if left {
			lefts = []string{hr.name}
		}
		_ = h.taintResources(Taint{Box: b.id, Owner: b.owner, Labels: b.spec.Labels, Via: b.via}, []ResourceRelease{rr}, lefts)
	}
}

// extend moves hr's expiry: to expires + d (ExtendResource) or now + its
// TTL (a heartbeat), either capped at now + MaxTTL.
func (h *LocalHost) extend(b *localBox, name string, d time.Duration, heartbeat bool) (time.Time, error) {
	b.res.mu.Lock()
	defer b.res.mu.Unlock()
	hr := b.res.held[name]
	if hr == nil {
		return time.Time{}, fmt.Errorf("isolation: box %s holds no resource %s: %w", b.id, name, ErrNotFound)
	}
	if hr.expires.IsZero() {
		if heartbeat {
			return time.Time{}, nil
		}
		return time.Time{}, fmt.Errorf("isolation: resource %s has no TTL: it lives as long as the box", name)
	}
	if hr.expiring {
		return time.Time{}, fmt.Errorf("isolation: resource %s expired at %s and its expiry has begun: too late to extend: %w",
			name, hr.expires.Format(time.RFC3339), ErrGone)
	}
	now := h.clk.Now()
	next := hr.expires.Add(d)
	if heartbeat {
		next = now.Add(hr.ttl)
	}
	if hr.maxTTL > 0 && next.After(now.Add(hr.maxTTL)) {
		next = now.Add(hr.maxTTL)
	}
	if next.Before(hr.expires) {
		next = hr.expires // an extension never shortens
	}
	hr.expires = next
	hr.facts.Expires = next
	if !hr.boxRun {
		_ = h.state.setExpires(b.id, name, next)
	}
	h.armTimers(b, hr)
	return next, nil
}

// --- usage ------------------------------------------------------------

func (h *LocalHost) samplePeriod() time.Duration {
	if h.cfg.ResourceSample > 0 {
		return h.cfg.ResourceSample
	}
	return DefaultResourceSample
}

// armSample schedules b's next usage sample (under b.res.mu).
func (h *LocalHost) armSample(b *localBox) {
	b.res.sample = h.clk.AfterFunc(h.samplePeriod(), func() {
		b.res.mu.Lock()
		hs := slices.Clone(b.res.order)
		closed := b.res.closed
		b.res.mu.Unlock()
		if closed {
			return
		}
		for _, hr := range hs {
			h.sampleOne(b, hr)
		}
		b.res.mu.Lock()
		if !b.res.closed && len(b.res.held) > 0 {
			h.armSample(b)
		} else {
			b.res.sample = nil
		}
		b.res.mu.Unlock()
	})
}

// sampleOne is one resource.usage event for hr, kept as its last sample.
func (h *LocalHost) sampleOne(b *localBox, hr *heldRes) ResourceUsage {
	u, err := hr.prov.Usage(context.Background(), hr.handle)
	if err != nil {
		u = ResourceUsage{} // NotMeasured, all of it
	}
	b.res.mu.Lock()
	hr.lastUsage = u
	b.res.mu.Unlock()
	n := ResourceNotice{Name: hr.name, Usage: &u}
	if err != nil {
		n.Error = err.Error()
	}
	h.resEvent(b.target(), "resource.usage", n)
	return u
}

// resourceUsage is every held resource's usage now (Box.Usage).
func (h *LocalHost) resourceUsage(ctx context.Context, b *localBox) map[string]ResourceUsage {
	b.res.mu.Lock()
	hs := slices.Clone(b.res.order)
	b.res.mu.Unlock()
	if len(hs) == 0 {
		return nil
	}
	out := map[string]ResourceUsage{}
	for _, hr := range hs {
		u, err := hr.prov.Usage(ctx, hr.handle)
		if err != nil {
			u = ResourceUsage{}
		}
		out[hr.name] = u
	}
	return out
}

// --- listings ---------------------------------------------------------

// heldResources is Box.Resources: what the box holds (Secrets never) and
// what it waits for.
func (h *LocalHost) heldResources(b *localBox) []HeldResource {
	b.res.mu.Lock()
	var out []HeldResource
	for _, hr := range b.res.order {
		out = append(out, HeldResource{Name: hr.name, Ready: hr.ready, Facts: publicFacts(hr.facts), Usage: hr.lastUsage,
			State: ResourceHeld, Expires: hr.expires})
	}
	pend := maps.Clone(b.res.pending)
	b.res.mu.Unlock()
	names := slices.Sorted(maps.Keys(pend))
	h.rqMu.Lock()
	for _, n := range names {
		w := pend[n]
		pos, est := 0, time.Duration(0)
		if q := h.rq[n]; q != nil {
			pos, est = q.position(w)
		}
		out = append(out, HeldResource{Name: n, State: ResourcePending, Position: pos, EstWait: est})
	}
	h.rqMu.Unlock()
	return out
}

// ResourceInventory is each registration's slots here: the provider's free
// and in use (-1 without a capacity verb), the library's queue.
func (h *LocalHost) ResourceInventory(ctx context.Context) ([]ResourceInventory, error) {
	names := slices.Sorted(maps.Keys(h.cfg.Policy.Resources))
	out := make([]ResourceInventory, 0, len(names))
	now := h.clk.Now()
	for _, n := range names {
		inv := ResourceInventory{Name: n, Free: -1, InUse: -1}
		if cr, ok := h.cfg.Policy.Resources[n].Provider.(CapacityReporter); ok {
			if free, inUse, err := cr.Capacity(ctx); err == nil {
				inv.Free, inv.InUse = free, inUse
			}
		}
		h.rqMu.Lock()
		if q := h.rq[n]; q != nil && len(q.waiters) > 0 {
			inv.Queued = len(q.waiters)
			inv.OldestWait = now.Sub(q.waiters[0].since)
		}
		h.rqMu.Unlock()
		out = append(out, inv)
	}
	return out, nil
}

// ResourceInventoryHost is a Host that answers host.resources (a
// LocalHost, a RemoteHost); a wrapper forwards it.
type ResourceInventoryHost interface {
	ResourceInventory(ctx context.Context) ([]ResourceInventory, error)
}

// isDevice says whether p is a device node, or under /dev (whose binds
// would carry the host's devices in).
func isDevice(p string) bool {
	if within(filepath.Clean(p), "/dev") {
		return true
	}
	fi, err := os.Stat(p)
	return err == nil && fi.Mode()&(os.ModeDevice|os.ModeCharDevice) != 0
}

// --- at Acquire -------------------------------------------------------

// boxFacter is a driver whose every box has ResourcesDir on a tmpfs of its
// own, seen by no other box and gone with it (bwrap's /run, docker's
// /run/isolation). A kind without one (host, landlock: /run is the
// host's) takes no resource: its facts directory would be shared by
// every box on the machine, or not there at all.
type boxFacter interface{ boxFacts() bool }

func kindTakesResources(k Kind) bool {
	d, ok := driverOf(k).(boxFacter)
	return ok && d.boxFacts()
}

func (bwrapDriver) boxFacts() bool   { return true }
func (*dockerDriver) boxFacts() bool { return true }

// boxTakesResources says whether a box of spec gets a facts directory and
// ISOLATION_RESOURCES: only when its kind has one of its own and there is
// a resource it could take (a registration on this host, or one the Spec
// names). Any other box's env is exactly what it was before resources
// existed: a variable naming a directory that is not there, or that no
// resource will ever fill, is a claim the box cannot keep (docker's
// env.clean is checked against it).
func (h *LocalHost) boxTakesResources(spec Spec) bool {
	return kindTakesResources(spec.Kind) && (len(h.cfg.Policy.Resources) > 0 || len(spec.Resources) > 0)
}

// checkKindTakesResources refuses a Spec with Resources on a kind that has
// no facts directory of its own, before anything is acquired.
func checkKindTakesResources(spec Spec) error {
	if len(spec.Resources) == 0 || kindTakesResources(spec.Kind) {
		return nil
	}
	return fmt.Errorf("isolation: Spec.Resources on a %s box: it has no facts directory of its own (a tmpfs only it sees), so it takes no resource: %w", spec.Kind, ErrNotImplemented)
}

// gateSpecResources gates every registration spec names (the caller is the
// box's holder): before anything is acquired.
func (h *LocalHost) gateSpecResources(ctx context.Context, t resTarget, spec Spec) error {
	for _, r := range spec.Resources {
		if r.Manifest != nil {
			continue // box code: any Spec may define it
		}
		if err := h.gateResource(ctx, t, r.Name, r.Params); err != nil {
			return err
		}
	}
	return nil
}

// acquirePrestart makes spec's prestart resources before the box starts,
// all or none, and returns their mounts.
func (h *LocalHost) acquirePrestart(ctx context.Context, t resTarget, spec Spec) ([]*heldRes, []Mount, error) {
	var out []*heldRes
	var mounts []Mount
	for _, r := range spec.Resources {
		if r.Phase != PhasePrestart {
			continue
		}
		hr, err := h.makeResource(ctx, t, r)
		if err != nil {
			return out, nil, err
		}
		out = append(out, hr)
		for _, m := range hr.facts.Mounts {
			if err := checkResourceMount(r.Name, m); err != nil {
				return out, nil, err
			}
			mounts = append(mounts, m)
		}
	}
	return out, mounts, nil
}

// destroyPrestart is a failed Acquire's end of the prestart resources it
// made: after the box is gone (it never started, or its release ran).
func (h *LocalHost) destroyPrestart(t resTarget, hs []*heldRes) error {
	var errs []error
	for i := len(hs) - 1; i >= 0; i-- {
		hr := hs[i]
		if err := hr.prov.Destroy(context.Background(), hr.handle); err != nil {
			_ = h.state.markLeft(t.id, hr.name)
			_ = h.taintResources(Taint{Box: t.id, Owner: t.owner, Labels: t.labels, Via: t.via},
				[]ResourceRelease{{Name: hr.name, Error: "destroy: " + err.Error()}}, []string{hr.name})
			errs = append(errs, fmt.Errorf("isolation: resource %s: destroy: %w", hr.name, err))
			continue
		}
		_ = h.state.drop(t.id, hr.name)
		h.dropData(nil, hr)
		if hr.reg != "" {
			h.heldFor(hr.reg, h.clk.Now().Sub(hr.acquired))
		}
	}
	return errors.Join(errs...)
}

// checkResourceMount refuses what no Spec field could ask for: a device (no
// policy here allows one), a relative path.
func checkResourceMount(name string, m Mount) error {
	if !strings.HasPrefix(m.Src, "/") || (m.Dst != "" && !strings.HasPrefix(m.Dst, "/")) {
		return fmt.Errorf("isolation: resource %s: mount %s → %s is not absolute", name, m.Src, m.Dst)
	}
	if isDevice(m.Src) {
		return fmt.Errorf("isolation: resource %s: mount %s is a device, and no policy here allows devices: %w", name, m.Src, ErrDenied)
	}
	return nil
}

// acquireSpecRuntime is spec's runtime resources on the started box, in
// Spec order, before Acquire returns.
func (h *LocalHost) acquireSpecRuntime(ctx context.Context, b *localBox) error {
	for _, r := range b.spec.Resources {
		if r.Phase == PhasePrestart {
			continue
		}
		if _, err := h.acquireRuntime(ctx, b, r); err != nil {
			return err
		}
	}
	return nil
}

// adoptPrestart makes hs b's (Acquire's prestart resources, once the box
// exists).
func (h *LocalHost) adoptPrestart(b *localBox, hs []*heldRes) {
	for _, hr := range hs {
		_ = h.hold(b, hr)
	}
}

// --- Box calls --------------------------------------------------------

func (x *boxHandle) AcquireResource(ctx context.Context, name string, opts ResourceAcquireOptions) (ResourceFacts, error) {
	b := x.b
	params := opts.Params
	r := Resource{Name: name, Params: params, TTL: opts.TTL, NoWait: opts.NoWait, Medium: opts.Medium}
	if err := checkName("resource", name); err != nil {
		return ResourceFacts{}, err
	}
	reg, ok := b.h.cfg.Policy.Resources[name]
	if !ok {
		return ResourceFacts{}, fmt.Errorf("isolation: resource %s: no such registration on this host (HostPolicy.Resources): %w", name, ErrNotFound)
	}
	// The gate before the provider runs, and before anything about the
	// params is said to a caller it would refuse.
	if err := b.h.gateResource(ctx, b.target(), name, params); err != nil {
		return ResourceFacts{}, err
	}
	if err := checkResourceParams(r, &reg, nil, b.spec.HostPorts); err != nil {
		return ResourceFacts{}, err
	}
	if !b.takesRes {
		// Before the provider makes anything the box could never take.
		return ResourceFacts{}, fmt.Errorf("isolation: resource %s: a %s box has no facts directory of its own (a tmpfs only it sees), so it takes no resource: %w", name, b.spec.Kind, ErrNotImplemented)
	}
	return b.h.acquireRuntime(ctx, b, r)
}

func (x *boxHandle) ReleaseResource(ctx context.Context, name string, opts ResourceReleaseOptions) error {
	if err := x.b.h.gateResource(ctx, x.b.target(), name, nil); err != nil {
		return err
	}
	return x.b.h.releaseResource(ctx, x.b, name, opts.Force)
}

func (x *boxHandle) CleanResource(ctx context.Context, name string) error {
	if err := x.b.h.gateResource(ctx, x.b.target(), name, nil); err != nil {
		return err
	}
	return x.b.h.cleanResource(ctx, x.b, name)
}

func (x *boxHandle) Resources(ctx context.Context) ([]HeldResource, error) {
	if err := x.b.h.gateResource(ctx, x.b.target(), "", nil); err != nil {
		return nil, err
	}
	return x.b.h.heldResources(x.b), nil
}

func (x *boxHandle) ExtendResource(ctx context.Context, name string, d time.Duration) (time.Time, error) {
	if err := x.b.h.gateResource(ctx, x.b.target(), name, nil); err != nil {
		return time.Time{}, err
	}
	if d <= 0 {
		return time.Time{}, errors.New("isolation: an extension is positive")
	}
	return x.b.h.extend(x.b, name, d, false)
}

func (x *boxHandle) HeartbeatResources(ctx context.Context) error {
	if err := x.b.h.gateResource(ctx, x.b.target(), "", nil); err != nil {
		return err
	}
	x.b.res.mu.Lock()
	names := make([]string, 0, len(x.b.res.order))
	for _, hr := range x.b.res.order {
		names = append(names, hr.name)
	}
	x.b.res.mu.Unlock()
	sort.Strings(names)
	// One whose expiry has begun (ErrGone) does not stop the rest being
	// renewed; the caller still hears of it.
	var errs []error
	for _, n := range names {
		if _, err := x.b.h.extend(x.b, n, 0, true); err != nil && !errors.Is(err, ErrNotFound) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// The root box is the host itself: no box agent to deliver a resource into
// or take one back from, so it holds none. Anyone but the owner is refused
// as a denial first.
func (r *rootBox) resourceErr(ctx context.Context, op string) error {
	if !IdentityFrom(ctx).Owner {
		return fmt.Errorf("%w: %s on the root box is the owner's", ErrDenied, OpHostResource)
	}
	return fmt.Errorf("isolation: the root box holds no resources (%s): it has no box agent to deliver one into: %w", op, ErrNotImplemented)
}

func (r *rootBox) AcquireResource(ctx context.Context, name string, opts ResourceAcquireOptions) (ResourceFacts, error) {
	return ResourceFacts{}, r.resourceErr(ctx, "acquire "+name)
}
func (r *rootBox) ReleaseResource(ctx context.Context, name string, opts ResourceReleaseOptions) error {
	return r.resourceErr(ctx, "release "+name)
}
func (r *rootBox) CleanResource(ctx context.Context, name string) error {
	return r.resourceErr(ctx, "clean "+name)
}
func (r *rootBox) Resources(ctx context.Context) ([]HeldResource, error) {
	if !IdentityFrom(ctx).Owner {
		return nil, r.resourceErr(ctx, "list")
	}
	return nil, nil
}
func (r *rootBox) ExtendResource(ctx context.Context, name string, d time.Duration) (time.Time, error) {
	return time.Time{}, r.resourceErr(ctx, "extend "+name)
}
func (r *rootBox) HeartbeatResources(ctx context.Context) error {
	if !IdentityFrom(ctx).Owner {
		return r.resourceErr(ctx, "heartbeat")
	}
	return nil
}
