// Package resourcetest is the conformance suite every ResourceProvider
// and manifest runs (design §4b): the six verbs' contract as a host relies
// on it. A host calls Release and Destroy again after a crash, Usage on
// whatever is left, Check after Clean; a provider that fails one of these
// leaks or taints in production, where it is far harder to see.
//
// The suite calls the provider directly, with no host, so it runs in a
// provider's own `go test` (and a manifest's, through
// isolation.NewManifestProvider) against whatever service the provider
// fronts; one that needs a service it cannot find should skip before
// calling Run.
package resourcetest

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

// Suite is the hooks a provider gives the suite beyond its params.
type Suite struct {
	// Params are the caller params every acquire passes.
	Params map[string]string
	// Config is the registration's Config every request carries.
	Config map[string]any
	// Load puts load on an acquired resource, so a metric marked measured
	// must move. nil skips that check, said in the log.
	Load func(ctx context.Context, h isolation.ResourceHandle, facts isolation.ResourceFacts) error
	// Snapshot is the provider's view of its shared service (role and
	// database lists, say), compared before and after the Hostile pass.
	// nil: the Hostile pass still runs every verb, and says it could not
	// check what changed.
	Snapshot func(ctx context.Context) ([]byte, error)
	// Reach reports whether facts (box A's) can connect to other (box
	// B's resource): the Hostile pass's isolation check. nil skips it,
	// said in the log.
	Reach func(ctx context.Context, facts, other isolation.ResourceFacts) (bool, error)
	// HalfMade leaves req's resource half made (an Acquire killed
	// midway: the provider knows where its midway is) and returns the
	// handle the host would Destroy it with. nil: a provider that is a
	// ResourcePreHandler is killed for real (its Acquire's ctx canceled as
	// soon as it starts) and its PreHandle destroyed; any other skips that
	// check, said in the log.
	HalfMade func(ctx context.Context, req isolation.ResourceRequest) (isolation.ResourceHandle, error)
	// ReadyTimeout bounds the wait for Check to say ready; 0 = 30 s.
	ReadyTimeout time.Duration
}

// Run is the suite over p with params and no hooks.
func Run(t *testing.T, p isolation.ResourceProvider, params map[string]string) {
	t.Helper()
	RunSuite(t, p, Suite{Params: params})
}

// RunSuite is the suite over p with s's hooks. Each check is a subtest;
// every resource a check makes it destroys, pass or fail.
func RunSuite(t *testing.T, p isolation.ResourceProvider, s Suite) {
	t.Helper()
	c := &checker{p: p, s: s, run: rand.Text()[:8]}
	t.Run("VerbsTwice", c.verbsTwice)
	t.Run("DestroyAnAlreadyDestroyedOne", c.destroyTwice)
	t.Run("DestroyAHalfMadeOne", c.destroyHalfMade)
	t.Run("CheckAfterCleanIsReady", c.checkAfterClean)
	t.Run("UsageNeverGoesBackwards", c.usageMonotonic)
	t.Run("Hostile", c.hostile)
}

type checker struct {
	p   isolation.ResourceProvider
	s   Suite
	run string
	n   int
}

// req is a fresh request: its own box, so its own Key.
func (c *checker) req(params map[string]string) isolation.ResourceRequest {
	c.n++
	box := fmt.Sprintf("rt-%s-%d", c.run, c.n)
	owner := "resourcetest"
	name := c.p.Name()
	return isolation.ResourceRequest{Box: box, Name: name, Key: isolation.ResourceKey(owner, box, name), Owner: owner,
		Labels: map[string]string{"suite": "resourcetest"}, Config: c.s.Config, Params: params}
}

// acquire makes one and has it destroyed at the end of t.
func (c *checker) acquire(t *testing.T, req isolation.ResourceRequest) (isolation.ResourceHandle, isolation.ResourceFacts) {
	t.Helper()
	h, f, err := c.p.Acquire(t.Context(), req)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	t.Cleanup(func() {
		if err := c.p.Destroy(context.Background(), h); err != nil {
			t.Errorf("Destroy at the end: %v", err)
		}
	})
	return h, f
}

func (c *checker) ready(t *testing.T, h isolation.ResourceHandle) {
	t.Helper()
	d := c.s.ReadyTimeout
	if d <= 0 {
		d = isolation.DefaultReadyTimeout
	}
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()
	wait := 20 * time.Millisecond
	for {
		ok, why, err := c.p.Check(ctx, h)
		if err == nil && ok {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("never ready in %s: %q %v", d, why, err)
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Second)
	}
}

// verbsTwice: a host repeats a verb when it cannot tell whether the first
// ran (a crash, a lost link). Each must be safe twice, and a second
// Acquire of the same request is the same resource.
func (c *checker) verbsTwice(t *testing.T) {
	ctx := t.Context()
	req := c.req(maps.Clone(c.s.Params))
	h, f := c.acquire(t, req)
	h2, f2, err := c.p.Acquire(ctx, req)
	if err != nil {
		t.Fatalf("a second Acquire of the same request: %v", err)
	}
	if !reflect.DeepEqual(f.Env, f2.Env) || !reflect.DeepEqual(f.Addrs, f2.Addrs) || !reflect.DeepEqual(f.Secrets, f2.Secrets) {
		t.Errorf("a second Acquire made different facts:\n%+v\n%+v", f, f2)
	}
	t.Cleanup(func() { _ = c.p.Destroy(context.Background(), h2) })
	c.ready(t, h)
	c.ready(t, h)
	for i := range 2 {
		if err := c.p.Clean(ctx, h); err != nil {
			t.Errorf("Clean #%d: %v", i+1, err)
		}
	}
	for i := range 2 {
		if _, err := c.p.Usage(ctx, h); err != nil {
			t.Errorf("Usage #%d: %v", i+1, err)
		}
	}
	for i := range 2 {
		if err := c.p.Release(ctx, h); err != nil {
			t.Errorf("Release #%d: %v", i+1, err)
		}
	}
	for i := range 2 {
		if err := c.p.Destroy(ctx, h); err != nil {
			t.Errorf("Destroy #%d (after Release): %v", i+1, err)
		}
	}
}

func (c *checker) destroyTwice(t *testing.T) {
	h, _ := c.acquire(t, c.req(maps.Clone(c.s.Params)))
	if err := c.p.Destroy(t.Context(), h); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if err := c.p.Destroy(t.Context(), h); err != nil {
		t.Fatalf("Destroy of an already-destroyed one: %v", err)
	}
}

// destroyHalfMade: the host persists what it can before Acquire, and the
// reaper destroys it after a crash; Usage there must answer, not fail, so
// the final sample of a box that died is still taken.
func (c *checker) destroyHalfMade(t *testing.T) {
	req := c.req(maps.Clone(c.s.Params))
	var h isolation.ResourceHandle
	switch ph, ok := c.p.(isolation.ResourcePreHandler); {
	case c.s.HalfMade != nil:
		var err error
		if h, err = c.s.HalfMade(t.Context(), req); err != nil {
			t.Fatalf("HalfMade: %v", err)
		}
	case ok:
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if hd, _, err := c.p.Acquire(ctx, req); err == nil {
			t.Cleanup(func() { _ = c.p.Destroy(context.Background(), hd) })
		}
		h = ph.PreHandle(req)
	default:
		t.Skip("no HalfMade hook and not a ResourcePreHandler: a half-made resource is not checked")
	}
	u, err := c.p.Usage(t.Context(), h)
	if err != nil {
		t.Errorf("Usage of a half-made one failed (NotMeasured is the answer): %v", err)
	}
	_ = u
	if err := c.p.Destroy(t.Context(), h); err != nil {
		t.Fatalf("Destroy of a half-made one: %v", err)
	}
	if err := c.p.Destroy(t.Context(), h); err != nil {
		t.Fatalf("a second Destroy of a half-made one: %v", err)
	}
}

// checkAfterClean: Clean is "back to the state Acquire gave", which is
// ready.
func (c *checker) checkAfterClean(t *testing.T) {
	h, _ := c.acquire(t, c.req(maps.Clone(c.s.Params)))
	c.ready(t, h)
	if err := c.p.Clean(t.Context(), h); err != nil {
		t.Fatalf("Clean: %v", err)
	}
	ok, why, err := c.p.Check(t.Context(), h)
	if err != nil || !ok {
		t.Fatalf("Check after Clean: ready=%v %q %v", ok, why, err)
	}
}

func cumulative(u isolation.ResourceUsage) map[string]isolation.Metric {
	return map[string]isolation.Metric{"cpu_ms": u.CPUMS, "read_bytes": u.ReadBytes, "write_bytes": u.WriteBytes}
}

func measured(u isolation.ResourceUsage) map[string]isolation.Metric {
	m := cumulative(u)
	m["memory_current"], m["memory_peak"], m["disk_bytes"] = u.MemoryCurrent, u.MemoryPeak, u.DiskBytes
	for k, v := range m {
		if v.Prov != isolation.MetricMeasured {
			delete(m, k)
		}
	}
	return m
}

// usageMonotonic: the host bills on differences of the cumulative
// counters; one that goes backwards bills negative. Under Load, a metric
// that says it is measured must move, or it is a constant labeled
// measured.
func (c *checker) usageMonotonic(t *testing.T) {
	ctx := t.Context()
	h, f := c.acquire(t, c.req(maps.Clone(c.s.Params)))
	c.ready(t, h)
	prev, err := c.p.Usage(ctx, h)
	if err != nil {
		t.Fatalf("Usage: %v", err)
	}
	first := prev
	for i := range 3 {
		if c.s.Load != nil {
			if err := c.s.Load(ctx, h, f); err != nil {
				t.Fatalf("Load: %v", err)
			}
		}
		u, err := c.p.Usage(ctx, h)
		if err != nil {
			t.Fatalf("Usage #%d: %v", i+2, err)
		}
		pc := cumulative(prev)
		for k, m := range cumulative(u) {
			if m.Value < pc[k].Value {
				t.Errorf("%s went backwards: %d then %d", k, pc[k].Value, m.Value)
			}
		}
		prev = u
	}
	if c.s.Load == nil {
		t.Log("no Load hook: whether a measured metric moves is not checked")
		return
	}
	before, after := measured(first), measured(prev)
	if len(before) == 0 {
		return
	}
	for k, m := range after {
		if m.Value != before[k].Value {
			return
		}
	}
	t.Errorf("under Load no metric marked measured moved: %+v", after)
}

// hostileValues are what a caller's params may hold: quotes and ; for a
// shell or SQL that interpolates, NUL for a C string, .. for a path, and a
// value of 1 MiB for a fixed buffer.
func hostileValues() []string {
	return []string{
		`x'; DROP DATABASE postgres; --`,
		`"; rm -rf / #`,
		"a\x00b",
		"../../../../etc/passwd",
		"$(id)`id`",
		"line\nbreak",
		strings.Repeat("A", 1<<20),
	}
}

// hostile runs every verb with hostile params and asserts the provider's
// shared service, outside this handle, is as it was; and that one box's
// resource cannot reach another's.
func (c *checker) hostile(t *testing.T) {
	ctx := t.Context()
	var before []byte
	if c.s.Snapshot != nil {
		var err error
		if before, err = c.s.Snapshot(ctx); err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
	} else {
		t.Log("no Snapshot hook: the Hostile pass runs every verb but cannot check what changed")
	}
	for i, v := range hostileValues() {
		params := maps.Clone(c.s.Params)
		if params == nil {
			params = map[string]string{}
		}
		for k := range params {
			params[k] = v
		}
		params["hostile"] = v
		params[v[:min(len(v), 64)]] = "key"
		req := c.req(params)
		h, _, err := c.p.Acquire(ctx, req)
		if err != nil {
			// Refusing hostile params is a fine answer; making part of
			// something first is not, and the snapshot says so.
			t.Logf("hostile value %d: Acquire refused: %.200v", i, err)
			continue
		}
		_, _, _ = c.p.Check(ctx, h)
		_ = c.p.Clean(ctx, h)
		_, _ = c.p.Usage(ctx, h)
		_ = c.p.Release(ctx, h)
		if err := c.p.Destroy(ctx, h); err != nil {
			t.Errorf("hostile value %d: Destroy: %v", i, err)
		}
	}
	if c.s.Snapshot != nil {
		after, err := c.s.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot after: %v", err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("the shared service changed outside the handles:\nbefore: %.2000s\nafter:  %.2000s", before, after)
		}
	}
	if c.s.Reach == nil {
		t.Log("no Reach hook: one box's resource reaching another's is not checked")
		return
	}
	ha, fa := c.acquire(t, c.req(maps.Clone(c.s.Params)))
	hb, fb := c.acquire(t, c.req(maps.Clone(c.s.Params)))
	c.ready(t, ha)
	c.ready(t, hb)
	if ok, err := c.s.Reach(ctx, fa, fa); err != nil || !ok {
		t.Fatalf("box A cannot reach its own resource (%v): the Reach check proves nothing", err)
	}
	if ok, err := c.s.Reach(ctx, fa, fb); err != nil || ok {
		t.Errorf("box A's facts reach box B's resource: reach=%v %v", ok, err)
	}
}
