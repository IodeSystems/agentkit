//go:build linux

package trustisolation

// On a real LocalHost, with bwrap boxes (the test binary is the box agent).

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/trust"
)

type events struct {
	mu  sync.Mutex
	evs []isolation.Event
	ch  chan struct{}
}

func (e *events) add(ev isolation.Event) {
	e.mu.Lock()
	e.evs = append(e.evs, ev)
	e.mu.Unlock()
	select {
	case e.ch <- struct{}{}:
	default:
	}
}

// waitFor is the first event of kind for box, waiting up to d.
func (e *events) waitFor(t *testing.T, kind, box string, d time.Duration) isolation.Event {
	t.Helper()
	deadline := time.After(d)
	for {
		e.mu.Lock()
		for _, ev := range e.evs {
			if ev.Kind == kind && ev.Access != nil && ev.Access.Box == box {
				e.mu.Unlock()
				return ev
			}
		}
		e.mu.Unlock()
		select {
		case <-e.ch:
		case <-deadline:
			t.Fatalf("no %s event for %s", kind, box)
		}
	}
}

func needBoxes(t *testing.T) {
	t.Helper()
	for _, p := range isolation.Probes() {
		if p.Kind == isolation.KindBwrap && p.Available && slices.Contains(p.Guarantees, isolation.GProcSyscalls) {
			return
		}
	}
	t.Skip("no bwrap with a seccomp filter here")
}

func boxHost(t *testing.T, w *world, o Options) (*isolation.LocalHost, *events) {
	t.Helper()
	needBoxes(t)
	evs := &events{ch: make(chan struct{}, 1)}
	o.Pins = w.pins()
	in, err := New(w.t, o)
	if err != nil {
		t.Fatal(err)
	}
	cfg := isolation.LocalHostConfig{AgentPath: os.Args[0], ScratchDir: t.TempDir(), OnEvent: evs.add}
	if err := in.Apply(&cfg); err != nil {
		t.Fatal(err)
	}
	h, err := isolation.NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, evs
}

var session = isolation.Identity{ID: "session-a"}

func acquire(t *testing.T, h *isolation.LocalHost, spec isolation.Spec) isolation.Box {
	t.Helper()
	spec.Kind = isolation.KindBwrap
	spec.Env = []string{"PATH=/usr/bin:/bin"}
	spec.Network = isolation.NetNone
	b, _, err := h.Acquire(isolation.WithIdentity(t.Context(), session), spec)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// verdictOf is the box's profile decision of a system call, and the
// source that made it.
func verdictOf(t *testing.T, h *isolation.LocalHost, box, call string) (string, string) {
	t.Helper()
	ex, err := h.ExplainBox(isolation.WithIdentity(t.Context(), session), box, isolation.ProfileAsk{Dimension: isolation.DimSyscalls, Item: call})
	if err != nil {
		t.Fatal(err)
	}
	verdict, src := "", ""
	for _, r := range ex.Records {
		if r.Dimension == isolation.DimSyscalls && r.Item == call && r.Verdict != "ignored" {
			verdict, src = r.Verdict, r.Source
		}
	}
	return verdict, src
}

func TestALiveBoxGetsExactlyTheNarrowedGrantLayerAndLosesItAtExpiry(t *testing.T) {
	w := newWorld(t)
	h, evs := boxHost(t, w, Options{})
	b := acquire(t, h, isolation.Spec{Profile: &isolation.ProfileSpec{Name: isolation.ProfileLoose}})
	if v, _ := verdictOf(t, h, b.ID(), "acct"); !strings.HasPrefix(v, "deny") {
		t.Fatalf("loose allows acct before any grant: %s", v)
	}
	done := make(chan error, 1)
	go func() {
		done <- h.UpdateProfile(isolation.WithIdentity(context.Background(), session), b.ID(), isolation.ProfileUpdate{Layers: []isolation.ProfileLayer{loosen()}})
	}()
	r := w.note(t)
	if r.Kind != trust.KindGrant || r.Ctx.Box != h.Instance()+"/"+b.ID() || r.Ctx.For != session.ID {
		t.Fatalf("the ask: %+v", r)
	}
	var allow trust.Change
	for _, c := range r.Diff {
		if strings.Contains(c.Dimension, "syscalls.allow") {
			allow = c
		}
	}
	allow.Approved = "acct"
	if err := w.a.Decide(t.Context(), r.ID, trust.Decision{Verdict: trust.Approve, Narrowed: []trust.Change{allow,
		{Dimension: "ttl", Kind: trust.Duration, Ask: "1h0m0s", Approved: "8s"}}}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("the approved update: %v", err)
	}
	info, err := b.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ls := info.Spec.Profile.Layers
	if len(ls) != 1 || ls[0].Source != isolation.SourceGrant || ls[0].Grant == nil || ls[0].Grant.ID != r.ID ||
		!slices.Equal(ls[0].Override.Syscalls.Allow, []string{"acct"}) || ls[0].Grant.Scope != "box:"+h.Instance()+"/"+b.ID() {
		t.Fatalf("the box's layers are not exactly the narrowed grant: %+v", ls)
	}
	if v, src := verdictOf(t, h, b.ID(), "acct"); v != "allow" || src != string(isolation.SourceGrant) {
		t.Fatalf("acct under the grant: %s by %s", v, src)
	}
	if v, _ := verdictOf(t, h, b.ID(), "swapon"); !strings.HasPrefix(v, "deny") {
		t.Fatalf("swapon, narrowed away, is %s", v)
	}
	ev := evs.waitFor(t, "box.grant-expired", b.ID(), 30*time.Second)
	if ev.Denied != "" {
		t.Fatalf("the expiry: %s", ev.Denied)
	}
	if v, _ := verdictOf(t, h, b.ID(), "acct"); !strings.HasPrefix(v, "deny") {
		t.Fatalf("acct after the grant expired: %s", v)
	}
	// The box's filter was tightened at the expiry, by the owner.
	evs.mu.Lock()
	tightened := false
	for _, e := range evs.evs {
		if e.Kind == "box.syscalls" && e.Access.Box == b.ID() && e.Access.Op == "box.syscalls" && e.Access.Who.Owner {
			tightened = true
		}
	}
	evs.mu.Unlock()
	if !tightened {
		t.Fatal("no tightening update at the expiry")
	}
}

func TestTrustRefsResolvePerBoxAndTwoBoxesAsksNeverMerge(t *testing.T) {
	w := newWorld(t)
	h, _ := boxHost(t, w, Options{})
	b1, b2 := acquire(t, h, isolation.Spec{}), acquire(t, h, isolation.Spec{})
	var asked []trust.Request
	for _, b := range []isolation.Box{b1, b2} {
		var out bytes.Buffer
		res := make(chan error, 1)
		go func() {
			p, err := b.Exec(isolation.WithIdentity(context.Background(), session), isolation.ExecSpec{Argv: []string{"sh", "-c", `test -n "$TOK" && echo set`},
				SecretRefs: []isolation.SecretRef{{Ref: "trust://GITHUB/token", Env: "TOK"}}, Stdout: &out})
			if err == nil {
				_, err = p.Wait()
			}
			res <- err
		}()
		asked = append(asked, w.decide(t, trust.Decision{Verdict: trust.Approve}))
		if err := <-res; err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(out.String()) != "set" {
			t.Fatalf("the exec did not get its secret: %q", out.String())
		}
	}
	if asked[0].ID == asked[1].ID || asked[0].Ctx.Box != h.Instance()+"/"+b1.ID() || asked[1].Ctx.Box != h.Instance()+"/"+b2.ID() || asked[0].Ref != "GITHUB/token" {
		t.Fatalf("the asks: %+v / %+v", asked[0].Ctx, asked[1].Ctx)
	}
}

func TestALooseningSyscallUpdateIsNarrowedByTrustAndEndsAtItsExpiry(t *testing.T) {
	w := newWorld(t)
	h, evs := boxHost(t, w, Options{})
	b := acquire(t, h, isolation.Spec{Syscalls: &isolation.SyscallPolicy{Preset: isolation.SysPresetLoose}})
	u := isolation.SyscallUpdate{Layers: []isolation.SyscallLayer{{Reason: "accounting", Override: isolation.SyscallSet{Allow: []string{"acct", "swapon"}}}}}
	done := make(chan error, 1)
	go func() { done <- h.UpdateSyscalls(isolation.WithIdentity(context.Background(), session), b.ID(), u) }()
	r := w.note(t)
	var allow trust.Change
	for _, c := range r.Diff {
		if strings.Contains(c.Dimension, "syscalls.allow") {
			allow = c
		}
	}
	allow.Approved = "acct"
	if err := w.a.Decide(t.Context(), r.ID, trust.Decision{Verdict: trust.Approve, Narrowed: []trust.Change{allow,
		{Dimension: "ttl", Kind: trust.Duration, Ask: "1h0m0s", Approved: "5s"}}}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("the approved update: %v", err)
	}
	ev := evs.waitFor(t, "box.syscalls", b.ID(), 10*time.Second)
	if ev.Access.Op != isolation.OpSyscallsLoosen {
		t.Fatalf("the update: %+v", ev.Access)
	}
	ex := evs.waitFor(t, "box.syscalls-expired", b.ID(), 30*time.Second)
	if ex.Denied != "" || ex.Access.Target != "acct" {
		t.Fatalf("the expiry undid %q: %s", ex.Access.Target, ex.Denied)
	}
}

func TestTheHostRefusesAnApproversAnswerWiderThanTheAsk(t *testing.T) {
	needBoxes(t)
	wider := loosen()
	wider.Override.Syscalls.Allow = []string{"acct", "swapon", "reboot"}
	az := func(_ context.Context, a isolation.Access) (isolation.Decision, error) {
		if a.Profile != nil {
			return isolation.Decision{Verdict: isolation.Allow, Layers: []isolation.ProfileLayer{wider}}, nil
		}
		return isolation.Decision{Verdict: isolation.Allow}, nil
	}
	h, err := isolation.NewLocalHost(isolation.LocalHostConfig{AgentPath: os.Args[0], ScratchDir: t.TempDir(), Authorizer: az})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	b := acquire(t, h, isolation.Spec{Profile: &isolation.ProfileSpec{Name: isolation.ProfileLoose}})
	err = h.UpdateProfile(isolation.WithIdentity(t.Context(), session), b.ID(), isolation.ProfileUpdate{Layers: []isolation.ProfileLayer{loosen()}})
	if !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "reboot, which the update did not ask") {
		t.Fatalf("a wider answer: %v", err)
	}
	info, _ := b.Info(t.Context())
	if len(info.Spec.Profile.Layers) != 0 {
		t.Fatalf("the refused answer reached the box: %+v", info.Spec.Profile.Layers)
	}
}

// A GrantDeniedError stayed in the process: a RemoteHost caller of
// UpdateProfile got the ErrDenied sentence, with no request id to refine,
// and no way to name it. Over a host link now the denial is an
// *isolation.ApprovalDeniedError with the request and Resubmit, and
// isolation.Resubmitting on the caller's ctx reaches trust as resubmit_of.
func TestARemoteCallerGetsTheGrantDenialTypedAndResubmitsOverTheLink(t *testing.T) {
	w := newWorld(t)
	h, _ := boxHost(t, w, Options{})
	rh, err := isolation.NewRemoteHost(t.Context(), func(context.Context) (io.ReadWriteCloser, error) {
		srv, cl := net.Pipe()
		isolation.ServeHost(srv, session, h, isolation.ServeHostConfig{})
		return cl, nil
	}, isolation.RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rh.Close() })
	b, _, err := rh.Acquire(t.Context(), isolation.Spec{Kind: isolation.KindBwrap, Env: []string{"PATH=/usr/bin:/bin"},
		Network: isolation.NetNone, Profile: &isolation.ProfileSpec{Name: isolation.ProfileLoose}})
	if err != nil {
		t.Fatal(err)
	}
	update := func(ctx context.Context, l isolation.ProfileLayer) chan error {
		done := make(chan error, 1)
		go func() {
			done <- rh.UpdateProfile(ctx, b.ID(), isolation.ProfileUpdate{Layers: []isolation.ProfileLayer{l}})
		}()
		return done
	}
	done := update(t.Context(), loosen())
	first := w.decide(t, trust.Decision{Verdict: trust.Resubmit, Reason: "acct only, not swapon"})
	err = <-done
	var ad *isolation.ApprovalDeniedError
	if !errors.As(err, &ad) || !ad.Resubmit || ad.Request != first.ID || ad.Reason != "acct only, not swapon" || ad.Box != b.ID() ||
		!errors.Is(err, isolation.ErrDenied) {
		t.Fatalf("the remote denial: %v (typed %+v)", err, ad)
	}
	var gd *GrantDeniedError
	if errors.As(err, &gd) {
		t.Fatal("the implementor's own type crossed the link")
	}
	l := loosen()
	l.Override.Syscalls.Allow = []string{"acct"}
	done = update(isolation.Resubmitting(t.Context(), ad.Request), l)
	second := w.decide(t, trust.Decision{Verdict: trust.Approve})
	if err := <-done; err != nil || second.ResubmitOf != first.ID {
		t.Fatalf("the resubmission over the link: %v, resubmit_of %q, want %q", err, second.ResubmitOf, first.ID)
	}
}

// The host's minimum profile (isolation.HostPolicy.MinimumProfiles) is not
// trust's to grant past: a loosening below it is refused on the host
// before the person is asked, so no approval (and no grant layer) can
// ever carry a box under it. A loosening above it is trust's as before.
func TestTrustIsNeverAskedToGrantPastTheHostsMinimumProfile(t *testing.T) {
	needBoxes(t)
	w := newWorld(t)
	in, err := New(w.t, Options{Pins: w.pins()})
	if err != nil {
		t.Fatal(err)
	}
	cfg := isolation.LocalHostConfig{AgentPath: os.Args[0], ScratchDir: t.TempDir()}
	if err := in.Apply(&cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Policy.MinimumProfiles = []string{isolation.ProfileLoose}
	h, err := isolation.NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	b := acquire(t, h, isolation.Spec{Profile: &isolation.ProfileSpec{Name: isolation.ProfileLoose}})
	// loosen() allows acct and swapon, which loose denies.
	err = h.UpdateProfile(isolation.WithIdentity(t.Context(), session), b.ID(), isolation.ProfileUpdate{Layers: []isolation.ProfileLayer{loosen()}})
	var fe *isolation.ProfileFloorError
	if !errors.As(err, &fe) || !slices.Contains(fe.LoosenedDimensions(), isolation.DimSyscalls) {
		t.Fatalf("a loosening below the minimum: %v", err)
	}
	select {
	case r := <-w.notes:
		t.Fatalf("trust was asked to grant past the floor: %+v", r)
	default:
	}
	if info, _ := b.Info(t.Context()); len(info.Spec.Profile.Layers) != 0 {
		t.Fatalf("the refused loosening reached the box: %+v", info.Spec.Profile.Layers)
	}
}
