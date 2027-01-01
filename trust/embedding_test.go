package trust

// iodesystems/trust's embedding problems at da870ae, one test each.

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newHookedWorld is newWorld with its Hooks changed by f before the
// Authority is built (the world's own a is replaced).
func newHookedWorld(t *testing.T, f func(*Hooks)) *world {
	t.Helper()
	w := newWorld(t)
	h := w.a.Hooks()
	f(&h)
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	return w
}

func (w *world) approvedRun(t *testing.T, ask LiftAsk) Request {
	t.Helper()
	r, err := w.a.RequestRun(t.Context(), HostRequester(w.h2), ask)
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	return r
}

type storelessSecrets struct{ asked *atomic.Int64 }

func (s storelessSecrets) Get(context.Context, string, Requester, string) (map[string]string, time.Time, error) {
	s.asked.Add(1)
	return nil, time.Time{}, errors.New("this embedder keeps no secrets")
}

// 1. An embedder without a SecretStore still serves claims: the names it
// marks out of band are not fetched and not sent.
func TestARunsSecretsCanTravelOutOfBandSoAClaimNeedsNoSecretStore(t *testing.T) {
	var asked atomic.Int64
	w := newHookedWorld(t, func(h *Hooks) {
		h.Secrets = storelessSecrets{&asked}
		h.RunSecretsOutOfBand = func(_ context.Context, r Request, name string) bool { return name == "TOKEN" }
	})
	r := w.approvedRun(t, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true", Secrets: []string{"TOKEN"}})
	c, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Secrets) != 0 || len(c.OutOfBand) != 1 || c.OutOfBand[0] != "TOKEN" || !c.SecretsOutOfBand || asked.Load() != 0 {
		t.Fatalf("%+v, the SecretStore asked %d times", c, asked.Load())
	}
}

// lockingHosts is an embedder's Hosts that reads the Store it shares a
// lock with: called inside Store.Update's callback, it deadlocks.
type lockingHosts struct {
	Hosts
	s Store
}

func (h lockingHosts) Lookup(ctx context.Context, pub [32]byte) (HostRecord, error) {
	h.s.List(ctx, Filter{})
	return h.Hosts.Lookup(ctx, pub)
}
func (h lockingHosts) LookupName(ctx context.Context, name string) (HostRecord, error) {
	h.s.List(ctx, Filter{})
	return h.Hosts.LookupName(ctx, name)
}

type lockingPolicy struct {
	*policy
	s Store
}

func (p lockingPolicy) NeedsFresh(ctx context.Context, r Request) bool {
	p.s.List(ctx, Filter{})
	return false
}

// 2. Decide calls no hook inside Store.Update: an embedder whose Hosts
// and Policy read the Store (one lock) can approve an enrollment.
func TestDecideCallsNoHookUnderTheStoresLock(t *testing.T) {
	w := newHookedWorld(t, func(h *Hooks) {
		h.Hosts = lockingHosts{h.Hosts, h.Store}
		h.Policy = lockingPolicy{h.Policy.(*policy), h.Store}
	})
	n := hostRec(t, "newhost")
	r, err := w.a.Enroll(t.Context(), n.Pub, n.Name, nil, false, 0, ExecInfo{})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	done := make(chan error, 1)
	go func() { done <- w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Decide deadlocked: a hook ran under the Store's lock")
	}
	if _, err := w.hosts.LookupName(t.Context(), "newhost"); err != nil {
		t.Fatal(err)
	}
}

// bumpingStore changes the request once between Decide's read and its
// write: the version check makes Decide read and check again.
type bumpingStore struct {
	*MemStore
	bumped atomic.Bool
}

func (s *bumpingStore) Update(ctx context.Context, id string, f func(*Request) error) error {
	if s.bumped.CompareAndSwap(false, true) {
		s.MemStore.Update(ctx, id, func(*Request) error { return nil })
	}
	return s.MemStore.Update(ctx, id, f)
}

func TestDecideRechecksByVersionWhenTheRequestChangedAfterItsChecks(t *testing.T) {
	bs := &bumpingStore{}
	w := newHookedWorld(t, func(h *Hooks) { bs.MemStore = h.Store.(*MemStore); h.Store = bs })
	r, err := w.a.RequestRun(t.Context(), HostRequester(w.h2), LiftAsk{Host: "hz", RunAs: "deploy", Script: "true"})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	bs.bumped.Store(false)
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	got, _ := w.a.Get(t.Context(), r.ID)
	if got.State != StateApproved || len(got.GrantCanon) == 0 {
		t.Fatal(got.State)
	}
}

// 3. The pending and grant lifetimes are the embedder's.
func TestPendingAndGrantLifetimesComeFromTheHooks(t *testing.T) {
	w := newHookedWorld(t, func(h *Hooks) {
		h.GrantTTL = 2 * time.Minute
		h.PendingTTLFor = func(Kind) (time.Duration, time.Duration) { return 5 * time.Minute, 0 }
	})
	r := w.approvedRun(t, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true"})
	got, _ := w.a.Get(t.Context(), r.ID)
	if got.Expires.Sub(got.Created) != 5*time.Minute || got.GrantExpires.Sub(got.Decided) != 2*time.Minute {
		t.Fatalf("pending %v, grant %v", got.Expires.Sub(got.Created), got.GrantExpires.Sub(got.Decided))
	}
}

type perRequester struct {
	*policy
	n map[string]int
}

func (p perRequester) MaxWaiting(_ context.Context, who Requester) int { return p.n[who.Name] }

// 4. One socket serves every local user: the Policy sets each one's limit.
func TestThePolicySetsEachRequestersWaitingLimit(t *testing.T) {
	w := newHookedWorld(t, func(h *Hooks) { h.Policy = perRequester{h.Policy.(*policy), map[string]int{"carl": 2}} })
	carl, eve := tokenReq(t, "socket", "1000", "carl"), tokenReq(t, "socket", "1001", "eve")
	ask := func(who Requester, i int) error {
		_, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: strings.Repeat("x", i+1)})
		return err
	}
	for i := range 2 {
		if err := ask(carl, i); err != nil {
			t.Fatal(err)
		}
	}
	if err := ask(carl, 2); !errors.Is(err, ErrTooMany) {
		t.Fatalf("carl's 3rd with a limit of 2: %v", err)
	}
	for i := range MaxWaitingPerHost {
		if err := ask(eve, 10+i); err != nil {
			t.Fatalf("eve (the default %d): %v", MaxWaitingPerHost, err)
		}
	}
}

// 5. resubmit_of takes a "refine and resubmit" denial only, never a no.
func TestResubmitOfAPlainDenialIsRefused(t *testing.T) {
	w := newWorld(t)
	who := HostRequester(w.h2)
	r, _ := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true"})
	w.note(t)
	w.a.Decide(t.Context(), r.ID, Decision{Verdict: Deny})
	if _, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true #2", ResubmitOf: r.ID}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("resubmit_of a plain denial: %v", err)
	}
}

// 6. A merged asker is told it was merged, and its own context is kept.
func TestAMergedRunSaysSoAndKeepsEachAskersContext(t *testing.T) {
	w := newWorld(t)
	ask := LiftAsk{Host: "hz", RunAs: "deploy", Script: "true", Ctx: Context{Name: "first"}}
	r1, m1, err := w.a.RequestRunMerged(t.Context(), HostRequester(w.h), ask)
	if err != nil || m1 {
		t.Fatal(m1, err)
	}
	w.note(t)
	ask.Ctx = Context{Name: "second", Box: "box-2"}
	r2, m2, err := w.a.RequestRunMerged(t.Context(), HostRequester(w.h2), ask)
	if err != nil || !m2 || r2.ID != r1.ID {
		t.Fatal(m2, err)
	}
	v := w.a.View(t.Context(), r2)
	if len(v.AskerContexts) != 2 || v.AskerContexts[0].Context.Name != "first" || v.AskerContexts[1].Context.Name != "second" || v.AskerContexts[1].Context.Box != "box-2" {
		t.Fatalf("%+v", v.AskerContexts)
	}
}

// 7. The approval page reads any request; a requester still cannot.
func TestGetServesTheApproverWithoutARequesterCheck(t *testing.T) {
	w := newWorld(t)
	r, _ := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "deploy", Script: "true"})
	if got, err := w.a.Get(t.Context(), r.ID); err != nil || got.ID != r.ID {
		t.Fatal(err)
	}
	if _, err := w.a.Status(t.Context(), HostRequester(w.h2), r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

// 8. A decision's reason and approver are shown like the context: no
// control or bidi characters, bounded.
func TestDecideRefusesAReasonOrApproverWithControlOrBidiCharacters(t *testing.T) {
	w := newWorld(t)
	r, _ := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "deploy", Script: "true"})
	w.note(t)
	for _, d := range []Decision{{Verdict: Deny, Reason: "ok‮gnp.exe"}, {Verdict: Deny, Reason: "a\x1b[2Jb"},
		{Verdict: Approve, By: "carl‮"}, {Verdict: Approve, By: "carl\nroot"}, {Verdict: Approve, By: strings.Repeat("x", MaxDecidedBy+1)},
		{Verdict: Resubmit, Reason: "   "}} {
		if err := w.a.Decide(t.Context(), r.ID, d); err == nil {
			t.Fatalf("%+v accepted", d)
		}
	}
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Deny, Reason: "not this week\nask again monday", By: "carl (passkey)"}); err != nil {
		t.Fatal(err)
	}
}

// 9. Sweep deletes final requests past the window, never a waiting one
// or a denial a waiting resubmission names.
func TestSweepDeletesOldFinalRequestsButNothingAFlowStillReferences(t *testing.T) {
	w := newWorld(t)
	who := HostRequester(w.h2)
	old, _ := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "old"})
	w.note(t)
	w.a.Decide(t.Context(), old.ID, Decision{Verdict: Deny})
	refined, _ := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "v1"})
	w.note(t)
	w.a.Decide(t.Context(), refined.ID, Decision{Verdict: Resubmit, Reason: "use v2"})
	w.clk.add(3 * time.Hour)
	again, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "v2", ResubmitOf: refined.ID})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if err := w.a.Sweep(t.Context(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.Get(t.Context(), old.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("an old denial was kept")
	}
	for _, id := range []string{refined.ID, again.ID} {
		if _, err := w.store.Get(t.Context(), id); err != nil {
			t.Fatalf("%s deleted: %v", id, err)
		}
	}
	if err := w.a.Sweep(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
}

// 10. A result's Error is capped like its output.
func TestAReportedErrorIsCapped(t *testing.T) {
	w := newWorld(t)
	r := w.approvedRun(t, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true"})
	c, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.a.ReportRun(t.Context(), w.h, r.ID, c.ResultToken, LiftResult{ExitCode: -1, Error: strings.Repeat("e", 1<<20)}); err != nil {
		t.Fatal(err)
	}
	got, _ := w.a.Get(t.Context(), r.ID)
	if len(got.Result.Error) > MaxResultError+16 {
		t.Fatal(len(got.Result.Error))
	}
}

// 11. A claim that cannot be made says why: not yet, claimed, or gone.
func TestAClaimSaysNotYetClaimedOrGoneNotOneConflict(t *testing.T) {
	w := newWorld(t)
	pending, _ := w.a.RequestRun(t.Context(), HostRequester(w.h2), LiftAsk{Host: "hz", RunAs: "deploy", Script: "p"})
	w.note(t)
	if _, err := w.a.ClaimRun(t.Context(), w.h, pending.ID, ClaimOptions{}); !errors.Is(err, ErrNotYet) {
		t.Fatalf("pending: %v", err)
	}
	run := w.approvedRun(t, LiftAsk{Host: "hz", RunAs: "deploy", Script: "r"})
	if _, err := w.a.ClaimRun(t.Context(), w.h, run.ID, ClaimOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.ClaimRun(t.Context(), w.h, run.ID, ClaimOptions{}); !errors.Is(err, ErrClaimed) {
		t.Fatalf("claimed: %v", err)
	}
	w.a.Decide(t.Context(), pending.ID, Decision{Verdict: Deny})
	if _, err := w.a.ClaimRun(t.Context(), w.h, pending.ID, ClaimOptions{}); !errors.Is(err, ErrGone) {
		t.Fatalf("denied: %v", err)
	}
	exp := w.approvedRun(t, LiftAsk{Host: "hz", RunAs: "deploy", Script: "e"})
	w.clk.add(GrantTTL + time.Minute)
	if _, err := w.a.ClaimRun(t.Context(), w.h, exp.ID, ClaimOptions{}); !errors.Is(err, ErrGone) || !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	for _, e := range []error{ErrNotYet, ErrClaimed, ErrGone} {
		if back := fromRPCError(toRPCError(e)); !errors.Is(back, e) {
			t.Errorf("%v does not cross the link", e)
		}
	}
}

// 12. A token requester shows as what it is.
func TestATokenRequesterIsLabelledByItsKind(t *testing.T) {
	for via, want := range map[string]string{ViaSocket: "socket: carl", ViaSession: "session: carl", ViaProposer: "proposer: carl"} {
		if l := tokenReq(t, via, "1000", "carl").Label(); l != want {
			t.Errorf("via %q: %q, want %q", via, l, want)
		}
	}
}

// An unknown or ill-cased via was shown as "proposer" with no word to
// the embedder: a typo relabelled a socket caller on the decision page.
func TestATokenRequesterWithAnUnknownOrIllCasedViaIsAnError(t *testing.T) {
	for _, via := range []string{"Socket", "SESSION", "Bad Kind", "host", "socket ", "web"} {
		if r, err := TokenRequester(via, "t1", "ci"); !errors.Is(err, ErrInvalid) {
			t.Errorf("via %q: %+v, %v", via, r, err)
		}
	}
	w := newWorld(t)
	forged := Requester{Kind: RequesterToken, ID: "token:t1", Name: "ci", Via: "Socket"}
	if _, err := w.a.RequestRun(t.Context(), forged, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a hand-built requester with via Socket asked: %v", err)
	}
}

// "" was the one via still taken silently (as "proposer"): an embedder
// that forgot to set it labelled every caller a proposer token. It is
// refused like a typo, by TokenRequester and at the ask.
func TestATokenRequesterWithAnEmptyViaIsAnErrorNotAProposer(t *testing.T) {
	if r, err := TokenRequester("", "t1", "ci"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("via \"\": %+v, %v", r, err)
	}
	w := newWorld(t)
	forged := Requester{Kind: RequesterToken, ID: "token:t1", Name: "ci"}
	if _, err := w.a.RequestRun(t.Context(), forged, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a hand-built requester with no via asked: %v", err)
	}
}

func tokenReq(t testing.TB, via, id, name string) Requester {
	t.Helper()
	r, err := TokenRequester(via, id, name)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// 13. host_keyed is true only where the host's key is what claims it.
func TestHostKeyedIsTrueOnlyWhenTheHostsOwnKeyClaims(t *testing.T) {
	w := newWorld(t)
	known := w.approvedRun(t, LiftAsk{Host: "hz", RunAs: "deploy", Script: "k"})
	if !w.a.View(t.Context(), known).HostKeyed {
		t.Fatal("a run for an enrolled host")
	}
	unknown, _ := w.a.RequestRun(t.Context(), HostRequester(w.h2), LiftAsk{Host: "nowhere", RunAs: "deploy", Script: "u"})
	w.note(t)
	if w.a.View(t.Context(), unknown).HostKeyed {
		t.Fatal("a run no enrolled host answers to")
	}
	vouched := w.approvedRun(t, LiftAsk{Host: "hz", RunAs: "deploy", Script: "v"})
	if _, err := w.a.ClaimRunVouched(t.Context(), "hz", nil, "ed25519 host key (cut-over)", vouched.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := w.a.Get(t.Context(), vouched.ID)
	if w.a.View(t.Context(), got).HostKeyed {
		t.Fatal("a vouched claim")
	}
	_, p, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	sr, _ := w.a.Get(t.Context(), p.ID)
	if w.a.View(t.Context(), sr).HostKeyed {
		t.Fatal("a secret")
	}
}

type countingStore struct {
	*MemStore
	gets atomic.Int64
}

func (s *countingStore) Get(ctx context.Context, id string) (Request, error) {
	s.gets.Add(1)
	return s.MemStore.Get(ctx, id)
}

// 13. One Wait is one window of the embedder's (Hooks.MaxWait), and it
// does not spin inside it: a few reads, not a loop.
func TestOneWaitIsOneWindowOfHooksMaxWaitAndDoesNotSpin(t *testing.T) {
	cs := &countingStore{}
	w := newHookedWorld(t, func(h *Hooks) {
		cs.MemStore = h.Store.(*MemStore)
		h.Store = cs
		h.MaxWait = 50 * time.Millisecond
		h.Clock = nil // real time: the window is a real timer
	})
	r, _ := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "deploy", Script: "true"})
	w.note(t)
	cs.gets.Store(0)
	t0 := time.Now()
	got, err := w.a.Wait(t.Context(), HostRequester(w.h), r.ID, StatePending, time.Hour)
	if err != nil || got.State != StatePending {
		t.Fatal(got.State, err)
	}
	if d := time.Since(t0); d > 10*time.Second {
		t.Fatalf("a Wait of an hour was not cut to MaxWait: %v", d)
	}
	if n := cs.gets.Load(); n > 4 {
		t.Fatalf("%d reads in one wait: it spins", n)
	}
}
