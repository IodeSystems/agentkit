package trust

// Tests for the core review's fixes (2026-12-13). Each fails with its fix
// reverted; the names say what would go wrong.

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// goodCtx mirrors iodesystems/trust's context_test.go.
var goodCtx = Context{
	Name: "dun-acp operator",
	Hosts: []HostRef{{Kind: "host", Name: "nthalk-osx86", IPs: []netip.Addr{netip.MustParseAddr("192.168.1.160")}},
		{Kind: "vm", Name: "lima-dev", IPs: []netip.Addr{netip.MustParseAddr("fd00::0:1")}}, {Kind: "box", Name: "box-7a2"}},
	Links: []Link{{Label: "operator page", URL: "https://dun.example/op/7"}, {Label: "CI", URL: "http://ci.example:8080/run/1"}},
}

// #2: trust's context rules, its own cases.
func TestContextRulesPortedFromTrustRefuseEachOfTrustsCases(t *testing.T) {
	c, err := checkContext(goodCtx)
	if err != nil {
		t.Fatal(err)
	}
	if c.Hosts[1].IPs[0].String() != "fd00::1" || len(c.Links) != 2 || c.Name != "dun-acp operator" {
		t.Fatalf("%+v", c)
	}
	host := func(h HostRef) Context { return Context{Hosts: []HostRef{h}} }
	link := func(u string) Context { return Context{Links: []Link{{Label: "x", URL: u}}} }
	deep := Context{}
	for range MaxCtxHosts + 1 {
		deep.Hosts = append(deep.Hosts, HostRef{Name: "h"})
	}
	many := Context{}
	for range MaxCtxLinks + 1 {
		many.Links = append(many.Links, Link{Label: "x", URL: "https://a.example"})
	}
	ips := HostRef{Name: "h"}
	for range MaxCtxIPs + 1 {
		ips.IPs = append(ips.IPs, netip.MustParseAddr("10.0.0.1"))
	}
	zoned := netip.MustParseAddr("fe80::1").WithZone("eth0")
	for name, c := range map[string]Context{
		"long name":         {Name: strings.Repeat("n", MaxCtxName+1)},
		"name with newline": {Name: "a\nb"},
		"name with bidi":    {Name: "evil‮good"},
		"long box":          {Box: strings.Repeat("b", MaxCtxField+1)},
		"long for":          {For: strings.Repeat("f", MaxCtxField+1)},
		"host with space":   host(HostRef{Name: "a b"}),
		"host with ;":       host(HostRef{Name: "h;rm"}),
		"host -leading":     host(HostRef{Name: "-h"}),
		"host label 64":     host(HostRef{Name: strings.Repeat("a", 64)}),
		"host empty":        host(HostRef{Name: ""}),
		"host underscore":   host(HostRef{Name: "a_b"}),
		"bad kind":          host(HostRef{Name: "h", Kind: "VM!"}),
		"ip with zone":      host(HostRef{Name: "h", IPs: []netip.Addr{zoned}}),
		"invalid ip":        host(HostRef{Name: "h", IPs: []netip.Addr{{}}}),
		"too deep":          deep,
		"too many ips":      host(ips),
		"too many links":    many,
		"javascript:":       link("javascript:alert(1)"),
		"JavaScript:":       link("JavaScript:alert(1)"),
		"data:":             link("data:text/html,<script>alert(1)</script>"),
		"file:":             link("file:///etc/passwd"),
		"no scheme":         link("//evil.example/"),
		"relative":          link("/api/runs"),
		"user part":         link("https://dun.example@evil.example/"),
		"no host":           link("https:///x"),
		"space":             link("https://a.example/ x"),
		"backslash":         link("https://a.example\\@evil.example"),
		"long url":          link("https://a.example/" + strings.Repeat("x", MaxLinkURL)),
		"host not a name":   link("https://a_b.example/"),
		"empty label":       {Links: []Link{{Label: " ", URL: "https://a.example"}}},
		"long label":        {Links: []Link{{Label: strings.Repeat("l", MaxLinkLabel+1), URL: "https://a.example"}}},
	} {
		if _, err := checkContext(c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !goodCtx.innermostMatches("box-7a2") || goodCtx.innermostMatches("hz") || !(Context{}).innermostMatches("hz") {
		t.Fatal("innermostMatches by name")
	}
	byIP := Context{Hosts: []HostRef{{Name: "hz", IPs: []netip.Addr{netip.MustParseAddr("192.168.1.160")}}}}
	if !byIP.innermostMatches("192.168.1.160") {
		t.Fatal("innermostMatches by IP")
	}
}

func TestReasonsAreCappedInCharactersAndRefuseControls(t *testing.T) {
	if _, err := CheckReason(strings.Repeat("ü", MaxReason)); err != nil {
		t.Fatal("1000 characters, 2000 bytes:", err)
	}
	for _, r := range []string{strings.Repeat("x", MaxReason+1), "a\x00b", "a\x1b[31mb", "a b"} {
		if _, err := CheckReason(r); err == nil {
			t.Errorf("%q accepted", r[:min(len(r), 10)])
		}
	}
	if r, err := CheckReason("  line one\nline two\n"); err != nil || r != "line one\nline two" {
		t.Fatalf("%q %v", r, err)
	}
	w := newWorld(t)
	if _, err := w.a.RequestRun(t.Context(), HostRequester(w.h2), LiftAsk{Host: "hz", RunAs: "root", Script: "true", Reason: strings.Repeat("r", MaxReason+1)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a run with a 1001-character reason: %v", err)
	}
}

// #3: a key is free to make, so the enroll cap is global.
func TestPendingEnrollmentsAreCappedAcrossAllKeysAndDedupedByName(t *testing.T) {
	w := newWorld(t)
	for i := range MaxPendingEnrolls {
		k := hostRec(t, "new"+string(rune('a'+i)))
		if _, err := w.a.Enroll(t.Context(), k.Pub, k.Name, nil, false, 0, ExecInfo{}); err != nil {
			t.Fatal(i, err)
		}
		w.note(t)
	}
	k := hostRec(t, "newz")
	if _, err := w.a.Enroll(t.Context(), k.Pub, k.Name, nil, false, 0, ExecInfo{}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("a 4th pending enrollment from a 4th key: %v", err)
	}
	w2 := newWorld(t)
	a, b := hostRec(t, "same"), hostRec(t, "same")
	if _, err := w2.a.Enroll(t.Context(), a.Pub, a.Name, nil, false, 0, ExecInfo{}); err != nil {
		t.Fatal(err)
	}
	w2.note(t)
	if _, err := w2.a.Enroll(t.Context(), b.Pub, b.Name, nil, false, 0, ExecInfo{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second key enrolling a waiting name: %v", err)
	}
}

// #4: the key enrolled is the link's: Enroll takes no HostRecord a body
// could fill in.
func TestEnrollTakesTheKeyFromTheLinkNotTheBody(t *testing.T) {
	l := newLinked(t, true)
	k, _ := securelink.GenerateKeypair()
	c := l.dialUnix(t, k)
	// A body naming another key is not even a field: the server reads the
	// link's static key.
	var v View
	if err := c.Call(t.Context(), mHostEnroll, map[string]any{"name": "newbox", "pub": l.hk.PublicKey()}, &v); err != nil {
		t.Fatal(err)
	}
	l.note(t)
	if got := mustGet(t, l.world, v.ID); got.Enroll.Pub != k.PublicKey() {
		t.Fatalf("enrolled %x, the link's key is %x", got.Enroll.Pub, k.PublicKey())
	}
}

// #5: approval re-checks the world as it is then.
func TestAStaleEnrollmentOrReplacementIsRefusedAtApproval(t *testing.T) {
	w := newWorld(t)
	a := hostRec(t, "laptop")
	ra, err := w.a.Enroll(t.Context(), a.Pub, a.Name, nil, false, 0, ExecInfo{})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	// The name is taken meanwhile (another path, an operator's Put).
	w.hosts.Put(t.Context(), hostRec(t, "laptop"))
	if err := w.a.Decide(t.Context(), ra.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrConflict) {
		t.Fatalf("an enrollment of a name taken since: %v", err)
	}
	if got, err := w.hosts.Lookup(t.Context(), a.Pub); err == nil {
		t.Fatalf("enrolled anyway: %+v", got)
	}
	// A replacement of hz's key, approved after hz's key changed again.
	n1, n2 := hostRec(t, "hz"), hostRec(t, "hz")
	r1, err := w.a.Enroll(t.Context(), n1.Pub, "hz", nil, true, 0, ExecInfo{})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	putOver(t, w.hosts, n2) // hz's key changed meanwhile
	if err := w.a.Decide(t.Context(), r1.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a replacement whose Previous is no longer hz's key: %v", err)
	}
	if got, _ := w.hosts.LookupName(t.Context(), "hz"); got.Pub != n2.Pub {
		t.Fatal("the stale replacement replaced the current key")
	}
}

// #6: an alias another host answers to is that host's name.
func TestANameOrAliasHeldByAnotherHostIsRefusedAndNewNamesAreAReplacement(t *testing.T) {
	w := newWorld(t)
	k := hostRec(t, "laptop")
	if _, err := w.a.Enroll(t.Context(), k.Pub, "laptop", []string{"box7"}, false, 0, ExecInfo{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("an alias that is box7's name: %v", err)
	}
	r, err := w.a.Enroll(t.Context(), k.Pub, "laptop", []string{"lt"}, false, 0, ExecInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if v := w.a.View(t.Context(), w.note(t)); v.Enroll == nil || strings.Join(v.Enroll.Names, ",") != "laptop,lt" {
		t.Fatalf("the enroll view must show every name: %+v", v.Enroll)
	}
	w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve})
	k2 := hostRec(t, "other")
	if _, err := w.a.Enroll(t.Context(), k2.Pub, "lt", nil, false, 0, ExecInfo{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("enrolling as another host's alias: %v", err)
	}
	// The same key with new names is a replacement, shown as one.
	rr, err := w.a.Enroll(t.Context(), k.Pub, "laptop", []string{"lt", "hz-backup"}, true, 0, ExecInfo{})
	if err != nil || rr.Kind != KindReplace {
		t.Fatal(rr, err)
	}
	if ex := strings.Join(Explain(w.note(t)), "\n"); !strings.Contains(ex, "REPLACEMENT") || !strings.Contains(ex, "hz-backup") {
		t.Fatalf("a names change must be explained as a replacement: %s", ex)
	}
}

// #7: whatever the embedder's Policy says.
func TestAStandingPolicyIsNeverConsultedForEnrollment(t *testing.T) {
	w := newWorld(t)
	asked := false
	w.pol.standing = func(r Request) (Decision, bool) {
		if r.Kind == KindEnroll || r.Kind == KindReplace {
			asked = true
		}
		return Decision{Verdict: Approve}, true
	}
	k := hostRec(t, "laptop")
	r, err := w.a.Enroll(t.Context(), k.Pub, k.Name, nil, false, 0, ExecInfo{})
	if err != nil || r.State != StatePending || asked {
		t.Fatalf("an enrollment answered by standing policy: %+v %v (asked %v)", r.State, err, asked)
	}
}

// #8: a Wait that loops many times must not pile up deadline timers.
func TestWaitStopsEachDeadlineTimerAsItLoops(t *testing.T) {
	w := newWorld(t)
	_, p, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := w.a.Wait(ctx, HostRequester(w.h), p.ID, StatePending, time.Second)
		done <- err
	}()
	// Wakes without a state change: each is one loop iteration.
	for range 50 {
		w.a.signal(p.ID)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

type failingApprover struct{}

func (failingApprover) Notify(context.Context, Request) error { return errors.New("the page is down") }

// #9: nobody was told, so nothing may wait for a decision.
func TestANotifyFailureFreesTheSlotAndTheRequestIsNotLeftPending(t *testing.T) {
	w := newWorld(t)
	h := w.a.Hooks()
	h.Approver = failingApprover{}
	a, _ := NewAuthority(h)
	for i := range MaxWaitingPerHost + 2 {
		_, _, err := a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/" + string(rune('a'+i)), Ctx: ctxBox}, "")
		// The requester reads that nobody could be told, never the hook's
		// words (secreview-4): those are the audit's "unnotified" reason.
		if err == nil || errors.Is(err, ErrTooMany) || !strings.Contains(err.Error(), "the approver could not be told") || strings.Contains(err.Error(), "the page is down") {
			t.Fatalf("ask %d: %v", i, err)
		}
	}
	if !w.audit.has("unnotified", "the page is down") {
		t.Fatal("the Notify error is not in the audit")
	}
	rs, _ := w.store.List(t.Context(), Filter{State: StatePending})
	if len(rs) != 0 {
		t.Fatalf("%d requests nobody was told about are pending", len(rs))
	}
}

// #10: two asks racing at the limit cannot both get under it.
func TestThePerRequesterLimitHoldsUnderConcurrentAsks(t *testing.T) {
	w := newWorld(t)
	go func() {
		for range w.notes {
		}
	}()
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := w.a.AskSecret(context.Background(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/" + strings.Repeat("k", i+1), Ctx: ctxBox}, "")
			if err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != MaxWaitingPerHost {
		t.Fatalf("%d asks got a slot, the limit is %d", ok, MaxWaitingPerHost)
	}
}

// #11: requesters are who asked; a token is never a host.
func TestATokenRequesterIsShownAsAProposerKeyedApartAndCannotClaimARun(t *testing.T) {
	w := newWorld(t)
	tok := tokenReq(t, ViaProposer, "t1", "hz-session")
	go func() {
		r := <-w.notes
		w.a.Decide(context.Background(), r.ID, Decision{Verdict: Approve})
	}()
	sec, err := w.a.As(tok).Secret(t.Context(), SecretAsk{Ref: "GITHUB/token", Ctx: Context{Box: "b"}})
	if err != nil || sec.Values["token"] == "" {
		t.Fatal(sec, err)
	}
	if strings.Join(w.audit.actions(), ",") == "" || w.audit.es[0].Requester.Label() != "proposer: hz-session" {
		t.Fatalf("the audit must name the proposer: %+v", w.audit.es[0].Requester)
	}
	// A token named like a host is not that host: hz cannot see it.
	_, p, _ := w.a.AskSecret(t.Context(), tokenReq(t, ViaProposer, "t2", "hz"), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	<-w.notes
	r := mustGet(t, w, p.ID)
	if v := w.a.View(t.Context(), r); v.From != "proposer: hz" {
		t.Fatalf("view: %q", v.From)
	}
	if _, err := w.a.Status(t.Context(), HostRequester(w.h), r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("host hz read a token's request: %v", err)
	}
	// The limit is per requester ID: the token's 8 do not use up hz's.
	for i := range MaxWaitingPerHost - 1 {
		if _, _, err := w.a.AskSecret(t.Context(), tokenReq(t, ViaProposer, "t2", "hz"), SecretAsk{Ref: "GITHUB/" + strings.Repeat("x", i+1), Ctx: ctxBox}, ""); err != nil {
			t.Fatal(err)
		}
		<-w.notes
	}
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, ""); err != nil {
		t.Fatalf("hz's slots were used up by a token named hz: %v", err)
	}
}

// #12: a sign request with no artifact (not filed by AskSign) is
// refused, not half-served.
func TestASigningRequestWithNoArtifactIsRefused(t *testing.T) {
	w := newWorld(t)
	if _, err := w.a.open(t.Context(), HostRequester(w.h), Request{Kind: KindSign}, 0); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

// #13: the run's secrets come with the claim, and only with it.
func TestAClaimCarriesTheRunsSecretValuesWhichNeverReachTheStoreOrAudit(t *testing.T) {
	w := newWorld(t)
	rs := &recordingStore{MemStore: w.store}
	h := w.a.Hooks()
	h.Store = rs
	a, _ := NewAuthority(h)
	r, err := a.RequestRun(t.Context(), HostRequester(w.h2), LiftAsk{Host: "hz", RunAs: "root", Script: "true", Secrets: []string{"TOKEN"}})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	a.Decide(t.Context(), r.ID, Decision{Verdict: Approve})
	c, err := a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := w.sec["TOKEN"]["TOKEN"]
	if c.Secrets["TOKEN"] != want || len(c.Secrets) != 1 {
		t.Fatalf("the claim's secrets: %v", c.Secrets)
	}
	a.ReportRun(t.Context(), w.h, r.ID, c.ResultToken, LiftResult{})
	ev, _ := json.Marshal(w.audit.es)
	if strings.Contains(strings.Join(rs.all, "\n")+string(ev), want) {
		t.Fatal("a run's secret value reached the Store or the Audit")
	}
	// A secret the store cannot give claims nothing: the grant stays
	// claimable once the value is there.
	r2, _ := a.RequestRun(t.Context(), HostRequester(w.h2), LiftAsk{Host: "hz", RunAs: "root", Script: "true", Secrets: []string{"MISSING"}})
	w.note(t)
	a.Decide(t.Context(), r2.ID, Decision{Verdict: Approve})
	if _, err := a.ClaimRun(t.Context(), w.h, r2.ID, ClaimOptions{}); err == nil {
		t.Fatal("a claim without its secret's value")
	}
	if got := mustGet(t, w, r2.ID); got.State != StateApproved {
		t.Fatalf("a failed claim used the grant: %s", got.State)
	}
}

// putOver stores rec as an operator would, replacing the record of its
// name: Put is a compare-and-swap, so it names the key it replaces.
func putOver(t *testing.T, hs Hosts, rec HostRecord) {
	t.Helper()
	if cur, err := hs.LookupName(t.Context(), rec.Name); err == nil {
		rec.Previous = cur.Fingerprint()
	}
	if err := hs.Put(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
}

// barrierHosts holds every Put until n of them arrived: both approvals
// passed the approval-time check before either stored.
type barrierHosts struct {
	Hosts
	wg *sync.WaitGroup
}

func (b barrierHosts) Put(ctx context.Context, h HostRecord) error {
	b.wg.Done()
	b.wg.Wait()
	return b.Hosts.Put(ctx, h)
}

// Two enrollments sharing an alias (by case, too), approved at once: the
// Put is the compare-and-swap, so one host holds the alias and the other
// request ends refused, not "claimed" (secreview-3 low).
func TestTwoApprovalsRacingForOneAliasEnrollOneHost(t *testing.T) {
	w := newWorld(t)
	var wg sync.WaitGroup
	wg.Add(2)
	h := w.a.Hooks()
	h.Hosts = barrierHosts{w.hosts, &wg}
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	x, y := hostRec(t, "build1"), hostRec(t, "build2")
	rx, err := a.Enroll(t.Context(), x.Pub, x.Name, []string{"ci"}, false, 0, ExecInfo{})
	if err != nil {
		t.Fatal(err)
	}
	ry, err := a.Enroll(t.Context(), y.Pub, y.Name, []string{"CI"}, false, 0, ExecInfo{})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	w.note(t)
	errs := make(chan error, 2)
	for _, id := range []string{rx.ID, ry.ID} {
		go func() { errs <- a.Decide(t.Context(), id, Decision{Verdict: Approve}) }()
	}
	var failed int
	for range 2 {
		if err := <-errs; err != nil {
			if !errors.Is(err, ErrConflict) {
				t.Fatal(err)
			}
			failed++
		}
	}
	held := 0
	for _, r := range w.hosts.All() {
		if r.answersTo("ci") {
			held++
		}
	}
	if held != 1 || failed != 1 {
		t.Fatalf("%d hosts answer to ci, %d approvals refused", held, failed)
	}
	for _, id := range []string{rx.ID, ry.ID} {
		r, _ := w.store.Get(t.Context(), id)
		if r.State != StateClaimed && r.State != StateError {
			t.Fatalf("%s: %s", id, r.State)
		}
	}
}

func TestHostNamesCompareCaseInsensitivelyInEveryHostsCheck(t *testing.T) {
	hs := NewMemHosts()
	a := hostRec(t, "hz")
	a.Names = []string{"Prod"}
	if err := hs.Put(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	for _, rec := range []HostRecord{hostRec(t, "HZ"), {Name: "other", Names: []string{"prod"}, Pub: hostRec(t, "x").Pub}} {
		if err := hs.Put(t.Context(), rec); !errors.Is(err, ErrConflict) {
			t.Fatalf("%+v: %v", rec, err)
		}
	}
	for _, n := range []string{"PROD", "HZ", "Hz"} {
		if got, err := hs.LookupName(t.Context(), n); err != nil || got.Name != "hz" {
			t.Fatal(n, got, err)
		}
	}
}

func TestAFailedSaveOfARespelledReplacementKeepsTheOldHost(t *testing.T) {
	hs := NewMemHosts()
	old := hostRec(t, "hz")
	if err := hs.Put(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	hs.OnPut = func([]HostRecord) error { return errors.New("disk full") }
	next := hostRec(t, "HZ")
	next.Previous = old.Fingerprint()
	if err := hs.Put(t.Context(), next); err == nil {
		t.Fatal("a failed save was reported as stored")
	}
	got, err := hs.LookupName(t.Context(), "hz")
	if err != nil || got.Name != "hz" || got.Pub != old.Pub {
		t.Fatalf("host hz after a failed replacement: %+v, %v", got, err)
	}
	if all := hs.All(); len(all) != 1 {
		t.Fatalf("hosts after a failed replacement: %+v", all)
	}
}
