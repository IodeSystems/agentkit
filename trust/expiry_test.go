package trust

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// waitOf is how long r was given at filing (or since, extended).
func waitOf(r Request) time.Duration { return r.Expires.Sub(r.Created) }

// One PendingTTL for every kind made every release signature a thing a
// person had to be awake for within 30 minutes, and an enrollment that
// expired cost the host a second root run.
func TestEachKindWaitsItsOwnDefaultNotOneTTLForAll(t *testing.T) {
	w, _ := signHooked(t, nil)
	who := HostRequester(w.h)
	run, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true", Ctx: ctxBox})
	if err != nil {
		t.Fatal(err)
	}
	_, sp, err := w.a.AskSign(t.Context(), who, signAsk(), "")
	if err != nil {
		t.Fatal(err)
	}
	_, secp, err := w.a.AskSecret(t.Context(), who, SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	if err != nil {
		t.Fatal(err)
	}
	nk := hostRec(t, "laptop")
	enr, err := w.a.Enroll(t.Context(), nk.Pub, nk.Name, nil, false, 0, ExecInfo{})
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		w.note(t) // propose checks it is told of its own
	}
	prop := w.propose(t, applyAsk())
	get := func(id string) Request {
		r, err := w.a.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, c := range []struct {
		r    Request
		want time.Duration
	}{
		{get(run.ID), 30 * time.Minute},
		{get(sp.ID), 7 * 24 * time.Hour},
		{get(secp.ID), 30 * time.Minute},
		{get(enr.ID), 24 * time.Hour},
		{get(prop.ID), 30 * time.Minute},
	} {
		if got := waitOf(c.r); got != c.want {
			t.Errorf("a %s request waits %v by default, want %v", c.r.Kind, got, c.want)
		}
	}
	// The audit's "asked" says what the wait is.
	w.audit.mu.Lock()
	defer w.audit.mu.Unlock()
	for _, e := range w.audit.es {
		if e.Action == "asked" && e.RequestID == sp.ID && !e.Expires.Equal(get(sp.ID).Expires) {
			t.Errorf("the asked event's expires %v", e.Expires)
		}
	}
}

// A requester that asked for 60 days and silently got 30 plans around a
// deadline that is not there: an ask past the cap is refused, whole.
func TestAnAskPastItsKindsCapIsRefusedNotCut(t *testing.T) {
	w, _ := signHooked(t, nil)
	who := HostRequester(w.h)
	q := signAsk()
	q.ExpiresIn = Seconds(31 * 24 * time.Hour)
	if _, _, err := w.a.AskSign(t.Context(), who, q, ""); !errors.Is(err, ErrExpiryTooLong) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("a sign ask for 31 days: %v", err)
	}
	if _, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true", ExpiresIn: Seconds(31 * time.Minute)}); !errors.Is(err, ErrExpiryTooLong) {
		t.Fatalf("a run ask for 31 minutes: %v", err)
	}
	nk := hostRec(t, "laptop")
	if _, err := w.a.Enroll(t.Context(), nk.Pub, nk.Name, nil, false, 8*24*time.Hour, ExecInfo{}); !errors.Is(err, ErrExpiryTooLong) {
		t.Fatalf("an enrollment for 8 days: %v", err)
	}
	if rs, _ := w.a.List(t.Context(), Filter{}); len(rs) != 0 {
		t.Fatalf("a refused ask stored %d requests", len(rs))
	}
	// A negative is malformed, not "too long".
	if _, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true", ExpiresIn: Seconds(-time.Minute)}); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrExpiryTooLong) {
		t.Fatalf("a negative ask: %v", err)
	}
	// Within the cap, the ask is the wait: shorter, longer, or the cap itself.
	q.ExpiresIn = Seconds(30 * 24 * time.Hour)
	_, p, err := w.a.AskSign(t.Context(), who, q, "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true", ExpiresIn: Seconds(5 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	sr, _ := w.a.Get(t.Context(), p.ID)
	if waitOf(sr) != 30*24*time.Hour || waitOf(r) != 5*time.Minute {
		t.Fatalf("sign %v, run %v", waitOf(sr), waitOf(r))
	}
}

// The embedder's table is the table: a run that waits an hour there
// waits an hour, an ask past its cap is refused, and a table whose
// default is past its cap is refused at NewAuthority, not at the first
// ask of that kind.
func TestTheEmbeddersTableReplacesTheDefaultsAndABadOneIsRefusedAtStart(t *testing.T) {
	w := newHookedWorld(t, func(h *Hooks) {
		h.PendingTTLFor = func(k Kind) (time.Duration, time.Duration) {
			if k == KindRun {
				return time.Hour, 2 * time.Hour
			}
			return 0, 0 // the package's
		}
	})
	who := HostRequester(w.h)
	r, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "true"})
	if err != nil || waitOf(r) != time.Hour {
		t.Fatalf("%v %v", waitOf(r), err)
	}
	if _, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "x", ExpiresIn: Seconds(3 * time.Hour)}); !errors.Is(err, ErrExpiryTooLong) {
		t.Fatalf("3h under a 2h cap: %v", err)
	}
	_, p, err := w.a.AskSecret(t.Context(), who, SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := w.a.Get(t.Context(), p.ID); waitOf(s) != PendingTTL {
		t.Fatalf("a 0 from the hook is the package's: %v", waitOf(s))
	}
	h := w.a.Hooks()
	h.PendingTTLFor = func(k Kind) (time.Duration, time.Duration) {
		if k == KindSign {
			return 0, time.Hour // the package's 7-day default, past a 1h cap
		}
		return 0, 0
	}
	if _, err := NewAuthority(h); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "PendingTTLFor(sign)") {
		t.Fatalf("a default past its cap: %v", err)
	}
}

// Extend is how a person who needs longer gets it, and the cap is from
// the FILING: extending again and again never outlives it.
func TestExtendMovesAWaitingDeadlineUpToTheCapFromFilingAndNoFurther(t *testing.T) {
	w, _ := signHooked(t, nil)
	_, p, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), "")
	if err != nil {
		t.Fatal(err)
	}
	created := w.clk.now()
	w.clk.add(6 * 24 * time.Hour)
	r, err := w.a.Extend(t.Context(), p.ID, 20*24*time.Hour, "carl")
	if err != nil || !r.Expires.Equal(created.Add(26*24*time.Hour)) {
		t.Fatalf("extend to day 26: %v %v", r.Expires, err)
	}
	// Not later than the deadline it has: refused (deny it to end it).
	if _, err := w.a.Extend(t.Context(), p.ID, 5*24*time.Hour, "carl"); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrExpiryTooLong) {
		t.Fatalf("an extend that shortens: %v", err)
	}
	w.clk.add(19 * 24 * time.Hour) // day 25
	if _, err := w.a.Extend(t.Context(), p.ID, 6*24*time.Hour, "carl"); !errors.Is(err, ErrExpiryTooLong) {
		t.Fatalf("an extend to day 31 of a 30-day cap: %v", err)
	}
	got, _ := w.a.Get(t.Context(), p.ID)
	if !got.Expires.Equal(created.Add(26 * 24 * time.Hour)) {
		t.Fatalf("a refused extend moved the deadline: %v", got.Expires)
	}
	if r, err = w.a.Extend(t.Context(), p.ID, 5*24*time.Hour, "carl"); err != nil || !r.Expires.Equal(created.Add(30*24*time.Hour)) {
		t.Fatalf("an extend to exactly the cap: %v %v", r.Expires, err)
	}
	// Audited, by whom and to when.
	n := 0
	w.audit.mu.Lock()
	for _, e := range w.audit.es {
		if e.Action == "extend" && e.RequestID == p.ID {
			n++
			if e.By != "carl" || e.Expires.IsZero() {
				t.Errorf("extend event %+v", e)
			}
		}
	}
	w.audit.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d extend events, want 2 (refusals are not audited as extends)", n)
	}
	// Past the extended deadline it expires as any request does.
	w.clk.add(5*24*time.Hour + time.Second)
	if got, _ := w.a.Get(t.Context(), p.ID); got.State != StateExpired {
		t.Fatalf("past the extended deadline: %s", got.State)
	}
}

// An extended request is decided past its OLD deadline: settle reads
// the request's own Expires, not a TTL from its creation.
func TestAnExtendedRequestIsDecidedPastItsOldDeadline(t *testing.T) {
	w := newWorld(t)
	_, p, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	h := w.a.Hooks()
	h.PendingTTLFor = func(Kind) (time.Duration, time.Duration) { return 10 * time.Minute, time.Hour }
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	w.clk.add(25 * time.Minute)
	if _, err := w.a.Extend(t.Context(), p.ID, 30*time.Minute, "carl"); err != nil {
		t.Fatal(err)
	}
	w.clk.add(20 * time.Minute) // 45 minutes in: past the 30 it was filed with
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatalf("a decision inside the extension: %v", err)
	}
}

// Only a waiting request extends, and the deadline is settled inside the
// same Update: a request past it is expired by the Extend, not revived.
func TestExtendIsOnlyForAWaitingRequestAndNeverRevivesAnExpiredOne(t *testing.T) {
	w := newWorld(t)
	who := HostRequester(w.h)
	approved := w.approvedRunOf(t, "echo a\n")
	if _, err := w.a.Extend(t.Context(), approved.ID, time.Minute, "carl"); !errors.Is(err, ErrConflict) {
		t.Fatalf("an approved request: %v", err)
	}
	den, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "root", Script: "echo d\n", Ctx: ctxBox, ExpiresIn: Seconds(10 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	w.a.Decide(t.Context(), den.ID, Decision{Verdict: Deny})
	if _, err := w.a.Extend(t.Context(), den.ID, time.Minute, "carl"); !errors.Is(err, ErrGone) {
		t.Fatalf("a denied request: %v", err)
	}
	old, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "root", Script: "echo o\n", Ctx: ctxBox, ExpiresIn: Seconds(10 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	w.clk.add(10*time.Minute + time.Second)
	// No read in between: the Extend's own Update is what finds it expired.
	if _, err := w.a.Extend(t.Context(), old.ID, 15*time.Minute, "carl"); !errors.Is(err, ErrExpired) {
		t.Fatalf("an expired request: %v", err)
	}
	raw, _ := w.store.Get(t.Context(), old.ID)
	if raw.State != StateExpired {
		t.Fatalf("the Extend did not persist the expiry: %s", raw.State)
	}
	if _, err := w.a.Extend(t.Context(), "nope", time.Minute, "carl"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no such request: %v", err)
	}
	if _, err := w.a.Extend(t.Context(), old.ID, 0, "carl"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a zero extension: %v", err)
	}
}

// A requester cannot extend its own request: an identical ask that joins
// a waiting one keeps that one's deadline, whatever it asked.
func TestAJoiningAskKeepsTheWaitingDeadline(t *testing.T) {
	w := newWorld(t)
	q := LiftAsk{Host: "hz", RunAs: "root", Script: "echo m\n", Ctx: ctxBox, ExpiresIn: Seconds(10 * time.Minute)}
	first, err := w.a.RequestRun(t.Context(), HostRequester(w.h), q)
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	q.ExpiresIn = Seconds(30 * time.Minute)
	joined, merged, err := w.a.RequestRunMerged(t.Context(), HostRequester(w.h2), q)
	if err != nil || !merged || joined.ID != first.ID {
		t.Fatalf("%v %v", merged, err)
	}
	if !joined.Expires.Equal(first.Expires) {
		t.Fatalf("a joining ask moved the deadline: %v -> %v", first.Expires, joined.Expires)
	}
	q.ExpiresIn = Seconds(time.Hour)
	if _, _, err := w.a.RequestRunMerged(t.Context(), HostRequester(w.h2), q); !errors.Is(err, ErrExpiryTooLong) {
		t.Fatalf("a joining ask past the cap: %v", err)
	}
}

// Seconds is whole seconds on the wire; an explicit 0 is malformed
// (leaving the field out is the default), and a fraction rounds up.
func TestExpiresInIsWholeSecondsOnTheWireAndAnExplicitZeroIsMalformed(t *testing.T) {
	b, _ := json.Marshal(LiftAsk{ExpiresIn: Seconds(1500 * time.Millisecond)})
	if !strings.Contains(string(b), `"expires_in":2`) {
		t.Fatalf("%s", b)
	}
	if b, _ := json.Marshal(LiftAsk{}); strings.Contains(string(b), "expires_in") {
		t.Fatalf("no ask is sent as no field: %s", b)
	}
	var q LiftAsk
	if err := json.Unmarshal([]byte(`{"expires_in":259200}`), &q); err != nil || time.Duration(q.ExpiresIn) != 72*time.Hour {
		t.Fatal(q.ExpiresIn, err)
	}
	for _, bad := range []string{`0`, `-5`, `1.5`, `"3d"`, `9223372037`} {
		if err := json.Unmarshal([]byte(`{"expires_in":`+bad+`}`), &q); err == nil {
			t.Errorf("expires_in %s was read", bad)
		}
	}
}

// The ask's expires_in and its refusal cross the link: a requester far
// away gets the wait it asked for, and ErrExpiryTooLong as itself.
func TestTheWireCarriesExpiresInAndItsRefusal(t *testing.T) {
	l := newLinked(t, true)
	c := l.dialUnix(t, l.hk)
	v, err := c.RequestRun(t.Context(), LiftAsk{Host: "hz", RunAs: "deploy", Script: "true", Ctx: ctxBox, ExpiresIn: Seconds(5 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	l.note(t)
	if v.Expires != rfc(l.clk.now().Add(5*time.Minute)) {
		t.Fatalf("expires %s, filed %s", v.Expires, v.Created)
	}
	_, err = c.RequestRun(t.Context(), LiftAsk{Host: "hz", RunAs: "deploy", Script: "x", Ctx: ctxBox, ExpiresIn: Seconds(31 * time.Minute)})
	if !errors.Is(err, ErrExpiryTooLong) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("over the cap, over the link: %v", err)
	}
	if err := c.Call(t.Context(), mRunRequest, json.RawMessage(`{"host":"hz","run_as":"deploy","script":"y","args":[],"secrets":[],"context":{},"expires_in":0}`), nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an explicit expires_in of 0 over the link: %v", err)
	}
	// An enrollment's ask rides host.enroll.
	nk, _ := securelink.GenerateKeypair()
	nc := l.dialUnix(t, nk)
	ev, err := nc.Enroll(t.Context(), "laptop", nil, false, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Expires != rfc(l.clk.now().Add(48*time.Hour)) {
		t.Fatalf("enrollment expires %s", ev.Expires)
	}
}

// An embedder's page shows an enrollment at another path than a run:
// the URL hook is told the kind.
func TestTheURLHookIsToldTheKind(t *testing.T) {
	w := newHookedWorld(t, func(h *Hooks) {
		h.URL = func(id string, k Kind) string { return "https://trust.example/?" + string(k) + "=" + id }
	})
	nk := hostRec(t, "laptop")
	enr, err := w.a.Enroll(t.Context(), nk.Pub, nk.Name, nil, false, 0, ExecInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if v := w.a.View(t.Context(), enr); v.URL != "https://trust.example/?enroll="+enr.ID {
		t.Fatalf("enrollment page %s", v.URL)
	}
	_, p, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	if err != nil || p.URL != "https://trust.example/?secret="+p.ID {
		t.Fatalf("secret page %s %v", p.URL, err)
	}
	run, err := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "deploy", Script: "true"})
	if err != nil || w.a.View(t.Context(), run).URL != "https://trust.example/?run="+run.ID {
		t.Fatalf("run page %s %v", w.a.View(t.Context(), run).URL, err)
	}
}

// request.extend is the owner's, on the agent's socket: a host (even an
// enrolled one) is refused, and the cap's refusal crosses the socket as
// itself.
func TestExtendOverTheAgentSocketIsTheOwnersOnly(t *testing.T) {
	aw := newAgentWorld(t, nil)
	oc, _ := aw.owner(t)
	hk, _ := securelink.GenerateKeypair()
	hc, err := aw.dial(t, hk)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := hc.Enroll(t.Context(), "laptop", nil, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	<-aw.notes
	if err := hc.Call(t.Context(), MRequestExtend, ExtendParams{ID: ev.ID, ExpiresIn: Seconds(48 * time.Hour)}, nil); !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrUnknown) {
		t.Fatalf("the requester extended its own request: %v", err)
	}
	var v View
	if err := oc.Call(t.Context(), MRequestExtend, ExtendParams{ID: ev.ID, ExpiresIn: Seconds(48 * time.Hour)}, &v); err != nil {
		t.Fatal(err)
	}
	if v.Expires != rfc(aw.clk.now().Add(48*time.Hour)) {
		t.Fatalf("extended to %s", v.Expires)
	}
	if err := oc.Call(t.Context(), MRequestExtend, ExtendParams{ID: ev.ID, ExpiresIn: Seconds(8 * 24 * time.Hour)}, nil); !errors.Is(err, ErrExpiryTooLong) {
		t.Fatalf("past the enrollment's 7-day cap: %v", err)
	}
	// Enrolled now, the host is still no owner.
	aw.clk.add(TOTPStep)
	if err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: ev.ID, Verdict: Approve, Code: aw.code(), Fingerprint: ev.Fingerprint}, nil); err != nil {
		t.Fatal(err)
	}
	if err := hc.Call(t.Context(), MRequestExtend, ExtendParams{ID: ev.ID, ExpiresIn: Seconds(time.Hour)}, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an enrolled host extended: %v", err)
	}
}

// A sign request's wait is thought of in days, which time.ParseDuration
// has not; a wait that is not positive is no ask at all.
func TestParseExpiresInTakesDaysAndRefusesAWaitThatIsNotPositive(t *testing.T) {
	for in, want := range map[string]time.Duration{"7d": 7 * 24 * time.Hour, "90m": 90 * time.Minute, "36h": 36 * time.Hour, "1d": 24 * time.Hour} {
		if got, err := ParseExpiresIn(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "0", "0d", "-1d", "-5m", "d", "1.5d", "3x", "99999999999d"} {
		if _, err := ParseExpiresIn(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q was read: %v", bad, err)
		}
	}
}
