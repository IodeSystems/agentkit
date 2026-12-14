package trust

// Security review 4: the trust findings (C2, M1, the lows), one guard each.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// C2: a run script with "\r\x1b[2K" showed the person "# greet the
// caller" and ran `touch X`. Every control but newline and tab, and every
// format character (bidi, zero-width), is refused in a script and in
// args; real scripts (tabs, newlines, UTF-8 text) pass.
func TestARunScriptOrArgWithAHiddenCharacterIsRefused(t *testing.T) {
	ok := []string{"echo hi\n", "if true; then\n\techo 'héllo wörld' # ✓\nfi\n"}
	for _, s := range ok {
		if err := CheckRunFields(s, "hz", "root", []string{"a\tb", "x\ny"}, nil); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, bad := range []string{"\r", "\x1b[2K", "\x7f", "\u0085", "\u009b", "\u202e", "\u2066", "\u200b", "\u200d", "\ufeff", "\u00ad", "\u2028", "\x00", "\xff"} {
		s := "touch X #" + bad + "# greet\n"
		if err := CheckRunFields(s, "hz", "root", nil, nil); err == nil {
			t.Errorf("script with %q: %v", bad, err)
		}
		if err := CheckRunFields("echo", "hz", "root", []string{"a" + bad}, nil); err == nil {
			t.Errorf("arg with %q: %v", bad, err)
		}
	}
	w := newWorld(t)
	_, err := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Script: "touch X #\r\x1b[2K# greet\n", Host: "hz", RunAs: "root"})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "CRLF") || strings.Count(err.Error(), "malformed") != 1 {
		t.Fatalf("RequestRun: %v", err)
	}
}

// A grant another trust signed with an escape sequence in an arg is
// refused by ParseRunGrant (the script is checked by exec, which has it).
func TestParseRunGrantRefusesAnArgWithAHiddenCharacter(t *testing.T) {
	k := newTestKeys(t)
	g := RunGrant{V: 1, Kind: "run", ID: randomHex(16), ScriptSHA256: ScriptSHA256("echo"), Host: "hz", RunAs: "root",
		Args: []string{"x\x1b[2K"}, Secrets: []string{}, NotBefore: "2026-12-13T00:00:00Z", NotAfter: "2026-12-13T01:00:00Z", Nonce: randomHex(16)}
	canon, sig, err := SignRunGrant(k.Signer(), g)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRunGrant(k.Signer().Public().(ed25519.PublicKey), canon, sig); err == nil {
		t.Fatal("a grant with an ESC in an arg parsed")
	}
}

// View.Unusual was counted and never shown: Explain names it.
func TestExplainNamesAScriptsUnusualCharacters(t *testing.T) {
	r := Request{Kind: KindRun, Run: &RunSpec{Host: "hz", RunAs: "root", Script: "echo hеllo\n"}} // a Cyrillic е
	if !strings.Contains(strings.Join(Explain(r), "\n"), "1 unusual character") {
		t.Fatalf("%q", Explain(r))
	}
	r.Run.Script = "echo hello\n"
	if strings.Contains(strings.Join(Explain(r), "\n"), "unusual") {
		t.Fatal("a plain script was flagged")
	}
}

// The CLI's escape: a hidden character, a non-ASCII space and a byte that
// is not UTF-8 are shown, newlines and tabs kept in text and escaped in a
// line.
func TestEscapeShowsWhatATerminalWouldObey(t *testing.T) {
	if got := EscapeText("a\r\x1b[2Kb\n\tc\u00a0d\xff\u202e"); got != "a‹U+000D›‹U+001B›[2Kb\n\tc‹U+00A0›d‹0xFF›‹U+202E›" {
		t.Fatalf("%q", got)
	}
	if got := EscapeLine("a\nb\tc"); got != "a‹U+000A›b‹U+0009›c" {
		t.Fatalf("%q", got)
	}
	if s := "plain é ✓"; EscapeLine(s) != s {
		t.Fatal("plain text changed")
	}
}

// Every field a requester writes is refused with a format character (a
// zero-width space, a bidi override): reason, context, token name, and a
// sign ask's file, version and comment.
func TestRequesterFieldsRefuseFormatCharacters(t *testing.T) {
	for _, zw := range []string{"\u200b", "\u202e", "\ufeff"} {
		if _, err := CheckReason("deploy" + zw); !errors.Is(err, ErrInvalid) {
			t.Errorf("reason %q: %v", zw, err)
		}
		if _, err := checkContext(Context{Name: "agent" + zw}); !errors.Is(err, ErrInvalid) {
			t.Errorf("context name %q: %v", zw, err)
		}
		if _, err := TokenRequester(ViaProposer, "t1", "ci"+zw); !errors.Is(err, ErrInvalid) {
			t.Errorf("token name %q: %v", zw, err)
		}
		for _, q := range []SignAsk{
			{Product: "dun", File: "dun" + zw + ".tgz", Prehash: prehashHex, Comment: "dun v1"},
			{Product: "dun", Version: "v1" + zw, Prehash: prehashHex, Comment: "dun v1"},
			{Product: "dun", Prehash: prehashHex, Comment: "dun v1" + zw},
		} {
			if _, err := checkSignAsk(q); !errors.Is(err, ErrInvalid) {
				t.Errorf("sign ask %+v: %v", q, err)
			}
		}
	}
}

// Lows: a token's name reached every page label unchecked; "x\r\x1b[2Khost:
// hz" read as a host on a terminal.
func TestATokenNameIsOnePrintableLine(t *testing.T) {
	for _, n := range []string{"x\r\x1b[2Khost: hz", "a\nb", "", " ci", strings.Repeat("n", MaxTokenName+1)} {
		if _, err := TokenRequester(ViaProposer, "t1", n); !errors.Is(err, ErrInvalid) {
			t.Errorf("name %q: %v", n, err)
		}
	}
	w := newWorld(t)
	byHand := Requester{Kind: RequesterToken, ID: "token:t1", Via: ViaProposer, Name: "x\r\x1b[2Khost: hz"}
	if _, err := w.a.RequestRun(t.Context(), byHand, LiftAsk{Script: "id", Host: "hz", RunAs: "root"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a hand-built token with a control in its name: %v", err)
	}
}

// M1: TokenRequester(via, "", name) was "token:", one identity for every
// such caller: mallory claimed alice's approved secret. It is refused, and
// so is a hand-built "token:" at the ask, the follow-up claim and Status.
func TestAnEmptyTokenIDIsRefused(t *testing.T) {
	if _, err := TokenRequester(ViaSocket, "", "alice"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("TokenRequester with no id: %v", err)
	}
	w := newWorld(t)
	alice, _ := TokenRequester(ViaSocket, "1000", "alice")
	_, p, err := w.a.AskSecret(t.Context(), alice, SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, "")
	if err != nil || p.ID == "" {
		t.Fatal(err, p)
	}
	w.note(t)
	for _, id := range []string{"token:", ""} {
		empty := Requester{Kind: RequesterToken, ID: id, Via: ViaSocket, Name: "mallory"}
		if _, _, err := w.a.AskSecret(t.Context(), empty, SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("ask as %q: %v", id, err)
		}
		if _, _, err := w.a.AskSecret(t.Context(), empty, SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, p.ID); !errors.Is(err, ErrInvalid) {
			t.Errorf("claim as %q: %v", id, err)
		}
		if _, err := w.a.Status(t.Context(), empty, p.ID); !errors.Is(err, ErrInvalid) {
			t.Errorf("status as %q: %v", id, err)
		}
	}
}

// sweepStore runs Sweep inside CreateIf of a refinement, before the store
// takes its lock: the window between open's check of resubmit_of and the
// create. lax, set, is a store that does not refuse a missing original:
// it creates the request with no link and adds it after.
type sweepStore struct {
	*MemStore
	a    **Authority
	keep time.Duration
	lax  bool
}

func (s sweepStore) CreateIf(ctx context.Context, r Request, check func([]Request) error) error {
	if r.ResubmitOf == "" {
		return s.MemStore.CreateIf(ctx, r, check)
	}
	if err := (*s.a).Sweep(ctx, s.keep); err != nil {
		return err
	}
	if !s.lax {
		return s.MemStore.CreateIf(ctx, r, check)
	}
	orig := r.ResubmitOf
	r.ResubmitOf = ""
	if err := s.MemStore.CreateIf(ctx, r, check); err != nil {
		return err
	}
	return s.MemStore.Update(ctx, r.ID, func(c *Request) error { c.ResubmitOf = orig; return nil })
}

// Lows: a refinement filed while Sweep deleted its original named a
// request that no longer existed, OriginalRemoved false. The store refuses
// it now (the requester asks afresh); a store that does not is caught
// after the create and re-pointed as Sweep re-points one.
func TestASweepDuringARefinementLeavesNoDanglingResubmitOf(t *testing.T) {
	for _, lax := range []bool{false, true} {
		w := newWorld(t)
		var ap *Authority
		h := w.a.Hooks()
		h.Store = sweepStore{MemStore: w.store, a: &ap, keep: time.Hour, lax: lax}
		a, err := NewAuthority(h)
		if err != nil {
			t.Fatal(err)
		}
		ap = a
		_, p, err := a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, "")
		if err != nil {
			t.Fatal(err)
		}
		w.note(t)
		if err := a.Decide(t.Context(), p.ID, Decision{Verdict: Resubmit, Reason: "narrower, please", By: "carl"}); err != nil {
			t.Fatal(err)
		}
		w.clk.add(2 * time.Hour)
		r, err := a.open(t.Context(), HostRequester(w.h), Request{Kind: KindSecret, Ref: "GITHUB/token", Ctx: ctxBox, ResubmitOf: p.ID})
		if _, gerr := w.store.Get(t.Context(), p.ID); !errors.Is(gerr, ErrNotFound) {
			t.Fatalf("lax %v: the sweep did not remove the original: %v", lax, gerr)
		}
		if !lax {
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "removed meanwhile") {
				t.Fatalf("the refinement of a swept request: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		got, _ := w.store.Get(t.Context(), r.ID)
		if got.ResubmitOf != "" || !got.OriginalRemoved || r.ResubmitOf != "" || !r.OriginalRemoved {
			t.Fatalf("lax store: stored resubmit_of %q removed %v; returned %q %v", got.ResubmitOf, got.OriginalRemoved, r.ResubmitOf, r.OriginalRemoved)
		}
	}
}

// Lows: enrollment starvation. Hooks.MaxPendingEnrolls sets the global
// cap (0: 3, negative: none).
func TestMaxPendingEnrollsIsAHook(t *testing.T) {
	for _, c := range []struct{ set, fits int }{{0, MaxPendingEnrolls}, {1, 1}, {5, 5}, {-1, 7}} {
		w := newWorld(t)
		h := w.a.Hooks()
		h.MaxPendingEnrolls = c.set
		a, _ := NewAuthority(h)
		go func() {
			for range w.notes {
			}
		}()
		n := 0
		for i := range 7 {
			k := hostRec(t, "x")
			_, err := a.Enroll(t.Context(), k.Pub, fmt.Sprintf("new%d", i), nil, false)
			if err == nil {
				n++
			} else if !errors.Is(err, ErrTooMany) {
				t.Fatal(err)
			}
		}
		if n != c.fits {
			t.Errorf("MaxPendingEnrolls %d: %d enrollments filed, want %d", c.set, n, c.fits)
		}
	}
}

// Lows: AskGrant had no cap on its expiry. Hooks.MaxGrantTTL (0: 24h,
// negative: none) refuses a longer ask before a person sees it.
func TestAGrantsExpiryIsCapped(t *testing.T) {
	ask := func(set, exp time.Duration) error {
		w := newWorld(t)
		h := w.a.Hooks()
		h.MaxGrantTTL = set
		a, _ := NewAuthority(h)
		_, _, err := a.AskGrant(t.Context(), HostRequester(w.h), GrantAsk{Diff: []Change{{Dimension: "net.domains", Kind: Subset, Ask: "a.example"}}, Expiry: exp, Ctx: ctxBox}, "")
		return err
	}
	for _, c := range []struct {
		set, exp time.Duration
		ok       bool
	}{{0, 24 * time.Hour, true}, {0, 25 * time.Hour, false}, {time.Hour, 2 * time.Hour, false}, {time.Hour, time.Hour, true}, {-1, 1000 * time.Hour, true}} {
		err := ask(c.set, c.exp)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("MaxGrantTTL %v, expiry %v: %v", c.set, c.exp, err)
		}
	}
}

// Lows: ProductSigners.Check gets the requester, at the ask and at the
// approval, so a product can limit who may ask.
func TestCheckSeesTheRequesterAndMayRefuseIt(t *testing.T) {
	w, f := signWorld(t)
	f.onlyFrom = "someone-else"
	_, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), "")
	if !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "host: hz") {
		t.Fatalf("a requester the product refuses: %v", err)
	}
	w, f = signWorld(t)
	_, p, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), "")
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, By: "carl"}); err != nil {
		t.Fatal(err)
	}
	want := HostRequester(w.h).ID
	if len(f.whos) != 2 || f.whos[0].ID != want || f.whos[1].ID != want {
		t.Fatalf("Check saw %+v, want the requester at the ask and the approval", f.whos)
	}
}

type failingSecrets struct{ err error }

func (f failingSecrets) Get(context.Context, string, Requester, string) (map[string]string, time.Time, error) {
	return nil, time.Time{}, f.err
}

// Lows: a hook's error reached the requester verbatim (Secrets.Get, the
// link's internal errors). The requester reads a fixed message (with the
// hook's sentinel, if it chose one); the details are in the Audit.
func TestHookErrorsReachTheAuditNotTheRequester(t *testing.T) {
	for _, hookErr := range []error{errors.New("pq: connection to 10.0.0.5:5432 refused"), fmt.Errorf("%w: vault entry /srv/v/GITHUB", ErrNotFound)} {
		w := newWorld(t)
		h := w.a.Hooks()
		h.Secrets = failingSecrets{hookErr}
		h.Policy = &policy{}
		a, _ := NewAuthority(h)
		_, p, err := a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, "")
		if err != nil {
			t.Fatal(err)
		}
		w.note(t)
		if err := a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, By: "carl"}); err != nil {
			t.Fatal(err)
		}
		_, _, err = a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, p.ID)
		if err == nil || strings.Contains(err.Error(), "10.0.0.5") || strings.Contains(err.Error(), "/srv/v") {
			t.Fatalf("the requester read: %v", err)
		}
		if errors.Is(hookErr, ErrNotFound) != errors.Is(err, ErrNotFound) {
			t.Fatalf("the sentinel was not kept: %v", err)
		}
		if !w.audit.has("internal_error", hookErr.Error()) {
			t.Fatalf("the hook's error is not in the audit: %v", w.audit.actions())
		}
	}
	if e := toRPCError(errors.New("pq: password authentication failed for user trust")); e.Kind != "internal" || e.Message != InternalErrorMessage {
		t.Fatalf("an internal error on the wire: %+v", e)
	}
}

// The link's internal errors: a requester reads InternalErrorMessage and
// the Audit gets the text; the enrolled owner (the person) reads it whole.
func TestTheServerAuditsAnInternalErrorAndTellsOnlyTheOwnerItsText(t *testing.T) {
	w := newWorld(t)
	owner := hostRec(t, "laptop")
	owner.Owner = true
	if err := w.hosts.Put(t.Context(), owner); err != nil {
		t.Fatal(err)
	}
	s := &Server{Authority: func() (*Authority, error) { return w.a, nil }}
	boom := errors.New("open /var/lib/trust/store.db: disk full")
	if e := s.rpcError(t.Context(), w.h.Pub, "secret.ask", boom); e.Message != InternalErrorMessage {
		t.Fatalf("a requester read %q", e.Message)
	}
	if !w.audit.has("internal_error", "store.db: disk full") {
		t.Fatal("not audited")
	}
	if e := s.rpcError(t.Context(), owner.Pub, "agent.pending", boom); e.Message != boom.Error() {
		t.Fatalf("the owner read %q", e.Message)
	}
}
