package keypart_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/keypart"
	"github.com/iodesystems/agentkit/trust/keypart/keyparttest"
)

// The one move: Begin, one tap, one round, and trust has the approval,
// recorded Fresh (keypart checked the tap itself) and By the person, with
// a grant every target accepts. The same device then remembers its part
// (sealed under the passkey's PRF output and the released wrap) and the
// next approval needs nothing but the tap.
func TestOneTapApprovesARunRecordedFresh(t *testing.T) {
	w := newWorld(t, worldOpt{})
	var events []string
	r := w.askRun()
	out, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID, Reason: "ship it", Wrap: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Kind != keypart.KindRun || out.KeyID != w.keys[0].KeyID() || !bytes.HasPrefix(out.Message, []byte(trust.DomainGrant)) || out.Rounds != 1 {
		t.Fatalf("begin: %+v", out)
	}
	d := w.device(0, 2)
	d.Remember = true
	d.Look = func(o keypart.BeginOut) error {
		var g trust.RunGrant
		if err := json.Unmarshal(o.Canon, &g); err != nil || g.ID != r.ID || g.Host != "hz" || g.RunAs != "root" {
			return errors.New("not what was shown")
		}
		events = append(events, "looked")
		return nil
	}
	ro, err := d.Finish(w.direct(w.alice), out)
	if err != nil {
		t.Fatal(err)
	}
	if ro.State != keypart.StateApproved {
		t.Fatalf("state %s", ro.State)
	}
	got := w.get(r.ID)
	if got.State != trust.StateApproved || got.Decision == nil || !got.Decision.Fresh || got.Decision.By != "Alice" || got.Decision.Reason != "ship it" {
		t.Fatalf("recorded: %s %+v", got.State, got.Decision)
	}
	if _, err := trust.ParseRunGrant(w.a.Pins(), got.GrantCanon, got.GrantSig); err != nil {
		t.Fatalf("the grant does not verify through trust's pins: %v", err)
	}
	if d.Record == nil || len(events) != 1 {
		t.Fatal("the device did not remember its part, or never looked")
	}
	// The next one: the sealed copy only.
	sealed := &keyparttest.Device{Auth: w.auth, Record: d.Record}
	r2 := w.askRun()
	out, err = w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r2.ID, Wrap: true})
	if err != nil {
		t.Fatal(err)
	}
	if ro, err := sealed.Finish(w.direct(w.alice), out); err != nil || ro.State != keypart.StateApproved {
		t.Fatalf("approving with the sealed copy: %v", err)
	}
}

// A part pasted into the reason is refused before Begin does anything:
// the error names which part it is, no ceremony starts, trust drafts
// nothing (GrantCanon stays empty) and the request still waits.
func TestAPartPastedAsReasonIsRefusedBeforeBegin(t *testing.T) {
	w := newWorld(t, worldOpt{})
	r := w.askRun()
	var text bytes.Buffer
	keypart.WritePart(&text, w.parts[0][0])
	_, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID, Reason: "ok " + text.String()})
	if !errors.Is(err, keypart.ErrPartMisplaced) || !strings.Contains(err.Error(), "part 2 of key "+w.keys[0].Public.MinisignIDString()) {
		t.Fatalf("a part as reason: %v", err)
	}
	if strings.Contains(err.Error(), text.String()[20:40]) {
		t.Fatal("the error repeats the part")
	}
	_, err = w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID, Narrowed: []trust.Change{{Dimension: "ttl", Approved: text.String()}}})
	if !errors.Is(err, keypart.ErrPartMisplaced) {
		t.Fatalf("a part as a narrowing: %v", err)
	}
	got := w.get(r.ID)
	if got.State != trust.StatePending || got.GrantCanon != nil || got.Decision != nil {
		t.Fatalf("something was recorded: %s %q", got.State, got.GrantCanon)
	}
}

// A share made with the wrong part (part 3's, sent as part 2's) ends the
// ceremony: refused, nothing recorded, and the same ceremony cannot be
// tried again with the right share.
func TestAWrongPartShareEndsTheCeremony(t *testing.T) {
	w := newWorld(t, worldOpt{})
	r := w.askRun()
	out, _ := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID})
	a, _ := w.auth.Assert(out.Assertion)
	if _, err := w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: out.Ceremony, Assertion: a}); err != nil {
		t.Fatal(err)
	}
	mine, share, _ := w.parts[0][1].SignRound(out.Public, out.Commitment, out.Message)
	mine.ID = 2
	if _, err := w.kp.Round(w.ctx, w.alice, keypart.RoundIn{Ceremony: out.Ceremony, Commitment: mine, Share: share}); !errors.Is(err, keypart.ErrInvalid) {
		t.Fatalf("part 3's share as part 2's: %v", err)
	}
	mine, share, _ = w.parts[0][0].SignRound(out.Public, out.Commitment, out.Message)
	if _, err := w.kp.Round(w.ctx, w.alice, keypart.RoundIn{Ceremony: out.Ceremony, Commitment: mine, Share: share}); !errors.Is(err, keypart.ErrNoCeremony) {
		t.Fatalf("a second try: %v", err)
	}
	if w.get(r.ID).State != trust.StatePending {
		t.Fatal("recorded")
	}
	// The backup (part 3, honestly as part 3) approves.
	out, _ = w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID})
	if ro, err := w.device(0, 3).Finish(w.direct(w.alice), out); err != nil || ro.State != keypart.StateApproved {
		t.Fatalf("the backup: %v", err)
	}
}

// Nothing replays: a finished ceremony's round, a tap twice in one
// ceremony, an old tap for a new ceremony.
func TestNoReplay(t *testing.T) {
	w := newWorld(t, worldOpt{})
	r := w.askRun()
	out, _ := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID})
	tap, _ := w.auth.Assert(out.Assertion)
	if _, err := w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: out.Ceremony, Assertion: tap}); err != nil {
		t.Fatal(err)
	}
	mine, share, _ := w.parts[0][0].SignRound(out.Public, out.Commitment, out.Message)
	in := keypart.RoundIn{Ceremony: out.Ceremony, Commitment: mine, Share: share}
	if _, err := w.kp.Round(w.ctx, w.alice, in); err != nil {
		t.Fatal(err)
	}
	if _, err := w.kp.Round(w.ctx, w.alice, in); !errors.Is(err, keypart.ErrNoCeremony) {
		t.Fatalf("a round replayed: %v", err)
	}
	r2 := w.askRun()
	out2, _ := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r2.ID})
	if _, err := w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: out2.Ceremony, Assertion: tap}); !errors.Is(err, keypart.ErrUnauthorized) {
		t.Fatalf("an old tap for a new ceremony: %v", err)
	}
	out3, _ := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r2.ID})
	tap3, _ := w.auth.Assert(out3.Assertion)
	w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: out3.Ceremony, Assertion: tap3})
	tap3b, _ := w.auth.Assert(out3.Assertion)
	if _, err := w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: out3.Ceremony, Assertion: tap3b}); !errors.Is(err, keypart.ErrUnauthorized) {
		t.Fatalf("a second tap in one ceremony: %v", err)
	}
	if _, err := w.kp.Round(w.ctx, w.alice, keypart.RoundIn{Ceremony: out3.Ceremony}); !errors.Is(err, keypart.ErrNoCeremony) {
		t.Fatalf("the ceremony survived a second tap: %v", err)
	}
}

// The tap must be for this ceremony's challenge, with user verification:
// a tampered challenge or a presence-only tap fails and ends the
// ceremony; a device refuses to tap when the challenge does not bind
// what it is shown; and a round before any tap is refused.
func TestTheTapMustBindTheBytesAndVerifyThePerson(t *testing.T) {
	w := newWorld(t, worldOpt{})
	r := w.askRun()
	for name, bend := range map[string]func(*keyparttest.Authenticator){
		"tampered challenge": func(a *keyparttest.Authenticator) {
			a.Tamper = func(string) string { return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }
		},
		"no user verified": func(a *keyparttest.Authenticator) { a.NoUV = true },
	} {
		out, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID})
		if err != nil {
			t.Fatal(err)
		}
		bend(w.auth)
		_, err = w.device(0, 2).Finish(w.direct(w.alice), out)
		w.auth.Tamper, w.auth.NoUV = nil, false
		if !errors.Is(err, keypart.ErrUnauthorized) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := w.kp.Round(w.ctx, w.alice, keypart.RoundIn{Ceremony: out.Ceremony}); !errors.Is(err, keypart.ErrNoCeremony) {
			t.Fatalf("%s: the ceremony survived: %v", name, err)
		}
	}
	out, _ := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID})
	shown := out
	shown.Canon = []byte(`{"v":2,"kind":"run","run_as":"nobody"}`)
	shown.Message = append([]byte(trust.DomainGrant), shown.Canon...)
	if _, err := w.device(0, 2).Finish(w.direct(w.alice), shown); !errors.Is(err, keyparttest.ErrChallenge) {
		t.Fatalf("other bytes than the challenge binds: %v", err)
	}
	mine, share, _ := w.parts[0][0].SignRound(out.Public, out.Commitment, out.Message)
	if _, err := w.kp.Round(w.ctx, w.alice, keypart.RoundIn{Ceremony: out.Ceremony, Commitment: mine, Share: share}); !errors.Is(err, keypart.ErrUnauthorized) {
		t.Fatalf("a round with no tap: %v", err)
	}
	if w.get(r.ID).State != trust.StatePending {
		t.Fatal("recorded")
	}
}

// A ceremony expires (injected clock): its tap after the TTL is
// refused. A ceremony that outlives trust's draft window (TTL set longer
// than GrantTTL) gets trust's ErrDraftStale at the round, and the request
// still waits for a fresh Begin.
func TestExpiryAndDraftStaleness(t *testing.T) {
	w := newWorld(t, worldOpt{})
	r := w.askRun()
	out, _ := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID})
	w.clk.Add(keypart.DefaultTTL)
	tap, _ := w.auth.Assert(out.Assertion)
	if _, err := w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: out.Ceremony, Assertion: tap}); !errors.Is(err, keypart.ErrNoCeremony) {
		t.Fatalf("an expired ceremony: %v", err)
	}

	w = newWorld(t, worldOpt{ttl: time.Hour})
	r = w.askRun()
	out, _ = w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID})
	tap, _ = w.auth.Assert(out.Assertion)
	if _, err := w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: out.Ceremony, Assertion: tap}); err != nil {
		t.Fatal(err)
	}
	w.clk.Add(trust.GrantTTL + time.Second)
	mine, share, _ := w.parts[0][0].SignRound(out.Public, out.Commitment, out.Message)
	if _, err := w.kp.Round(w.ctx, w.alice, keypart.RoundIn{Ceremony: out.Ceremony, Commitment: mine, Share: share}); !errors.Is(err, trust.ErrDraftStale) {
		t.Fatalf("past the draft's window: %v", err)
	}
	if w.get(r.ID).State != trust.StatePending {
		t.Fatal("recorded")
	}
	out, _ = w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID})
	if ro, err := w.device(0, 2).Finish(w.direct(w.alice), out); err != nil || ro.State != keypart.StateApproved {
		t.Fatalf("a fresh Begin: %v", err)
	}
}

// Two split keys cover runs (two devices, each its own key): BeginIn.Key
// (trust.Decision.Key) chooses, and the grant names the chosen key; an
// unknown key is trust's ErrNoKey before anything starts.
func TestDecisionKeyChoosesBetweenTwoSplitKeys(t *testing.T) {
	w := newWorld(t, worldOpt{keys: 2})
	second := w.keys[1].KeyID()
	r := w.askRun()
	out, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID, Key: second})
	if err != nil {
		t.Fatal(err)
	}
	if out.KeyID != second {
		t.Fatalf("began with %s, not the chosen %s", out.KeyID, second)
	}
	if _, err := w.device(0, 2).Finish(w.direct(w.alice), out); err == nil {
		t.Fatal("the other key's part signed")
	}
	out, _ = w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID, Key: second})
	if ro, err := w.device(1, 2).Finish(w.direct(w.alice), out); err != nil || ro.State != keypart.StateApproved {
		t.Fatalf("the chosen key: %v", err)
	}
	var g trust.RunGrant
	json.Unmarshal(w.get(r.ID).GrantCanon, &g)
	if g.Key != second {
		t.Fatalf("the grant names %s", g.Key)
	}
	r2 := w.askRun()
	if _, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r2.ID, Key: "ed25519:0000000000000000"}); !errors.Is(err, trust.ErrNoKey) {
		t.Fatalf("an unknown key: %v", err)
	}
}

// A proposal is approved the same way (one round over its admission).
func TestOneTapAdmitsAProposal(t *testing.T) {
	w := newWorld(t, worldOpt{})
	r, err := w.a.RequestProposal(w.ctx, trust.HostRequester(w.host), trust.ProposalAsk{Name: "environments.apply", Args: json.RawMessage(`{"env":"prod"}`), Summary: "apply prod", Ctx: trust.Context{Name: "deploy"}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID})
	if err != nil {
		t.Fatal(err)
	}
	if out.Kind != keypart.KindProposal || !bytes.HasPrefix(out.Message, []byte(trust.DomainProposal)) {
		t.Fatalf("begin: %s", out.Kind)
	}
	if ro, err := w.device(0, 2).Finish(w.direct(w.alice), out); err != nil || ro.State != keypart.StateApproved {
		t.Fatalf("admitting: %v", err)
	}
	if got := w.get(r.ID); got.State != trust.StateApproved || !got.Decision.Fresh {
		t.Fatalf("recorded: %s", got.State)
	}
}

// Another person cannot use, or end, someone's ceremony; the number in
// progress is bounded.
func TestCeremoniesAreTheirPersonsAndBounded(t *testing.T) {
	w := newWorld(t, worldOpt{max: 2})
	r := w.askRun()
	out, _ := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID})
	bob := keypart.Person{Sub: "bob", Name: "Bob"}
	tap, _ := w.auth.Assert(out.Assertion)
	if _, err := w.kp.Unlock(w.ctx, bob, keypart.UnlockIn{Ceremony: out.Ceremony, Assertion: tap}); !errors.Is(err, keypart.ErrForbidden) {
		t.Fatalf("bob on alice's ceremony: %v", err)
	}
	if _, err := w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: out.Ceremony, Assertion: tap}); err != nil {
		t.Fatalf("alice's ceremony after bob's try: %v", err)
	}
	w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID})
	if _, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID}); !errors.Is(err, keypart.ErrBusy) {
		t.Fatalf("a third ceremony: %v", err)
	}
	w.clk.Add(keypart.DefaultTTL)
	if _, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID}); err != nil {
		t.Fatalf("expired ceremonies are dropped: %v", err)
	}
}
