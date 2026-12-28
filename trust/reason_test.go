package trust

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/securelink"
)

type looksSecretVectors struct {
	Secret []struct{ Text, Why string } `json:"secret"`
	Plain  []struct{ Text, Why string } `json:"plain"`
}

func loadLooksSecretVectors(t *testing.T) looksSecretVectors {
	t.Helper()
	b, err := os.ReadFile("testdata/looks-secret-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v looksSecretVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Secret) == 0 || len(v.Plain) == 0 {
		t.Fatal("no vectors")
	}
	return v
}

func TestLooksSecretMatchesTheSharedVectors(t *testing.T) {
	v := loadLooksSecretVectors(t)
	for _, c := range v.Secret {
		if !LooksSecret(c.Text) {
			t.Errorf("LooksSecret(%.24q…) = false, want true: %s", c.Text, c.Why)
		}
		if _, err := CheckDecisionReason(c.Text); !errors.Is(err, ErrReasonSecret) || !errors.Is(err, ErrInvalid) {
			t.Errorf("CheckDecisionReason(%.24q…) = %v, want ErrReasonSecret (and ErrInvalid)", c.Text, err)
		}
	}
	for _, c := range v.Plain {
		if LooksSecret(c.Text) {
			t.Errorf("LooksSecret(%q) = true, want false: %s", c.Text, c.Why)
		}
		if _, err := CheckDecisionReason(c.Text); err != nil {
			t.Errorf("CheckDecisionReason(%q) = %v", c.Text, err)
		}
	}
}

// part is a split key's part as a person would paste it.
const part = "trust-part-v1.eyJrZXkiOiJBRjQwOTFDMTFGODUxOUJEIiwicGFydCI6Mn0"

func TestASecretLookingDecisionReasonIsRefusedAndNothingIsRecorded(t *testing.T) {
	w := newWorld(t)
	_, p, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, "")
	if err != nil || p.ID == "" {
		t.Fatal(p, err)
	}
	w.note(t)
	before := len(w.audit.actions())
	for _, v := range []Verdict{Approve, Deny, Resubmit} {
		err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: v, Reason: "here you go " + part})
		if !errors.Is(err, ErrReasonSecret) {
			t.Fatalf("%s: %v", v, err)
		}
		if strings.Contains(err.Error(), "eyJr") {
			t.Fatalf("the error repeats the secret: %v", err)
		}
	}
	got, _ := w.a.Get(t.Context(), p.ID)
	if got.State != StatePending || got.Decision != nil || len(w.audit.actions()) != before {
		t.Fatalf("a refused reason recorded something: %s %+v %v", got.State, got.Decision, w.audit.actions())
	}
	// The ask's reason is the requester's to the approver: not checked.
	if _, err := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Reason: "token " + part, Ctx: ctxBox}); err != nil {
		t.Fatalf("an ask's reason was refused: %v", err)
	}
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Reason: "key 3DA91297622A0607 is fine"}); err != nil {
		t.Fatal(err)
	}
}

func TestASecretLookingReasonIsRefusedByDraftApproveSignedAndSigned(t *testing.T) {
	w, dev := extWorld(t)
	r := w.askRun(t)
	bad := Decision{Verdict: Approve, Reason: part, Fresh: true}
	if _, err := w.a.Draft(t.Context(), r.ID, bad); !errors.Is(err, ErrReasonSecret) {
		t.Fatalf("Draft: %v", err)
	}
	if got, _ := w.a.Get(t.Context(), r.ID); got.GrantCanon != nil {
		t.Fatal("Draft with a refused reason stored a draft")
	}
	good := Decision{Verdict: Approve, Fresh: true}
	canon, err := w.grantBytes(t.Context(), r.ID, good)
	if err != nil {
		t.Fatal(err)
	}
	sig := devSign(dev, DomainGrant, canon)
	if err := w.a.ApproveSigned(t.Context(), r.ID, bad, canon, sig); !errors.Is(err, ErrReasonSecret) {
		t.Fatalf("ApproveSigned: %v", err)
	}
	if got, _ := w.a.Get(t.Context(), r.ID); got.State != StatePending {
		t.Fatalf("ApproveSigned with a refused reason: %s", got.State)
	}
	if err := w.a.Signed(t.Context(), r.ID, bad, []byte("x")); !errors.Is(err, ErrReasonSecret) {
		t.Fatalf("Signed: %v", err)
	}
	if err := w.a.ApproveSigned(t.Context(), r.ID, good, canon, sig); err != nil {
		t.Fatal(err)
	}
}

func TestTheAgentRefusesASecretLookingReasonBeforeSpendingTheCode(t *testing.T) {
	aw := newAgentWorld(t, nil) // the default policy: a code and the fingerprint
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
	aw.clk.add(TOTPStep) // the unlock's code is spent
	code := aw.code()
	err = oc.Call(t.Context(), MAgentDecide, DecideParams{ID: ev.ID, Verdict: Approve, Reason: "pasted " + part, Code: code, Fingerprint: ev.Fingerprint}, nil)
	if !errors.Is(err, ErrReasonSecret) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("over the link: %v", err)
	}
	for _, c := range []struct {
		m string
		p any
	}{
		{MSignSigned, SignedParams{ID: ev.ID, Reason: part, Signature: []byte("x"), Code: code, Fingerprint: ev.Fingerprint}},
		{MRequestApproveSigned, ApproveSignedParams{ID: ev.ID, Reason: part, Canon: []byte("x"), Signature: []byte("x"), Code: code, Fingerprint: ev.Fingerprint}},
	} {
		if err := oc.Call(t.Context(), c.m, c.p, nil); !errors.Is(err, ErrReasonSecret) {
			t.Fatalf("%s: %v", c.m, err)
		}
	}
	// The same code still decides: the refusals spent nothing.
	if err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: ev.ID, Verdict: Approve, Code: code, Fingerprint: ev.Fingerprint}, nil); err != nil {
		t.Fatal(err)
	}
}
