package keypart_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/keypart"
)

func signWorld(t *testing.T) *world {
	return newWorld(t, worldOpt{keys: 2, product: "dun",
		signers: func(kp *keypart.Keypart) trust.ProductSigners { return kp.Products(nil) }})
}

func (w *world) askSign(comment string) (string, []byte, error) {
	pre := make([]byte, 64)
	rand.Read(pre)
	_, p, err := w.a.AskSign(w.ctx, trust.HostRequester(w.host), trust.SignAsk{Product: "dun", Version: "v0.53.0",
		Prehash: hex.EncodeToString(pre), Comment: comment, Ctx: trust.Context{Name: "release"}}, "")
	return p.ID, pre, err
}

// A product's split key signs a release: two rounds under one tap make a
// prehashed minisign file that trust.Authority.Signed verifies (stdlib
// Ed25519 under the root's strict parser) and records Fresh; the file
// verifies here too, line by line, as minisign reads it. The product key
// is not one of trust's signing keys (it signs products only).
func TestTwoRoundsUnderOneTapSignAProduct(t *testing.T) {
	w := signWorld(t)
	prod := w.keys[0]
	for _, k := range w.a.Pins() {
		if bytes.Equal(k.Pub, prod.Public.Group) {
			t.Fatal("the product key is a trust signing key too")
		}
	}
	id, pre, err := w.askSign("dun v0.53.0 linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: id, Reason: "release"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Kind != keypart.KindSign || out.Rounds != 2 || !bytes.Equal(out.Message, pre) || out.Comment != "dun v0.53.0 linux/amd64" || out.MinisignID != prod.Public.MinisignIDString() {
		t.Fatalf("begin: %+v", out)
	}
	ro, err := w.device(0, 2).Finish(w.direct(w.alice), out)
	if err != nil {
		t.Fatal(err)
	}
	if ro.State != keypart.StateSigned {
		t.Fatalf("state %s", ro.State)
	}
	got := w.get(id)
	if got.State != trust.StateApproved || !bytes.Equal(got.Sign.Signature, ro.File) || !got.Decision.Fresh || got.Decision.By != "Alice" {
		t.Fatalf("recorded: %s %+v", got.State, got.Decision)
	}
	lines := strings.Split(string(ro.File), "\n")
	if len(lines) != 5 || lines[4] != "" || !strings.HasPrefix(lines[0], "untrusted comment: ") || lines[2] != "trusted comment: dun v0.53.0 linux/amd64" {
		t.Fatalf("the file: %q", ro.File)
	}
	sigLine, _ := base64.StdEncoding.DecodeString(lines[1])
	global, _ := base64.StdEncoding.DecodeString(lines[3])
	if len(sigLine) != 74 || string(sigLine[:2]) != "ED" || !bytes.Equal(sigLine[2:10], prod.Public.MinisignID[:]) {
		t.Fatalf("the signature line: %x", sigLine)
	}
	if !ed25519.Verify(prod.Public.Group, pre, sigLine[10:]) || !ed25519.Verify(prod.Public.Group, append(sigLine[10:], "dun v0.53.0 linux/amd64"...), global) {
		t.Fatal("the file does not verify under the product key")
	}
}

// The product's comment rule is applied at the ask (trust's Check) and
// again at Begin; a run's split key cannot sign the product; a wrong
// part's round 2 ends the ceremony with nothing recorded.
func TestProductRulesAndARound2Failure(t *testing.T) {
	w := signWorld(t)
	if _, _, err := w.askSign("other v1"); !errors.Is(err, trust.ErrForbidden) {
		t.Fatalf("a comment outside the product's rule: %v", err)
	}
	id, _, err := w.askSign("dun v0.53.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: id, Key: w.keys[1].KeyID()}); !errors.Is(err, keypart.ErrConflict) {
		t.Fatalf("another key named for a product: %v", err)
	}
	out, _ := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: id})
	tap, _ := w.auth.Assert(out.Assertion)
	if _, err := w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: out.Ceremony, Assertion: tap}); err != nil {
		t.Fatal(err)
	}
	mine, share, _ := w.parts[0][0].SignRound(out.Public, out.Commitment, out.Message)
	ro, err := w.kp.Round(w.ctx, w.alice, keypart.RoundIn{Ceremony: out.Ceremony, Commitment: mine, Share: share})
	if err != nil || ro.State != keypart.StateNext || ro.Commitment == nil {
		t.Fatalf("round 1: %v %+v", err, ro)
	}
	msg2 := append(bytes.Clone(ro.Signature), out.Comment...)
	mine, share, _ = w.parts[1][0].SignRound(w.keys[1].Public, *ro.Commitment, msg2) // another key's part
	mine.ID = 2
	if _, err := w.kp.Round(w.ctx, w.alice, keypart.RoundIn{Ceremony: out.Ceremony, Commitment: mine, Share: share}); !errors.Is(err, keypart.ErrInvalid) {
		t.Fatalf("round 2 with another key's part: %v", err)
	}
	if got := w.get(id); got.State != trust.StatePending || got.Sign.Signature != nil {
		t.Fatalf("recorded: %s", got.State)
	}
}

// The key-list ceremony: the owner's split key signs trust's next key
// list and trust publishes it; anyone else is refused; the list must be
// signed by a split key held here.
func TestASplitKeySignsTheKeyList(t *testing.T) {
	w := newWorld(t, worldOpt{})
	pins := w.a.Pins()
	bob := keypart.Person{Sub: "bob", Name: "Bob"}
	if _, err := w.kp.BeginKeys(w.ctx, bob, keypart.KeysBeginIn{Keys: pins}); !errors.Is(err, keypart.ErrForbidden) {
		t.Fatalf("not the owner: %v", err)
	}
	var text bytes.Buffer
	keypart.WritePart(&text, w.parts[0][0])
	if _, err := w.kp.BeginKeys(w.ctx, w.alice, keypart.KeysBeginIn{Keys: pins, OverrideReason: text.String()}); !errors.Is(err, keypart.ErrPartMisplaced) {
		t.Fatalf("a part as the override reason: %v", err)
	}
	out, err := w.kp.BeginKeys(w.ctx, w.alice, keypart.KeysBeginIn{Keys: pins})
	if err != nil {
		t.Fatal(err)
	}
	if out.Kind != keypart.KindKeys || out.Domain != trust.DomainKeys || out.KeyID != w.keys[0].KeyID() {
		t.Fatalf("begin: %+v", out)
	}
	ro, err := w.device(0, 2).Finish(w.direct(w.alice), out)
	if err != nil || ro.State != keypart.StatePublished {
		t.Fatalf("publishing: %v %+v", err, ro)
	}
	_, l, ok, err := w.a.KeyList(w.ctx)
	if err != nil || !ok || l.Version != 1 || l.Key != w.keys[0].KeyID() {
		t.Fatalf("the published list: %+v %v %v", l, ok, err)
	}
}
