package minisign_test

// The trust flow end to end: a requester asks for a product signature
// over an artifact named by its prehash, a person sees what it signs and
// approves, and the approval signs with the product's key, held by
// Products (trust.ProductSigners). Run in process (Authority.Host), over
// the link (Server + Dial), and through the local agent (trust.Agent).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/minisign"
)

type keys struct {
	x securelink.Keypair
	s ed25519.PrivateKey
}

func (k keys) X25519() securelink.Identity { return k.x }

func (k keys) Signing() []trust.SigningKey {
	// a run key of its own, derived from s (the vault's shape)
	seed := sha256.Sum256(append([]byte("test grant key\n"), k.s.Seed()...))
	return []trust.SigningKey{{Signer: ed25519.NewKeyFromSeed(seed[:]), Scope: trust.VaultRunScope}, {Signer: k.s, Scope: trust.VaultSigningScope}}
}

type standing struct{ approve bool }

func (p standing) Standing(context.Context, trust.Request) (trust.Decision, bool) {
	return trust.Decision{Verdict: trust.Approve, By: "policy"}, p.approve
}
func (standing) Askable(context.Context, trust.Request) error   { return nil }
func (standing) NeedsFresh(context.Context, trust.Request) bool { return false }

type approver chan trust.Request

func (a approver) Notify(_ context.Context, r trust.Request) error { a <- r; return nil }

type noSecrets struct{}

func (noSecrets) Get(context.Context, string, trust.Requester, string) (map[string]string, time.Time, error) {
	return nil, time.Time{}, errors.New("no secrets here")
}

type noRunner struct{}

func (noRunner) Submit(context.Context, trust.Request) (string, error) { return "", nil }

type audit struct {
	mu sync.Mutex
	ev []trust.Event
}

func (a *audit) Record(_ context.Context, e trust.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ev = append(a.ev, e)
	return nil
}

type world struct {
	a        *trust.Authority
	notes    approver
	audit    *audit
	products *minisign.Products
	dun      *minisign.SecretKey
	host     trust.HostRecord
	hostKey  securelink.Keypair
	keys     keys
}

func newWorld(t *testing.T, mut func(*trust.Hooks)) *world {
	t.Helper()
	x, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	w := &world{notes: make(approver, 16), audit: &audit{}, keys: keys{x: x, s: s}}
	if w.dun, err = minisign.GenerateKey(nil); err != nil {
		t.Fatal(err)
	}
	if w.products, err = minisign.NewProducts(minisign.Product{Name: "dun", Key: w.dun}); err != nil {
		t.Fatal(err)
	}
	if w.hostKey, err = securelink.GenerateKeypair(); err != nil {
		t.Fatal(err)
	}
	w.host = trust.HostRecord{Name: "ci", Pub: w.hostKey.PublicKey()}
	h := trust.Hooks{Keys: w.keys, Hosts: trust.NewMemHosts(w.host), Store: trust.NewMemStore(), Policy: standing{},
		Approver: w.notes, Secrets: noSecrets{}, Runner: noRunner{}, Audit: w.audit, Signers: w.products}
	if mut != nil {
		mut(&h)
	}
	if w.a, err = trust.NewAuthority(h); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) note(t *testing.T) trust.Request {
	t.Helper()
	select {
	case r := <-w.notes:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("no person was asked")
	}
	return trust.Request{}
}

var artifact = []byte("dun v0.50.0 linux/amd64: the release binary's bytes")

func askFor(artifact []byte, comment string) trust.SignAsk {
	p := minisign.Prehash(artifact)
	return trust.SignAsk{Product: "dun", Version: "v0.50.0", File: "dun-linux-amd64", Prehash: hex.EncodeToString(p[:]),
		Comment: comment, Ctx: trust.Context{Name: "release job", Box: "box-ci"}}
}

type answer struct {
	sig trust.ProductSignature
	err error
}

// ask runs t.Sign in the background (it waits for the person).
func ask(ctx context.Context, tr trust.Trust, q trust.SignAsk) <-chan answer {
	ch := make(chan answer, 1)
	go func() {
		s, err := tr.Sign(ctx, q)
		ch <- answer{s, err}
	}()
	return ch
}

func wait(t *testing.T, ch <-chan answer) answer {
	t.Helper()
	select {
	case a := <-ch:
		return a
	case <-time.After(30 * time.Second):
		t.Fatal("the sign ask never answered")
	}
	return answer{}
}

// checkShown: the person sees the product, version, file, hash, comment
// and the key that signs.
func checkShown(t *testing.T, w *world, r trust.Request, q trust.SignAsk) {
	t.Helper()
	v := w.a.View(t.Context(), r)
	if v.Kind != trust.KindSign || v.Sign == nil {
		t.Fatalf("the view has no sign: %+v", v)
	}
	s := v.Sign
	if s.Product != "dun" || s.Version != "v0.50.0" || s.File != "dun-linux-amd64" || s.Prehash != q.Prehash || s.Comment != q.Comment ||
		s.KeyID != w.dun.ID.String() || s.Signed {
		t.Errorf("the person is shown %+v", s)
	}
	warn := strings.Join(v.Warnings, "\n")
	for _, want := range []string{"SIGN dun v0.50.0", q.Prehash, w.dun.ID.String(), q.Comment} {
		if !strings.Contains(warn, want) {
			t.Errorf("Explain does not say %q: %s", want, warn)
		}
	}
}

func verifyAnswer(t *testing.T, w *world, got trust.ProductSignature, q trust.SignAsk) {
	t.Helper()
	pub := w.dun.Public()
	if _, err := minisign.VerifyProductSignature(pub, got); err != nil {
		t.Fatal(err)
	}
	s, err := minisign.Verify(pub, artifact, got.Signature)
	if err != nil {
		t.Fatalf("the signature does not verify over the artifact itself: %v", err)
	}
	if s.Algorithm != minisign.Prehashed || s.TrustedComment != q.Comment || got.KeyID != pub.ID.String() {
		t.Errorf("signed %q %q by %s", s.Algorithm, s.TrustedComment, got.KeyID)
	}
	if _, err := minisign.Verify(pub, append([]byte("x"), artifact...), got.Signature); err == nil {
		t.Error("the signature verifies over another file")
	}
}

func TestASignRequestInProcessIsShownApprovedAndSignedByTheProductKey(t *testing.T) {
	w := newWorld(t, nil)
	q := askFor(artifact, "dun v0.50.0 linux/amd64")
	ch := ask(t.Context(), w.a.Host(w.host), q)
	r := w.note(t)
	checkShown(t, w, r, q)
	if err := w.a.Decide(t.Context(), r.ID, trust.Decision{Verdict: trust.Approve, By: "carl"}); err != nil {
		t.Fatal(err)
	}
	a := wait(t, ch)
	if a.err != nil {
		t.Fatal(a.err)
	}
	verifyAnswer(t, w, a.sig, q)
	got, _ := w.a.Get(t.Context(), r.ID)
	if got.State != trust.StateClaimed {
		t.Errorf("after the claim: %s", got.State)
	}
	// The signature is the outcome: the same follow-up again returns it
	// again (trust.Authority.ClaimSign too), audited "reclaimed".
	if again, _, err := w.a.AskSign(t.Context(), trust.HostRequester(w.host), q, r.ID); err != nil || !bytes.Equal(again.Signature, a.sig.Signature) {
		t.Errorf("a second claim: %v", err)
	}
	if again, err := w.a.ClaimSign(t.Context(), trust.HostRequester(w.host), r.ID); err != nil || !bytes.Equal(again.Signature, a.sig.Signature) {
		t.Errorf("ClaimSign: %v", err)
	}
	// The audit names the artifact by hash.
	w.audit.mu.Lock()
	defer w.audit.mu.Unlock()
	var actions []string
	for _, e := range w.audit.ev {
		if e.Product != "dun" || e.Prehash != q.Prehash || e.Version != "v0.50.0" {
			t.Errorf("event %s: %q %q %q", e.Action, e.Product, e.Version, e.Prehash)
		}
		actions = append(actions, e.Action)
	}
	if strings.Join(actions, ",") != "asked,decided,claimed,reclaimed,reclaimed" {
		t.Errorf("audited %v", actions)
	}
}

func TestADeniedSignRequestSignsNothing(t *testing.T) {
	w := newWorld(t, nil)
	ch := ask(t.Context(), w.a.Host(w.host), askFor(artifact, "dun v0.50.0"))
	r := w.note(t)
	if err := w.a.Decide(t.Context(), r.ID, trust.Decision{Verdict: trust.Deny, Reason: "not this build"}); err != nil {
		t.Fatal(err)
	}
	a := wait(t, ch)
	var d *trust.Denied
	if !errors.As(a.err, &d) || d.Reason != "not this build" || a.sig.Signature != nil {
		t.Fatalf("%+v %v", a.sig, a.err)
	}
	if got, _ := w.a.Get(t.Context(), r.ID); got.Sign.Signature != nil {
		t.Error("a denied request holds a signature")
	}
}

func TestAnUnknownProductOrAForbiddenCommentIsRefusedUnasked(t *testing.T) {
	w := newWorld(t, nil)
	for name, q := range map[string]trust.SignAsk{
		"an unknown product": func() trust.SignAsk { q := askFor(artifact, "aw4 v1"); q.Product = "aw4"; return q }(),
		"a comment off the product's rules (default: it begins with the product's name)": askFor(artifact, "websign check 1"),
		"a comment naming the product without a space":                                   askFor(artifact, "dunx v1"),
	} {
		// Products words each refusal for the requester and wraps
		// ErrForbidden, so trust passes it through (a bare error would be
		// a *Denied with a fixed reason: secreview-4).
		_, err := w.a.Host(w.host).Sign(t.Context(), q)
		if !errors.Is(err, trust.ErrForbidden) || !strings.Contains(err.Error(), "product") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, q := range map[string]trust.SignAsk{
		"a short prehash": func() trust.SignAsk { q := askFor(artifact, "dun v1"); q.Prehash = q.Prehash[:126]; return q }(),
		"an upper-case prehash": func() trust.SignAsk {
			q := askFor(artifact, "dun v1")
			q.Prehash = strings.ToUpper(q.Prehash)
			return q
		}(),
		"a two-line comment":     askFor(artifact, "dun v1\ntrusted comment: dun v2"),
		"a path for a file":      func() trust.SignAsk { q := askFor(artifact, "dun v1"); q.File = "../dun"; return q }(),
		"a product name in caps": func() trust.SignAsk { q := askFor(artifact, "dun v1"); q.Product = "Dun"; return q }(),
	} {
		if _, err := w.a.Host(w.host).Sign(t.Context(), q); !errors.Is(err, trust.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	select {
	case r := <-w.notes:
		t.Fatalf("a person was shown a refused ask: %+v", r)
	default:
	}
}

func TestProductCommentRulesAreWholeComment(t *testing.T) {
	ps, err := minisign.NewProducts(minisign.Product{Name: "dun", Key: mustKey(t), Comments: []string{`dun v[0-9.]+ (linux|darwin)/(amd64|arm64)`}})
	if err != nil {
		t.Fatal(err)
	}
	for c, ok := range map[string]bool{
		"dun v0.50.0 linux/amd64":       true,
		"dun v0.50.0 linux/amd64 extra": false,
		"x dun v0.50.0 linux/amd64":     false,
		"dun v0.50.0 windows/amd64":     false,
	} {
		_, err := ps.Check(t.Context(), trust.HostRequester(trust.HostRecord{Name: "ci"}), trust.SignSpec{Product: "dun", Comment: c})
		if (err == nil) != ok {
			t.Errorf("%q: %v", c, err)
		}
	}
	if _, err := minisign.NewProducts(minisign.Product{Name: "dun", Key: mustKey(t), Comments: []string{"("}}); err == nil {
		t.Error("a bad pattern was taken")
	}
}

func mustKey(t *testing.T) *minisign.SecretKey {
	k, err := minisign.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAStandingPolicyNeverSignsAProduct(t *testing.T) {
	w := newWorld(t, func(h *trust.Hooks) { h.Policy = standing{approve: true} })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ch := ask(ctx, w.a.Host(w.host), askFor(artifact, "dun v0.50.0"))
	r := w.note(t) // a person is asked, though the policy approves everything
	if r.State != trust.StatePending {
		t.Fatalf("%s", r.State)
	}
	cancel()
	if a := wait(t, ch); a.err == nil {
		t.Fatal("signed with no person")
	}
}

func TestAKeyRotatedAfterTheAskIsNotUsedForIt(t *testing.T) {
	w := newWorld(t, nil)
	ch := ask(t.Context(), w.a.Host(w.host), askFor(artifact, "dun v0.50.0"))
	r := w.note(t)
	if err := w.products.Put(minisign.Product{Name: "dun", Key: mustKey(t)}); err != nil {
		t.Fatal(err)
	}
	err := w.a.Decide(t.Context(), r.ID, trust.Decision{Verdict: trust.Approve})
	if !errors.Is(err, trust.ErrKeyRotated) || !strings.Contains(err.Error(), w.dun.ID.String()) {
		t.Fatalf("approving after a rotation: %v", err)
	}
	if got, _ := w.a.Get(t.Context(), r.ID); got.State != trust.StatePending {
		t.Fatalf("a failed signature left the request %s, not pending", got.State)
	}
	if err := w.a.Decide(t.Context(), r.ID, trust.Decision{Verdict: trust.Deny}); err != nil {
		t.Fatal(err)
	}
	wait(t, ch)
}

func TestATrustWithNoSignersRefusesEverySignAsk(t *testing.T) {
	w := newWorld(t, func(h *trust.Hooks) { h.Signers = nil })
	if _, err := w.a.Host(w.host).Sign(t.Context(), askFor(artifact, "dun v1")); !errors.Is(err, trust.ErrForbidden) {
		t.Fatal(err)
	}
}

// sockDir is a short directory for a unix socket (t.TempDir's names can
// pass the 108-byte limit).
func sockDir(t *testing.T) string {
	d, err := os.MkdirTemp("", "ms")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestASignRequestOverTheLinkIsSignedOnApproval(t *testing.T) {
	w := newWorld(t, nil)
	srv := &trust.Server{Static: w.keys.x, Authority: func() (*trust.Authority, error) { return w.a, nil }}
	sock := filepath.Join(sockDir(t), "t.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.ServeListener(ctx, ln, nil); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	c, err := trust.Dial(t.Context(), "unix://"+sock, w.hostKey, trust.TrustKeys{X25519: w.keys.x.PublicKey()}, trust.DialOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := askFor(artifact, "dun v0.50.0 over the link")
	ch := ask(t.Context(), c, q)
	r := w.note(t)
	checkShown(t, w, r, q)
	if err := w.a.Decide(t.Context(), r.ID, trust.Decision{Verdict: trust.Approve}); err != nil {
		t.Fatal(err)
	}
	a := wait(t, ch)
	if a.err != nil {
		t.Fatal(a.err)
	}
	verifyAnswer(t, w, a.sig, q)
}

func TestTheLocalAgentSignsWithTheProductsItIsGiven(t *testing.T) {
	dir := sockDir(t)
	vpath, sock := filepath.Join(dir, "vault"), filepath.Join(dir, "run", "a.sock")
	seed := trust.NewTOTPSeed()
	v, err := trust.CreateVault(vpath, []byte("pass"), 1000, true)
	if err != nil {
		t.Fatal(err)
	}
	v.Update(func(d *trust.VaultData) error { d.TOTP = &trust.TOTPState{Seed: seed}; return nil })
	v.Close()
	dun := mustKey(t)
	ps, _ := minisign.NewProducts(minisign.Product{Name: "dun", Key: dun})
	notes := make(chan trust.View, 4)
	// No code for a signature here: this is the signing path, not the
	// fresh-code one (trust/fresh_test.go).
	ag := &trust.Agent{VaultPath: vpath, Signers: ps, Policy: &trust.PolicyFile{Fresh: trust.FreshPolicy{NoCode: []string{trust.FreshSign}}}, OnNotify: func(v trust.View) { notes <- v }}
	ln, err := ag.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ag.Serve(ctx, ln, time.Hour); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	pin, _ := ag.LinkKey()
	me, _ := securelink.GenerateKeypair()
	c, err := trust.Dial(t.Context(), "unix://"+sock, me, trust.TrustKeys{X25519: pin}, trust.DialOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Call(t.Context(), trust.MAgentUnlock, trust.UnlockParams{Passphrase: "pass", Code: trust.TOTPCode(seed, time.Now())}, nil); err != nil {
		t.Fatal(err)
	}
	q := askFor(artifact, "dun v0.50.0 from the agent")
	ch := ask(t.Context(), c, q)
	var nv trust.View
	select {
	case nv = <-notes:
	case <-time.After(10 * time.Second):
		t.Fatal("the agent showed no one")
	}
	if nv.Sign == nil || nv.Sign.Prehash != q.Prehash || nv.Sign.Comment != q.Comment || nv.Sign.KeyID != dun.ID.String() {
		t.Fatalf("the agent showed %+v", nv.Sign)
	}
	if err := c.Call(t.Context(), trust.MAgentDecide, trust.DecideParams{ID: nv.ID, Verdict: trust.Approve}, nil); err != nil {
		t.Fatal(err)
	}
	a := wait(t, ch)
	if a.err != nil {
		t.Fatal(a.err)
	}
	if _, err := minisign.Verify(dun.Public(), artifact, a.sig.Signature); err != nil {
		t.Fatal(err)
	}
}

// external is Products whose every product is signed by the embedder's
// ceremony: SignProduct answers trust.ErrSignExternal.
type external struct{ *minisign.Products }

func (external) SignProduct(context.Context, trust.SignSpec, []byte) ([]byte, error) {
	return nil, trust.ErrSignExternal
}

func TestSignedAcceptsTheReferenceToolsPrehashedSignature(t *testing.T) {
	// The reference tool (minisign 0.12) made prehashed.minisig over
	// message.txt with plain.key: Authority.Signed, which verifies with the
	// standard library only, must accept the tool's own file.
	rd := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sk, err := minisign.ParseSecretKeyFile(rd("plain.key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	msg, sig := rd("message.txt"), rd("prehashed.minisig")
	parsed, err := minisign.ParseSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := minisign.NewProducts(minisign.Product{Name: "dun", Key: sk, Comments: []string{".*"}})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, func(h *trust.Hooks) { h.Signers = external{ps} })
	q := askFor(msg, parsed.TrustedComment)
	ch := ask(t.Context(), w.a.Host(w.host), q)
	r := w.note(t)
	if err := w.a.Decide(t.Context(), r.ID, trust.Decision{Verdict: trust.Approve}); !errors.Is(err, trust.ErrSignExternal) {
		t.Fatalf("Decide(Approve) on an external product: %v", err)
	}
	legacy := rd("legacy.minisig")
	if err := w.a.Signed(t.Context(), r.ID, trust.Decision{Verdict: trust.Approve}, legacy); !errors.Is(err, trust.ErrBadSignature) {
		t.Fatalf("the tool's legacy signature: %v", err)
	}
	if err := w.a.Signed(t.Context(), r.ID, trust.Decision{Verdict: trust.Approve, By: "ceremony"}, sig); err != nil {
		t.Fatal(err)
	}
	a := wait(t, ch)
	if a.err != nil {
		t.Fatal(a.err)
	}
	if _, err := minisign.VerifyProductSignature(sk.Public(), a.sig); err != nil {
		t.Fatal(err)
	}
	if _, err := minisign.Verify(sk.Public(), msg, a.sig.Signature); err != nil {
		t.Fatal(err)
	}
}

func TestTheLocalAgentTakesACeremonysSignatureOverSignSigned(t *testing.T) {
	dir := sockDir(t)
	vpath, sock := filepath.Join(dir, "vault"), filepath.Join(dir, "run", "a.sock")
	seed := trust.NewTOTPSeed()
	v, err := trust.CreateVault(vpath, []byte("pass"), 1000, true)
	if err != nil {
		t.Fatal(err)
	}
	v.Update(func(d *trust.VaultData) error { d.TOTP = &trust.TOTPState{Seed: seed}; return nil })
	v.Close()
	dun := mustKey(t)
	ps, _ := minisign.NewProducts(minisign.Product{Name: "dun", Key: dun})
	notes := make(chan trust.View, 4)
	// No code for a signature here, as above.
	ag := &trust.Agent{VaultPath: vpath, Signers: external{ps}, Policy: &trust.PolicyFile{Fresh: trust.FreshPolicy{NoCode: []string{trust.FreshSign}}}, OnNotify: func(v trust.View) { notes <- v }}
	ln, err := ag.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ag.Serve(ctx, ln, time.Hour); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	pin, _ := ag.LinkKey()
	me, _ := securelink.GenerateKeypair()
	c, err := trust.Dial(t.Context(), "unix://"+sock, me, trust.TrustKeys{X25519: pin}, trust.DialOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Call(t.Context(), trust.MAgentUnlock, trust.UnlockParams{Passphrase: "pass", Code: trust.TOTPCode(seed, time.Now())}, nil); err != nil {
		t.Fatal(err)
	}
	q := askFor(artifact, "dun v0.50.0 by ceremony")
	ch := ask(t.Context(), c, q)
	var nv trust.View
	select {
	case nv = <-notes:
	case <-time.After(10 * time.Second):
		t.Fatal("the agent showed no one")
	}
	if err := c.Call(t.Context(), trust.MAgentDecide, trust.DecideParams{ID: nv.ID, Verdict: trust.Approve}, nil); !errors.Is(err, trust.ErrSignExternal) {
		t.Fatalf("agent.decide approving an external product: %v", err)
	}
	pre := minisign.Prehash(artifact)
	bad, _ := dun.SignPrehashed(pre[:], "", "dun v0.50.0 something else")
	if err := c.Call(t.Context(), trust.MSignSigned, trust.SignedParams{ID: nv.ID, Signature: bad}, nil); !errors.Is(err, trust.ErrBadSignature) {
		t.Fatalf("sign.signed with another comment: %v", err)
	}
	good, _ := dun.SignPrehashed(pre[:], "", q.Comment)
	var after trust.View
	if err := c.Call(t.Context(), trust.MSignSigned, trust.SignedParams{ID: nv.ID, Signature: good}, &after); err != nil {
		t.Fatal(err)
	}
	if after.State != trust.StateApproved {
		t.Fatalf("after sign.signed: %s", after.State)
	}
	a := wait(t, ch)
	if a.err != nil {
		t.Fatal(a.err)
	}
	if _, err := minisign.Verify(dun.Public(), artifact, a.sig.Signature); err != nil {
		t.Fatal(err)
	}
	// A peer that is not the owner never reaches it (owner only, as
	// agent.decide): here a fresh, unenrolled key, refused as unknown.
	stranger, _ := securelink.GenerateKeypair()
	sc, err := trust.Dial(t.Context(), "unix://"+sock, stranger, trust.TrustKeys{X25519: pin}, trust.DialOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	if err := sc.Call(t.Context(), trust.MSignSigned, trust.SignedParams{ID: nv.ID, Signature: good}, nil); !errors.Is(err, trust.ErrUnknown) && !errors.Is(err, trust.ErrForbidden) {
		t.Fatalf("sign.signed from a stranger: %v", err)
	}
}

// A product limits who may ask for its signature: Check gets the
// requester (secreview-4), and Product.Askers refuses the others
// ErrForbidden, with words the requester may read, before any person is
// shown the ask.
func TestProductAskersLimitWhoMayAsk(t *testing.T) {
	ps, err := minisign.NewProducts(minisign.Product{Name: "dun", Key: mustKey(t),
		Askers: func(who trust.Requester) bool { return who.Name == "release" }})
	if err != nil {
		t.Fatal(err)
	}
	spec := trust.SignSpec{Product: "dun", Comment: "dun v0.50.0 linux/amd64"}
	if _, err := ps.Check(t.Context(), trust.HostRequester(trust.HostRecord{Name: "release"}), spec); err != nil {
		t.Fatalf("the release host was refused: %v", err)
	}
	_, err = ps.Check(t.Context(), trust.HostRequester(trust.HostRecord{Name: "ci"}), spec)
	if !errors.Is(err, trust.ErrForbidden) || !strings.Contains(err.Error(), "host: ci") {
		t.Fatalf("another host: %v, want ErrForbidden naming it", err)
	}
}
