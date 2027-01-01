package trust

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// linked is a world served on a unix socket and a WebSocket.
type linked struct {
	*world
	srv    *Server
	sock   string
	ws     *httptest.Server
	hk, h2 securelink.Keypair // the keys of w.h and w.h2
}

func newLinked(t *testing.T, allowEnroll bool) *linked {
	t.Helper()
	w := newWorld(t)
	l := &linked{world: w}
	l.hk, _ = securelink.GenerateKeypair()
	l.h2, _ = securelink.GenerateKeypair()
	w.h = HostRecord{Name: "hz", Pub: l.hk.PublicKey()}
	w.h2 = HostRecord{Name: "box7", Pub: l.h2.PublicKey()}
	putOver(t, w.hosts, w.h)
	putOver(t, w.hosts, w.h2)
	l.srv = &Server{Static: w.keys.X25519(), Authority: func() (*Authority, error) { return w.a, nil }, AllowEnroll: allowEnroll}
	l.sock = filepath.Join(sockDir(t), "trust.sock")
	ln, err := net.Listen("unix", l.sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.srv.ServeListener(ctx, ln, nil); close(done) }()
	l.ws = httptest.NewTLSServer(l.srv.HandleWS(securelink.WSOptions{PingEvery: -1}))
	t.Cleanup(func() { cancel(); <-done; l.ws.Close() })
	return l
}

func (l *linked) pin() TrustKeys {
	return TrustKeys{X25519: l.keys.x.PublicKey(), Keys: pinAll(l.keys.sPub())}
}

func (l *linked) dialUnix(t *testing.T, me securelink.Identity) *Client {
	t.Helper()
	c, err := Dial(t.Context(), "unix://"+l.sock, me, l.pin(), DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func (l *linked) wssOpts() DialOptions {
	pool := x509.NewCertPool()
	pool.AddCert(l.ws.Certificate())
	return DialOptions{WS: securelink.WSOptions{TLSConfig: &tls.Config{RootCAs: pool, ServerName: "example.com"}, PingEvery: -1}}
}

func (l *linked) wssURL() string {
	return "wss://" + strings.TrimPrefix(l.ws.URL, "https://") + "/link"
}

func TestASecretOverTheUnixLinkWaitsThenArrives(t *testing.T) {
	l := newLinked(t, false)
	c := l.dialUnix(t, l.hk)
	var pendingID string
	got := make(chan error, 1)
	told := make(chan struct{})
	var s Secret
	go func() {
		var err error
		s, err = c.Secret(t.Context(), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox, OnPending: func(id, url string) { pendingID = id; close(told) }})
		got <- err
	}()
	r := l.note(t)
	<-told // decide once the asker heard it is pending
	if r.Requester.Name != "hz" || r.Requester.Kind != RequesterHost {
		t.Fatalf("the request is not the link's host: %+v", r.Requester)
	}
	l.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve})
	if err := <-got; err != nil || s.Values["token"] == "" || pendingID != r.ID {
		t.Fatal(s, err, pendingID)
	}
}

func TestARunOverWSSIsRequestedApprovedClaimedAndReported(t *testing.T) {
	l := newLinked(t, false)
	asker, err := Dial(t.Context(), l.wssURL(), l.h2, l.pin(), l.wssOpts())
	if err != nil {
		t.Fatal(err)
	}
	defer asker.Close()
	target, err := Dial(t.Context(), l.wssURL(), l.hk, l.pin(), l.wssOpts())
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	done := make(chan error, 1)
	var res LiftResult
	go func() {
		var err error
		res, err = asker.Lift(t.Context(), LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Ctx: ctxBox})
		done <- err
	}()
	r := l.note(t)
	l.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve})
	claim, err := target.ClaimRun(t.Context(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := asker.ClaimRun(t.Context(), r.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("the asker claimed a run for another host: %v", err)
	}
	if err := target.ReportRun(t.Context(), r.ID, claim.ResultToken, LiftResult{Stdout: "hi\n"}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || res.Stdout != "hi\n" {
		t.Fatal(res, err)
	}
	v, err := asker.Status(t.Context(), r.ID)
	if err != nil || v.State != StateOK {
		t.Fatal(v, err)
	}
}

func TestADenialAndAConflictCrossTheLinkAsTheirErrors(t *testing.T) {
	l := newLinked(t, false)
	c := l.dialUnix(t, l.hk)
	go func() {
		r := l.note(t)
		l.a.Decide(context.Background(), r.ID, Decision{Verdict: Resubmit, Reason: "narrower, please"})
	}()
	_, err := c.Secret(t.Context(), SecretAsk{Ref: "GITHUB", Ctx: ctxBox})
	var d *Denied
	if !errors.As(err, &d) || !d.Resubmit || d.Reason != "narrower, please" || !errors.Is(err, ErrDenied) {
		t.Fatalf("%#v", err)
	}
	if _, err := c.Status(t.Context(), "00000000000000000000000000000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

func TestTheClientTalksOnlyToThePinnedTrustKey(t *testing.T) {
	l := newLinked(t, false)
	other, _ := securelink.GenerateKeypair()
	pin := l.pin()
	pin.X25519 = other.PublicKey()
	if _, err := Dial(t.Context(), "unix://"+l.sock, l.hk, pin, DialOptions{Timeout: 5 * time.Second}); err == nil {
		t.Fatal("a handshake with another X25519 key than the pinned one completed")
	}
	_, otherSign, _ := ed25519.GenerateKey(rand.Reader)
	pin = l.pin()
	pin.Keys = pinAll(otherSign.Public().(ed25519.PublicKey))
	if _, err := Dial(t.Context(), "unix://"+l.sock, l.hk, pin, DialOptions{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a server signing with another key than the pinned one: %v", err)
	}
}

func TestAnUnenrolledKeyIsRefusedAtTheHandshake(t *testing.T) {
	l := newLinked(t, false)
	stranger, _ := securelink.GenerateKeypair()
	// The X25519 pin only: with the Ed25519 pin, Dial makes a call, which
	// is refused per call too, and would hide a handshake that let it in.
	pin := TrustKeys{X25519: l.pin().X25519}
	if _, err := Dial(t.Context(), "unix://"+l.sock, stranger, pin, DialOptions{Timeout: 5 * time.Second}); err == nil {
		t.Fatal("an unenrolled key completed the handshake")
	}
}

func TestWithAllowEnrollAnUnknownKeyMayOnlyEnrollAndThenWorks(t *testing.T) {
	l := newLinked(t, true)
	k, _ := securelink.GenerateKeypair()
	c := l.dialUnix(t, k)
	if _, err := c.Secret(t.Context(), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}); !errors.Is(err, ErrUnknown) {
		t.Fatalf("an unenrolled key asked for a secret: %v", err)
	}
	v, err := c.Enroll(t.Context(), "laptop", nil, false, 0)
	if err != nil || v.Kind != KindEnroll || v.State != StatePending {
		t.Fatal(v, err)
	}
	r := l.note(t)
	if !strings.Contains(r.Ctx.Name, securelink.Fingerprint(k.Public)) {
		t.Fatalf("the approver is not shown the fingerprint: %q", r.Ctx.Name)
	}
	l.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve})
	if v, _ := c.Wait(t.Context(), v.ID, StatePending, time.Second); v.State != StateClaimed {
		t.Fatalf("%s", v.State)
	}
	// Enrolled now, on the same link.
	go func() {
		r := l.note(t)
		l.a.Decide(context.Background(), r.ID, Decision{Verdict: Approve})
	}()
	if _, err := c.Secret(t.Context(), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}); err != nil {
		t.Fatal(err)
	}
}

func TestAReplacedKeyStopsWorkingOnALinkAlreadyOpen(t *testing.T) {
	l := newLinked(t, false)
	c := l.dialUnix(t, l.hk)
	nk, _ := securelink.GenerateKeypair()
	r, err := l.a.Enroll(t.Context(), nk.PublicKey(), "hz", nil, true, 0, ExecInfo{})
	if err != nil {
		t.Fatal(err)
	}
	l.note(t)
	l.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve})
	if _, err := c.Status(t.Context(), r.ID); !errors.Is(err, ErrUnknown) {
		t.Fatalf("the replaced key still works: %v", err)
	}
}

func TestDialIsHTTPSOnlyUnlessInsecureIsAllowed(t *testing.T) {
	l := newLinked(t, false)
	for _, u := range []string{"ws://127.0.0.1:1/link", "http://127.0.0.1:1/link", "ftp://x/"} {
		if _, err := Dial(t.Context(), u, l.hk, l.pin(), DialOptions{}); err == nil || !strings.Contains(err.Error(), "only") && !strings.Contains(err.Error(), "not a") {
			t.Errorf("%s: %v", u, err)
		}
	}
	plain := httptest.NewServer(l.srv.HandleWS(securelink.WSOptions{PingEvery: -1}))
	defer plain.Close()
	c, err := Dial(t.Context(), "ws://"+strings.TrimPrefix(plain.URL, "http://")+"/link", l.hk, l.pin(), DialOptions{AllowInsecure: true, WS: securelink.WSOptions{PingEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestTheClientReconnectsAfterTheLinkDrops(t *testing.T) {
	l := newLinked(t, false)
	c := l.dialUnix(t, l.hk)
	if _, err := c.Keys(t.Context()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.link.close()
	c.mu.Unlock()
	if _, err := c.Keys(t.Context()); err != nil {
		t.Fatalf("after a drop: %v", err)
	}
}

func TestHealthzNeedsNoAuthTouchesNoStateAndNeverRedirects(t *testing.T) {
	called := false
	s := &Server{Authority: func() (*Authority, error) { called = true; return nil, ErrLocked }}
	srv := httptest.NewServer(s.HTTPHandler(securelink.WSOptions{}))
	defer srv.Close()
	cl := srv.Client()
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, p := range []string{"/healthz", "//healthz", "/healthz/", "/./healthz", "/healthz?x=1"} {
		resp, err := cl.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			t.Errorf("%s: a %d", p, resp.StatusCode)
		}
		if p == "/healthz" || p == "/healthz?x=1" {
			if resp.StatusCode != 200 || string(body) != "ok\n" {
				t.Errorf("%s: %d %q", p, resp.StatusCode, body)
			}
		}
		if strings.Contains(strings.ToLower(string(body)), "lock") {
			t.Errorf("%s says something about the vault: %q", p, body)
		}
	}
	if called {
		t.Fatal("the health check touched the authority")
	}
}

// A Client with a Ring checks the permit trust sends by the ring's pins
// (it skipped the check: c.pin.Keys is empty with a Ring), and a hand pin
// past its not_after is not honoured. Each client pins trust's run key
// (so the dial's early check passes) and pins the permit key only in a
// way that must not count.
func TestTheClientChecksAPermitByItsRingAndNotByAnExpiredHandPin(t *testing.T) {
	l := newLinked(t, false)
	l.pol.standing = func(Request) (Decision, bool) { return Decision{Verdict: Approve, By: "policy"}, true }
	q := PermitAsk{Aud: "https://api.example", Method: "GET", Path: "/v1/x", TTL: time.Minute, Ctx: ctxBox}
	runOnly := Pin{Pub: l.keys.gPub(), Scope: KindScope(ScopeRun)}
	dial := func(pin TrustKeys) *Client {
		t.Helper()
		pin.X25519 = l.keys.x.PublicKey()
		c, err := Dial(t.Context(), "unix://"+l.sock, l.hk, pin, DialOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	// The control: a hand pin of the permit key, current: the permit is
	// taken.
	ok := dial(TrustKeys{Keys: Pins{runOnly, {Pub: l.keys.sPub(), Scope: KindScope(ScopePermit)}}})
	if _, err := ok.Permit(t.Context(), q); err != nil {
		t.Fatal(err)
	}
	// A ring that pins no permit key: refused.
	r, err := NewKeyRing(Pins{runOnly}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dial(TrustKeys{Ring: r}).Permit(t.Context(), q); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("a ring that pins no permit key: %v", err)
	}
	// The permit key pinned by hand, expired an hour ago: refused.
	expired := Pin{Pub: l.keys.sPub(), Scope: KindScope(ScopePermit), NotAfter: time.Now().Add(-time.Hour).UTC().Truncate(time.Second)}
	if _, err := dial(TrustKeys{Keys: Pins{runOnly, expired}}).Permit(t.Context(), q); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("an expired hand pin: %v", err)
	}
	// Every hand pin expired: no key checks it, and that is a refusal, not
	// a client that pins nothing.
	if _, err := dial(TrustKeys{Keys: Pins{expired}}).Permit(t.Context(), q); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("every hand pin expired: %v", err)
	}
}
