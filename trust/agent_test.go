package trust

import (
	"context"
	"encoding/base32"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

type agentWorld struct {
	ag    *Agent
	clk   *clock
	seed  []byte
	sock  string
	vpath string
	notes chan View
}

const agentPass = "correct horse"

func newAgentWorld(t *testing.T, mut func(*Agent)) *agentWorld {
	t.Helper()
	dir := t.TempDir()
	aw := &agentWorld{clk: &clock{t: time.Unix(1_800_000_000, 0)}, seed: NewTOTPSeed(), vpath: filepath.Join(dir, "vault"),
		sock: filepath.Join(sockDir(t), "run", "trust.sock"), notes: make(chan View, 16)}
	v, err := CreateVault(aw.vpath, []byte(agentPass), testIter, true)
	if err != nil {
		t.Fatal(err)
	}
	v.Update(func(d *VaultData) error {
		d.TOTP = &TOTPState{Seed: aw.seed}
		d.Secrets["GITHUB"] = VaultSecret{Values: map[string]string{"token": "ghp-agent-s3cr3t"}}
		return nil
	})
	v.Close()
	aw.ag = &Agent{VaultPath: aw.vpath, Clock: aw.clk.now, OnNotify: func(v View) { aw.notes <- v }}
	if mut != nil {
		mut(aw.ag)
	}
	ln, err := aw.ag.Listen(aw.sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { aw.ag.Serve(ctx, ln, time.Hour); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return aw
}

func (aw *agentWorld) code() string { return TOTPCode(aw.seed, aw.clk.now()) }

// dial connects as key k (a new key when zero).
func (aw *agentWorld) dial(t *testing.T, k securelink.Keypair) (*Client, error) {
	t.Helper()
	if k.Public == nil {
		k, _ = securelink.GenerateKeypair()
	}
	pub, _ := aw.ag.LinkKey()
	c, err := Dial(t.Context(), "unix://"+aw.sock, k, TrustKeys{X25519: pub}, DialOptions{Timeout: 5 * time.Second})
	if err == nil {
		t.Cleanup(func() { c.Close() })
	}
	return c, err
}

func (aw *agentWorld) owner(t *testing.T) (*Client, securelink.Keypair) {
	t.Helper()
	k, _ := securelink.GenerateKeypair()
	c, err := aw.dial(t, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Call(t.Context(), MAgentUnlock, UnlockParams{Passphrase: agentPass, Code: aw.code()}, nil); err != nil {
		t.Fatal(err)
	}
	return c, k
}

func TestTheAgentSocketAndItsKeyFileAreOwnerOnly(t *testing.T) {
	aw := newAgentWorld(t, nil)
	for _, p := range []string{aw.sock, aw.sock + ".pub", filepath.Dir(aw.sock)} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: mode %v", p, fi.Mode())
		}
	}
}

func TestASocketPeerOfAnotherUIDIsRefusedBeforeTheHandshake(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root is always let through")
	}
	other := os.Getuid() + 1
	aw := newAgentWorld(t, func(a *Agent) { a.ExpectUID = &other })
	if _, err := aw.dial(t, securelink.Keypair{}); err == nil {
		t.Fatal("a peer of another uid completed a handshake")
	}
}

func TestUnlockNeedsThePassphraseAndAFreshCodeAndACodeIsSpentOnce(t *testing.T) {
	aw := newAgentWorld(t, nil)
	c, err := aw.dial(t, securelink.Keypair{})
	if err != nil {
		t.Fatal(err)
	}
	var st AgentStatus
	if err := c.Call(t.Context(), MAgentStatus, nil, &st); err != nil || !st.Locked {
		t.Fatal(st, err)
	}
	if err := c.Call(t.Context(), MAgentUnlock, UnlockParams{Passphrase: agentPass}, nil); err == nil {
		t.Fatal("unlocked with no code")
	}
	if err := c.Call(t.Context(), MAgentUnlock, UnlockParams{Passphrase: "wrong", Code: aw.code()}, nil); err == nil {
		t.Fatal("unlocked with the wrong passphrase")
	}
	code := aw.code()
	if err := c.Call(t.Context(), MAgentUnlock, UnlockParams{Passphrase: agentPass, Code: code}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Call(t.Context(), MAgentLock, nil, nil); err != nil {
		t.Fatal(err)
	}
	aw.clk.add(10 * time.Second)
	if err := c.Call(t.Context(), MAgentUnlock, UnlockParams{Passphrase: agentPass, Code: code}, nil); !errors.Is(err, ErrCodeReplayed) {
		t.Fatalf("the same code twice within 30s: %v", err)
	}
	// A restarted agent reads the spent step from the vault.
	ag2 := &Agent{VaultPath: aw.vpath, Clock: aw.clk.now}
	if err := ag2.Unlock([]byte(agentPass), code, [32]byte{1}); !errors.Is(err, ErrCodeReplayed) {
		t.Fatalf("a spent code after a restart: %v", err)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestFailedUnlocksLockOutOnTheAgentsClock(t *testing.T) {
	aw := newAgentWorld(t, nil)
	c, _ := aw.dial(t, securelink.Keypair{})
	for range 5 {
		c.Call(t.Context(), MAgentUnlock, UnlockParams{Passphrase: "wrong", Code: aw.code()}, nil)
	}
	if err := c.Call(t.Context(), MAgentUnlock, UnlockParams{Passphrase: agentPass, Code: aw.code()}, nil); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("the right passphrase during a lockout: %v", err)
	}
	aw.clk.add(16 * time.Minute)
	if err := c.Call(t.Context(), MAgentUnlock, UnlockParams{Passphrase: agentPass, Code: aw.code()}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestAnUnenrolledKeyGetsNothingFromAnUnlockedAgent(t *testing.T) {
	aw := newAgentWorld(t, nil)
	aw.owner(t)
	c, err := aw.dial(t, securelink.Keypair{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Secret(t.Context(), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}); !errors.Is(err, ErrUnknown) {
		t.Fatalf("an unenrolled key asked for a secret: %v", err)
	}
	for _, m := range []string{MAgentLock, MSecretList, MAgentPending} {
		if err := c.Call(t.Context(), m, nil, nil); err == nil {
			t.Errorf("%s by an unenrolled key", m)
		}
	}
	if aw.ag.Locked() {
		t.Fatal("an unenrolled key locked the agent")
	}
}

func TestAnEnrolledHostAsksAndTheOwnerDecidesWithAFreshCode(t *testing.T) {
	aw := newAgentWorld(t, nil) // no policy: the default needs a code and the fingerprint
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
	if err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: ev.ID, Verdict: Approve, Code: aw.code(), Fingerprint: ev.Fingerprint}, nil); err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() {
		s, err := hc.Secret(context.Background(), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox})
		if err == nil && s.Values["token"] != "ghp-agent-s3cr3t" {
			err = errors.New("wrong value")
		}
		got <- err
	}()
	v := <-aw.notes
	var pend []View
	if err := oc.Call(t.Context(), MAgentPending, nil, &pend); err != nil || len(pend) != 1 || pend[0].ID != v.ID {
		t.Fatal(pend, err)
	}
	if err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: v.ID, Verdict: Approve}, nil); !errors.Is(err, ErrNeedFresh) {
		t.Fatalf("an approval with no code by default: %v", err)
	}
	aw.clk.add(TOTPStep) // the enrollment's code is spent
	if err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: v.ID, Verdict: Approve, Code: aw.code(), Fingerprint: v.Fingerprint}, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	// The enrolled host is in the vault, and a host is never an owner.
	if err := hc.Call(t.Context(), MSecretList, nil, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an enrolled host called an owner method: %v", err)
	}
	for _, m := range []string{MAgentDecide, MSignSigned, MRequestApproveSigned, MRequestDraft} {
		if err := hc.Call(t.Context(), m, SignedParams{ID: v.ID, Signature: []byte("x")}, nil); !errors.Is(err, ErrForbidden) {
			t.Fatalf("an enrolled host called %s: %v", m, err)
		}
	}
}

func TestTheAgentLocksWhenIdleAndForgetsTheVault(t *testing.T) {
	aw := newAgentWorld(t, func(a *Agent) { a.IdleLock = time.Minute })
	oc, _ := aw.owner(t)
	aw.clk.add(30 * time.Second)
	if aw.ag.CheckIdle() {
		t.Fatal("locked before the idle time")
	}
	if err := oc.Call(t.Context(), MSecretList, nil, nil); err != nil { // a call resets the timer
		t.Fatal(err)
	}
	aw.clk.add(50 * time.Second)
	if aw.ag.CheckIdle() {
		t.Fatal("a call did not reset the idle timer")
	}
	aw.clk.add(11 * time.Second)
	if !aw.ag.CheckIdle() || !aw.ag.Locked() {
		t.Fatal("not locked after a minute idle")
	}
	if err := oc.Call(t.Context(), MSecretList, nil, nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("an owner call on a locked agent: %v", err)
	}
}

func TestSecretsAreManagedByTheOwnerAndPersistInTheVault(t *testing.T) {
	aw := newAgentWorld(t, nil)
	oc, _ := aw.owner(t)
	if err := oc.Call(t.Context(), MSecretSet, SecretParams{Name: "NPM", Values: map[string]string{"value": "npm-x"}}, nil); err != nil {
		t.Fatal(err)
	}
	var names []string
	oc.Call(t.Context(), MSecretList, nil, &names)
	if strings.Join(names, ",") != "GITHUB,NPM" {
		t.Fatal(names)
	}
	if err := oc.Call(t.Context(), MSecretRm, SecretParams{Name: "GITHUB"}, nil); err != nil {
		t.Fatal(err)
	}
	v, err := OpenVault(aw.vpath, []byte(agentPass))
	if err != nil {
		t.Fatal(err)
	}
	d := v.Data()
	if _, ok := d.Secrets["GITHUB"]; ok || d.Secrets["NPM"].Values["value"] != "npm-x" {
		t.Fatalf("%+v", d.Secrets)
	}
}

func TestReEnrollingTOTPNeedsACurrentCodeAndAConfirmation(t *testing.T) {
	aw := newAgentWorld(t, nil)
	oc, _ := aw.owner(t)
	aw.clk.add(TOTPStep)
	if err := oc.Call(t.Context(), MTOTPEnroll, TOTPEnrollParams{Passphrase: agentPass}, nil); err == nil {
		t.Fatal("a seed replaced with no current code")
	}
	var res TOTPEnrollResult
	if err := oc.Call(t.Context(), MTOTPEnroll, TOTPEnrollParams{Account: "carl", Code: aw.code(), Passphrase: agentPass}, &res); err != nil || !strings.HasPrefix(res.URI, "otpauth://totp/") {
		t.Fatal(res, err)
	}
	if err := oc.Call(t.Context(), MTOTPConfirm, TOTPEnrollParams{Code: aw.code()}, nil); err == nil {
		t.Fatal("confirmed with the OLD seed's code")
	}
	seed := seedOf(t, res.URI)
	aw.clk.add(TOTPStep)
	if err := oc.Call(t.Context(), MTOTPConfirm, TOTPEnrollParams{Code: TOTPCode(seed, aw.clk.now())}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestTheRemoteServerNeedsAnUnlockedAgentAndHasNoOwners(t *testing.T) {
	aw := newAgentWorld(t, nil)
	rs, _ := aw.ag.RemoteServer()
	ws := httptest.NewTLSServer(rs.HandleWS(securelink.WSOptions{PingEvery: -1}))
	defer ws.Close()
	l := &linked{ws: ws}
	_, ok := aw.owner(t)
	v, _ := aw.ag.vaultOf()
	pin := TrustKeys{X25519: v.LinkKey().PublicKey()}
	c, err := Dial(t.Context(), l.wssURL(), ok, pin, l.wssOpts())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.List(t.Context(), StatePending, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("the owner's key listed requests over the network: %v", err)
	}
	if err := c.Call(t.Context(), MAgentLock, nil, nil); err == nil {
		t.Fatal("an agent method over the network")
	}
	aw.ag.Lock()
	if c2, err := Dial(t.Context(), l.wssURL(), ok, pin, l.wssOpts()); err == nil {
		c2.Close()
		t.Fatal("a handshake with a locked agent")
	}
}

func seedOf(t *testing.T, uri string) []byte {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	s := u.Query().Get("secret")
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A socket directory someone else could have made or can write (the
// /tmp/trust-UID fallback, pre-created 0777) is refused, not adopted
// (secreview-3 M2): its .pub is the pin the CLI trusts.
func TestListenRefusesASocketDirOthersCanWriteOrThatIsASymlink(t *testing.T) {
	base := sockDir(t)
	open := filepath.Join(base, "trust-open")
	os.Mkdir(open, 0o777)
	os.Chmod(open, 0o777)
	ag := &Agent{VaultPath: filepath.Join(base, "vault")}
	if ln, err := ag.Listen(filepath.Join(open, "agent.sock")); !errors.Is(err, ErrUnsafeDir) {
		if ln != nil {
			ln.Close()
		}
		t.Fatalf("a 0777 socket dir: %v", err)
	}
	group := filepath.Join(base, "trust-group")
	os.Mkdir(group, 0o750)
	os.Chmod(group, 0o750)
	if _, err := ag.Listen(filepath.Join(group, "agent.sock")); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("a 0750 socket dir: %v", err)
	}
	real := filepath.Join(base, "real")
	os.Mkdir(real, 0o700)
	link := filepath.Join(base, "trust-link")
	os.Symlink(real, link)
	if _, err := ag.Listen(filepath.Join(link, "agent.sock")); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("a symlinked socket dir: %v", err)
	}
	if _, err := ag.Listen(filepath.Join(base, "missing", "deeper", "agent.sock")); err == nil {
		t.Fatal("Listen invented a missing parent")
	}
	ln, err := ag.Listen(filepath.Join(base, "trust-new", "agent.sock"))
	if err != nil {
		t.Fatal("a fresh dir:", err)
	}
	ln.Close()
	if fi, _ := os.Stat(filepath.Join(base, "trust-new")); fi.Mode().Perm() != 0o700 {
		t.Fatal(fi.Mode())
	}
}

// The client checks who serves the socket: a server of another uid is
// refused before the handshake (here: an expected uid that is not ours).
func TestTheClientRefusesASocketServedByAnotherUID(t *testing.T) {
	aw := newAgentWorld(t, nil)
	me, _ := securelink.GenerateKeypair()
	pub, _ := aw.ag.LinkKey()
	other := os.Getuid() + 1
	if _, err := Dial(t.Context(), "unix://"+aw.sock, me, TrustKeys{X25519: pub}, DialOptions{PeerUID: &other}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("another uid's server: %v", err)
	}
	mine := os.Getuid()
	c, err := Dial(t.Context(), "unix://"+aw.sock, me, TrustKeys{X25519: pub}, DialOptions{PeerUID: &mine})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// A socket path past macOS's sun_path (104 bytes) is refused by Listen and
// Dial with its length and the limit, not bind's bare EINVAL, and Listen
// makes nothing on the way (no directory, no .pub).
func TestASocketPathPastTheMacLimitIsRefusedByName(t *testing.T) {
	base := sockDir(t)
	dir := filepath.Join(base, strings.Repeat("d", maxSocketPath))
	path := filepath.Join(dir, "agent.sock")
	ag := &Agent{VaultPath: filepath.Join(base, "vault")}
	if ln, err := ag.Listen(path); err == nil || !strings.Contains(err.Error(), "at most 103") {
		if ln != nil {
			ln.Close()
		}
		t.Fatalf("Listen: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Listen made the socket's directory: %v", err)
	}
	me, _ := securelink.GenerateKeypair()
	if _, err := Dial(t.Context(), "unix://"+path, me, TrustKeys{X25519: [32]byte{1}}, DialOptions{}); err == nil || !strings.Contains(err.Error(), "at most 103") {
		t.Fatalf("Dial: %v", err)
	}
}

// The local agent's rotation state would be memory only (each unlock a
// fresh NewMemRotation): a list published under one unlock would be gone
// after a relock and the next draft version 1 again, which hosts refuse as
// a rollback. It refuses key lists instead, across a relock too, with the
// reason; the status (hosts' reports) still answers.
func TestTheAgentRefusesKeyListsAcrossARelock(t *testing.T) {
	aw := newAgentWorld(t, nil)
	for round := range 2 {
		oc, _ := aw.owner(t)
		keys := aw.ag.auth.Pins()
		if _, err := oc.KeyListDraft(t.Context(), keys, ""); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "the local agent does not publish key lists") {
			t.Fatalf("round %d: the draft: %v", round, err)
		}
		l := NewKeyList(1, keys, aw.clk.now())
		if _, err := oc.PublishKeyList(t.Context(), l.Canonical(), make([]byte, 64), Override{}); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "the local agent does not publish key lists") {
			t.Fatalf("round %d: the publish: %v", round, err)
		}
		if _, err := oc.PublishKeyList(t.Context(), l.Canonical(), nil, Override{}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("round %d: a publish trust would sign: %v", round, err)
		}
		if _, err := oc.KeyStatus(t.Context()); err != nil {
			t.Fatalf("round %d: the status: %v", round, err)
		}
		aw.ag.Lock()
		aw.clk.add(31 * time.Second) // the next TOTP step: a code is good once
	}
}
