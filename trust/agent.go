package trust

// The local agent (`trust unlock`): an ssh-agent-like daemon that holds an
// unlocked vault and serves an Authority over it on a unix socket. It is
// tier 2 of docs/trust.md, the default for one person on one machine.
//
// What gates what:
//   - The socket is 0600 in a 0700 directory ($XDG_RUNTIME_DIR), and every
//     accepted connection's SO_PEERCRED uid must be the agent's own (or
//     root's) BEFORE the handshake: another local user never reaches it.
//   - Then securelink: the peer's static key must be enrolled (a host in
//     the vault) or the key that unlocked the agent (the owner, held in
//     memory only, for this unlock). AllowEnroll lets a same-uid process
//     ASK to enroll; a person still approves it.
//   - Unlocking takes the passphrase AND a TOTP code (when one is
//     enrolled). Failures count in a Limiter that locks out on the agent's
//     clock. A code is good once per 30s step, persisted in the vault, so
//     a code seen once is spent across a restart too.
//   - An approval through the agent may need a fresh code (Policy
//     NeedsFresh, require_totp): Decision.Fresh is set only when the code
//     checked out here.
//   - Idle (no call for IdleLock) or `trust lock` drops the vault from
//     memory. Pending requests live in memory: a lock forgets them, and a
//     waiting asker re-asks (its Wait answers ErrLocked, then ErrNotFound
//     after an unlock).
//
// TOTP protects the RUNNING agent: an unlocked socket a same-uid process
// can reach, a passphrase guessed against it. It does NOT protect a stolen
// vault file: the seed is inside, under the same passphrase. The KDF is
// that protection.

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// DefaultIdleLock is how long an unused agent stays unlocked.
const DefaultIdleLock = 15 * time.Minute

// Agent is the local agent.
type Agent struct {
	// VaultPath is the vault file.
	VaultPath string
	// Policy is the standing policy (nil: none, and no fresh codes).
	Policy *PolicyFile
	// AuditPath, when set, is a JSON-lines audit file (0600, appended).
	AuditPath string
	// IdleLock locks after this long without a call (0: DefaultIdleLock;
	// negative: never).
	IdleLock time.Duration
	// Clock is the agent's time (nil: time.Now): TOTP steps, the limiter,
	// the idle lock, request expiry.
	Clock func() time.Time
	// ExpectUID is the uid a socket peer must have (root is also let
	// through). Nil: os.Getuid(). Tests inject it.
	ExpectUID *int
	// OnNotify sees every request that needs a person (the CLI prints it;
	// `trust pending` and `trust decide` answer it).
	OnNotify func(View)
	// Limiter counts failed unlocks and codes (zero value: 5 in 5m, then
	// 15m locked out; its clock defaults to Clock).
	Limiter Limiter
	// Signers, when set, holds the product signing keys the agent signs
	// with (Hooks.Signers): trust/minisign's Products. Nil: sign asks are
	// refused. `trust serve` sets none (this module cannot import the
	// minisign format); an embedder of Agent sets it.
	Signers ProductSigners

	mu      sync.Mutex
	vault   *Vault
	auth    *Authority
	owners  map[[32]byte]bool
	last    time.Time
	pending *TOTPState // a seed being enrolled, until confirmed
	link    securelink.Keypair
	srv     *Server
}

func (ag *Agent) now() time.Time {
	if ag.Clock != nil {
		return ag.Clock()
	}
	return time.Now()
}

// init sets the agent's own link key (once): the socket's securelink
// identity, new each start. Its public half is written next to the socket
// (<socket>.pub) for same-uid clients to pin.
func (ag *Agent) init() error {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	if ag.srv != nil {
		return nil
	}
	k, err := securelink.GenerateKeypair()
	if err != nil {
		return err
	}
	ag.link = k
	if ag.Limiter.Now == nil {
		ag.Limiter.Now = ag.now
	}
	ag.srv = &Server{Static: k, Authority: ag.authority, AllowEnroll: true, Extra: ag.methods(), OnCall: func(string) { ag.touch() }}
	return nil
}

// LinkKey is the socket's static public key.
func (ag *Agent) LinkKey() ([32]byte, error) {
	if err := ag.init(); err != nil {
		return [32]byte{}, err
	}
	return ag.link.PublicKey(), nil
}

func (ag *Agent) authority() (*Authority, error) {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	if ag.auth == nil {
		return nil, ErrLocked
	}
	return ag.auth, nil
}

func (ag *Agent) touch() {
	ag.mu.Lock()
	ag.last = ag.now()
	ag.mu.Unlock()
}

// Locked reports whether the agent holds no vault.
func (ag *Agent) Locked() bool {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	return ag.vault == nil
}

// Lock drops the vault, its keys and every pending request.
func (ag *Agent) Lock() {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	if ag.vault != nil {
		ag.vault.Close()
	}
	ag.vault, ag.auth, ag.owners, ag.pending = nil, nil, nil, nil
}

// CheckIdle locks the agent when no call came for IdleLock; it reports
// whether it locked. Serve calls it on a timer.
func (ag *Agent) CheckIdle() bool {
	idle := ag.IdleLock
	if idle == 0 {
		idle = DefaultIdleLock
	}
	ag.mu.Lock()
	expired := idle > 0 && ag.vault != nil && ag.now().Sub(ag.last) > idle
	ag.mu.Unlock()
	if expired {
		ag.Lock()
	}
	return expired
}

// Unlock opens the vault with passphrase and, when a TOTP seed is
// enrolled, code; owner (the caller's link key) becomes the owner for
// this unlock. Each call reserves a Limiter attempt BEFORE the KDF, so
// concurrent guesses cannot outrun the lockout (totp.go).
func (ag *Agent) Unlock(passphrase []byte, code string, owner [32]byte) error {
	if err := ag.init(); err != nil {
		return err
	}
	att, err := ag.Limiter.Allow()
	if err != nil {
		return err
	}
	defer att.Release()
	if !ag.Locked() {
		return fmt.Errorf("%w: unlocked already", ErrConflict)
	}
	v, err := OpenVault(ag.VaultPath, passphrase)
	if err != nil {
		if errors.Is(err, ErrBadPassphrase) {
			att.Fail()
		}
		return err
	}
	if st := v.Data().TOTP; st != nil {
		if err := ag.spendCode(v, code, att); err != nil {
			v.Close()
			return err
		}
	}
	a, err := NewAuthority(ag.hooks(v))
	if err != nil {
		v.Close()
		return err
	}
	att.Success()
	ag.mu.Lock()
	defer ag.mu.Unlock()
	if ag.vault != nil {
		v.Close()
		return fmt.Errorf("%w: unlocked already", ErrConflict)
	}
	ag.vault, ag.auth, ag.owners, ag.last = v, a, map[[32]byte]bool{owner: true}, ag.now()
	return nil
}

// spendCode checks code against v's TOTP and persists its step, so it is
// not good again (here, or after a restart). A bad or replayed code
// settles att as a failure; the caller reserved att before the check.
func (ag *Agent) spendCode(v *Vault, code string, att *Attempt) error {
	return v.Update(func(d *VaultData) error {
		if d.TOTP == nil {
			return fmt.Errorf("%w: no TOTP enrolled", ErrInvalid)
		}
		if err := VerifyTOTP(d.TOTP, code, ag.now()); err != nil {
			att.Fail()
			return err
		}
		return nil
	})
}

// fresh checks a code for an approval: a reserved attempt, then the code.
func (ag *Agent) fresh(code string) (bool, error) {
	if code == "" {
		return false, nil
	}
	att, err := ag.Limiter.Allow()
	if err != nil {
		return false, err
	}
	defer att.Release()
	ag.mu.Lock()
	v := ag.vault
	ag.mu.Unlock()
	if v == nil {
		return false, ErrLocked
	}
	if err := ag.spendCode(v, code, att); err != nil {
		return false, err
	}
	return true, nil
}

// ── the authority's hooks over the vault ──

func (ag *Agent) hooks(v *Vault) Hooks {
	var pol Policy = noPolicy{}
	if ag.Policy != nil {
		pol = ag.Policy
	}
	sk, gk := v.Signer(), v.GrantSigner()
	return Hooks{
		Keys:       vaultKeys{x: v.LinkKey(), s: DomainSigner(sk, DomainPermit, DomainProfile, DomainProposal), g: DomainSigner(gk, DomainGrant)},
		Hosts:      &vaultHosts{v: v, ag: ag},
		Store:      NewMemStore(),
		Policy:     pol,
		Approver:   agentApprover{ag},
		Secrets:    vaultSecrets{v},
		Runner:     noRunner{},
		Audit:      &fileAudit{path: ag.AuditPath},
		Clock:      ag.Clock,
		SigningPub: sk.Public().(ed25519.PublicKey),
		GrantPub:   gk.Public().(ed25519.PublicKey),
		Signers:    ag.Signers,
	}
}

type noPolicy struct{}

func (noPolicy) Standing(context.Context, Request) (Decision, bool) { return Decision{}, false }
func (noPolicy) Askable(context.Context, Request) error             { return nil }
func (noPolicy) NeedsFresh(context.Context, Request) bool           { return false }

type vaultKeys struct {
	x securelink.Keypair
	s crypto.Signer
	g crypto.Signer
}

func (k vaultKeys) X25519() securelink.Identity { return k.x }
func (k vaultKeys) Signer() crypto.Signer       { return k.s }
func (k vaultKeys) GrantSigner() crypto.Signer  { return k.g }

// ProposalSigner is nil: the vault's Signer signs admissions too (the
// local agent's server is the person's own machine).
func (k vaultKeys) ProposalSigner() crypto.Signer { return nil }

// noRunner: the local agent submits nothing; the target's `trust exec`
// claims an approved run over its own link.
type noRunner struct{}

func (noRunner) Submit(context.Context, Request) (string, error) { return "", nil }

type agentApprover struct{ ag *Agent }

func (a agentApprover) Notify(_ context.Context, r Request) error {
	if a.ag.OnNotify != nil {
		a.ag.OnNotify(ViewOf(r, "trust:request/"+r.ID))
	}
	return nil
}

// vaultHosts is the vault's enrolled hosts, plus this unlock's owner keys
// (memory only: an owner is whoever unlocked, never a record).
type vaultHosts struct {
	v  *Vault
	ag *Agent
}

func (h *vaultHosts) Lookup(_ context.Context, pub [32]byte) (HostRecord, error) {
	h.ag.mu.Lock()
	owner := h.ag.owners[pub]
	h.ag.mu.Unlock()
	if owner {
		return HostRecord{Name: "owner", Pub: pub, Owner: true}, nil
	}
	for _, r := range h.v.Data().Hosts {
		if r.Pub == pub {
			r.Owner = false
			return r, nil
		}
	}
	return HostRecord{}, ErrUnknown
}

func (h *vaultHosts) LookupName(_ context.Context, name string) (HostRecord, error) {
	for _, r := range h.v.Data().Hosts {
		if r.answersTo(name) {
			r.Owner = false
			return r, nil
		}
	}
	return HostRecord{}, ErrUnknown
}

// Put is a compare-and-swap: PutConflict and the write are one vault
// Update, under the vault's lock.
func (h *vaultHosts) Put(_ context.Context, rec HostRecord) error {
	rec.Owner = false
	return h.v.Update(func(d *VaultData) error {
		if err := PutConflict(d.Hosts, rec); err != nil {
			return err
		}
		d.Hosts = slices.DeleteFunc(d.Hosts, func(r HostRecord) bool { return strings.EqualFold(r.Name, rec.Name) })
		d.Hosts = append(d.Hosts, rec)
		sort.Slice(d.Hosts, func(i, j int) bool { return d.Hosts[i].Name < d.Hosts[j].Name })
		return nil
	})
}

// vaultSecrets resolves "NAME" (every value) or "NAME/KEY" (one).
type vaultSecrets struct{ v *Vault }

func (s vaultSecrets) Get(_ context.Context, ref string, _ Requester, _ string) (map[string]string, time.Time, error) {
	name, key, sub := cutRef(ref)
	sec, ok := s.v.Data().Secrets[name]
	if !ok {
		return nil, time.Time{}, fmt.Errorf("%w: no secret %s", ErrNotFound, name)
	}
	if !sub {
		return sec.Values, sec.Expires, nil
	}
	val, ok := sec.Values[key]
	if !ok {
		return nil, time.Time{}, fmt.Errorf("%w: secret %s has no key %s", ErrNotFound, name, key)
	}
	return map[string]string{key: val}, sec.Expires, nil
}

func cutRef(ref string) (name, key string, sub bool) {
	for i := 0; i < len(ref); i++ {
		if ref[i] == '/' {
			return ref[:i], ref[i+1:], true
		}
	}
	return ref, "", false
}

// fileAudit appends JSON lines to a 0600 file (no path: nothing kept).
type fileAudit struct {
	path string
	mu   sync.Mutex
}

func (a *fileAudit) Record(_ context.Context, e Event) error {
	if a.path == "" {
		return nil
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// ── serving the socket ──

// Listen makes the agent's socket at path: its directory this user's
// own, 0700, not a symlink (MakePrivateDir: one found that is not is
// refused, never used), the socket 0600, a stale socket replaced, and the
// agent's link key written to path+".pub".
func (ag *Agent) Listen(path string) (net.Listener, error) {
	pub, err := ag.LinkKey()
	if err != nil {
		return nil, err
	}
	if err := MakePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("trust: %s exists and is not a socket", path)
		}
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil, fmt.Errorf("trust: an agent is listening on %s already", path)
		}
		os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	if err := writeAtomic(path+".pub", []byte(hex.EncodeToString(pub[:])+"\n"), 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// CheckPeer is the SO_PEERCRED check: the connection's peer uid must be
// ExpectUID (default the agent's own) or root.
func (ag *Agent) CheckPeer(c net.Conn) error {
	want := os.Getuid()
	if ag.ExpectUID != nil {
		want = *ag.ExpectUID
	}
	uid, err := peerUID(c)
	if err != nil {
		return fmt.Errorf("trust: the socket peer's uid: %w", err)
	}
	if uid != want && uid != 0 {
		return fmt.Errorf("%w: socket peer uid %d, the agent's is %d", ErrForbidden, uid, want)
	}
	return nil
}

// Serve serves the socket listener ln until ctx ends, checking the idle
// lock every interval (0: a minute) and settling expiries.
func (ag *Agent) Serve(ctx context.Context, ln net.Listener, interval time.Duration) error {
	if err := ag.init(); err != nil {
		return err
	}
	if interval <= 0 {
		interval = time.Minute
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if !ag.CheckIdle() {
					if a, err := ag.authority(); err == nil {
						_ = a.Sweep(ctx, DefaultRetention)
					}
				}
			}
		}
	}()
	return ag.srv.ServeListener(ctx, ln, ag.CheckPeer)
}

// RemoteServer is the agent's server for a network listener (`trust
// serve --listen`, a wss /link): trust's own X25519 key from the vault
// (so a locked agent completes no handshake at all), enrolled hosts only,
// no enrollment over the network, none of the agent's methods, and no
// peer is ever an owner there.
func (ag *Agent) RemoteServer() (*Server, error) {
	if err := ag.init(); err != nil {
		return nil, err
	}
	return &Server{Static: vaultIdentity{ag}, Authority: ag.authority, NoOwners: true, OnCall: func(string) { ag.touch() }}, nil
}

// vaultIdentity is the unlocked vault's link key, or ErrLocked.
type vaultIdentity struct{ ag *Agent }

func (v vaultIdentity) key() (securelink.Keypair, error) {
	v.ag.mu.Lock()
	defer v.ag.mu.Unlock()
	if v.ag.vault == nil {
		return securelink.Keypair{}, ErrLocked
	}
	return v.ag.vault.LinkKey(), nil
}

func (v vaultIdentity) PublicKey() [32]byte {
	k, _ := v.key()
	if k.Public == nil {
		return [32]byte{}
	}
	return k.PublicKey()
}

func (v vaultIdentity) DH(peer [32]byte) ([32]byte, error) {
	k, err := v.key()
	if err != nil {
		return [32]byte{}, err
	}
	return k.DH(peer)
}
