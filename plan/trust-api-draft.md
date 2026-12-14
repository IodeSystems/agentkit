# agentkit/trust: API draft (for review; not built)

Carl, 2026-12-13: "This would be agentkit/trust, and our trust would be a
webserver that implements it -- if dun wanted trust, it could hold it's own
agentkit/trust, but would be required to have all of the trust hooks and
flows, or it could delegate to a known trust implementation (which the trust
ap would be)".

So `agentkit/trust` is the consent protocol and its flows. It is stdlib
only, imports only securelink, and isolation does not need it to build.

There are two ways to have trust:
- **Embedded:** `trust.NewAuthority(Hooks)`. The host supplies every hook,
  and the package runs every flow.
- **Delegated:** `trust.Dial(url, ...)`. This is a client to a known trust
  implementation, such as iodesystems/trust, the web app that embeds an
  Authority.

Both satisfy the same `Trust` interface. isolation's resolver, lifter,
broker and grant layer talk only to `Trust`. They never know which kind
they have.

The wire spec is ../trust/docs/wire.md §6–§9 v1.1, and this package is its
reference implementation. trust's run grants and `trust exec` (wire §3–§4)
stay trust's own.

In the isolation design doc (plan/isolation-v0.50-design.md) trust's integration is **§21**: §20 is isolation
profiles, whose grant layer (`ProfileLayer` with `Source: grant`, `ProfileGrant{ID, Scope, Expires, Diff}`, checked
by `HostPolicy.VerifyGrant`) is how a trust approval reaches a box.

What agentkit/trust does NOT include: passkeys, TOTP, key splitting,
device storage, or approval pages. Carl, 2026-12-13: those are "icing on
the basic trust server". How a person authenticates and decides sits
behind Approver; how a key is held sits behind Keys. The package has no
opinion on either.

## What it is: the basic trust server's three parts

Carl, 2026-12-13: "The agentkit/trust would be the secrets manager, signer,
and command validator/cli". The basic trust server is agentkit/trust.
iodesystems/trust is that server with the icing on top.

1. **Secrets manager.** A reference `SecretStore`: values encrypted at rest
   (AES-256-GCM under its own key-encryption key: `NewFileSecretStore(dir,
   kek KEK)`, where KEK is a provider the embedder supplies. It is never
   derived from Keys' DH or Signer; iodesystems/trust can wrap it with a
   passkey later), 0600 files, atomic writes, and
   rotation by expiry. It also serves isolation's `trust://` refs. It
   absorbs or replaces isolation/secretstore.
2. **Signer.** Every signed format, through `crypto.Signer`:
   - the run grant (wire §3–§4, ported from trust's grant.go: canonical
     bytes, "trust grant v1\n" domain, strict re-encode on parse);
   - the permit (§8).

   The sealed secret (§7) is X25519 DH plus an AEAD, not a signature: it
   uses Keys.X25519, never the Signer.

   The signing key's holding is a hook (a key file in the basic server).
3. **Command validator and CLI.** `cmd/trust` (stdlib flag, no cobra):
   - `trust exec`, ported from trust's exec.go: root-owned config checks,
     grant verification against the pinned key, a single-use record, a
     clean env, a setuid credential, and output scrubbed by secretmask;
   - `trust init` / `trust identity`: the host's securelink identity, its
     Fingerprint and enrollment;
   - `trust verify`: check a grant or permit offline;
   - `trust serve`: the basic server (the Handler, the file-backed hooks,
     and an Approver that is a CLI prompt or a policy file).

   The host proof moves from trust exec's Ed25519 host key to the §6
   securelink identity, which Carl decided.

The basic server works with no passkeys: its Approver is a terminal prompt
or a standing-policy file. iodesystems/trust embeds the same Authority and
replaces Approver and Keys with passkeys, TOTP and FROST.

## The interface every consumer sees

```go
package trust

// Trust: what a host agent may ask for. Every call carries Context (who,
// what box, why, view links) and may wait for a person: a ctx deadline
// bounds the wait; ErrPending is never returned to the caller, only
// Decision or an error.
type Trust interface {
	Secret(ctx context.Context, q SecretAsk) (Secret, error)   // §7: value map, expires
	Permit(ctx context.Context, q PermitAsk) (Permit, error)   // §8: single-use, signed
	Lift(ctx context.Context, q LiftAsk) (LiftResult, error)   // host lift: a run request
	Grant(ctx context.Context, q GrantAsk) (Grant, error)      // trusted lift: a profile layer
}

type Context struct {
	Name  string   // "agentkit host agent on hz"
	Hosts []string // nested chain: host, VM, box
	Links []Link   // aw4 session, dun-acp page
	Box   string
	For   string   // authenticated Access.Who, never Claimed
}

type SecretAsk struct{ Ref, Exec string; Ctx Context }
type PermitAsk struct{ Aud, Method, Path string; TTL time.Duration; Ctx Context }
type LiftAsk   struct{ Steps []Step; Reason string; Ctx Context } // Steps: hints.go rows only
type GrantAsk  struct{ Diff Diff; Expiry time.Duration; Ctx Context } // the profile delta asked

// A denial is an error the caller can read: Resubmit says refine-and-ask.
type Denied struct{ Resubmit bool; Reason string; Request string }
func (d *Denied) Error() string
var ErrDenied = errors.New("trust: denied") // errors.Is(*Denied, ErrDenied)
```

## Embedded: the Authority and its required hooks (rev 2: trust's 12 review points)

```go
// NewAuthority refuses a Hooks with any field nil: "all of the trust hooks
// and flows" — no half-configured authority that silently allows.
func NewAuthority(h Hooks) (*Authority, error)

type Hooks struct {
	Keys     Keys
	Hosts    Hosts
	Store    Store
	Policy   Policy
	Approver Approver
	Secrets  SecretStore
	Runner   Runner
	Audit    Audit
	Clock    func() time.Time // nil → time.Now (tests)
}

// Domain constants: what each signature or MAC is over begins with one.
const (
	DomainGrant  = "trust grant v1\n"
	DomainPermit = "trust permit v1\n"
	DomainHost   = "trust host v1"
	DomainResp   = "trust resp v1\n"
	DomainSecret = "trust secret v1\n"
)

type Keys interface {
	X25519() DH            // §6/§7; the key stays in the embedder's store
	Signer() crypto.Signer // grants and permits: Sign(rand, Domain‖canon, crypto.Hash(0)),
	                       // Ed25519 pure; Public() is the /api/trust-key ed25519 field.
	                       // A split key later signs the same message.
}
type DH interface{ Public() [32]byte; DH(peer [32]byte) ([32]byte, error) }

// Hosts only stores and looks up. Enrollment and replacement are Requests
// (Kind enroll / replace) through the same Approver, audit and limits.
type Hosts interface {
	Lookup(ctx context.Context, pub [32]byte) (HostRecord, error)
	Put(ctx context.Context, h HostRecord) error // a replacement keeps Previous (old fingerprint)
}

type Store interface {
	SeenNonce(ctx context.Context, host [32]byte, nonce string, until time.Time) (fresh bool, err error)
	Create(ctx context.Context, r Request) error
	Get(ctx context.Context, id string) (Request, error)
	// Update: compare-and-swap under the store's lock. Claim-once,
	// decide-once and finish-once are Updates; Get-then-Put races.
	Update(ctx context.Context, id string, f func(*Request) error) error
	List(ctx context.Context, f Filter) ([]Request, error) // by host, state, kind; §9 counts, dedupe, the page
}

type Policy interface {
	Standing(ctx context.Context, r Request) (Decision, bool) // a standing approval answers with no person
	Askable(ctx context.Context, r Request) error             // outside the floor / not askable: refused unasked
}

// Approver PUSHES: Notify shows the request to a person (page, push), and
// returns. The decision arrives later through Authority.Decide, from
// whatever the embedder uses to know the person is the person. A pending
// decision survives a restart (it lives in the Store). A CLI embedder
// builds a synchronous approver on top: Notify prompts, then calls Decide.
type Approver interface {
	Notify(ctx context.Context, r Request) error
}
func (a *Authority) Decide(ctx context.Context, id string, d Decision) error // checks narrowing, records, wakes waiters

type Decision struct {
	Verdict  Verdict  // Approve, Deny, Resubmit
	Reason   string   // optional for Approve and Deny; Resubmit without one is refused
	Narrowed []Change // nil: as asked; each change checked against the ask, per its kind
	By       string   // who decided, as the embedder knows them (audit)
}

// Change: the generic diff, so the package enforces narrowing without
// importing isolation (isolation maps its profile delta to and from it).
type Change struct {
	Dimension string     // "net.domains", "mount./src", "gpu", "permit.path", "ttl"
	Kind      ChangeKind // Subset (domains, mounts), Duration, Access (ro ⊂ rw), Prefix (paths), Exact
	Ask       string
	Approved  string     // must be within Ask, by Kind's rule; widening is an error
}

// SecretStore: values never reach the Store or Audit (a test guarantees it).
type SecretStore interface {
	Get(ctx context.Context, ref string, host HostRecord, box string) (values map[string]string, expires time.Time, err error)
}

// Runner: a lift is a run request; the target pulls and runs it (cmd/trust
// exec). Submit hands it on; completion comes back through Finished.
type Runner interface {
	Submit(ctx context.Context, r Request) (runID string, err error)
}
func (a *Authority) Finished(ctx context.Context, id string, res LiftResult) error
type LiftResult struct {
	ExitCode       int
	Stdout, Stderr string // masked
	Truncated      bool
}

type Audit interface{ Record(ctx context.Context, e Event) error }
type Event struct { // never a value
	RequestID, Kind string
	Host             HostRecord
	Box, For         string
	Ref, Aud, Path   string
	Verdict          Verdict
	Reason           string
	Narrowed         []Change
	By               string // the embedder vouches for it (iodesystems/trust: OIDC user + recent passkey/TOTP); recorded, not verified, like Context.For
	Time             time.Time
}
```

Changes to the shared types:
- **`Context.Hosts` is `[]HostRef{Kind, Name string; IPs []netip.Addr}`,
  outermost first** (the host, then the VM, then the box). The page warns
  when a run's target doesn't match the chain.
- **`Context.For` is the host's statement.** The host is authenticated,
  but the For inside it is only that host's word. It is not independent
  proof of who asked.
- **Every Ask takes `OnPending func(id, url string)`.** It is called once,
  the moment a person is needed, so a host agent can show the link at
  once. `ErrPending` is still never returned.

The package owns these flows:
- the §9 dedupe and limits;
- the 202/wait/409 rule;
- narrowing per ChangeKind;
- Resubmit requiring a reason;
- expiry;
- claim-once, decide-once and finish-once via Update;
- every Audit event.

## HTTP: functions first, a handler for convenience

For a server with its own mux, the iodesystems/trust app:

```go
func (a *Authority) VerifyRequest(r *http.Request, body []byte) (Host, error) // §6 MAC, time, nonce
func SignResponse(w http.ResponseWriter, h Host, status int, body []byte)       // §6 response MAC
func (a *Authority) Claim(ctx context.Context, h Host, body []byte) (status int, resp []byte, err error)    // §7
func (a *Authority) IssuePermit(ctx context.Context, h Host, body []byte) (status int, resp []byte, err error) // §8
func (a *Authority) Wait(ctx context.Context, h Host, id string, max time.Duration) (status int, resp []byte, err error)
```

For anyone else: `a.Handler()` mounts the §6–§9 routes and calls the
functions above.

## Delegated: the client

```go
func Dial(url string, me DH, trustPub TrustKeys, opt ...Option) (Trust, error)
// Options: WithHTTPClient, WithTimeout, AllowInsecureHTTP (otherwise https only).
// Wait polls with max <= 25s (under hz's proxy idle timeout).
// me: the host agent's securelink identity as a DH (securelink.Keypair implements it).
// trustPub: the pinned x25519 + ed25519 from /api/trust-key, pinned like trust.pub.
```

Every response must verify with the §6 response MAC. Secrets are opened
with the authenticated seal (§7). The client never caches a value past
`expires`.

## Pieces usable on their own

- `trust.Seal(eph, host, trust DH, info)` / `Open`: §7.
- `trust.SignPermit(signer, PermitBody)` / `VerifyPermit(pub, header, aud,
  method, path, now, seen)`: §8, for the SERVICE side.
- `trust.NormalizePath`.
- `securelink.Keypair.DeriveKey(peer, salt, info)`, `Keypair.Fingerprint()`,
  and a `box-agent identity` command.
- Masking moves out of isolation into `agentkit/secretmask` (`New(values)`,
  `Stream`, `String`), so trust exec can adopt it once round-2 review fixes
  land.

## Test vectors

testdata/trust-vectors.json covers:
- K;
- a request MAC;
- a response MAC;
- a seal with fixed keys and nonce;
- a permit's canonical bytes and signature;
- normalisation accept/refuse cases;
- a replayed nonce;
- a response MAC bound to a different request nonce;
- an all-zero DH;
- a widening narrowing, refused;
- a resubmit without a reason, refused.

A second implementation checks itself against these.

## Transport (pending Carl's confirmation)

Clients (cmd/trust, host agents, dun/aw4) reach a trust server over
securelink (Noise IK, both ends pinned). The trust server's /link is
`wss://trust.iodesystems.com/link`: one binary WebSocket message per Noise
message. HTTPS stays for the human pages only.

The adapter is stdlib, in securelink:
- `WSDial(ctx, url, opts) (Conn, error)` and `WSAccept(w, r) (Conn, error)`.
- Origin is checked: none, or the server's own.
- A frame is capped at 65535 bytes, the Noise maximum.
- Fragmented control frames are refused.
- Pings go every 25s or less, under hz's HAProxy 50s timeout, and a
  missed pong closes the link.
- A 302 or 403 at upgrade means "blocked by the proxy".

The static key sits behind a DH interface, so trust's X25519 private key
never leaves its store. Local callers on hz use the unix socket, with
Noise on top (one code path).

If this is confirmed:
- §6's MACs, time window and nonce cache go away, and so does §7's
  per-message seal.
- Grants and permits stay signed.
- The KEK stays.
- Enrollment means pinning the host's securelink static key.

## The default local implementation (Carl, 2026-12-13)

Clients reach it over securelink (confirmed). The local agent is the
default tier, with no web server. Carl: "there's no reason to not have
OTP/passphrase unlock for the default trust implementation".

- **Unlock** takes the passphrase (PBKDF2-SHA256 → KEK) and, once
  enrolled, a TOTP code (RFC 6238, stdlib HMAC).
- **Approvals** can require a fresh TOTP code, under a per-policy setting.
- **What TOTP adds.** It is a second factor that the agent checks, not
  more encryption. The TOTP seed is stored inside the vault, so someone
  with the vault file and the passphrase can still decrypt it offline.
  TOTP gates the running agent: unlock, approvals, and a remote client's
  ask.
- **The TOTP seed** is shown once at enrollment as an otpauth:// URI, plus
  a QR code if a stdlib QR encoder is small enough; otherwise the URI
  alone. It has a replay window, one used code per step, and rate-limited
  attempts.
