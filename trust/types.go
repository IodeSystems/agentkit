package trust

// The shapes every tier shares: the Trust interface, what an ask carries,
// what comes back, and the request a person decides on.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/iodesystems/agentkit/securelink"
)

// Trust is what a host agent may ask for. Every call carries a Context
// (who, what box, why, links to look at) and may wait for a person: the
// ctx deadline bounds the wait. A pending state is never returned: the
// call returns the answer, a *Denied, or an error. OnPending in each ask
// is called once, the moment a person is needed, so a host can show the
// link at once.
type Trust interface {
	// Secret is a secret's values (wire §7), current until Expires.
	Secret(ctx context.Context, q SecretAsk) (Secret, error)
	// Permit is a signed, single-use permit for one upstream request (§8).
	Permit(ctx context.Context, q PermitAsk) (Permit, error)
	// Lift is a host lift: a run request, approved, then run once by
	// `trust exec` on the target; the result is the target's report.
	Lift(ctx context.Context, q LiftAsk) (LiftResult, error)
	// Grant is a trusted lift: a profile delta, possibly narrowed.
	Grant(ctx context.Context, q GrantAsk) (Grant, error)
	// Sign is a product signature over an artifact named by its hash
	// (productsign.go), made by the product's key when a person approves.
	Sign(ctx context.Context, q SignAsk) (ProductSignature, error)
}

// Context is the asker's account of the ask. Hosts is authenticated only
// as far as the link: the host is who the link says, but For and every
// other field are that host's word, shown to the person as a claim.
type Context struct {
	Name  string    `json:"name,omitempty"`  // "agentkit host agent on hz"
	Hosts []HostRef `json:"hosts,omitempty"` // outermost first: the host, the VM, the box
	Links []Link    `json:"links,omitempty"` // an aw4 session, a dun-acp page
	Box   string    `json:"box,omitempty"`
	For   string    `json:"for,omitempty"` // the host's statement of Access.Who, not proof
}

// HostRef is one level of the nesting chain.
type HostRef struct {
	Kind string       `json:"kind"` // "host", "vm", "box"
	Name string       `json:"name"`
	IPs  []netip.Addr `json:"ips,omitempty"`
}

// Link is something the person may open: http or https only.
type Link struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// OnPending is told a request's id and its page once, when a person is
// needed.
type OnPending func(id, url string)

// SecretAsk asks for the values of Ref ("NAME" or "NAME/KEY").
type SecretAsk struct {
	Ref  string  `json:"ref"`
	Exec string  `json:"exec,omitempty"` // the exec it is for, if any
	Ctx  Context `json:"context"`
	// ExpiresIn is how long it may wait for a person (0: the kind's
	// default; past its cap it is refused, ErrExpiryTooLong: expiry.go).
	ExpiresIn Seconds   `json:"expires_in,omitempty"`
	OnPending OnPending `json:"-"`
}

// PermitAsk asks for a permit for one upstream request.
type PermitAsk struct {
	Aud    string        `json:"aud"` // scheme://host:port (normalised: NormalizeAud)
	Method string        `json:"method"`
	Path   string        `json:"path"` // ending in "/": a prefix; else exact
	TTL    time.Duration `json:"ttl"`  // at most MaxPermitTTL
	Ctx    Context       `json:"context"`
	// ExpiresIn is how long it may wait for a person (0: the kind's
	// default; past its cap it is refused, ErrExpiryTooLong: expiry.go).
	ExpiresIn Seconds   `json:"expires_in,omitempty"`
	OnPending OnPending `json:"-"`
}

// LiftAsk asks for a script to be run on a host as a user (wire §2): the
// person sees all of it, and `trust exec` on Host runs it once.
type LiftAsk struct {
	Host    string   `json:"host"`
	RunAs   string   `json:"run_as"`
	Script  string   `json:"script"`
	Args    []string `json:"args"`
	Secrets []string `json:"secrets"` // names only
	Reason  string   `json:"reason,omitempty"`
	// ResubmitOf names the request this one refines (after a Resubmit).
	ResubmitOf string  `json:"resubmit_of,omitempty"`
	Ctx        Context `json:"context"`
	// ExpiresIn is how long it may wait for a person (0: the kind's
	// default; past its cap it is refused, ErrExpiryTooLong: expiry.go).
	ExpiresIn Seconds   `json:"expires_in,omitempty"`
	OnPending OnPending `json:"-"`
}

// GrantAsk asks for a profile delta, as generic Changes (isolation maps
// its profile delta to and from them; this package never imports it).
type GrantAsk struct {
	Diff       []Change      `json:"diff"`
	Expiry     time.Duration `json:"expiry"`
	Reason     string        `json:"reason,omitempty"`
	ResubmitOf string        `json:"resubmit_of,omitempty"`
	Ctx        Context       `json:"context"`
	// ExpiresIn is how long it may wait for a person (0: the kind's
	// default; past its cap it is refused, ErrExpiryTooLong: expiry.go).
	ExpiresIn Seconds   `json:"expires_in,omitempty"`
	OnPending OnPending `json:"-"`
}

// Secret is a secret's values. The caller must not hold or reuse them
// past Expires.
type Secret struct {
	Values  map[string]string `json:"values"`
	Expires time.Time         `json:"expires"`
	Request string            `json:"request,omitempty"`
}

// Permit is a signed permit and its header form (Trust-Permit).
type Permit struct {
	Header string     `json:"header"` // base64url(canon) "." base64url(sig)
	Body   PermitBody `json:"body"`
}

// Grant is an approved profile delta: Changes is what was approved
// (narrowed, maybe), valid until Expires (whole seconds: the signed
// not_after). Signed is the same approval signed by trust's key
// (SignProfileGrant: box, for, changes, the window), what a host checks
// a grant layer by (ParseProfileGrant).
type Grant struct {
	Request string    `json:"request"`
	Changes []Change  `json:"changes"`
	Expires time.Time `json:"expires"`
	Signed  string    `json:"signed,omitempty"`
}

// LiftResult is what the target reported, already masked there.
type LiftResult struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated,omitempty"`
	Error     string `json:"error,omitempty"` // exec refused or could not run it
	Started   string `json:"started,omitempty"`
	Finished  string `json:"finished,omitempty"`
	// SecretVersions is each SEALED secret's version the run used
	// (SealedSecret.Version), by name: exec fills it, the Authority keeps
	// it on the result and in the "finished" audit event. Names and
	// versions only, never a value. A box's AEAD proves its version, not
	// that it is the newest, so this is how an old box handed out after a
	// rotation becomes visible. Plaintext secrets are not listed.
	SecretVersions map[string]string `json:"secret_versions,omitempty"`
}

// Denied is a person's (or a policy's) no. Resubmit says refine and ask
// again: Reason says what to fix, Request is the id to name as
// ResubmitOf.
type Denied struct {
	Resubmit bool   `json:"resubmit"`
	Reason   string `json:"reason"`
	Request  string `json:"request,omitempty"`
}

func (d *Denied) Error() string {
	what := "denied"
	if d.Resubmit {
		what = "refine and resubmit"
	}
	if d.Reason == "" {
		return "trust: " + what
	}
	return fmt.Sprintf("trust: %s: %s", what, d.Reason)
}

// Is makes errors.Is(d, ErrDenied) true.
func (d *Denied) Is(target error) bool { return target == ErrDenied }

// Errors. Each maps to a wire status (wire §9), named beside it.
var (
	ErrDenied     = errors.New("trust: denied")
	ErrInvalid    = errors.New("trust: malformed")                 // 400
	ErrUnknown    = errors.New("trust: unknown host")              // 401
	ErrForbidden  = errors.New("trust: refused")                   // 403
	ErrNotFound   = errors.New("trust: no such request")           // 404
	ErrConflict   = errors.New("trust: conflicting state")         // 409
	ErrExpired    = errors.New("trust: expired")                   // 410
	ErrTooMany    = errors.New("trust: too many waiting requests") // 429
	ErrLocked     = errors.New("trust: the vault is locked")       // 423
	ErrNeedReason = errors.New("trust: a resubmit needs a reason")
	ErrWidening   = errors.New("trust: a narrowing that widens the ask")
	ErrNeedFresh  = errors.New("trust: approving this needs fresh proof of the person")
	// ErrNoTOTP is an approval that needs a fresh code at a local agent
	// with no TOTP seed enrolled: nothing could make it fresh. It wraps
	// ErrNeedFresh; its text names `trust totp enroll` and the policy
	// opt-out (agent.go).
	ErrNoTOTP = fmt.Errorf("%w: no TOTP seed is enrolled", ErrNeedFresh)
	// ErrNeedPassphrase is an owner call that reads or moves what the
	// vault guards (secret.get, totp.enroll) without the vault's
	// passphrase (agent_rpc.go).
	ErrNeedPassphrase = errors.New("trust: this needs the vault's passphrase")
	// The three answers to a claim that cannot be made (claimStateErr).
	ErrNotYet  = errors.New("trust: not claimable yet")        // 425
	ErrClaimed = errors.New("trust: claimed already")          // 409
	ErrGone    = errors.New("trust: finished, denied or gone") // 410
	// ErrRollback is a key list whose version is not above the one held
	// (an old list replayed to bring back a retired key), or a second,
	// different list under the version held (keylist.go).
	ErrRollback = errors.New("trust: a key list no newer than the one held") // 409
	// ErrRotation is the two-phase guard's refusal (rotation.go): a step
	// that would leave a host that claimed recently unable to verify what
	// trust signs next. Its text names the hosts.
	ErrRotation = errors.New("trust: a key rotation step hosts are not ready for") // 409
)

// Domain constants: what each signature is over begins with one, so a
// signature by the trust key can never be read as another kind. The §6
// MAC and §7 seal domains of wire v1.1 are gone with them (securelink
// carries both directions now); DomainHost stays as the HKDF label of
// securelink.Keypair.DeriveKey for any embedder that still needs K.
const (
	DomainGrant  = "trust grant v1\n"
	DomainPermit = "trust permit v1\n"
	// DomainProfile is a profile grant's (profilegrant.go): an approved
	// GrantAsk, carried by a host as a profile layer.
	DomainProfile = "trust profile v1\n"
	// DomainProposal is an admission's (proposal.go): an approved
	// ProposalAsk's exact action, signed by the key its canon names (keys.go).
	DomainProposal = "trust proposal v1\n"
	// DomainKeys is a key list's (keylist.go): the verifiers' pins, signed
	// by a key their current pins let sign keys. No domain is a prefix of
	// another (TestNoDomainIsAPrefixOfAnother).
	DomainKeys = "trust keys v1\n"
	DomainHost = "trust host v1"
)

// Verdict is a decision's answer.
type Verdict string

// Verdicts.
const (
	Approve  Verdict = "approve"
	Deny     Verdict = "deny"
	Resubmit Verdict = "resubmit"
)

// Kind is what a request asks for.
type Kind string

// Kinds.
const (
	KindSecret  Kind = "secret"
	KindPermit  Kind = "permit"
	KindRun     Kind = "run"
	KindGrant   Kind = "grant"
	KindEnroll  Kind = "enroll"  // a new host key
	KindReplace Kind = "replace" // a new key (or names) for an enrolled host name: shown loudly
	// KindSign is a product signature (productsign.go): an artifact named
	// by its BLAKE2b-512, signed on approval by the PRODUCT's key (never
	// trust's, which signs grants and permits only) through
	// Hooks.Signers. The format lives in the nested module
	// trust/minisign, since BLAKE2b is not in the standard library.
	KindSign Kind = "sign"
	// KindProposal is one exact action a person admits (proposal.go): a
	// run whose action is the requester's own code. Its approval signs an
	// admission of the action and its args (the key its canon names); the
	// requester claims it once, runs it, and reports the result.
	KindProposal Kind = "proposal"
	// KindKeys is a key list (keylist.go). It is never a request: it is the
	// Draft of one (Authority.KeyListDraft) and the Kind of the Audit's
	// rotation events (keylist.published, rotation.override).
	KindKeys Kind = "keys"
)

// State is where a request is. The run states and their names are trust's
// (wire §2), so `trust status --json` prints what it always did.
type State string

// States.
const (
	StatePending  State = "pending"  // waits for a person
	StateApproved State = "approved" // waits to be claimed (a run: by trust exec)
	StateRunning  State = "running"  // a run claimed by its target
	StateOK       State = "ok"       // ran, exit 0
	StateFailed   State = "failed"   // ran, the script failed
	StateError    State = "error"    // exec refused or failed, or no result came
	StateRejected State = "rejected" // denied
	StateResubmit State = "resubmit" // denied: refine and ask again
	StateExpired  State = "expired"  // not decided, claimed or run in time
	StateClaimed  State = "claimed"  // an approved secret, permit or grant was handed out (once)
	// StateRevoked: the owner took the approval back before its claim
	// (Authority.Revoke); StateWithdrawn: the requester took its ask back,
	// pending or approved before the claim (Authority.Withdraw).
	StateRevoked   State = "revoked"
	StateWithdrawn State = "withdrawn"
)

// Final reports whether no further change can happen.
func (s State) Final() bool {
	switch s {
	case StateOK, StateFailed, StateError, StateRejected, StateResubmit, StateExpired, StateClaimed, StateRevoked, StateWithdrawn:
		return true
	}
	return false
}

// Decision is a person's (or a standing policy's) answer to a request.
type Decision struct {
	Verdict  Verdict  `json:"verdict"`
	Reason   string   `json:"reason,omitempty"`   // optional for Approve and Deny; required for Resubmit
	Narrowed []Change `json:"narrowed,omitempty"` // nil: as asked
	By       string   `json:"by,omitempty"`       // who, as the embedder knows them; recorded, not verified
	// Fresh: the embedder checked fresh proof of the person for this
	// decision (a passkey assertion, a TOTP code just now). The package
	// cannot check it; the embedder vouches for it, like By. Required for
	// an Approve when Policy.NeedsFresh says so.
	Fresh bool `json:"fresh,omitempty"`
	// Fingerprint is the request's fingerprint as the person gave it with
	// the fresh proof (fingerprint.go): it must match Request.Fingerprint
	// when the approval needs fresh proof, unless the Policy is code-only
	// for it (CodeOnlyPolicy). Compared after NormalizeFingerprint.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Key, set, is the KeyID of the key that signs this approval: the
	// person's choice when more than one of trust's keys covers it (two
	// devices, each with its own external key). Exactly that key signs,
	// or the approval is ErrNoKey (not one of trust's, not pinned in
	// force by the published key list, or its scope does not cover the
	// ask): never another key. Empty: trust's own pick (keys.go). An
	// approval of a run or a proposal only (else ErrInvalid); a
	// proposal's key was fixed at the ask, so Key must name that one.
	// It is part of the Decision a Draft is for: the canon names the key,
	// so ApproveSigned must be given the same Key as the Draft was.
	Key string `json:"key,omitempty"`
}

// RunSpec is a run request's content (wire §2).
type RunSpec struct {
	Host         string   `json:"host"`
	RunAs        string   `json:"run_as"`
	Script       string   `json:"script"`
	ScriptSHA256 string   `json:"script_sha256"`
	Args         []string `json:"args"`
	Secrets      []string `json:"secrets"`
}

// Request is one ask, as the Store keeps it. It never holds a secret
// value: the values come from SecretStore at claim time and go straight
// to the asker.
type Request struct {
	ID    string `json:"id"`
	Kind  Kind   `json:"kind"`
	State State  `json:"state"`
	// Requester is who asked, as the embedder authenticated them: a host
	// over a pinned link, or a token the embedder checked.
	Requester Requester `json:"requester"`
	Ctx       Context   `json:"context"`
	// Askers is every asker merged into this request (a deduplicated run),
	// the first included: each may watch it, and the person sees them all.
	Askers     []Asker `json:"askers,omitempty"`
	Reason     string  `json:"reason,omitempty"`
	ResubmitOf string  `json:"resubmit_of,omitempty"`
	// OriginalRemoved: this request refined one that Sweep has since
	// deleted (it keeps only a live request's immediate predecessor), so
	// ResubmitOf was cleared rather than left naming nothing. Only ever set
	// on a final request.
	OriginalRemoved bool      `json:"original_removed,omitempty"`
	Created         time.Time `json:"created"`
	// Fingerprint is six base32 characters drawn at the filing, unique
	// among pending requests (fingerprint.go): what a person reads beside
	// the request, and gives with a fresh code to approve it.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Expires is the pending deadline: Created plus the asked wait (or
	// the kind's default), later if an approver extended it (Extend).
	Expires time.Time `json:"expires"`

	// secret
	Ref  string `json:"ref,omitempty"`
	Exec string `json:"exec,omitempty"`
	// permit
	Aud    string        `json:"aud,omitempty"`
	Method string        `json:"method,omitempty"`
	Path   string        `json:"path,omitempty"`
	TTL    time.Duration `json:"ttl,omitempty"`
	// run
	Run *RunSpec `json:"run,omitempty"`
	// grant
	Diff   []Change      `json:"diff,omitempty"`
	Expiry time.Duration `json:"expiry,omitempty"`
	// enroll / replace: the record to Put on approval
	Enroll *HostRecord `json:"enroll,omitempty"`
	// sign: the artifact, the comment, the key, and (once approved) the
	// signature
	Sign *SignSpec `json:"sign,omitempty"`
	// proposal: the action, its canonical args, the summary, the admission
	// canon fixed at the ask, and (once approved) its signature; its claim
	// and result are the run's fields below (Claimed, ClaimedBy,
	// TokenHash, Result)
	Proposal *ProposalSpec `json:"proposal,omitempty"`

	Decision *Decision `json:"decision,omitempty"`
	Decided  time.Time `json:"decided,omitzero"`
	// Granted is what an approval granted, per asked dimension (asked,
	// narrowed by the decision); the ask fields above never change.
	Granted []Change `json:"granted,omitempty"`

	// run lifecycle. GrantCanon is the canonical RunGrant: while pending,
	// the bytes the last Draft call drafted (unsigned; an external
	// signer signs them); once approved, the grant signed (GrantSig), the
	// bytes the target receives. GrantFrom and GrantNonce are the drafted
	// window start and nonce, fixed at the first draft (grantsign.go).
	GrantCanon   []byte    `json:"grant,omitempty"`
	GrantSig     []byte    `json:"grant_sig,omitempty"`
	GrantExpires time.Time `json:"grant_expires,omitzero"`
	GrantFrom    time.Time `json:"grant_from,omitzero"`
	GrantNonce   string    `json:"grant_nonce,omitempty"`
	RunnerID     string    `json:"runner_id,omitempty"`
	Claimed      time.Time `json:"claimed,omitzero"`
	ClaimedBy    string    `json:"claimed_by,omitempty"`
	// Vouched is "vouched: <how>" when the claim rested on the embedder's
	// word (ClaimRunVouched, the cut-over) rather than a pinned securelink
	// key; "" for every other claim.
	Vouched string `json:"vouched,omitempty"`
	// TokenHash is the hex SHA-256 of the result token claim handed out.
	TokenHash string      `json:"token_hash,omitempty"`
	Result    *LiftResult `json:"result,omitempty"`
	// Refusal is why an approved enrollment or replacement did not take
	// effect (Hosts.Put refused it: a name, alias or key taken since, or
	// a save that failed); the request is then StateError. It is its own
	// field, not a Result: a Result is what a target reported for a run,
	// and an enrollment ran nothing, so an "exit code -1" there was a run
	// that never was.
	Refusal string `json:"refusal,omitempty"`
	// RevokedBy is who revoked the approval (Authority.Revoke), as the
	// embedder named them.
	RevokedBy string    `json:"revoked_by,omitempty"`
	Ended     time.Time `json:"ended,omitzero"`

	// Version is the Store's, bumped by every Update.
	Version int `json:"version"`
}

// Asker is one asker of a request: its host (name and key) and context.
type Asker struct {
	Requester Requester `json:"requester"`
	Ctx       Context   `json:"context"`
}

// RequesterKind is how a requester was authenticated.
type RequesterKind string

// RequesterKinds.
const (
	// RequesterHost: a securelink-pinned host (its static key is its
	// identity). Only a host may claim a run or enroll.
	RequesterHost RequesterKind = "host"
	// RequesterToken: a bearer or proposer token the EMBEDDER checked
	// (iodesystems/trust's `trust enroll` tokens). Never a host.
	RequesterToken RequesterKind = "token"
)

// Requester is who asked. Limits, dedupe and visibility key on ID, and a
// page shows Label, never a host the requester is not.
type Requester struct {
	Kind RequesterKind `json:"kind"`
	// ID: a host's securelink.KeyID; a token's id as the embedder keeps it.
	ID   string `json:"id"`
	Name string `json:"name"` // a host's enrolled name; a token's name
	// Host is the host's record (RequesterHost only).
	Host *HostRecord `json:"host,omitempty"`
	// Via is what kind of token a RequesterToken is, as a page shows it
	// (ViaProposer, ViaSocket, ViaSession), stored as given. Never "" for
	// a token: see TokenRequester.
	Via string `json:"via,omitempty"`
}

// The kinds of token a RequesterToken may be (TokenRequester's via): what
// a page puts before the requester's name. A closed set, so a page never
// shows a label nobody defined.
const (
	// ViaProposer is a proposer token (iodesystems/trust's `trust
	// enroll` tokens): "proposer: ci".
	ViaProposer = "proposer"
	// ViaSocket is a local socket's caller, known by its uid: "socket: carl".
	ViaSocket = "socket"
	// ViaSession is a signed-in web session: "session: carl".
	ViaSession = "session"
)

// HostRequester is host h as a requester.
func HostRequester(h HostRecord) Requester {
	hc := h
	return Requester{Kind: RequesterHost, ID: securelink.KeyID(h.Pub[:]), Name: h.Name, Host: &hc}
}

// TokenRequester is a token the embedder authenticated, as a requester.
// via says what kind of token it is, as the page labels it: ViaProposer a
// proposer token, ViaSocket a local socket's caller ("socket: carl"),
// ViaSession a web session; it is a label, not part of the identity (ID).
// Any other via, "Socket" and "" included, is ErrInvalid. An unknown via
// used to be shown as "proposer" silently, so an embedder's typo made a
// socket caller look like a proposer token on the page a person decides
// on; "" stayed the one silent default, and a via an embedder forgot to
// set (a zero field passed through) is the same mistake as a typo, so it
// is refused the same way: every token names its kind.
//
// id "" is ErrInvalid for the same reason: every such requester was
// "token:", ONE identity, so an embedder that passed a zero field (a
// session with no token id, a uid lookup that failed to "") merged
// unrelated callers, and one claimed what another was approved. name is
// checked as every line a person reads is (checkLine: one printable line,
// 1..MaxTokenName bytes): it is the page's label, and a CR and an erase
// sequence in it made a token read as "host: hz" on a terminal.
func TokenRequester(via, id, name string) (Requester, error) {
	if err := checkVia(via); err != nil {
		return Requester{}, err
	}
	r := Requester{Kind: RequesterToken, ID: "token:" + id, Name: name, Via: via}
	if err := checkToken(r); err != nil {
		return Requester{}, err
	}
	return r, nil
}

// MaxTokenName bounds a token requester's Name.
const MaxTokenName = 128

// checkToken is TokenRequester's id and name checks, also held against a
// token Requester built by hand (the Authority checks every requester it
// is handed: checkRequester).
func checkToken(r Requester) error {
	if strings.TrimPrefix(r.ID, "token:") == "" {
		return fmt.Errorf("%w: a token requester needs its token's id: an empty one would be one identity for every caller", ErrInvalid)
	}
	if r.Name == "" {
		return fmt.Errorf("%w: a token requester needs a name (its page label)", ErrInvalid)
	}
	if n, err := checkLine("token name", r.Name, MaxTokenName); err != nil {
		return err
	} else if n != r.Name {
		return fmt.Errorf("%w: token name %q: no leading or trailing spaces", ErrInvalid, r.Name)
	}
	return nil
}

// checkRequester is the check every entry point that takes a Requester
// runs first (open, a follow-up claim, Status): a known kind with an id,
// and for a token, a via of the closed set, its id and its name.
func checkRequester(who Requester) error {
	if who.ID == "" || (who.Kind != RequesterHost && who.Kind != RequesterToken) {
		return fmt.Errorf("%w: no requester", ErrInvalid)
	}
	if who.Kind == RequesterToken {
		// A Requester built by hand, not by TokenRequester, is held to the
		// same set of vias: the page labels the requester with it.
		if err := checkVia(who.Via); err != nil {
			return fmt.Errorf("%w: requester via %q: use TokenRequester", ErrInvalid, who.Via)
		}
		return checkToken(who)
	}
	return nil
}

// checkVia is TokenRequester's closed set, also held against a Requester
// built by hand (the ask checks it).
func checkVia(via string) error {
	switch via {
	case ViaProposer, ViaSocket, ViaSession:
		return nil
	}
	return fmt.Errorf("%w: token via %q: one of %q, %q, %q", ErrInvalid, via, ViaProposer, ViaSocket, ViaSession)
}

// Label is the requester as a page shows it: "host: hz", "proposer: name",
// "socket: carl".
func (r Requester) Label() string {
	if r.Kind == RequesterToken {
		return r.Via + ": " + r.Name
	}
	return "host: " + r.Name
}

// owner reports whether the requester is an enrolled owner host.
func (r Requester) owner() bool { return r.Kind == RequesterHost && r.Host != nil && r.Host.Owner }

// Pending is a request that waits for a person: its id and page.
type Pending struct {
	ID  string `json:"id"`
	URL string `json:"url"`
	// Fingerprint is the request's (fingerprint.go). Not a secret: the
	// requester may show it to its person, who checks it against what
	// trust itself shows before giving a code.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// Context limits (iodesystems/trust's context.go): one ask must not be
// able to put megabytes into the Store or onto a page.
const (
	MaxCtxName   = 80
	MaxCtxHosts  = 6 // nesting depth: host, vm, box, ...
	MaxCtxIPs    = 8 // per host
	MaxCtxLinks  = 8
	MaxLinkLabel = 80
	MaxLinkURL   = 2048
	MaxReason    = 1000 // characters (4 bytes each at most)
	MaxKeyID     = 64   // Decision.Key's bytes ("ed25519:" and 16 hex digits)
	MaxCtxField  = 128  // Box, For, Exec
	MaxRef       = 256
)

var ctxKindRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,23}$`)

// printable: valid UTF-8 with no hidden character (text.go: controls,
// Unicode format characters, which include the bidi controls and the
// zero-width ones, line and paragraph separators) and no non-ASCII
// spaces (newlines and tabs only when newlines).
func printable(s string, newlines bool) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if (c == '\n' || c == '\t') && newlines {
			continue
		}
		if hiddenRune(c) || oddSpace(c) {
			return false
		}
	}
	return true
}

// ValidHostName: RFC 1123 labels, dot separated, 253 bytes at most.
func ValidHostName(n string) bool {
	if n == "" || len(n) > 253 {
		return false
	}
	for _, l := range strings.Split(strings.TrimSuffix(n, "."), ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// checkLinkURL is u if it is an absolute http(s) URL with a host and no
// user part (which could pass for the host: https://ci.example@evil.example).
func checkLinkURL(u string) (*url.URL, error) {
	if u == "" || len(u) > MaxLinkURL || !printable(u, false) || strings.ContainsAny(u, " \\") {
		return nil, fmt.Errorf("an http or https URL of at most %d bytes, no spaces or backslashes", MaxLinkURL)
	}
	p, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	if s := strings.ToLower(p.Scheme); s != "http" && s != "https" {
		return nil, fmt.Errorf("scheme %q: http or https only", p.Scheme)
	}
	if p.User != nil {
		return nil, errors.New("no user@ part: it hides where the link goes")
	}
	h := p.Hostname()
	if h == "" {
		return nil, errors.New("no host")
	}
	if _, err := netip.ParseAddr(h); err != nil && !ValidHostName(h) {
		return nil, fmt.Errorf("host %q: a host name or an IP address", h)
	}
	return p, nil
}

// checkLine is s trimmed, if it is one printable line of at most n bytes.
// A control character anywhere (a trailing newline included) is refused,
// not trimmed: what the requester sent is what a person reads.
func checkLine(what, s string, n int) (string, error) {
	raw := s
	s = strings.TrimSpace(s)
	if len(s) > n || !printable(raw, false) {
		return "", fmt.Errorf("%w: %s: one line of at most %d bytes", ErrInvalid, what, n)
	}
	return s, nil
}

// CheckReason is a reason trimmed: optional free text, newlines allowed,
// at most MaxReason characters.
func CheckReason(s string) (string, error) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > MaxReason || len(s) > 4*MaxReason || !printable(s, true) {
		return "", fmt.Errorf("%w: reason: text of at most %d characters", ErrInvalid, MaxReason)
	}
	return s, nil
}

// checkContext validates the asker's context and returns its clean form
// (trimmed, IPs canonical). It is shown to a person, so it must not be
// able to lie about where a link goes: a link is http or https with a
// host (a name or an address) and no userinfo, and no label or URL holds
// spaces (URLs), backslashes, control characters or bidi controls (which
// reorder what the person reads). RenderLink shows "label (real host)";
// opening it with rel=noopener is the embedder's page's job. All of it is
// the requester's claim: checked for shape, never for truth.
func checkContext(c Context) (Context, error) {
	var err error
	out := Context{}
	if out.Name, err = checkLine("context name", c.Name, MaxCtxName); err != nil {
		return out, err
	}
	if out.Box, err = checkLine("context box", c.Box, MaxCtxField); err != nil {
		return out, err
	}
	if out.For, err = checkLine("context for", c.For, MaxCtxField); err != nil {
		return out, err
	}
	if len(c.Hosts) > MaxCtxHosts {
		return out, fmt.Errorf("%w: context hosts: at most %d levels", ErrInvalid, MaxCtxHosts)
	}
	for i, h := range c.Hosts {
		if !ValidHostName(h.Name) {
			return out, fmt.Errorf("%w: context host %d: %q is not a host name", ErrInvalid, i+1, h.Name)
		}
		if h.Kind != "" && !ctxKindRE.MatchString(h.Kind) {
			return out, fmt.Errorf("%w: context host %d: kind %q: lowercase letters, digits, dashes", ErrInvalid, i+1, h.Kind)
		}
		if len(h.IPs) > MaxCtxIPs {
			return out, fmt.Errorf("%w: context host %d: at most %d IPs", ErrInvalid, i+1, MaxCtxIPs)
		}
		ch := HostRef{Kind: h.Kind, Name: h.Name}
		for _, ip := range h.IPs {
			if !ip.IsValid() || ip.Zone() != "" {
				return out, fmt.Errorf("%w: context host %d: %v is not an IP address", ErrInvalid, i+1, ip)
			}
			ch.IPs = append(ch.IPs, ip.Unmap())
		}
		out.Hosts = append(out.Hosts, ch)
	}
	if len(c.Links) > MaxCtxLinks {
		return out, fmt.Errorf("%w: context links: at most %d", ErrInvalid, MaxCtxLinks)
	}
	for i, l := range c.Links {
		label := strings.TrimSpace(l.Label)
		if label == "" || len(label) > MaxLinkLabel || !printable(l.Label, false) {
			return out, fmt.Errorf("%w: context link %d: a label of 1..%d bytes, one line", ErrInvalid, i+1, MaxLinkLabel)
		}
		u, err := checkLinkURL(l.URL)
		if err != nil {
			return out, fmt.Errorf("%w: context link %d: %v", ErrInvalid, i+1, err)
		}
		out.Links = append(out.Links, Link{Label: label, URL: u.String()})
	}
	return out, nil
}

// innermostMatches reports whether the context's innermost host is host
// (by name, or one of its IPs); true with no hosts in the context.
func (c Context) innermostMatches(host string) bool {
	if len(c.Hosts) == 0 {
		return true
	}
	in := c.Hosts[len(c.Hosts)-1]
	if strings.EqualFold(strings.TrimSuffix(in.Name, "."), strings.TrimSuffix(host, ".")) {
		return true
	}
	if a, err := netip.ParseAddr(host); err == nil {
		for _, ip := range in.IPs {
			if ip == a.Unmap() {
				return true
			}
		}
	}
	return false
}

// RenderLink is a link as a page should show it: its label and, beside
// it, the host it really goes to, so a label cannot pose as another site.
func RenderLink(l Link) string {
	u, err := url.Parse(l.URL)
	if err != nil {
		return l.Label + " (invalid link)"
	}
	return l.Label + " (" + u.Host + ")"
}

// Explain is what a page should flag about r beyond its fields: the
// context is the requester's claim, so where a claim disagrees with what
// is authenticated or signed, say so.
func Explain(r Request) []string {
	var out []string
	if r.Run != nil && !r.Ctx.innermostMatches(r.Run.Host) {
		inner := r.Ctx.Hosts[len(r.Ctx.Hosts)-1]
		out = append(out, fmt.Sprintf("the run is for host %s, but the requester's innermost claimed host is %s %s: only the run's host counts", r.Run.Host, inner.Kind, inner.Name))
	}
	if r.Run != nil {
		if n := unusual(r.Run.Script); n > 0 {
			out = append(out, fmt.Sprintf("the script has %d unusual character(s) (not printable ASCII, tab or newline): read it escaped; a look-alike letter or a hidden character changes what runs", n))
		}
	}
	if r.Ctx.For != "" {
		out = append(out, fmt.Sprintf("for %q is %s's statement, not proof of who asked", r.Ctx.For, r.Requester.Label()))
	}
	if r.Kind == KindReplace && r.Enroll != nil {
		out = append(out, fmt.Sprintf("REPLACEMENT: %s's key %s replaces %s; it answers to %s", r.Enroll.Name, r.Enroll.Fingerprint(),
			r.Enroll.Previous, strings.Join(append([]string{r.Enroll.Name}, r.Enroll.Names...), ", ")))
	}
	if r.Kind == KindSign && r.Sign != nil {
		s := r.Sign
		file := ""
		if s.File != "" {
			file = " (" + s.File + ")"
		}
		out = append(out, fmt.Sprintf("SIGN %s %s%s with product key %s: BLAKE2b-512 %s, trusted comment %q", s.Product, s.versionShown(), file, s.KeyID, s.Prehash, s.Comment))
		if s.FileSHA256 != "" || s.FileSize > 0 {
			sha, size := "(not given)", "(not given)"
			if s.FileSHA256 != "" {
				sha = s.FileSHA256
			}
			if s.FileSize > 0 {
				size = fmt.Sprintf("%d bytes", s.FileSize)
			}
			out = append(out, fmt.Sprintf("the requester states the file's SHA-256 %s, size %s: NOT checked, the signature covers the BLAKE2b-512 only", sha, size))
		}
	}
	if r.Kind == KindProposal && r.Proposal != nil {
		p := r.Proposal
		out = append(out, fmt.Sprintf("PROPOSAL %s, args sha256 %s: approving admits exactly these args (nothing narrows them), and %s runs the action itself", p.Name, SHA256Hex(p.Args), r.Requester.Label()))
		if n := unusual(p.Name) + unusual(string(p.Args)) + unusual(p.Summary); n > 0 {
			out = append(out, fmt.Sprintf("the proposal has %d unusual character(s) (not printable ASCII, tab or newline) in its name, args or summary: read them escaped; a look-alike letter or a hidden character changes what is admitted", n))
		}
	}
	if r.Kind == KindEnroll && r.Enroll != nil {
		out = append(out, fmt.Sprintf("ENROLL %s, key %s: it will answer to %s, and claim runs for each", r.Enroll.Name, r.Enroll.Fingerprint(),
			strings.Join(append([]string{r.Enroll.Name}, r.Enroll.Names...), ", ")))
	}
	return out
}
