package trust

// The shapes every tier shares: the Trust interface, what an ask carries,
// what comes back, and the request a person decides on.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"time"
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
	Ref       string    `json:"ref"`
	Exec      string    `json:"exec,omitempty"` // the exec it is for, if any
	Ctx       Context   `json:"context"`
	OnPending OnPending `json:"-"`
}

// PermitAsk asks for a permit for one upstream request.
type PermitAsk struct {
	Aud       string        `json:"aud"` // scheme://host:port (normalised: NormalizeAud)
	Method    string        `json:"method"`
	Path      string        `json:"path"` // ending in "/": a prefix; else exact
	TTL       time.Duration `json:"ttl"`  // at most MaxPermitTTL
	Ctx       Context       `json:"context"`
	OnPending OnPending     `json:"-"`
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
	ResubmitOf string    `json:"resubmit_of,omitempty"`
	Ctx        Context   `json:"context"`
	OnPending  OnPending `json:"-"`
}

// GrantAsk asks for a profile delta, as generic Changes (isolation maps
// its profile delta to and from them; this package never imports it).
type GrantAsk struct {
	Diff       []Change      `json:"diff"`
	Expiry     time.Duration `json:"expiry"`
	Reason     string        `json:"reason,omitempty"`
	ResubmitOf string        `json:"resubmit_of,omitempty"`
	Ctx        Context       `json:"context"`
	OnPending  OnPending     `json:"-"`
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
// (narrowed, maybe), valid until Expires.
type Grant struct {
	Request string    `json:"request"`
	Changes []Change  `json:"changes"`
	Expires time.Time `json:"expires"`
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
)

// Domain constants: what each signature is over begins with one, so a
// signature by the trust key can never be read as another kind. The §6
// MAC and §7 seal domains of wire v1.1 are gone with them (securelink
// carries both directions now); DomainHost stays as the HKDF label of
// securelink.Keypair.DeriveKey for any embedder that still needs K.
const (
	DomainGrant  = "trust grant v1\n"
	DomainPermit = "trust permit v1\n"
	DomainHost   = "trust host v1"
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
	KindReplace Kind = "replace" // a new key for an enrolled host name: shown loudly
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
)

// Final reports whether no further change can happen.
func (s State) Final() bool {
	switch s {
	case StateOK, StateFailed, StateError, StateRejected, StateResubmit, StateExpired, StateClaimed:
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
	// Host is who asked: the link's authenticated host.
	Host HostRecord `json:"host"`
	Ctx  Context    `json:"context"`
	// Askers is every asker merged into this request (a deduplicated run),
	// the first included: each may watch it, and the person sees them all.
	Askers     []Asker   `json:"askers,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	ResubmitOf string    `json:"resubmit_of,omitempty"`
	Created    time.Time `json:"created"`
	Expires    time.Time `json:"expires"` // the pending deadline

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

	Decision *Decision `json:"decision,omitempty"`
	Decided  time.Time `json:"decided,omitzero"`
	// Granted is what an approval granted, per asked dimension (asked,
	// narrowed by the decision); the ask fields above never change.
	Granted []Change `json:"granted,omitempty"`

	// run lifecycle
	GrantCanon   []byte    `json:"grant,omitempty"`
	GrantSig     []byte    `json:"grant_sig,omitempty"`
	GrantExpires time.Time `json:"grant_expires,omitzero"`
	RunnerID     string    `json:"runner_id,omitempty"`
	Claimed      time.Time `json:"claimed,omitzero"`
	ClaimedBy    string    `json:"claimed_by,omitempty"`
	// TokenHash is the hex SHA-256 of the result token claim handed out.
	TokenHash string      `json:"token_hash,omitempty"`
	Result    *LiftResult `json:"result,omitempty"`
	Ended     time.Time   `json:"ended,omitzero"`

	// Version is the Store's, bumped by every Update.
	Version int `json:"version"`
}

// Asker is one asker of a request: its host (name and key) and context.
type Asker struct {
	Host string   `json:"host"`
	Pub  [32]byte `json:"pub"`
	Ctx  Context  `json:"context"`
}

// Pending is a request that waits for a person: its id and page.
type Pending struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

// checkContext refuses links that are not http or https (a javascript:
// link on an approval page is an attack on the approver).
func checkContext(c Context) error {
	for _, l := range c.Links {
		u, err := url.Parse(l.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%w: link %q: http or https only", ErrInvalid, l.URL)
		}
	}
	return nil
}
