package trust

// The hooks an embedded Authority needs, every one of them: NewAuthority
// refuses a Hooks with any interface nil. How a person authenticates and
// decides is behind Approver (and Authority.Decide); how a key is held is
// behind Keys. The package has no opinion on either: the local agent
// (agent.go) is one answer, iodesystems/trust's passkeys another.

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"fmt"
	"strings"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// Hooks is everything an Authority is built from.
type Hooks struct {
	Keys     Keys
	Hosts    Hosts
	Store    Store
	Policy   Policy
	Approver Approver
	Secrets  SecretStore
	Runner   Runner
	Audit    Audit
	// Clock is optional (nil: time.Now); tests inject one.
	Clock func() time.Time
	// URL is optional: the page a person decides a request on (nil:
	// "trust:request/<id>", which the local agent's `trust pending` lists).
	URL func(id string) string
	// SigningPub is optional: the key targets pin as trust.pub. Set, the
	// Authority refuses (at NewAuthority and before every signature) a
	// Signer that is another key, naming both key IDs.
	SigningPub ed25519.PublicKey
	// GrantPub is optional: SigningPub for the run-grant key (Keys.
	// GrantSigner), which targets pin as trust.pub. Set, a GrantSigner
	// that is another key is refused at NewAuthority and before every
	// grant is signed or a Granted signature is checked.
	GrantPub ed25519.PublicKey
	// PendingTTL is how long a request waits for a person (0: PendingTTL).
	// These three are lifetimes: 0 is the package's default, and a
	// negative is refused by NewAuthority (ErrInvalid), as no lifetime is
	// meaningful for any of them.
	PendingTTL time.Duration
	// GrantTTL is how long an approved run's grant is valid (0: GrantTTL).
	GrantTTL time.Duration
	// MaxWait is the longest one Wait blocks (0: MaxWait). An embedder
	// whose own transport waits longer (a socket with a 60s wait) or
	// shorter (a proxy that cuts at 30s) sets it just under that bound,
	// so one Wait is one round trip of its transport: the waiter loops at
	// its own level, once per window, never inside a wait the transport
	// already cut.
	MaxWait time.Duration
	// RunSecretsOutOfBand, when set, chooses per run and per secret name
	// how a run's secret travels: true, it is NOT fetched from Secrets and
	// not sent with the claim (RunClaim.OutOfBand names it; the target
	// reads it itself, as the old exec reads its secrets_dir); false, it
	// is fetched at claim time and sent inside the link (the default for
	// every name when nil). An embedder with no SecretStore of its own
	// (Secrets refuses everything) answers true and still serves claims
	// over the link.
	RunSecretsOutOfBand func(ctx context.Context, r Request, name string) bool
	// MaxPendingEnrolls bounds the pending enroll and replace requests of
	// every requester together (0: MaxPendingEnrolls, 3; negative: no
	// cap). A key is free to make, so the cap is global, not per key, and
	// one pending enrollment holds its name (a second of the same name is
	// ErrConflict until the first is decided or expires): whoever can
	// reach the link with AllowEnroll can fill the slots, or squat a name
	// a real host is about to enroll under, for PendingTTL at a time. That
	// is denial of service only: an approver sees each one's key
	// fingerprint (View.Enroll, Explain's ENROLL line) beside the name,
	// and a squatter's is not the host's. An embedder whose link is open
	// to many raises it, or answers enrollments with a page that shows
	// the fingerprint the host itself prints (`trust exec --init`).
	MaxPendingEnrolls int
	// MaxGrantTTL caps a profile grant ask's Expiry (AskGrant): the
	// longest a loosening of a live box may last (0: DefaultMaxGrantTTL,
	// 24h; negative: no cap). An ask over it is ErrInvalid, before any
	// person is shown it.
	MaxGrantTTL time.Duration
	// Signers holds the product signing keys (productsign.go). Optional:
	// nil, every sign ask is refused (ErrForbidden), never half-served.
	// The nested module trust/minisign implements it.
	Signers ProductSigners
}

// The waiting limits (WaitingLimiter, OverallWaitingLimiter,
// KindWaitingLimiter) read the
// same way: 0 is the package's default (as is a Policy without the
// method), a negative is no cap, a positive is the cap. A zero value is
// never "off": an embedder who wants no cap says so with a negative.

// WaitingLimiter is an optional Policy method: how many requests may wait
// at once from who (0: MaxWaitingPerHost; negative: no per-requester
// cap). One unix socket can serve every local user, each a requester of
// its own; an embedder gives each the slots it should have, rather than
// one number for all. The total counts every kind but KindSign, whose
// requests are a pool of their own per requester too
// (RequesterKindWaitingLimiter), as they are for everyone together.
type WaitingLimiter interface {
	MaxWaiting(ctx context.Context, who Requester) int
}

// RequesterKindWaitingLimiter is an optional Policy method: how many
// requests of kind k may wait at once from who. 0 (or a Policy without
// it) is the default for k: MaxWaitingPerHost for KindSign, no
// per-requester-per-kind cap for every other kind (the per-requester
// total, WaitingLimiter, bounds those); a negative is no cap; a positive
// is the cap. Checked in the same CreateIf check as the rest.
//
// KindSign is outside the per-requester total, as it is outside the
// overall count: one socket requester holding 16 waiting runs and 16
// waiting signs needs only MaxWaiting 16 and MaxWaitingFor(KindSign) 16,
// not a total of 32 that would also let it hold 32 runs. For every other
// kind this is a further cap within the total.
type RequesterKindWaitingLimiter interface {
	MaxWaitingFor(ctx context.Context, who Requester, k Kind) int
}

// OverallWaitingLimiter is an optional Policy method: how many requests
// may wait at once from everyone together (0, or a Policy without it:
// DefaultMaxWaitingOverall; negative: no overall cap, only the
// per-requester one). Enrollments and sign requests are outside this
// count: each is a pool of its own (MaxPendingEnrolls; the KindSign
// limit of KindWaitingLimiter, DefaultMaxWaitingSign), so a full queue of
// runs never keeps a new host from enrolling nor a release from being
// signed. A per-requester limit bounds one requester; it
// does not bound an embedder whose requesters are cheap to make (a token
// per session, a uid per local user): N of them hold N times the slots,
// and the person's queue and the Store grow with N. The Authority checks it in the same CreateIf check as the
// per-requester limit, so racing asks cannot both slip under it. A merge
// into a waiting run adds no request, so it is never refused by it.
type OverallWaitingLimiter interface {
	MaxWaitingOverall(ctx context.Context) int
}

// KindWaitingLimiter is an optional Policy method: how many requests of
// kind k may wait at once, from everyone together. It is checked beside
// the others, in the same CreateIf check (racing asks cannot both slip
// under it), and binds only asks of kind k. 0 (or a Policy without it)
// is the package's default for k: DefaultMaxWaitingSign for KindSign,
// and no per-kind cap for every other kind (the overall cap bounds
// those); a negative is no per-kind cap; a positive is the cap.
//
// KindSign is its own pool: sign requests are not in the overall count,
// as enrollments are not, so 16 waiting runs under an overall cap of 16
// never block a release signature, and this limit is what bounds them
// (with the per-requester one, which counts every kind). A negative
// answer for KindSign leaves only the per-requester cap on signing.
// Enroll and replace keep MaxPendingEnrolls (counted together) whatever
// this answers; a positive answer for either is a further cap on that
// kind alone.
type KindWaitingLimiter interface {
	MaxWaitingForKind(ctx context.Context, k Kind) int
}

// Keys holds trust's keys: the link key and two signing keys. No private
// half need leave it, and the run-grant key need not be here at all.
//
// The two signing keys are DIFFERENT keys, on purpose (NewAuthority
// refuses one public key in both roles). A run grant is what `trust
// exec` runs as root on a target; a permit or a profile grant is what a
// standing policy hands out with no person. Were they one key, whoever
// holds the server (and so the permit key, which standing approvals
// need) could sign a root grant. Split, a target pins only the grant
// key (trust.pub), and that key can live where the server cannot use it
// alone: a FROST split whose second share is the person's device
// (ExternalGrantSigner, Authority.Granted).
type Keys interface {
	// X25519 is trust's securelink identity: the static key clients pin.
	X25519() securelink.Identity
	// Signer signs permits and profile grants: Sign(rand, Domain‖canon,
	// crypto.Hash(0)), Ed25519 pure. Server-held: a standing approval
	// signs with it, with no person. It never signs a run grant (wrap it
	// in DomainSigner(k, DomainPermit, DomainProfile)).
	Signer() crypto.Signer
	// GrantSigner signs run grants: Sign(rand, DomainGrant‖canon,
	// crypto.Hash(0)). Its Public() is what targets pin as trust.pub, and
	// must not be Signer's. It may be EXTERNAL: a signer whose Sign
	// answers ErrGrantExternal (ExternalGrantSigner: only the public key
	// is here), and then every approval of a run is Authority.Granted,
	// with a signature the embedder's ceremony made over GrantBytes.
	GrantSigner() crypto.Signer
	// ProposalSigner signs admissions (proposal.go): Sign(rand,
	// DomainProposal‖canon, crypto.Hash(0)). It may be EXTERNAL
	// (ExternalProposalSigner: Sign answers ErrProposalExternal, and every
	// approval of a proposal is Authority.Admit), and that is its point:
	// whoever holds the server holds Signer, but cannot admit an action
	// the person did not, and the consumer's ClaimProposal refuses one the
	// server altered. Non-nil, it must be neither Signer's
	// nor GrantSigner's key (NewAuthority refuses it). Nil: Signer signs
	// admissions too, under DomainProposal (wrap it in DomainSigner(k,
	// DomainPermit, DomainProfile, DomainProposal)): one server-held key,
	// and the split buys nothing (the local agent's choice: its server is
	// the person's own machine).
	ProposalSigner() crypto.Signer
}

// HostRecord is an enrolled host: its securelink static key and the names
// a run grant may name it by.
type HostRecord struct {
	Name string   `json:"name"`
	Pub  [32]byte `json:"pub"`
	// Names are more names this host answers to in a run's host (its
	// exec.json names); Name is always one.
	Names []string `json:"names,omitempty"`
	// Owner may decide, lock, and manage secrets (the local agent's own
	// CLI identity). A remote host is never an owner.
	Owner bool `json:"owner,omitempty"`
	// Previous is the replaced key's fingerprint, after a replacement.
	Previous string    `json:"previous,omitempty"`
	Enrolled time.Time `json:"enrolled,omitzero"`
}

// Fingerprint is the host key's, in securelink's format.
func (h HostRecord) Fingerprint() string { return securelink.Fingerprint(h.Pub[:]) }

// answersTo reports whether a run grant for host name is this host's.
// Host names compare case-insensitively (RFC 4343): HZ and hz are one
// name, so one host holds both or neither.
func (h HostRecord) answersTo(name string) bool {
	if strings.EqualFold(name, h.Name) {
		return true
	}
	for _, n := range h.Names {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// PutConflict is the check every Hosts.Put runs under its own lock, in the
// same critical section as the write: whether h may be stored beside all
// (the hosts stored now). A key held by another name, a name or alias
// another host answers to (case-insensitively), or a replacement whose
// name's current key is no longer h.Previous (or an enrollment, Previous
// "", of a name held already) is ErrConflict. The Authority checks all of
// this at approval too, but two approvals racing both pass that check:
// only the store, holding its lock, can make the check and the write one
// step.
func PutConflict(all []HostRecord, h HostRecord) error {
	var cur *HostRecord
	for i := range all {
		o := all[i]
		if strings.EqualFold(o.Name, h.Name) {
			cur = &all[i]
			continue
		}
		if o.Pub == h.Pub {
			return fmt.Errorf("%w: this key is enrolled already, as %s", ErrConflict, o.Name)
		}
		for _, n := range append([]string{h.Name}, h.Names...) {
			if o.answersTo(n) {
				return fmt.Errorf("%w: the name %s is held by host %s", ErrConflict, n, o.Name)
			}
		}
	}
	switch {
	case h.Previous == "" && cur != nil:
		return fmt.Errorf("%w: %s is enrolled already; a new key is a replacement", ErrConflict, h.Name)
	case h.Previous != "" && cur == nil:
		return fmt.Errorf("%w: %s is not enrolled now: nothing to replace", ErrConflict, h.Name)
	case h.Previous != "" && cur.Fingerprint() != h.Previous:
		return fmt.Errorf("%w: %s's key is %s now, not %s: this replacement is stale", ErrConflict, h.Name, cur.Fingerprint(), h.Previous)
	}
	return nil
}

// Hosts only stores and looks up. Enrollment and replacement are requests
// (KindEnroll, KindReplace) through the same Approver, audit and limits;
// Put runs only once one is approved.
type Hosts interface {
	// Lookup is the host with this key, or ErrUnknown.
	Lookup(ctx context.Context, pub [32]byte) (HostRecord, error)
	// LookupName is the host that answers to name (its Name, or one of its
	// Names), or ErrUnknown: a name is held by one host, and a new key or
	// new names for it are a replacement.
	LookupName(ctx context.Context, name string) (HostRecord, error)
	// Put stores h under h.Name (replacing that name's record when
	// h.Previous names its current key's fingerprint), as a
	// compare-and-swap: it must run PutConflict(all, h) under the same
	// lock as the write and store nothing when it refuses. MemHosts and
	// the local agent's vault do.
	Put(ctx context.Context, h HostRecord) error
}

// Filter selects requests for List. Zero fields match everything.
type Filter struct {
	Requester string // Requester.ID
	State     State
	Kind      Kind
}

func (f Filter) match(r Request) bool {
	return (f.Requester == "" || f.Requester == r.Requester.ID) && (f.State == "" || f.State == r.State) && (f.Kind == "" || f.Kind == r.Kind)
}

// Store keeps requests. A pending decision lives here, so it survives a
// restart of an embedder whose Store does.
type Store interface {
	// CreateIf stores r if check, run under the store's lock with every
	// pending request, returns nil (check nil: always). The per-requester
	// and global limits and the merge decision are this check, so two
	// asks racing cannot both slip under a limit.
	//
	// It must refuse with ErrNotFound, storing nothing, when r.ResubmitOf
	// names a request it does not hold: the counterpart of DeleteMany's
	// rule (an SQL store's foreign key does both). The Authority checks
	// the original before CreateIf, but a Sweep between that check and
	// this call deletes it, and only the store, under its lock, can keep
	// the new request's resubmit_of from naming a hole. (A store that
	// does not refuse is caught after the fact: the Authority reads the
	// original back and re-points a dangling link as OriginalRemoved.)
	CreateIf(ctx context.Context, r Request, check func(pending []Request) error) error
	// Get is the request, or ErrNotFound.
	Get(ctx context.Context, id string) (Request, error)
	// Update is compare-and-swap under the store's lock: f sees the
	// current request and changes it, or returns an error and nothing is
	// written. Claim-once, decide-once and finish-once are Updates; a
	// Get-then-Put would let two claims both win.
	Update(ctx context.Context, id string, f func(*Request) error) error
	List(ctx context.Context, f Filter) ([]Request, error)
	// DeleteMany removes the requests ids, in one call and all or nothing
	// (an absent id is skipped: a sweep that raced another is no error).
	// It must refuse with ErrConflict, deleting none, when a request it
	// keeps names one it would delete as its resubmit_of (an SQL store's
	// foreign key does exactly this): Sweep chooses whole resubmit chains,
	// but a refinement filed between its List and this call is one it
	// never saw, and only the store, under its lock, can keep that
	// refinement's resubmit_of from dangling. Only Authority.Sweep calls
	// it, once per sweep: one round trip and one transaction for a
	// day's worth of requests, not one each.
	DeleteMany(ctx context.Context, ids []string) error
}

// Policy decides what needs no person, and what may not be asked at all.
type Policy interface {
	// Standing answers r with no person (a standing approval or denial).
	Standing(ctx context.Context, r Request) (Decision, bool)
	// Askable refuses r unasked: outside the floor, nobody is shown it.
	Askable(ctx context.Context, r Request) error
	// NeedsFresh reports whether approving r needs fresh proof that
	// the person is the person (a passkey tap, a TOTP code just entered):
	// Decide refuses an Approve without Decision.Fresh then. A Deny never
	// needs it: refusing is always safe.
	NeedsFresh(ctx context.Context, r Request) bool
}

// Approver pushes a request to a person (a page, a push, a terminal) and
// returns. The decision comes later through Authority.Decide, from
// whatever the embedder uses to know the person is the person. A CLI
// embedder builds a synchronous approver on top: Notify prompts, then
// calls Decide.
type Approver interface {
	Notify(ctx context.Context, r Request) error
}

// SecretStore resolves a ref for a requester's box. Values never reach
// the Store or Audit (TestNoSecretValueReachesTheStoreOrTheAudit). A run's
// secrets are refs too (their names), fetched at claim time for the host
// that claims the run.
type SecretStore interface {
	Get(ctx context.Context, ref string, who Requester, box string) (values map[string]string, expires time.Time, err error)
}

// Runner hands an approved run on (a push to the target, a queue); the
// target pulls it with ClaimRun and reports with ReportRun, which calls
// Finished. A Runner that does nothing is fine: targets poll.
type Runner interface {
	Submit(ctx context.Context, r Request) (runID string, err error)
}

// Audit records events. An event never carries a value.
type Audit interface {
	Record(ctx context.Context, e Event) error
}

// Event is one audited step.
type Event struct {
	RequestID string    `json:"request_id"`
	Kind      Kind      `json:"kind"`
	Action    string    `json:"action"` // asked, merged, standing, refused, decided, claimed, reclaimed (a sign's signature again), finished, expired, enrolled, unnotified
	Requester Requester `json:"requester"`
	Box       string    `json:"box,omitempty"`
	For       string    `json:"for,omitempty"`
	Ref       string    `json:"ref,omitempty"`
	Aud       string    `json:"aud,omitempty"`
	Path      string    `json:"path,omitempty"`
	Verdict   Verdict   `json:"verdict,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Narrowed  []Change  `json:"narrowed,omitempty"`
	By        string    `json:"by,omitempty"` // the embedder vouches for it; recorded, not verified
	// Vouched is the run's "vouched: <how>" marker once a vouched claim
	// (ClaimRunVouched) took it: whose word the claimer rests on.
	Vouched string `json:"vouched,omitempty"`
	// Product, Version and Prehash are a sign request's artifact.
	Product string    `json:"product,omitempty"`
	Version string    `json:"version,omitempty"`
	Prehash string    `json:"prehash,omitempty"`
	Time    time.Time `json:"time"`
}
