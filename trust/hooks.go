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
}

// Keys holds trust's two keys. Neither private half need leave it.
type Keys interface {
	// X25519 is trust's securelink identity: the static key clients pin.
	X25519() securelink.Identity
	// Signer signs grants and permits: Sign(rand, Domain‖canon,
	// crypto.Hash(0)), Ed25519 pure. Its Public() is what targets pin as
	// trust.pub. A split key later signs the same message.
	Signer() crypto.Signer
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
func (h HostRecord) answersTo(name string) bool {
	if name == h.Name {
		return true
	}
	for _, n := range h.Names {
		if n == name {
			return true
		}
	}
	return false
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
	// Put stores h under h.Name, replacing that name's key if it had one.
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
	CreateIf(ctx context.Context, r Request, check func(pending []Request) error) error
	// Get is the request, or ErrNotFound.
	Get(ctx context.Context, id string) (Request, error)
	// Update is compare-and-swap under the store's lock: f sees the
	// current request and changes it, or returns an error and nothing is
	// written. Claim-once, decide-once and finish-once are Updates; a
	// Get-then-Put would let two claims both win.
	Update(ctx context.Context, id string, f func(*Request) error) error
	List(ctx context.Context, f Filter) ([]Request, error)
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
	Action    string    `json:"action"` // asked, merged, standing, refused, decided, claimed, finished, expired, enrolled, unnotified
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
	Vouched string    `json:"vouched,omitempty"`
	Time    time.Time `json:"time"`
}
