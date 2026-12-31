package trust

// The Authority: every flow between an ask and its answer. The link server
// (server.go) and the in-process Trust (Authority.Host) call the same
// exported methods, so an embedded authority and a delegated one behave
// the same by construction.
//
// Each state change is one Store.Update, a compare-and-swap: two claims of
// one approval, two decisions of one request, or two results of one run
// cannot both win, whatever the embedder's concurrency. Expiry is settled
// inside those same Updates (and by Sweep), so an expired approval can
// never be claimed between a Get and a Put.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// Limits and lifetimes.
const (
	// MaxWaitingPerHost bounds a host's waiting requests across kinds
	// (wire §9): a box can use up its host's slots, which is denial of
	// service only.
	MaxWaitingPerHost = 8
	// DefaultMaxWaitingOverall bounds the waiting runs, secrets, permits
	// and grants of every requester together, when the Policy sets no
	// overall limit (it is no OverallWaitingLimiter, or answers 0). Eight
	// requesters' worth of MaxWaitingPerHost: more than one person reads
	// down a queue, and a bound on what cheap requesters (a token per
	// session) can make the Store hold. Enrollments are not counted: they
	// have MaxPendingEnrolls.
	DefaultMaxWaitingOverall = 64
	// DefaultMaxWaitingSign bounds the waiting sign requests of every
	// requester together, when the Policy sets no KindSign limit (it is
	// no KindWaitingLimiter, or answers 0). Signing is a pool of its own,
	// outside DefaultMaxWaitingOverall: a release waits on a person, and a
	// queue of runs must not stand in front of it.
	DefaultMaxWaitingSign = 16
	// MaxPendingEnrolls bounds pending enroll and replace requests across
	// ALL requesters: a key is free to make, so a per-key count would let
	// N fresh keys file N requests.
	MaxPendingEnrolls = 3
	// DefaultMaxGrantTTL caps a profile grant ask's expiry when
	// Hooks.MaxGrantTTL is 0.
	DefaultMaxGrantTTL = 24 * time.Hour
	// PendingTTL is how long a run, secret, permit, profile grant or
	// proposal waits for a person, and the longest it may ask to wait
	// (DefaultPendingTTL: that kind's default and cap are both this).
	PendingTTL = 30 * time.Minute
	// SignPendingTTL and SignPendingCap are a sign request's default
	// wait and the longest it may ask for (DefaultPendingTTL).
	SignPendingTTL = 7 * 24 * time.Hour
	SignPendingCap = 30 * 24 * time.Hour
	// EnrollPendingTTL and EnrollPendingCap are an enrollment's or a
	// replacement's (DefaultPendingTTL).
	EnrollPendingTTL = 24 * time.Hour
	EnrollPendingCap = 7 * 24 * time.Hour
	// GrantTTL is how long an approved run's grant is valid (trust's 10m).
	GrantTTL = 10 * time.Minute
	// ClaimWindow is how long an approved secret, permit or grant waits to
	// be claimed by its asker.
	ClaimWindow = 10 * time.Minute
	// ResultWait is how long a claimed run's result may take (trust's 2h).
	ResultWait = 2 * time.Hour
	// MaxWait is the longest one Wait blocks (under hz's proxy timeout).
	MaxWait = 25 * time.Second
)

// Authority runs the flows over its Hooks.
type Authority struct {
	h   Hooks
	now func() time.Time
	// keyset is the signing keys (keys.go): fixed at NewAuthority, swapped
	// whole by ReloadKeys (reloadMu), read with held().
	keyset   atomic.Pointer[[]heldKey]
	reloadMu sync.Mutex
	rot      RotationStore
	// noKeyLists, set, refuses drafting, signing and publishing key lists
	// (the local Agent: agent.go, errAgentKeyLists).
	noKeyLists error

	mu      sync.Mutex
	changed map[string]*watchEntry
	// fps is the quarantine of recently drawn fingerprints (fingerprint.go).
	fps fingerprints
}

// NewAuthority refuses a Hooks with any interface nil: "all of the trust
// hooks and flows", and no half-configured authority that silently allows.
func NewAuthority(h Hooks) (*Authority, error) {
	for name, nilHook := range map[string]bool{
		"Keys": h.Keys == nil, "Hosts": h.Hosts == nil, "Store": h.Store == nil, "Policy": h.Policy == nil,
		"Approver": h.Approver == nil, "Secrets": h.Secrets == nil, "Runner": h.Runner == nil, "Audit": h.Audit == nil,
	} {
		if nilHook {
			return nil, fmt.Errorf("trust: NewAuthority: Hooks.%s is nil: every hook is required", name)
		}
	}
	if h.Keys.X25519() == nil {
		return nil, errors.New("trust: NewAuthority: Keys has no X25519 key")
	}
	// The signing keys: fixed here, until ReloadKeys (keys.go).
	// No two-roles rule: what keeps a server-held key from signing a root
	// run is its scope, and every verifier's pin of it.
	keys, err := checkKeys(h.Keys.Signing())
	if err != nil {
		return nil, err
	}
	// 0 is the default; a negative lifetime has no meaning a person would
	// want (a request that never expires holds its slot for good, a Wait
	// with no bound outlives every transport), and taking it as the
	// default, as before, hid the embedder's mistake.
	for name, d := range map[string]time.Duration{"GrantTTL": h.GrantTTL, "MaxWait": h.MaxWait, "RotationWindow": h.RotationWindow} {
		if d < 0 {
			return nil, fmt.Errorf("%w: NewAuthority: Hooks.%s is %v: 0 is the default, a negative is no lifetime", ErrInvalid, name, d)
		}
	}
	// Every request kind's wait, as the hook answers it now: an embedder's
	// table with a negative or a default above its cap is refused here,
	// not at the first ask of that kind (expiry.go).
	for _, k := range requestKinds {
		if _, _, err := pendingLimits(h.PendingTTLFor, k); err != nil {
			return nil, fmt.Errorf("NewAuthority: %w", err)
		}
	}
	if h.KeyListHistory < 0 {
		return nil, fmt.Errorf("%w: NewAuthority: Hooks.KeyListHistory is %d: 0 is the default (%d), else at least 1", ErrInvalid, h.KeyListHistory, DefaultKeyListHistory)
	}
	a := &Authority{h: h, now: h.Clock, changed: map[string]*watchEntry{}, rot: h.Rotation}
	a.keyset.Store(&keys)
	if a.now == nil {
		a.now = time.Now
	}
	if a.rot == nil {
		a.rot = NewMemRotation()
	}
	// The two-phase guard at start (rotation.go): signing keys that
	// differ from the last start's must be pinned where they are needed.
	if err := a.checkSigningChange(context.Background(), a.Pins(), "NewAuthority", "started"); err != nil {
		return nil, err
	}
	return a, nil
}

// LinkKey is trust's securelink static key, which clients pin.
func (a *Authority) LinkKey() [32]byte { return a.h.Keys.X25519().PublicKey() }

// Hooks is the authority's hooks (the link server reads Hosts).
func (a *Authority) Hooks() Hooks { return a.h }

// url is the page a person decides r on: Hooks.URL's, which is told the
// kind (an embedder's page shows an enrollment at another path than a
// run), else "trust:request/<id>".
func (a *Authority) url(r Request) string {
	if a.h.URL != nil {
		return a.h.URL(r.ID, r.Kind)
	}
	return "trust:request/" + r.ID
}

func (a *Authority) grantTTL() time.Duration {
	if a.h.GrantTTL > 0 {
		return a.h.GrantTTL
	}
	return GrantTTL
}

func (a *Authority) maxWait() time.Duration {
	if a.h.MaxWait > 0 {
		return a.h.MaxWait
	}
	return MaxWait
}

// The waiting limits share one convention (hooks.go): 0 or no answer is
// the package's default, a negative is no cap (noCap here), a positive is
// the cap. 0 used to mean "none" for the overall limit and "default" for
// the per-requester one, so a Policy that returned the zero value (a
// struct field nobody set) silently switched the overall cap off.
const noCap = -1

// limitOr is n under that convention: def for 0, noCap for a negative.
func limitOr(n, def int) int {
	switch {
	case n == 0:
		return def
	case n < 0:
		return noCap
	}
	return n
}

// maxWaiting is who's limit on waiting requests: the Policy's, when it
// is a WaitingLimiter, else MaxWaitingPerHost; noCap for none.
func (a *Authority) maxWaiting(ctx context.Context, who Requester) int {
	if wl, ok := a.h.Policy.(WaitingLimiter); ok {
		return limitOr(wl.MaxWaiting(ctx, who), MaxWaitingPerHost)
	}
	return MaxWaitingPerHost
}

// maxWaitingOverall is the limit on waiting requests from everyone: the
// Policy's, when it is an OverallWaitingLimiter, else
// DefaultMaxWaitingOverall; noCap for none.
// maxPendingEnrolls is Hooks.MaxPendingEnrolls: 0 the default, a
// negative no cap.
func (a *Authority) maxPendingEnrolls() int {
	switch n := a.h.MaxPendingEnrolls; {
	case n == 0:
		return MaxPendingEnrolls
	case n < 0:
		return noCap
	default:
		return n
	}
}

// maxGrantTTL is Hooks.MaxGrantTTL: 0 the default, a negative no cap (0
// returned).
func (a *Authority) maxGrantTTL() time.Duration {
	switch d := a.h.MaxGrantTTL; {
	case d == 0:
		return DefaultMaxGrantTTL
	case d < 0:
		return 0
	default:
		return d
	}
}

func (a *Authority) maxWaitingOverall(ctx context.Context) int {
	if wl, ok := a.h.Policy.(OverallWaitingLimiter); ok {
		return limitOr(wl.MaxWaitingOverall(ctx), DefaultMaxWaitingOverall)
	}
	return DefaultMaxWaitingOverall
}

// maxWaitingForKind is the limit on waiting requests of kind k from
// everyone: the Policy's, when it is a KindWaitingLimiter, else the
// default for k (DefaultMaxWaitingSign for a sign, none for the rest);
// noCap for none.
func (a *Authority) maxWaitingForKind(ctx context.Context, k Kind) int {
	def := noCap
	if k == KindSign {
		def = DefaultMaxWaitingSign
	}
	if wl, ok := a.h.Policy.(KindWaitingLimiter); ok {
		return limitOr(wl.MaxWaitingForKind(ctx, k), def)
	}
	return def
}

// maxWaitingFor is who's limit on waiting requests of kind k: the
// Policy's, when it is a RequesterKindWaitingLimiter, else the default
// for k (MaxWaitingPerHost for a sign, none for the rest); noCap for none.
func (a *Authority) maxWaitingFor(ctx context.Context, who Requester, k Kind) int {
	def := noCap
	if k == KindSign {
		def = MaxWaitingPerHost
	}
	if wl, ok := a.h.Policy.(RequesterKindWaitingLimiter); ok {
		return limitOr(wl.MaxWaitingFor(ctx, who, k), def)
	}
	return def
}

// ── waking waiters ──

// MaxWatched bounds the requests with a waiter at once. Each Wait holds
// an entry only while it waits, and only for a request that exists (it
// reads the request before it watches): before, a Wait on any made-up id
// left a channel in the map for good, so a requester could grow it
// without bound.
const MaxWatched = 4096

type watchEntry struct {
	ch chan struct{}
	n  int // waiters holding it
}

// watch is a channel closed at id's next change, and the release every
// caller defers: the entry goes when its last waiter does.
func (a *Authority) watch(id string) (<-chan struct{}, func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.changed[id]
	if !ok {
		if len(a.changed) >= MaxWatched {
			return nil, nil, fmt.Errorf("%w: %d requests are being waited on", ErrTooMany, len(a.changed))
		}
		e = &watchEntry{ch: make(chan struct{})}
		a.changed[id] = e
	}
	e.n++
	ch := e.ch
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			e.n--
			if cur, ok := a.changed[id]; ok && cur == e && e.n <= 0 {
				delete(a.changed, id)
			}
		})
	}, nil
}

func (a *Authority) signal(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := a.changed[id]; ok {
		close(e.ch)
		delete(a.changed, id)
	}
}

// watched is how many requests have a waiter (tests).
func (a *Authority) watched() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.changed)
}

func (a *Authority) audit(ctx context.Context, r Request, action string, d *Decision) {
	e := Event{RequestID: r.ID, Kind: r.Kind, Action: action, Requester: r.Requester, Box: r.Ctx.Box, For: r.Ctx.For,
		Ref: r.Ref, Aud: r.Aud, Path: r.Path, Vouched: r.Vouched, Time: a.now()}
	if d != nil {
		e.Verdict, e.Reason, e.Narrowed, e.By = d.Verdict, d.Reason, d.Narrowed, d.By
	}
	e.Fingerprint = r.Fingerprint
	// An audit failure does not undo what happened; the embedder's Audit
	// is where to make it fatal (an append-only log that must not fail).
	if r.Sign != nil {
		e.Product, e.Version, e.Prehash = r.Sign.Product, r.Sign.Version, r.Sign.Prehash
	}
	if action == "finished" && r.Result != nil {
		e.SecretVersions = r.Result.SecretVersions
	}
	if action == "asked" || action == "extend" {
		e.Expires = r.Expires // what the wait is: asked, defaulted or extended
	}
	_ = a.h.Audit.Record(ctx, e)
}

// recordInternal audits an error the requester reads only as
// InternalErrorMessage (or hookFailure's message): what failed, in full,
// for the person and the embedder.
func (a *Authority) recordInternal(ctx context.Context, who Requester, what string, err error) {
	_ = a.h.Audit.Record(ctx, Event{Action: "internal_error", Requester: who, Reason: what + ": " + err.Error(), Time: a.now()})
}

// ── expiry ──

// settle applies every deadline r has passed at now; it reports whether
// r changed.
func settle(r *Request, now time.Time) bool {
	switch r.State {
	case StatePending:
		if now.After(r.Expires) {
			r.State, r.Ended = StateExpired, now
			return true
		}
	case StateApproved:
		if signHeld(*r) {
			return false // the signature is the outcome: it never expires (Sweep removes it)
		}
		deadline := r.Decided.Add(ClaimWindow)
		if r.Kind == KindRun {
			deadline = r.GrantExpires
		}
		if now.After(deadline) {
			r.State, r.Ended = StateExpired, now
			return true
		}
	case StateRunning:
		if now.After(r.Claimed.Add(r.resultWait())) {
			r.State, r.Ended = StateError, now
			r.Result = &LiftResult{ExitCode: -1, Error: "no result came from the target in time"}
			if r.Kind == KindProposal {
				r.Result.Error = "claimed, never reported: no result came from the requester in time"
			}
			return true
		}
	}
	return false
}

// get is the request with its deadlines settled (and persisted).
func (a *Authority) get(ctx context.Context, id string) (Request, error) {
	r, err := a.h.Store.Get(ctx, id)
	if err != nil {
		return r, err
	}
	probe := r
	if !settle(&probe, a.now()) {
		return r, nil
	}
	changed := false
	err = a.h.Store.Update(ctx, id, func(cur *Request) error {
		changed = settle(cur, a.now())
		r = *cur
		return nil
	})
	if err != nil {
		return r, err
	}
	if changed {
		a.audit(ctx, r, string(r.State), nil)
		a.signal(id)
	}
	return r, nil
}

// DefaultRetention is how long the local agent keeps a final request.
const DefaultRetention = 24 * time.Hour

// Sweep settles every waiting request's deadline (the local agent runs it
// on a timer, so an expiry reaches the audit without anyone asking) and,
// with keep > 0, deletes the FINAL requests that ended more than keep ago,
// in one Store.DeleteMany, so a Store does not grow forever. keep 0
// deletes nothing.
//
// Resubmit chains (a request, its refinement, the refinement's
// refinement: linked by resubmit_of). The rule: a request Sweep keeps on
// its own (live, or final inside keep) also keeps its IMMEDIATE
// predecessor, the one its resubmit_of names, and nothing older. That is
// what a refinement's page needs: the person compares it with the request
// it refines, not with the whole history. Every other old final request
// goes, chain or not. Keeping the whole chain while any member was live
// (the rule before) meant a requester who refined daily kept every
// version forever.
//
// A predecessor kept only for its successor is itself final (a request
// denied for refining), and its own resubmit_of may name a request this
// sweep deletes. DeleteMany refuses to leave a kept request naming a
// deleted one, so before it Sweep clears that link: one Store.Update (a
// CAS that applies only while the request is final and still names the
// same original) sets ResubmitOf "" and OriginalRemoved, which its View
// shows as "original removed". Only a final request is ever re-pointed:
// a live one's predecessor is always kept. If DeleteMany then refuses
// (ErrConflict: a refinement of a swept request was filed since Sweep
// listed), the cleared link stays cleared and the original stays until
// the next sweep: the page says "original removed" a little early, never
// shows a link into a hole.
func (a *Authority) Sweep(ctx context.Context, keep time.Duration) error {
	for _, st := range []State{StatePending, StateApproved, StateRunning} {
		rs, err := a.h.Store.List(ctx, Filter{State: st})
		if err != nil {
			return err
		}
		for _, r := range rs {
			if _, err := a.get(ctx, r.ID); err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
		}
	}
	if keep <= 0 {
		return nil
	}
	all, err := a.h.Store.List(ctx, Filter{})
	if err != nil {
		return err
	}
	cut := a.now().Add(-keep)
	// An approved sign request holding its signature is an outcome as
	// final as a claimed one (it never expires: productsign.go), so it is
	// swept keep after its approval, claimed or not.
	sweepable := func(r Request) bool {
		end := r.Ended
		if end.IsZero() {
			end = r.Decided
		}
		return (r.State.Final() || signHeld(r)) && !end.IsZero() && end.Before(cut)
	}
	held := map[string]bool{}
	for _, r := range all {
		if !sweepable(r) {
			held[r.ID] = true
			if r.ResubmitOf != "" {
				held[r.ResubmitOf] = true // its immediate predecessor
			}
		}
	}
	var gone []Request
	var ids []string
	goneID := map[string]bool{}
	for _, r := range all {
		if !held[r.ID] {
			gone = append(gone, r)
			ids = append(ids, r.ID)
			goneID[r.ID] = true
		}
	}
	if len(ids) == 0 {
		return nil
	}
	for _, r := range all {
		if !held[r.ID] || !goneID[r.ResubmitOf] {
			continue
		}
		orig := r.ResubmitOf
		err := a.h.Store.Update(ctx, r.ID, func(cur *Request) error {
			if !cur.State.Final() || cur.ResubmitOf != orig {
				return ErrConflict
			}
			cur.ResubmitOf, cur.OriginalRemoved = "", true
			return nil
		})
		if err != nil {
			return err // ErrConflict: it changed since the list; the next sweep sees it
		}
	}
	if err := a.h.Store.DeleteMany(ctx, ids); err != nil {
		return err // ErrConflict: a refinement filed since; the next sweep sees it
	}
	for _, r := range gone {
		a.audit(ctx, r, "deleted", nil)
	}
	return nil
}

// ── opening a request ──

func sameStrings(a, b []string) bool { return slices.Equal(a, b) }

// sameAsk reports whether two requests ask the same thing, for dedupe and
// for the follow-up claim's match. A run is host-wide: any asker. Secrets,
// permits and grants never merge across hosts, boxes or callers.
func sameAsk(a, b Request) bool {
	if a.Kind != b.Kind {
		return false
	}
	if a.Kind == KindRun {
		x, y := a.Run, b.Run
		return x.Host == y.Host && x.RunAs == y.RunAs && x.ScriptSHA256 == y.ScriptSHA256 &&
			sameStrings(x.Args, y.Args) && sameStrings(x.Secrets, y.Secrets)
	}
	if a.Kind == KindEnroll || a.Kind == KindReplace {
		return a.Enroll.Name == b.Enroll.Name && a.Enroll.Pub == b.Enroll.Pub && slices.Equal(a.Enroll.Names, b.Enroll.Names)
	}
	if a.Requester.ID != b.Requester.ID || a.Ctx.Box != b.Ctx.Box || a.Ctx.For != b.Ctx.For {
		return false
	}
	switch a.Kind {
	case KindSecret:
		return a.Ref == b.Ref && a.Exec == b.Exec
	case KindPermit:
		return a.Aud == b.Aud && a.Method == b.Method && a.Path == b.Path && a.TTL == b.TTL
	case KindGrant:
		return slices.Equal(a.Diff, b.Diff) && a.Expiry == b.Expiry
	case KindSign:
		return a.Sign != nil && b.Sign != nil && a.Sign.same(*b.Sign)
	case KindProposal:
		// The same action, canonical args and summary: different args
		// never merge.
		return a.Proposal != nil && b.Proposal != nil && a.Proposal.Name == b.Proposal.Name &&
			bytes.Equal(a.Proposal.Args, b.Proposal.Args) && a.Proposal.Summary == b.Proposal.Summary &&
			a.Proposal.ReportWithin == b.Proposal.ReportWithin
	}
	return false
}

// errMerge is CreateIf's check saying "merge into this one instead".
type errMerge struct{ id string }

func (e errMerge) Error() string { return "trust: merge into " + e.id }

// open files r for who: refused unasked, answered by a standing policy,
// merged into an identical waiting one, or created and shown to a person.
// The returned request is pending, or already decided. expiresIn is the
// requester's asked wait (0: the kind's default; expiry.go): checked
// against the kind's cap even when the ask then merges, though a merge
// keeps the waiting request's deadline (only an approver extends one).
func (a *Authority) open(ctx context.Context, who Requester, r Request, expiresIn time.Duration) (Request, error) {
	out, _, err := a.openMerged(ctx, who, r, expiresIn)
	return out, err
}

// openMerged is open, and whether r was merged into a waiting request.
func (a *Authority) openMerged(ctx context.Context, who Requester, r Request, expiresIn time.Duration) (Request, bool, error) {
	if err := checkRequester(who); err != nil {
		return r, false, err
	}
	ttl, err := a.pendingTTL(r.Kind, expiresIn)
	if err != nil {
		return r, false, err
	}
	if r.Kind == KindSign && r.Sign == nil {
		return r, false, fmt.Errorf("%w: a sign request needs its artifact (AskSign)", ErrInvalid)
	}
	if r.Kind == KindProposal && r.Proposal == nil {
		return r, false, fmt.Errorf("%w: a proposal needs its action (RequestProposal)", ErrInvalid)
	}
	now := a.now()
	r.ID, r.State, r.Requester, r.Created, r.Expires = randomHex(16), StatePending, who, now, now.Add(ttl)
	if r.Kind == KindProposal {
		// the admission's bytes, and the key that signs them, fixed
		// before any person sees it: an ask no key covers is refused here
		if err := a.fixProposal(ctx, &r); err != nil {
			return r, false, err
		}
	}
	if r.Ctx, err = checkContext(r.Ctx); err != nil {
		return r, false, err
	}
	if r.Reason, err = CheckReason(r.Reason); err != nil {
		return r, false, err
	}
	r.Askers = []Asker{{Requester: who, Ctx: r.Ctx}}
	// resubmit_of names a request denied for REFINING (Resubmit, state
	// resubmit), never one plainly denied (Deny, state rejected): a no is
	// final, and naming it does not reopen it.
	if r.ResubmitOf != "" {
		prev, err := a.get(ctx, r.ResubmitOf)
		// The SAME requester (not a merged asker of a shared run): one
		// requester cannot refine, and so reopen, another's denied request.
		if err != nil || prev.State != StateResubmit || prev.Kind != r.Kind || prev.Requester.ID != who.ID {
			return r, false, fmt.Errorf("%w: resubmit_of %s: not a request of yours denied for refining", ErrInvalid, r.ResubmitOf)
		}
	}
	if err := a.h.Policy.Askable(ctx, r); err != nil {
		a.audit(ctx, r, "refused", &Decision{Verdict: Deny, Reason: err.Error(), By: "policy"})
		return r, false, &Denied{Reason: err.Error()}
	}
	// After the checks that refuse an ask: a refused one never holds a
	// fingerprint (fingerprint.go). Recorded only once filed for a person.
	if r.Fingerprint, err = a.fps.pick(now, who.ID, nil); err != nil {
		return r, false, err
	}
	// A standing policy never enrolls: a new key, or new names, always
	// reach a person, whatever the embedder's Policy says. Nor does it
	// sign a product: a signature outlives every request and cannot be
	// narrowed (productsign.go).
	// Nor does it approve what no SERVER-HELD key covers (a run whose
	// covering key is external, a permit or profile grant no server key's
	// scope covers): only the person's ceremony can sign it (keys.go); a
	// standing Deny holds.
	// Nor does it ever admit a proposal (proposal.go): each one reaches a
	// person, whatever the embedder's Policy says; a standing Deny holds.
	if r.Kind != KindEnroll && r.Kind != KindReplace && r.Kind != KindSign {
		if d, ok := a.h.Policy.Standing(ctx, r); ok && !(d.Verdict == Approve && (r.Kind == KindProposal || a.standingCannotSign(ctx, r, d))) {
			if d.By == "" {
				d.By = "policy"
			}
			// Pending only for a moment, but pending: it must not share a
			// fingerprint either (a code for the other could approve it
			// before the standing answer lands).
			if err := a.createUniqueFingerprint(ctx, &r, now, false, nil); err != nil {
				return r, false, resubmitGone(r, err)
			}
			a.danglingResubmit(ctx, &r)
			a.audit(ctx, r, "asked", nil)
			if err := a.decide(ctx, r.ID, d, "standing"); err != nil {
				return r, false, err
			}
			got, err := a.get(ctx, r.ID)
			return got, false, err
		}
	}
	limit, overall, perKind, enrollCap := a.maxWaiting(ctx, who), a.maxWaitingOverall(ctx), a.maxWaitingForKind(ctx, r.Kind), a.maxPendingEnrolls()
	mineKindLimit := a.maxWaitingFor(ctx, who, r.Kind)
	for attempt := 0; ; attempt++ {
		err := a.createUniqueFingerprint(ctx, &r, now, true, func(pending []Request) error {
			mine, mineKind, enrolls, all, kind := 0, 0, 0, 0, 0
			for _, w := range pending {
				if settle(&w, now) {
					continue // expired: the next read persists it
				}
				if sameAsk(w, r) {
					return errMerge{w.ID}
				}
				// Enrollments have their own cap (MaxPendingEnrolls), and
				// are not in the overall count: counted there, runs that
				// filled the overall cap left a new host no way to enroll,
				// though no enrollment was waiting at all.
				// Sign requests are a pool of their own too (the KindSign
				// limit): counted there, 16 waiting runs under an
				// embedder's overall cap of 16 blocked every release.
				isEnroll := w.Kind == KindEnroll || w.Kind == KindReplace
				switch {
				case isEnroll:
					enrolls++
				case w.Kind != KindSign:
					all++
				}
				if w.Kind == r.Kind {
					kind++
				}
				if isEnroll && r.Enroll != nil && w.Enroll.Name == r.Enroll.Name {
					return fmt.Errorf("%w: an enrollment of %s is waiting already", ErrConflict, r.Enroll.Name)
				}
				// A requester's signs are its own pool too: out of its
				// total, under its KindSign limit.
				if w.Requester.ID == who.ID {
					if w.Kind != KindSign {
						mine++
					}
					if w.Kind == r.Kind {
						mineKind++
					}
				}
			}
			if r.Kind != KindSign && limit != noCap && mine >= limit {
				return fmt.Errorf("%w: %d waiting from %s", ErrTooMany, mine, who.Label())
			}
			if mineKindLimit != noCap && mineKind >= mineKindLimit {
				return fmt.Errorf("%w: %d %s requests waiting from %s", ErrTooMany, mineKind, r.Kind, who.Label())
			}
			// Counted to the end of the loop, so a merge found later in
			// pending still wins over this limit.
			if r.Enroll == nil && r.Kind != KindSign && overall != noCap && all >= overall {
				return fmt.Errorf("%w: %d waiting in all", ErrTooMany, all)
			}
			if perKind != noCap && kind >= perKind {
				return fmt.Errorf("%w: %d %s requests waiting", ErrTooMany, kind, r.Kind)
			}
			if r.Enroll != nil && enrollCap != noCap && enrolls >= enrollCap {
				return fmt.Errorf("%w: %d enrollments waiting", ErrTooMany, enrolls)
			}
			return nil
		})
		var m errMerge
		if errors.As(err, &m) {
			merged, err := a.merge(ctx, m.id, who, r)
			if errors.Is(err, ErrConflict) && attempt < 3 {
				continue // decided meanwhile: ask afresh
			}
			return merged, err == nil, err
		}
		if err != nil {
			return r, false, resubmitGone(r, err)
		}
		break
	}
	a.danglingResubmit(ctx, &r)
	a.audit(ctx, r, "asked", nil)
	if err := a.h.Approver.Notify(ctx, r); err != nil {
		// Nobody was told: the request must not hold a slot or wait for a
		// decision that cannot come.
		_ = a.h.Store.Update(ctx, r.ID, func(cur *Request) error {
			if cur.State == StatePending {
				cur.State, cur.Ended = StateExpired, a.now()
			}
			return nil
		})
		a.signal(r.ID)
		a.audit(ctx, r, "unnotified", &Decision{Reason: err.Error()})
		// The hook's words are the embedder's (a push service's URL, a
		// mail relay's answer): audited above, never sent to the requester.
		return r, false, hookFailure(err, "the approver could not be told")
	}
	got, err := a.get(ctx, r.ID)
	return got, false, err
}

// createUniqueFingerprint is Store.CreateIf with check, and r's
// fingerprint unique among the pending requests the store holds, checked
// under the store's lock (after check: a merge or a limit answers first),
// and redrawn when another holds it (fingerprint.go). keep: r is filed
// for a person, and its fingerprint is quarantined once it is created.
func (a *Authority) createUniqueFingerprint(ctx context.Context, r *Request, now time.Time, keep bool, check func([]Request) error) error {
	for range 8 {
		err := a.h.Store.CreateIf(ctx, *r, func(pending []Request) error {
			if check != nil {
				if err := check(pending); err != nil {
					return err
				}
			}
			for _, w := range pending {
				if w.Fingerprint == r.Fingerprint {
					return errFingerprintTaken
				}
			}
			return nil
		})
		if !errors.Is(err, errFingerprintTaken) {
			if err == nil && keep {
				a.fps.keep(r.Fingerprint, r.Requester.ID, now)
			}
			return err
		}
		taken := map[string]bool{}
		if ps, lerr := a.h.Store.List(ctx, Filter{State: StatePending}); lerr == nil {
			for _, w := range ps {
				taken[w.Fingerprint] = true
			}
		}
		fp, err := a.fps.pick(now, r.Requester.ID, func(fp string) bool { return taken[fp] })
		if err != nil {
			return err
		}
		r.Fingerprint = fp
	}
	return fmt.Errorf("%w: no free fingerprint", ErrTooMany)
}

// resubmitGone is CreateIf's refusal of a refinement whose original the
// store no longer holds (a Sweep deleted it after open checked it): the
// requester's ErrInvalid, as if the check had run after the sweep.
func resubmitGone(r Request, err error) error {
	if r.ResubmitOf != "" && errors.Is(err, ErrNotFound) {
		return fmt.Errorf("%w: resubmit_of %s: the original was removed meanwhile: ask afresh", ErrInvalid, r.ResubmitOf)
	}
	return err
}

// danglingResubmit is the fallback for a Store whose CreateIf does not
// refuse a missing original (Store.CreateIf): r is stored, so if its
// original is gone now, its link is re-pointed as Sweep re-points one
// (ResubmitOf "", OriginalRemoved), and the page says "original removed"
// rather than linking into a hole.
func (a *Authority) danglingResubmit(ctx context.Context, r *Request) {
	if r.ResubmitOf == "" {
		return
	}
	if _, err := a.h.Store.Get(ctx, r.ResubmitOf); !errors.Is(err, ErrNotFound) {
		return
	}
	orig := r.ResubmitOf
	if a.h.Store.Update(ctx, r.ID, func(cur *Request) error {
		if cur.ResubmitOf != orig {
			return ErrConflict
		}
		cur.ResubmitOf, cur.OriginalRemoved = "", true
		return nil
	}) == nil {
		r.ResubmitOf, r.OriginalRemoved = "", true
	}
}

// merge adds who to waiting request id's askers. A sign ask that states
// the file's SHA-256 or size the waiting one left unknown fills it in
// (fillFile); one that no longer matches (a racing merge filled another
// value) is ErrConflict, and the caller asks afresh.
func (a *Authority) merge(ctx context.Context, id string, who Requester, r Request) (Request, error) {
	var merged Request
	err := a.h.Store.Update(ctx, id, func(cur *Request) error {
		if cur.State != StatePending {
			return ErrConflict
		}
		if cur.Kind == KindSign && cur.Sign != nil && r.Sign != nil {
			if !cur.Sign.same(*r.Sign) {
				return ErrConflict
			}
			s := cur.Sign.fillFile(*r.Sign)
			cur.Sign = &s
		}
		if !cur.visibleTo(who) {
			cur.Askers = append(cur.Askers, Asker{Requester: who, Ctx: r.Ctx})
		}
		merged = *cur
		return nil
	})
	if err != nil {
		return merged, err
	}
	a.audit(ctx, merged, "merged", nil)
	return merged, nil
}

// granted is the approved value of dimension dim, or def.
func (r Request) granted(dim, def string) string {
	for _, c := range r.Granted {
		if c.Dimension == dim {
			return c.Approved
		}
	}
	return def
}

// visibleTo reports whether who asked r (or was merged into it).
func (r Request) visibleTo(who Requester) bool {
	if r.Requester.ID == who.ID {
		return true
	}
	for _, x := range r.Askers {
		if x.Requester.ID == who.ID {
			return true
		}
	}
	return false
}

// deniedOf is the *Denied of a rejected or resubmit request.
func deniedOf(r Request) error {
	d := &Denied{Request: r.ID, Resubmit: r.State == StateResubmit}
	if r.Decision != nil {
		d.Reason = r.Decision.Reason
	}
	return d
}

// ── deciding ──

// Decide records a person's decision on request id: decide-once, within
// its deadline, a Resubmit with a reason, and any narrowing within the
// ask. It wakes every waiter. The embedder vouches for d.By.
func (a *Authority) Decide(ctx context.Context, id string, d Decision) error {
	return a.decide(ctx, id, d, "decided")
}

// MaxDecidedBy caps Decision.By: a label in the Store and every Audit
// event, shown on a page.
const MaxDecidedBy = 200

// errStale is decide's "the request changed between the read and the
// write": read again and redo the checks.
var errStale = errors.New("trust: the request changed meanwhile")

func (a *Authority) decide(ctx context.Context, id string, d Decision, action string) error {
	return a.decideWith(ctx, id, d, action, nil, nil)
}

// decideWith is decide; signed, when not nil, is the signature file an
// embedder's ceremony made (Signed): verified here instead of signing;
// granted, when not nil, is a run grant's canon and signature the same
// way (Granted).
func (a *Authority) decideWith(ctx context.Context, id string, d Decision, action string, signed []byte, granted *grantedSig) error {
	switch d.Verdict {
	case Approve, Deny:
	case Resubmit:
		if strings.TrimSpace(d.Reason) == "" {
			return ErrNeedReason
		}
	default:
		return fmt.Errorf("%w: verdict %q", ErrInvalid, d.Verdict)
	}
	// The reason and the approver's name are shown to the requester and
	// on pages, as the context is: the same shape checks (length, no
	// control or bidi characters), and one that looks like a key is
	// refused (reason.go): it would leave with the decision.
	var err error
	if d.Reason, err = CheckDecisionReason(d.Reason); err != nil {
		return err
	}
	if d.By, err = checkLine("decided by", d.By, MaxDecidedBy); err != nil {
		return err
	}
	if d.Key, err = checkLine("signing key", d.Key, MaxKeyID); err != nil {
		return err
	}
	if d.Verdict != Approve && len(d.Narrowed) > 0 {
		return fmt.Errorf("%w: only an approval narrows", ErrInvalid)
	}
	var proposalSig []byte
	// Every hook a decision needs (Policy.NeedsFresh, a signing key, Hosts
	// for an enrollment) runs HERE, outside Store.Update, on a read of
	// the request; the Update then applies the result only if the request
	// is still that version (else read and check again). A hook called
	// inside an Update's callback runs under the Store's lock: an
	// embedder whose Hosts or Policy reads the Store (one database, one
	// lock) deadlocked on its own decision.
	var out Request
	var uerr error
	settledHere := false
	for attempt := 0; ; attempt++ {
		pre, err := a.get(ctx, id)
		if err != nil {
			return err
		}
		now := a.now()
		var dr grantDraft
		var sig, productSig []byte
		if signed != nil && pre.Kind != KindSign && pre.Kind != KindProposal {
			return fmt.Errorf("%w: %s is a %s request: Signed approves a sign request", ErrInvalid, id, pre.Kind)
		}
		if err := checkDecisionKey(pre, d); err != nil {
			return err
		}
		if pre.Kind == KindProposal && len(d.Narrowed) > 0 {
			return fmt.Errorf("%w: %s is a proposal: it is admitted exactly as proposed or not at all (approve or deny; no narrowing)", ErrInvalid, id)
		}
		if granted != nil && pre.Kind != KindRun {
			return fmt.Errorf("%w: %s is a %s request: Granted approves a run", ErrInvalid, id, pre.Kind)
		}
		if pre.State == StatePending {
			if err := checkNarrowing(pre.asked(), d.Narrowed); err != nil {
				return err
			}
			if d.Verdict == Approve && action != "standing" {
				if err := a.checkFresh(ctx, pre, d); err != nil {
					return err
				}
			}
			if d.Verdict == Approve {
				switch pre.Kind {
				case KindRun:
					// The grant is the drafted one (Draft), signed here,
					// outside the Store's lock, by the key it names (an
					// external one answers ErrExternal); or the embedder's
					// ceremony signed it already (ApproveSigned), and its
					// bytes and signature are checked here instead.
					if granted != nil {
						if dr, err = a.checkGranted(ctx, pre, d, granted, now); err != nil {
							return fmt.Errorf("trust: %s's grant: %w", id, err)
						}
						sig = granted.sig
					} else {
						if dr, err = a.draft(ctx, pre, d, now); err != nil {
							return err
						}
						if sig, err = dr.key.sign(DomainGrant, dr.canon); err != nil {
							return fmt.Errorf("trust: signing the grant of %s: %w", id, err)
						}
					}
				case KindPermit, KindGrant:
					// Signed at the claim, by a server-held key only: an
					// approval no such key covers would never be claimable.
					if _, err := a.claimKey(ctx, pre, d); err != nil {
						return fmt.Errorf("trust: approving %s: %w", id, err)
					}
				case KindSign:
					// The approval signs: the signer runs here, outside the
					// Store's lock. Or the embedder's ceremony signed
					// already (Signed): its file is verified here instead.
					if signed != nil {
						if err := a.verifySigned(ctx, pre, signed); err != nil {
							return fmt.Errorf("trust: %s's signature for %s: %w", id, pre.Sign.Product, err)
						}
						productSig = signed
					} else if productSig, err = a.signProduct(ctx, pre); err != nil {
						return fmt.Errorf("trust: signing %s: %w", pre.Sign.Product, err)
					}
				case KindProposal:
					// The admission: the proposal key signs the canon
					// fixed at the ask, here outside the Store's lock; or
					// the embedder's ceremony signed it (Admit), checked
					// here instead.
					if pre.Proposal == nil {
						return fmt.Errorf("%w: %s holds no proposal", ErrInvalid, id)
					}
					if signed != nil {
						if err := a.verifyAdmitted(pre, signed); err != nil {
							return err
						}
						proposalSig = signed
					} else if proposalSig, err = a.signProposal(pre); err != nil {
						return err
					}
				case KindEnroll, KindReplace:
					// Re-checked NOW: a stale request must not enroll a name or
					// key taken since, nor replace a key that changed since.
					// Hosts.Put checks it again, atomically (PutConflict).
					if err := a.checkEnroll(ctx, *pre.Enroll, pre.Kind == KindReplace); err != nil {
						return err
					}
				}
			}
		}
		uerr = a.h.Store.Update(ctx, id, func(r *Request) error {
			if r.Version != pre.Version {
				return errStale
			}
			if settle(r, now) {
				settledHere = true
				out = *r
				return nil
			}
			if r.State == StateExpired && r.Decision == nil {
				out = *r
				return nil // persist the expiry (or it expired undecided): reported below
			}
			if r.State != StatePending {
				return fmt.Errorf("%w: %s is %s: a request is decided once", ErrConflict, id, r.State)
			}
			r.Decision, r.Decided = &d, now
			switch d.Verdict {
			case Deny:
				r.State, r.Ended = StateRejected, now
			case Resubmit:
				r.State, r.Ended = StateResubmit, now
			case Approve:
				r.State = StateApproved
				// What was approved, beside what was asked: the ask fields
				// never change, so a follow-up claim is matched against the
				// ask as made, and fulfilment reads Granted.
				r.Granted = applyNarrowing(r.asked(), d.Narrowed)
				switch r.Kind {
				case KindRun:
					r.GrantCanon, r.GrantSig, r.GrantExpires = dr.canon, sig, dr.expires
					r.GrantFrom, r.GrantNonce = dr.from, dr.nonce
				case KindSign:
					signed := *r.Sign
					signed.Signature = productSig
					r.Sign = &signed
				case KindProposal:
					p := *r.Proposal
					p.Signature = proposalSig
					r.Proposal = &p
				case KindEnroll, KindReplace:
					r.State, r.Ended = StateClaimed, now // the Put below is the whole effect
				}
			}
			out = *r
			return nil
		})
		if errors.Is(uerr, errStale) && attempt < 5 {
			continue
		}
		if errors.Is(uerr, errStale) {
			return fmt.Errorf("%w: %s kept changing while it was decided", ErrConflict, id)
		}
		break
	}
	if uerr != nil {
		return uerr
	}
	a.signal(id)
	if out.State == StateExpired {
		if settledHere {
			a.audit(ctx, out, "expired", nil) // a.get audits the expiries it settles
		}
		return fmt.Errorf("%w: %s was not decided in time", ErrExpired, id)
	}
	a.audit(ctx, out, action, &d)
	if d.Verdict == Approve {
		switch out.Kind {
		case KindEnroll, KindReplace:
			rec := *out.Enroll
			rec.Enrolled, rec.Owner = a.now(), false
			// Put is the compare-and-swap (PutConflict under the Hosts'
			// lock): a racing approval that took a name, an alias or the
			// key since checkEnroll is refused here, and the request then
			// says so rather than "claimed" (enrolled).
			if err := a.h.Hosts.Put(ctx, rec); err != nil {
				_ = a.h.Store.Update(ctx, id, func(r *Request) error {
					r.State, r.Ended = StateError, a.now()
					r.Refusal = "not enrolled: " + err.Error()
					return nil
				})
				a.signal(id)
				a.audit(ctx, out, "enroll_refused", &Decision{Reason: err.Error()})
				return fmt.Errorf("trust: storing the host: %w", err)
			}
			a.audit(ctx, out, "enrolled", nil)
		case KindRun:
			if rid, err := a.h.Runner.Submit(ctx, out); err == nil && rid != "" {
				_ = a.h.Store.Update(ctx, id, func(r *Request) error { r.RunnerID = rid; return nil })
			}
		}
	}
	return nil
}

// ── claiming an approval (secret, permit, grant) ──

// claim is the follow-up: request id must be who's, ask the same as want
// (else ErrConflict: an approval for one ask never claims another), be
// approved and unclaimed; it becomes claimed, once. A sign request's
// signature is handed out again (again reports it: audited "reclaimed").
func (a *Authority) claim(ctx context.Context, who Requester, id string, want Request) (out Request, again bool, err error) {
	if err := checkRequester(who); err != nil {
		return out, false, err
	}
	err = a.h.Store.Update(ctx, id, func(r *Request) error {
		if r.Requester.ID != who.ID {
			return ErrNotFound // not yours: as if absent
		}
		probe := want
		probe.Requester = who
		if !sameAsk(*r, probe) {
			return fmt.Errorf("%w: the follow-up does not match request %s", ErrConflict, id)
		}
		if settle(r, a.now()) {
			out = *r
			return nil
		}
		out = *r
		switch r.State {
		case StateApproved:
			r.State, r.Ended = StateClaimed, a.now()
			out = *r
			return nil
		case StateClaimed:
			if r.Kind == KindSign {
				again = true
				return nil // a signature is handed out again, the same bytes (ClaimSign)
			}
			return fmt.Errorf("%w: request %s was claimed already: an approval is claimed once", ErrConflict, id)
		}
		return nil // pending, rejected, resubmit, expired: reported below
	})
	if err != nil {
		return out, false, err
	}
	if out.State == StateExpired {
		a.signal(id)
		a.audit(ctx, out, "expired", nil)
	}
	return out, again, nil
}

// outcome turns a request that is not claimable into the caller's answer:
// still pending, denied, or expired.
func (a *Authority) outcome(r Request) (Pending, error) {
	switch r.State {
	case StatePending:
		return Pending{ID: r.ID, URL: a.url(r), Fingerprint: r.Fingerprint}, nil
	case StateRejected, StateResubmit:
		return Pending{}, deniedOf(r)
	case StateExpired:
		return Pending{}, fmt.Errorf("%w: request %s", ErrExpired, r.ID)
	case StateRevoked, StateWithdrawn:
		return Pending{}, fmt.Errorf("%w: request %s was %s", ErrGone, r.ID, r.State)
	}
	return Pending{}, fmt.Errorf("%w: request %s is %s", ErrConflict, r.ID, r.State)
}

// ask is the shared shape of AskSecret, AskPermit and AskGrant: open (or
// follow up on request), and once claimed, fulfil.
func (a *Authority) ask(ctx context.Context, who Requester, want Request, expiresIn Seconds, request string) (Request, Pending, error) {
	var r Request
	var err error
	if want.Ctx, err = checkContext(want.Ctx); err != nil {
		return r, Pending{}, err
	}
	if request == "" {
		if r, err = a.open(ctx, who, want, time.Duration(expiresIn)); err != nil {
			return r, Pending{}, err
		}
		if r.State == StatePending {
			return r, Pending{ID: r.ID, URL: a.url(r), Fingerprint: r.Fingerprint}, nil
		}
		request = r.ID
	}
	r, again, err := a.claim(ctx, who, request, want)
	if err != nil {
		return r, Pending{}, err
	}
	if r.State != StateClaimed {
		p, err := a.outcome(r)
		return r, p, err
	}
	if again {
		a.audit(ctx, r, "reclaimed", nil)
		return r, Pending{}, nil
	}
	a.audit(ctx, r, "claimed", nil)
	return r, Pending{}, nil
}

// AskSecret asks for a secret for host h, or, with request, claims the
// approved one. A Pending with an ID means wait (Wait) and ask again with
// the same q and that id.
func (a *Authority) AskSecret(ctx context.Context, who Requester, q SecretAsk, request string) (Secret, Pending, error) {
	if q.Ref == "" || len(q.Ref) > MaxRef || !printable(q.Ref, false) || len(q.Exec) > MaxCtxField || !printable(q.Exec, false) {
		return Secret{}, Pending{}, fmt.Errorf("%w: a secret ask needs a ref of at most %d bytes (and an exec of at most %d)", ErrInvalid, MaxRef, MaxCtxField)
	}
	r, p, err := a.ask(ctx, who, Request{Kind: KindSecret, Ref: q.Ref, Exec: q.Exec, Ctx: q.Ctx}, q.ExpiresIn, request)
	if err != nil || p.ID != "" {
		return Secret{}, p, err
	}
	vals, exp, err := a.h.Secrets.Get(ctx, r.Ref, who, r.Ctx.Box)
	if err != nil {
		// The store's words (a vault path, a backend's error) go to the
		// Audit; the requester reads which secret, and the sentinel.
		a.recordInternal(ctx, who, "secret "+r.Ref, err)
		return Secret{}, Pending{}, hookFailure(err, "secret "+r.Ref+": the secret store could not answer")
	}
	return Secret{Values: vals, Expires: exp, Request: r.ID}, Pending{}, nil
}

// AskPermit asks for a permit for host h (see AskSecret for request).
func (a *Authority) AskPermit(ctx context.Context, who Requester, q PermitAsk, request string) (Permit, Pending, error) {
	aud, err := NormalizeAud(q.Aud)
	if err != nil {
		return Permit{}, Pending{}, err
	}
	if _, err := NormalizePath(q.Path); err != nil {
		return Permit{}, Pending{}, err
	}
	if err := checkMethod(q.Method); err != nil {
		return Permit{}, Pending{}, err
	}
	if q.TTL <= 0 || q.TTL > MaxPermitTTL {
		return Permit{}, Pending{}, fmt.Errorf("%w: ttl %v: 0 < ttl <= %v", ErrInvalid, q.TTL, MaxPermitTTL)
	}
	r, p, err := a.ask(ctx, who, Request{Kind: KindPermit, Aud: aud, Method: q.Method, Path: q.Path, TTL: q.TTL, Ctx: q.Ctx}, q.ExpiresIn, request)
	if err != nil || p.ID != "" {
		return Permit{}, p, err
	}
	now := a.now()
	path := r.granted("permit.path", r.Path)
	ttl, err := time.ParseDuration(r.granted("ttl", r.TTL.String()))
	if err != nil {
		return Permit{}, Pending{}, err
	}
	b := PermitBody{V: 2, Kind: "permit", ID: randomHex(16), Aud: r.Aud, Method: r.Method, Path: path, Box: r.Ctx.Box,
		For: r.Ctx.For, NotBefore: now.UTC().Format(time.RFC3339), NotAfter: now.Add(ttl).UTC().Format(time.RFC3339), Nonce: randomHex(16)}
	k, err := a.pick(ctx, b.subject(), "")
	if err != nil {
		return Permit{}, Pending{}, err
	}
	b.Key = k.id
	hdr, err := signPermitWith(k, b)
	if err != nil {
		return Permit{}, Pending{}, err
	}
	return Permit{Header: hdr, Body: b}, Pending{}, nil
}

// AskGrant asks for a profile grant for host h (see AskSecret for
// request). Its Expiry is capped by Hooks.MaxGrantTTL (default
// DefaultMaxGrantTTL, 24h).
//
// The signed grant's scope is the box alone (ProfileGrantBody.Box; a
// layer's Scope "box:<id>"): it names no host. A box id is the scope's
// whole identity, so a host that reuses another host's box id, or two
// hosts that share one trust key and mint the same id, would each honour
// the other's grant. Box ids must be unique across every host that pins
// this trust key (isolation's are random), and a verifier that knows its
// host should hold the grant to boxes it made.
func (a *Authority) AskGrant(ctx context.Context, who Requester, q GrantAsk, request string) (Grant, Pending, error) {
	if len(q.Diff) == 0 || len(q.Diff) > 64 || q.Expiry <= 0 {
		return Grant{}, Pending{}, fmt.Errorf("%w: a grant ask needs a diff and an expiry", ErrInvalid)
	}
	if m := a.maxGrantTTL(); m > 0 && q.Expiry > m {
		return Grant{}, Pending{}, fmt.Errorf("%w: a grant's expiry %v: at most %v (Hooks.MaxGrantTTL)", ErrInvalid, q.Expiry, m)
	}
	diff := make([]Change, len(q.Diff))
	for i, c := range q.Diff {
		if c.Dimension == "" || c.Dimension == "ttl" || c.Kind == "" || len(c.Dimension)+len(c.Ask) > MaxRef || !printable(c.Dimension+c.Ask, false) {
			return Grant{}, Pending{}, fmt.Errorf("%w: change %d: a dimension (not ttl) and a kind", ErrInvalid, i)
		}
		c.Approved = ""
		diff[i] = c
	}
	r, p, err := a.ask(ctx, who, Request{Kind: KindGrant, Diff: diff, Expiry: q.Expiry, Reason: q.Reason, ResubmitOf: q.ResubmitOf, Ctx: q.Ctx}, q.ExpiresIn, request)
	if err != nil || p.ID != "" {
		return Grant{}, p, err
	}
	exp, err := time.ParseDuration(r.granted("ttl", r.Expiry.String()))
	if err != nil {
		return Grant{}, Pending{}, err
	}
	var changes []Change
	for _, c := range r.Granted {
		if c.Dimension != "ttl" {
			changes = append(changes, c)
		}
	}
	// Signed at the claim, as a permit is: the host that asked, the box,
	// who it is for, what was approved and the window, under DomainProfile.
	b := profileBody(r, changes, exp)
	k, err := a.pick(ctx, b.subject(), "")
	if err != nil {
		return Grant{}, Pending{}, err
	}
	b.Key = k.id
	signed, err := signProfileWith(k, b)
	if err != nil {
		return Grant{}, Pending{}, fmt.Errorf("trust: signing the profile grant: %w", err)
	}
	expires, _ := time.Parse(time.RFC3339, b.NotAfter)
	return Grant{Request: r.ID, Changes: changes, Expires: expires, Signed: signed}, Pending{}, nil
}

// ── runs ──

// RequestRun files a run request for who (or merges it into an
// identical waiting one, whoever asked: every asker is listed). It
// returns at once; Wait follows it.
func (a *Authority) RequestRun(ctx context.Context, who Requester, q LiftAsk) (Request, error) {
	r, _, err := a.RequestRunMerged(ctx, who, q)
	return r, err
}

// RequestRunMerged is RequestRun, and whether the ask was merged into an
// identical waiting run (another asker's, or who's own earlier one): the
// returned request is then that one, with who among its Askers, each
// asker's own context kept (View.AskerContexts).
func (a *Authority) RequestRunMerged(ctx context.Context, who Requester, q LiftAsk) (Request, bool, error) {
	if q.Args == nil {
		q.Args = []string{}
	}
	if q.Secrets == nil {
		q.Secrets = []string{}
	}
	if err := CheckRunFields(q.Script, q.Host, q.RunAs, q.Args, q.Secrets); err != nil {
		return Request{}, false, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return a.openMerged(ctx, who, Request{Kind: KindRun, Reason: q.Reason, ResubmitOf: q.ResubmitOf, Ctx: q.Ctx, TTL: a.grantTTL(),
		Run: &RunSpec{Host: q.Host, RunAs: q.RunAs, Script: q.Script, ScriptSHA256: ScriptSHA256(q.Script), Args: q.Args, Secrets: q.Secrets}}, time.Duration(q.ExpiresIn))
}

// Get is request id with its deadlines settled, for an APPROVER: the
// approval page, `trust pending`. It checks no requester: the embedder
// authenticated the person (an owner, a passkey) before it calls this.
// Never serve it to a requester; Status is theirs.
func (a *Authority) Get(ctx context.Context, id string) (Request, error) { return a.get(ctx, id) }

// Status is request id as who may see it.
func (a *Authority) Status(ctx context.Context, who Requester, id string) (Request, error) {
	if err := checkRequester(who); err != nil {
		return Request{}, err
	}
	r, err := a.get(ctx, id)
	if err != nil {
		return r, err
	}
	if !who.owner() && !r.visibleTo(who) {
		return Request{}, ErrNotFound
	}
	return r, nil
}

// Wait blocks until request id is no longer in state from, or max passes
// (at most MaxWait; 0 is MaxWait), or ctx ends, and returns it as it is.
func (a *Authority) Wait(ctx context.Context, who Requester, id string, from State, within time.Duration) (Request, error) {
	if mw := a.maxWait(); within <= 0 || within > mw {
		within = mw
	}
	t := time.NewTimer(within)
	defer t.Stop()
	// The request is read before anything is watched: an id that is not
	// there (or not who's) costs no entry.
	if r, err := a.Status(ctx, who, id); err != nil || r.State != from {
		return r, err
	}
	for {
		ch, release, err := a.watch(id)
		if err != nil {
			return Request{}, err
		}
		r, err := a.Status(ctx, who, id)
		if err != nil || r.State != from {
			release()
			return r, err
		}
		// Wake at the request's own deadline too, so an expiry is seen.
		// Each iteration's timer is stopped at its end, never deferred to
		// the function's.
		var dt *time.Timer
		var dl <-chan time.Time
		if d := r.deadline(); !d.IsZero() {
			dt = time.NewTimer(max(d.Sub(a.now())+time.Millisecond, time.Millisecond))
			dl = dt.C
		}
		var done bool
		select {
		case <-ch:
		case <-dl:
		case <-t.C:
			done = true
		case <-ctx.Done():
			err = ctx.Err()
		}
		if dt != nil {
			dt.Stop()
		}
		release()
		if done || err != nil {
			return r, err
		}
	}
}

// deadline is when r's current state expires (zero: never).
func (r Request) deadline() time.Time {
	switch r.State {
	case StatePending:
		return r.Expires
	case StateApproved:
		if r.Kind == KindRun {
			return r.GrantExpires
		}
		if signHeld(r) {
			return time.Time{}
		}
		return r.Decided.Add(ClaimWindow)
	case StateRunning:
		return r.Claimed.Add(r.resultWait())
	}
	return time.Time{}
}

// RunClaim is what a target gets for an approved run (wire §4's claim
// response): the grant, its signature, the script, the result token.
type RunClaim struct {
	Grant       string `json:"grant"`     // base64 canonical bytes
	Signature   string `json:"signature"` // base64
	Script      string `json:"script"`
	ResultToken string `json:"result_token"`
	// Secrets is the run's secrets by name, fetched from SecretStore for
	// the claiming host at claim time. They travel only inside the
	// securelink link and never touch the Store or Audit; trust exec
	// refuses a claim whose names differ from the signed grant's.
	Secrets map[string]string `json:"secrets,omitempty"`
	// Sealed is the run's secrets the SecretStore holds sealed to the
	// claiming host's link key (SealedSecretStore, sealed.go): boxes trust
	// cannot open, checked here to name that host's key; trust exec opens
	// each with its key before it records the grant as used. Secrets,
	// Sealed and OutOfBand are disjoint, and together the grant's names
	// exactly, which exec checks.
	Sealed map[string]SealedSecret `json:"sealed,omitempty"`
	// SecretsOutOfBand says the claim carries NO secret values on purpose:
	// a vouched claim (ClaimRunVouched), whose target is the old exec that
	// reads its own secrets_dir and matches the names against the signed
	// grant itself. An empty Secrets with this unset means the run has none.
	SecretsOutOfBand bool `json:"secrets_out_of_band,omitempty"`
	// OutOfBand names the run's secrets the embedder chose to send no
	// value for (Hooks.RunSecretsOutOfBand): the target reads each itself
	// (trust exec: its secrets_dir). Secrets holds the rest; together they
	// are the grant's names exactly, which exec checks.
	OutOfBand []string `json:"out_of_band,omitempty"`
	// KeyLists is the chain of published key lists after the version the
	// host last reported (keylist.go "following the chain"), oldest first,
	// at most MaxKeyListChain (More: the rest at the next claim), handed out
	// with every claim so a host picks them up at its next one: trust exec
	// accepts them in order, each checked by the pins the one before gave,
	// BEFORE it verifies this claim's grant, so a grant signed by a key the
	// chain adds runs in the same claim. nil: none newer, or the host never
	// reported its pins.
	KeyLists *KeyChain `json:"key_lists,omitempty"`
}

// ClaimOptions is what the claimer says it can do.
type ClaimOptions struct {
	// OpenSealed: the claimer opens sealed boxes (RunClaim.Sealed). trust
	// exec sends it (wire run.claim "sealed": true) from the build that
	// learned them. A claim without it is never handed a box: a run with a
	// sealed secret is refused (ErrConflict, "update trust exec"), because
	// an exec from before boxes, handed one with no plaintext beside it,
	// takes the claim for the old value-less one and reads secrets_dir:
	// whatever file sits there, unversioned, reported as a success. Fail
	// closed instead, and update the host before it gets sealed secrets.
	OpenSealed bool
	// Exec is what the claiming exec says it is (wire run.claim "exec";
	// trust exec sends ExecVersion and its GOARCH): Hooks.ClaimPolicy
	// decides by it. ExecInfo{} is an exec from before v0.56, which sent
	// none. Refused (ErrInvalid) when it is not a short label.
	Exec ExecInfo
}

// ClaimRun is the target's claim of run id: h must answer to the run's
// host (its securelink key is enrolled under that name), the run approved
// and its grant unexpired; it becomes running, once. The result token goes
// only to the claimer.
// o says what the claimer can open and which exec it is (ClaimOptions):
// Hooks.ClaimPolicy, when set, decides by o.Exec before anything is spent
// (ErrUnsupportedExec).
func (a *Authority) ClaimRun(ctx context.Context, h HostRecord, id string, o ClaimOptions) (RunClaim, error) {
	if err := o.Exec.check(); err != nil {
		return RunClaim{}, err
	}
	who := HostRequester(h)
	// The values first, so a claim that cannot have them claims nothing;
	// they are held only here and in the reply.
	var oob []string
	var sealed map[string]SealedSecret
	ss, _ := a.h.Secrets.(SealedSecretStore)
	hostKey := securelink.KeyID(h.Pub[:])
	fetch := func(pre Request) (map[string]string, error) {
		secrets := map[string]string{}
		oob, sealed = nil, nil
		for _, name := range pre.Run.Secrets {
			if a.h.RunSecretsOutOfBand != nil && a.h.RunSecretsOutOfBand(ctx, pre, name) {
				oob = append(oob, name) // the target has it: no value is fetched or sent
				continue
			}
			if ss != nil {
				box, ok, err := a.sealedFor(ctx, ss, id, name, who, hostKey)
				if err != nil {
					return nil, err
				}
				if ok && !o.OpenSealed {
					return nil, fmt.Errorf("%w: run %s: secret %s is sealed, and this host's trust exec does not say it can open sealed secrets: update trust exec on %s", ErrConflict, id, name, h.Name)
				}
				if ok {
					if sealed == nil {
						sealed = map[string]SealedSecret{}
					}
					sealed[name] = box
					continue
				}
			}
			vals, _, err := a.h.Secrets.Get(ctx, name, who, "")
			if err != nil {
				a.recordInternal(ctx, who, "run "+id+": secret "+name, err)
				return nil, hookFailure(err, "run "+id+": secret "+name+": the secret store could not answer")
			}
			v, ok := vals[name]
			if !ok && len(vals) == 1 {
				for _, only := range vals {
					v, ok = only, true
				}
			}
			if !ok {
				return nil, fmt.Errorf("trust: run %s: secret %s has no single value", id, name)
			}
			secrets[name] = v
		}
		return secrets, nil
	}
	policy := func(pre Request) error { return a.claimPolicy(ctx, h, o.Exec, pre) }
	c, err := a.claimRun(ctx, h.Name, h.answersTo, "", policy, fetch, id)
	if err != nil {
		return c, err
	}
	c.OutOfBand = oob
	c.Sealed = sealed
	c.SecretsOutOfBand = len(oob) > 0 && len(c.Secrets) == 0 && len(sealed) == 0
	c.KeyLists = a.claimList(ctx, who)
	return c, nil
}

// sealedFor is run id's secret name sealed for the claiming host (ok), or
// not sealed for it (!ok: the caller fetches plaintext), or the claim's
// failure. A box must name the claimer's link key hostKey and be well
// formed: trust cannot open it, but it can refuse to hand a host a box
// that host cannot open, before the claim spends anything. An old-key box
// is the store's word (SealedToOldKeyError) and its text reaches the host:
// it says what the person must do. Any other failure is audited in full
// and answered as hookFailure.
func (a *Authority) sealedFor(ctx context.Context, ss SealedSecretStore, id, name string, who Requester, hostKey string) (SealedSecret, bool, error) {
	box, err := ss.GetSealed(ctx, name, who)
	var old *SealedToOldKeyError
	switch {
	case errors.Is(err, ErrSecretNotSealed):
		return SealedSecret{}, false, nil
	case errors.As(err, &old):
		a.recordInternal(ctx, who, "run "+id+": secret "+name, err)
		return SealedSecret{}, false, fmt.Errorf("%w: run %s: %s", ErrConflict, id, old.Error())
	case err != nil:
		a.recordInternal(ctx, who, "run "+id+": sealed secret "+name, err)
		return SealedSecret{}, false, hookFailure(err, "run "+id+": secret "+name+": the secret store could not answer")
	}
	if box.KeyID != hostKey {
		err = fmt.Errorf("%w: run %s: secret %s is sealed to %s, not to this host's key %s", ErrConflict, id, name, box.KeyID, hostKey)
	} else if _, _, cerr := box.check(); cerr != nil {
		err = fmt.Errorf("%w: run %s: secret %s: %v", ErrConflict, id, name, cerr)
	}
	if err != nil {
		a.recordInternal(ctx, who, "run "+id+": sealed secret "+name, err) // the store handed out a box this host cannot open
		return SealedSecret{}, false, err
	}
	return box, true, nil
}

// claimStateErr is why run id in state st cannot be claimed, as one of
// three answers a target acts on differently: ErrNotYet (pending: wait
// and claim again), ErrClaimed (running, or claimed: it is someone's,
// never run it), ErrGone (finished, denied, revoked, withdrawn or
// expired: drop it; an
// expired grant is also ErrExpired). ErrConflict is no longer all three.
func claimStateErr(id string, st State) error {
	switch st {
	case StatePending:
		return fmt.Errorf("%w: run %s is pending: not approved yet", ErrNotYet, id)
	case StateRunning, StateClaimed:
		return fmt.Errorf("%w: run %s is %s: a grant is claimed once", ErrClaimed, id, st)
	case StateExpired:
		return fmt.Errorf("%w: %w: run %s's grant expired before it was claimed", ErrGone, ErrExpired, id)
	}
	return fmt.Errorf("%w: run %s is %s: nothing to claim", ErrGone, id, st)
}

// MaxVouchHow caps ClaimRunVouched's how: it is a label in the Store and
// every Audit event of the run, not a document.
const MaxVouchHow = 200

// vouchedMarker checks how and makes the marker a vouched claim carries.
func vouchedMarker(how string) (string, error) {
	if how == "" || len(how) > MaxVouchHow {
		return "", fmt.Errorf("%w: how a vouched host was authenticated must be 1..%d bytes", ErrInvalid, MaxVouchHow)
	}
	for _, c := range how {
		if c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("%w: how a vouched host was authenticated has a control character", ErrInvalid)
		}
	}
	return "vouched: " + how, nil
}

// ClaimRunVouched is the CUT-OVER claim: the embedder states it
// authenticated host name (answering to names too) by its own means, how
// (e.g. "ed25519 host key (cut-over)"), because hz still runs the OLD
// trust exec, which proves itself with an Ed25519 host key, not a
// securelink key. TODO(cut-over): delete this, ReportRunVouched and
// RunClaim.SecretsOutOfBand once hz runs agentkit's cmd/trust.
//
// It takes no HostRecord and no key ON PURPOSE: a made-up Pub would be
// stored and audited as if it were a pinned identity. The claim is
// recorded as ClaimedBy name with Vouched "vouched: <how>" on the request
// and in every Audit event, so a reader sees whose word it rests on.
//
// Every other check is ClaimRun's, by the same code: the run's host must
// be name or one of names, the run approved and unexpired, and the claim
// one Store.Update, once. It returns NO secret values and never calls the
// SecretStore (SecretsOutOfBand): the old exec reads its own secrets and
// matches them against the signed grant, so a SecretStore that cannot
// supply a run's secrets does not block a vouched claim.
//
// Hooks.ClaimPolicy is NOT called: a vouched claim has no HostRecord to
// hand it (a made-up one is what the paragraph above refuses), and its
// exec is by definition the old one, ExecInfo{}, so a policy retiring
// pre-v0.56 execs would refuse every cut-over claim. The embedder calling
// this has already decided, in its own code, that this host may claim:
// that decision is the policy here.
func (a *Authority) ClaimRunVouched(ctx context.Context, name string, names []string, how string, id string) (RunClaim, error) {
	marker, err := vouchedMarker(how)
	if err != nil {
		return RunClaim{}, err
	}
	if !ValidHostName(name) || !HostNameRE.MatchString(name) {
		return RunClaim{}, fmt.Errorf("%w: host name %q", ErrInvalid, name)
	}
	if len(names) > MaxCtxHosts {
		return RunClaim{}, fmt.Errorf("%w: at most %d more names", ErrInvalid, MaxCtxHosts)
	}
	for _, n := range names {
		if !ValidHostName(n) || !HostNameRE.MatchString(n) {
			return RunClaim{}, fmt.Errorf("%w: host name %q", ErrInvalid, n)
		}
	}
	answers := HostRecord{Name: name, Names: slices.Clone(names)}.answersTo
	c, err := a.claimRun(ctx, name, answers, marker, nil, nil, id)
	if err != nil {
		return RunClaim{}, err
	}
	c.SecretsOutOfBand = true
	return c, nil
}

// claimRun is both claims: claimer is the name recorded as ClaimedBy,
// answers whether it answers to a run's host, vouched the marker of a
// vouched claim ("" for a securelink one), policy the embedder's say
// (Hooks.ClaimPolicy; nil: none), fetch the secret values (nil: none are
// sent). The host match is checked twice: before fetch, so a stranger's
// claim never reads a secret, and inside the Update, so the check and the
// claim are one compare-and-swap. policy runs between the checks of the
// run as read and fetch: it learns of no run that is not this host's
// approved one, and its refusal comes before a secret is read or a state
// changes.
func (a *Authority) claimRun(ctx context.Context, claimer string, answers func(string) bool, vouched string,
	policy func(Request) error, fetch func(Request) (map[string]string, error), id string) (RunClaim, error) {
	pre, err := a.get(ctx, id)
	if err != nil || pre.Kind != KindRun {
		return RunClaim{}, ErrNotFound
	}
	if !answers(pre.Run.Host) {
		return RunClaim{}, fmt.Errorf("%w: run %s is for host %s; %s does not answer to it", ErrForbidden, id, pre.Run.Host, claimer)
	}
	if pre.State != StateApproved {
		return RunClaim{}, claimStateErr(id, pre.State)
	}
	if policy != nil {
		if err := policy(pre); err != nil {
			return RunClaim{}, err
		}
	}
	var secrets map[string]string
	if fetch != nil {
		if secrets, err = fetch(pre); err != nil {
			return RunClaim{}, err
		}
	}
	token := randomHex(32)
	th := sha256.Sum256([]byte(token))
	var out Request
	err = a.h.Store.Update(ctx, id, func(r *Request) error {
		if r.Kind != KindRun || !answers(r.Run.Host) {
			return ErrNotFound
		}
		if settle(r, a.now()) {
			out = *r
			return nil
		}
		if r.State != StateApproved {
			return claimStateErr(id, r.State)
		}
		r.State, r.Claimed, r.ClaimedBy, r.TokenHash = StateRunning, a.now(), claimer, hex.EncodeToString(th[:])
		r.Vouched = vouched
		out = *r
		return nil
	})
	if err != nil {
		return RunClaim{}, err
	}
	a.signal(id)
	if out.State == StateExpired {
		a.audit(ctx, out, "expired", nil)
		return RunClaim{}, claimStateErr(id, StateExpired)
	}
	a.audit(ctx, out, "claimed", nil)
	a.noteClaim(ctx, claimer)
	c := RunClaim{Grant: base64.StdEncoding.EncodeToString(out.GrantCanon), Signature: base64.StdEncoding.EncodeToString(out.GrantSig),
		Script: out.Run.Script, ResultToken: token}
	if len(secrets) > 0 {
		c.Secrets = secrets
	}
	return c, nil
}

// ReportRun is the target's result for run id, with the token its claim
// returned (finish-once). It keys on the claimer's NAME and the token, so
// it also takes the result of a vouched claim by that name: the token,
// handed only to the claimer, is the proof either way.
func (a *Authority) ReportRun(ctx context.Context, h HostRecord, id, token string, res LiftResult) error {
	return a.report(ctx, h.Name, "", id, token, res)
}

// ReportRunVouched is the result of a vouched claim (ClaimRunVouched),
// for an embedder whose old-exec host has no HostRecord: name and the
// token, as ReportRun, and how, which must be the claim's own (the same
// "vouched: <how>" marker), so the report rests on the same word the
// claim did and a securelink claim is never reported this way.
// TODO(cut-over): delete with ClaimRunVouched once hz runs agentkit's
// cmd/trust.
func (a *Authority) ReportRunVouched(ctx context.Context, name, how, id, token string, res LiftResult) error {
	marker, err := vouchedMarker(how)
	if err != nil {
		return err
	}
	return a.report(ctx, name, marker, id, token, res)
}

// report checks the claimer's name and token, and with vouched the
// claim's marker, then finishes the run once.
func (a *Authority) report(ctx context.Context, name, vouched, id, token string, res LiftResult) error {
	th := sha256.Sum256([]byte(token))
	want := hex.EncodeToString(th[:])
	return a.finish(ctx, id, res, func(r *Request) error {
		if r.ClaimedBy != name || subtle.ConstantTimeCompare([]byte(r.TokenHash), []byte(want)) != 1 {
			return fmt.Errorf("%w: not the result token of run %s's claim", ErrForbidden, id)
		}
		if vouched != "" && r.Vouched != vouched {
			return fmt.Errorf("%w: run %s was not claimed as %q", ErrForbidden, id, vouched)
		}
		return nil
	})
}

// Finished records a run's result from the embedder's own path (a Runner
// that ran it): finish-once, like ReportRun, without the token.
func (a *Authority) Finished(ctx context.Context, id string, res LiftResult) error {
	return a.finish(ctx, id, res, nil)
}

// MaxOutput is the most of each stream a result keeps (trust's 64 KiB).
const MaxOutput = 64 << 10

// MaxResultError caps a result's Error, as the streams are capped: a
// target's report is stored and shown, and an uncapped field is a way
// to put megabytes into the Store.
const MaxResultError = 4 << 10

// checkSecretVersions refuses a report's SecretVersions that names a
// secret the run does not have, or a version longer than a box may carry:
// the map is stored and audited, so it is held to what exec could have
// opened.
func checkSecretVersions(r Request, vs map[string]string) error {
	if len(vs) == 0 {
		return nil
	}
	var names []string
	if r.Run != nil {
		names = r.Run.Secrets
	}
	for n, v := range vs {
		if !slices.Contains(names, n) {
			return fmt.Errorf("%w: secret_versions names %q, not a secret of run %s", ErrInvalid, n, r.ID)
		}
		if len(v) > MaxSealedVersion {
			return fmt.Errorf("%w: secret_versions: %s's version is over %d bytes", ErrInvalid, n, MaxSealedVersion)
		}
	}
	return nil
}

func (a *Authority) finish(ctx context.Context, id string, res LiftResult, check func(*Request) error) error {
	var out Request
	err := a.h.Store.Update(ctx, id, func(r *Request) error {
		if r.Kind != KindRun && r.Kind != KindProposal {
			return ErrNotFound
		}
		if check != nil {
			if err := check(r); err != nil {
				return err
			}
		}
		if r.State != StateRunning {
			return fmt.Errorf("%w: run %s is %s: a result is reported once, for a claimed run", ErrConflict, id, r.State)
		}
		if len(res.Stdout) > MaxOutput {
			res.Stdout, res.Truncated = res.Stdout[len(res.Stdout)-MaxOutput:], true
		}
		if len(res.Stderr) > MaxOutput {
			res.Stderr, res.Truncated = res.Stderr[len(res.Stderr)-MaxOutput:], true
		}
		if err := checkSecretVersions(*r, res.SecretVersions); err != nil {
			return err
		}
		if len(res.Error) > MaxResultError {
			res.Error = strings.ToValidUTF8(res.Error[:MaxResultError], "") + " (cut)"
		}
		r.Result, r.Ended = &res, a.now()
		switch {
		case res.Error != "" && res.ExitCode == -1:
			r.State = StateError
		case res.ExitCode != 0 || res.Error != "":
			r.State = StateFailed
		default:
			r.State = StateOK
		}
		out = *r
		return nil
	})
	if err != nil {
		return err
	}
	a.signal(id)
	a.audit(ctx, out, "finished", nil)
	return nil
}

// ── enrollment ──

// Enroll files a request to enroll the link's key linkPub as host name
// (answering to names too), or, with replace, to give an enrolled name a
// new key or new names: a separate kind the approver must show as a
// REPLACEMENT of the old fingerprint and names, never a quiet enrollment.
// The key is the link's authenticated static key, never a field a body
// could set. A key or a name (or alias) held by another host is refused,
// now and again at approval. exec is what the enrolling trust exec says
// it is (ExecInfo{}: an exec before v0.56, or a caller that is no exec),
// kept on the record (HostRecord.Exec) for a page to show.
func (a *Authority) Enroll(ctx context.Context, linkPub [32]byte, name string, names []string, replace bool, expiresIn time.Duration, exec ExecInfo) (Request, error) {
	if err := exec.check(); err != nil {
		return Request{}, err
	}
	if !ValidHostName(name) || !HostNameRE.MatchString(name) {
		return Request{}, fmt.Errorf("%w: host name %q", ErrInvalid, name)
	}
	if len(names) > MaxCtxHosts {
		return Request{}, fmt.Errorf("%w: at most %d more names", ErrInvalid, MaxCtxHosts)
	}
	for _, n := range names {
		if !ValidHostName(n) || !HostNameRE.MatchString(n) || strings.EqualFold(n, name) {
			return Request{}, fmt.Errorf("%w: host name %q", ErrInvalid, n)
		}
	}
	rec := HostRecord{Name: name, Names: slices.Clone(names), Pub: linkPub, Exec: exec} // never an owner over a link
	if replace {
		old, err := a.h.Hosts.LookupName(ctx, name)
		if err != nil || old.Name != name {
			return Request{}, fmt.Errorf("%w: %s is not enrolled: nothing to replace", ErrNotFound, name)
		}
		rec.Previous, rec.PreviousKeyID = old.Fingerprint(), securelink.KeyID(old.Pub[:])
		if old.Pub == linkPub && slices.Equal(old.Names, rec.Names) {
			return Request{}, fmt.Errorf("%w: %s has this key and these names already", ErrConflict, name)
		}
	}
	if err := a.checkEnroll(ctx, rec, replace); err != nil {
		return Request{}, err
	}
	kind := KindEnroll
	if replace {
		kind = KindReplace
	}
	who := Requester{Kind: RequesterHost, ID: securelink.KeyID(linkPub[:]), Name: name + " (unenrolled " + rec.Fingerprint() + ")", Host: &HostRecord{Pub: linkPub}}
	if known, err := a.h.Hosts.Lookup(ctx, linkPub); err == nil {
		who = HostRequester(known)
	}
	r := rec
	return a.open(ctx, who, Request{Kind: kind, Enroll: &r, Ctx: Context{Name: string(kind) + " " + name + " " + rec.Fingerprint()}}, expiresIn)
}

// checkEnroll is whether rec can be stored now: for an enrollment, its
// key and every name it answers to are free; for a replacement, the
// name's current key is still the one rec.Previous names, the new key is
// no other host's, and every alias is free or already this name's.
func (a *Authority) checkEnroll(ctx context.Context, rec HostRecord, replace bool) error {
	if other, err := a.h.Hosts.Lookup(ctx, rec.Pub); err == nil && (!replace || other.Name != rec.Name) {
		return fmt.Errorf("%w: this key is enrolled already, as %s", ErrConflict, other.Name)
	}
	if replace {
		cur, err := a.h.Hosts.LookupName(ctx, rec.Name)
		if err != nil || cur.Name != rec.Name {
			return fmt.Errorf("%w: %s is not enrolled now: nothing to replace", ErrConflict, rec.Name)
		}
		if cur.Fingerprint() != rec.Previous {
			return fmt.Errorf("%w: %s's key is %s now, not %s: this replacement is stale", ErrConflict, rec.Name, cur.Fingerprint(), rec.Previous)
		}
	} else if other, err := a.h.Hosts.LookupName(ctx, rec.Name); err == nil {
		return fmt.Errorf("%w: %s is held by %s (%s); a new key is a replacement", ErrConflict, rec.Name, other.Name, other.Fingerprint())
	}
	for _, n := range rec.Names {
		if other, err := a.h.Hosts.LookupName(ctx, n); err == nil && other.Name != rec.Name {
			return fmt.Errorf("%w: the name %s is held by host %s", ErrConflict, n, other.Name)
		}
	}
	return nil
}

// List is the requests matching f, deadlines settled (an owner's
// `trust pending`, an approval page).
func (a *Authority) List(ctx context.Context, f Filter) ([]Request, error) {
	rs, err := a.h.Store.List(ctx, f)
	if err != nil {
		return nil, err
	}
	out := rs[:0]
	for _, r := range rs {
		s, err := a.get(ctx, r.ID)
		if err != nil {
			continue
		}
		if f.match(s) {
			out = append(out, s)
		}
	}
	return out, nil
}
