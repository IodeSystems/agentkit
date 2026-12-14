package trust

// Proposals (KindProposal): a run whose action is the consumer's own
// code. A requester with no model (e.g. a deploy service) proposes ONE
// exact action: a name, its JSON args, and the text a person reads. A
// person approves it, and the approval signs an ADMISSION of exactly that
// action. The requester then claims it once, verifies the admission, runs
// the action itself, and reports the result, so the trusted request has
// an audit trail from the ask to the outcome. trust holds no code of the
// consumer's: the action is a name and args to it, nothing more.
//
// The lifecycle is a run's (grant.go, cmd/trust/exec.go), with the
// requester in the target's place:
//
//	RequestProposal      pending       (a person sees name, args, summary)
//	Decide / Admit       approved      (the admission is signed)
//	ClaimProposal        running       (once, by the requester that filed it)
//	ReportProposal       ok | failed   (once, with the claim's token)
//
// and every step is an Audit event. Revoke (the owner) and Withdraw (the
// requester) work until the claim, as for a run. A claim with no report
// stays running ("claimed, no result yet") until ProposalAsk.ReportWithin
// (0: ResultWait) has passed, then ends error, "claimed, never reported",
// so a consumer that crashed mid-action is visible.
//
// Why not a permit or a product signature: a permit (permit.go) is a
// CAPABILITY, a timed signature for any request to aud, method and path,
// whatever the body. A product signature (productsign.go) is over an
// ARTIFACT, in a product's format. A proposal admits one ACTION, and the
// consumer reports what it did. "Proposal" is what the requester files;
// "admit" is what the approval does to it.
//
// The rules:
//
//   - The ask: Name (one line, at most MaxProposalName bytes, no control
//     or format character), Args (JSON, at most MaxProposalArgs before and
//     after CanonicalJSON, stored canonical), Summary (newlines allowed,
//     CheckText, at most MaxProposalSummary bytes, not trimmed: it is
//     hashed).
//   - The admission (ProposalBody, canonical as a permit's: struct order,
//     no spaces, no HTML escaping) is fixed AT THE ASK and never
//     re-encoded: v, kind, id (the request's), requester (Requester.ID),
//     name, args_sha256 (of the canonical args), summary_sha256 (of the
//     summary's bytes), issued_at, nonce. It has no window: the server's
//     claim window and claim-once bound its use. Signed over
//     DomainProposal‖canon by Keys.ProposalSigner, which may be EXTERNAL
//     (ExternalProposalSigner: Decide(Approve) answers
//     ErrProposalExternal; the embedder's ceremony signs and hands the
//     signature to Admit). Nil, Keys.Signer signs it.
//   - No narrowing: admitted as proposed or not at all (ErrInvalid).
//     Approve, Deny, Resubmit. A Deny's reason reaches the requester
//     verbatim (View.DecisionReason, and the claim's *Denied).
//   - No standing approval: a Standing Approve of a proposal is not taken
//     (a standing Deny still is); PolicyFile refuses a standing rule of
//     kind proposal.
//   - Merging: an identical ask (name, canonical args, summary) from the
//     same requester joins the waiting one; different args never merge.
//
// The consumer's side is two calls, and all the checking is trust's:
//
//   - ClaimProposal(ctx, link, id): claims once and verifies the admission
//     by the proposal key the LINK pins (TrustKeys.Proposal, configured
//     once at Dial, as exec.json pins trust.pub; in process, the
//     Authority's own key), and that the claimed name, args and summary
//     are the signed ones. It returns only the verified action (Admitted,
//     args canonical) and a ReportToken; the consumer never sees a
//     signature, and nothing runs. A claim that does not verify is
//     reported refused at once, so the trail is closed, and returns an
//     error wrapping ErrNotAdmitted.
//   - ReportProposal(ctx, link, token, ProposalResult{OK, Output, Error}):
//     plaintext, stored as given (valid UTF-8, Output at most MaxOutput
//     bytes, Error at most MaxResultError: refused, not cut), escaped
//     wherever it is shown. Once: a second report is ErrConflict.
//
// Between the two the consumer runs the action its own way. (A wrapper
// that claims, runs a func and always reports is in plan/icebox.md.)
//
// The library keeps no used record (exec's /var/lib/trust/used): the
// server's claim is once, and a consumer that must hold even against a
// server that lies records Admitted.Proposal.ID itself before acting.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits on a proposal.
const (
	MaxProposalArgs    = 64 << 10 // bytes, as asked and canonical
	MaxProposalSummary = 8 << 10  // bytes
	MaxProposalName    = 200      // bytes
)

// ProposalAsk proposes one exact action for a person to admit.
type ProposalAsk struct {
	// Name is the action, one line ("environments.apply").
	Name string `json:"name"`
	// Args is the action's arguments, JSON: stored, and named by hash in
	// the admission, in CanonicalJSON form.
	Args json.RawMessage `json:"args"`
	// Summary is the proposal as the person reads it beside the args.
	Summary string `json:"summary"`
	// ReportWithin is how long a claim may go unreported before it ends
	// "claimed, never reported" (0: ResultWait; at most ResultWait).
	ReportWithin time.Duration `json:"report_within,omitempty"`
	Reason       string        `json:"reason,omitempty"`
	ResubmitOf   string        `json:"resubmit_of,omitempty"`
	Ctx          Context       `json:"context"`
}

// ProposalSpec is a proposal request's content, as the Store keeps it.
type ProposalSpec struct {
	Name         string          `json:"name"`
	Args         json.RawMessage `json:"args"` // canonical
	Summary      string          `json:"summary"`
	ReportWithin time.Duration   `json:"report_within,omitempty"`
	// Canon is the ProposalBody's canonical bytes, fixed at the ask: what
	// the approval signs (after DomainProposal).
	Canon []byte `json:"canon,omitempty"`
	// Signature is the admission: Ed25519 over DomainProposal‖Canon by
	// the proposal key, once approved.
	Signature []byte `json:"signature,omitempty"`
}

// ProposalBody is what an admission signs. Field order is the canonical
// order; the encoding is Canonical's.
type ProposalBody struct {
	V             int    `json:"v"`
	Kind          string `json:"kind"` // "proposal"
	ID            string `json:"id"`   // the request's
	Requester     string `json:"requester"`
	Name          string `json:"name"`
	ArgsSHA256    string `json:"args_sha256"`
	SummarySHA256 string `json:"summary_sha256"`
	IssuedAt      string `json:"issued_at"`
	Nonce         string `json:"nonce"`
}

// Canonical is the body's one encoding.
func (p ProposalBody) Canonical() []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		panic(err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// SHA256Hex is the lower-case hex SHA-256 of b: args_sha256 (of the
// canonical args) and summary_sha256 (of the summary's bytes).
func SHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ErrProposalExternal is an external ProposalSigner's answer to Sign, and
// Decide's refusal of an approval of a proposal under one: admit it with
// Authority.Admit over View.Proposal.Canon.
var ErrProposalExternal = errors.New("trust: proposals are signed by the embedder's ceremony: admit it with Authority.Admit over the proposal's canon")

// ErrNotAdmitted wraps ClaimProposal's refusal of a claim whose admission
// does not verify: nothing may run.
var ErrNotAdmitted = errors.New("trust: the admission does not verify: nothing runs")

// ExternalProposalSigner is a Keys.ProposalSigner with only the public
// key: Sign answers ErrProposalExternal, and every admission is Admit.
func ExternalProposalSigner(pub ed25519.PublicKey) crypto.Signer {
	return externalProposal{pub: slices.Clone(pub)}
}

type externalProposal struct{ pub ed25519.PublicKey }

func (e externalProposal) Public() crypto.PublicKey { return e.pub }
func (e externalProposal) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, ErrProposalExternal
}

// ProposalExternal marks the signer external (as GrantExternal does).
func (externalProposal) ProposalExternal() bool { return true }

func isProposalExternal(s crypto.Signer) bool {
	e, ok := s.(interface{ ProposalExternal() bool })
	return ok && e.ProposalExternal()
}

// proposalSigner is the key that signs admissions: Keys.ProposalSigner,
// else Keys.Signer.
func (a *Authority) proposalSigner() crypto.Signer {
	if s := a.h.Keys.ProposalSigner(); s != nil {
		return s
	}
	return a.h.Keys.Signer()
}

// ProposalKey is the public key admissions verify with: what a consumer
// pins for ClaimProposal (KeysInfo.Proposal). It is Keys.ProposalSigner's,
// or Keys.Signer's (SigningKey) when there is none.
func (a *Authority) ProposalKey() ed25519.PublicKey {
	return a.proposalSigner().Public().(ed25519.PublicKey)
}

// checkProposalAsk is q's content, checked for shape, args canonical.
func checkProposalAsk(q ProposalAsk) (Request, error) {
	r := Request{Kind: KindProposal, Reason: q.Reason, ResubmitOf: q.ResubmitOf, Ctx: q.Ctx}
	if q.Name == "" || len(q.Name) > MaxProposalName || strings.TrimSpace(q.Name) != q.Name || !printable(q.Name, false) {
		return r, fmt.Errorf("%w: name: one line of 1..%d bytes, no control or format characters, no spaces around it", ErrInvalid, MaxProposalName)
	}
	if len(q.Summary) > MaxProposalSummary {
		return r, fmt.Errorf("%w: summary: at most %d bytes", ErrInvalid, MaxProposalSummary)
	}
	if err := CheckText(q.Summary); err != nil {
		return r, fmt.Errorf("%w: summary: %v", ErrInvalid, err)
	}
	if len(q.Args) == 0 {
		return r, fmt.Errorf("%w: args: a proposal needs its args (JSON; {} for none)", ErrInvalid)
	}
	if len(q.Args) > MaxProposalArgs {
		return r, fmt.Errorf("%w: args: at most %d bytes", ErrInvalid, MaxProposalArgs)
	}
	canon, err := CanonicalJSON(q.Args)
	if err != nil {
		return r, fmt.Errorf("%w: args: %v", ErrInvalid, err)
	}
	if len(canon) > MaxProposalArgs {
		return r, fmt.Errorf("%w: args: at most %d bytes in canonical form", ErrInvalid, MaxProposalArgs)
	}
	if q.ReportWithin < 0 || q.ReportWithin > ResultWait {
		return r, fmt.Errorf("%w: report_within %v: 0 (the default, %v) up to %v", ErrInvalid, q.ReportWithin, ResultWait, ResultWait)
	}
	r.Proposal = &ProposalSpec{Name: q.Name, Args: canon, Summary: q.Summary, ReportWithin: q.ReportWithin}
	return r, nil
}

// fixProposal sets r's admission canon, at the ask (open: r's id,
// requester and Created are set by then).
func fixProposal(r *Request) {
	s := *r.Proposal
	b := ProposalBody{V: 1, Kind: "proposal", ID: r.ID, Requester: r.Requester.ID, Name: s.Name,
		ArgsSHA256: SHA256Hex(s.Args), SummarySHA256: SHA256Hex([]byte(s.Summary)),
		IssuedAt: r.Created.UTC().Format(time.RFC3339), Nonce: randomHex(16)}
	s.Canon, s.Signature = b.Canonical(), nil
	r.Proposal = &s
}

// resultWait is how long r's claim may go unreported.
func (r Request) resultWait() time.Duration {
	if r.Kind == KindProposal && r.Proposal != nil && r.Proposal.ReportWithin > 0 {
		return r.Proposal.ReportWithin
	}
	return ResultWait
}

// RequestProposal files a proposal for who and returns it, pending (or
// denied by a standing Deny: a standing approval never admits one), or
// the identical waiting one it joined.
func (a *Authority) RequestProposal(ctx context.Context, who Requester, q ProposalAsk) (Request, error) {
	r, err := checkProposalAsk(q)
	if err != nil {
		return r, err
	}
	return a.open(ctx, who, r)
}

// signProposal is the approval's admission over pre's canon by the
// proposal key; an external one answers ErrProposalExternal.
func (a *Authority) signProposal(pre Request) ([]byte, error) {
	s := a.proposalSigner()
	if err := checkKey("a proposal", nil, s); err != nil {
		return nil, err
	}
	sig, err := s.Sign(rand.Reader, append([]byte(DomainProposal), pre.Proposal.Canon...), crypto.Hash(0))
	if errors.Is(err, ErrProposalExternal) {
		return nil, fmt.Errorf("trust: admitting %s: %w", pre.ID, err)
	}
	return sig, err
}

// verifyAdmitted is Admit's check of sig over pre's canon, in decide
// before the Store's Update.
func (a *Authority) verifyAdmitted(pre Request, sig []byte) error {
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(a.ProposalKey(), append([]byte(DomainProposal), pre.Proposal.Canon...), sig) {
		return fmt.Errorf("%w: not the proposal key's (%s) signature over %s's canon", ErrBadSignature, KeyID(a.ProposalKey()), pre.ID)
	}
	return nil
}

// Admit records an approval of proposal request id whose admission the
// embedder's ceremony signed (an external ProposalSigner:
// ErrProposalExternal): canon must be the request's canon byte for byte
// (View.Proposal.Canon, fixed at the ask), and sig the Ed25519
// signature over DomainProposal‖canon by ProposalKey. d is the approval:
// its Verdict Approve, no narrowing, and the rest Decide's (By, Reason,
// Fresh, decide-once, the deadline), in one compare-and-swap
// Store.Update that records the approval and the admission together. A
// bad signature or other bytes is ErrBadSignature, and the request stays
// pending. Admit works for an internal key too.
func (a *Authority) Admit(ctx context.Context, id string, d Decision, canon, sig []byte) error {
	if d.Verdict != Approve {
		return fmt.Errorf("%w: Admit records an approval: a %q is Decide's", ErrInvalid, d.Verdict)
	}
	pre, err := a.get(ctx, id)
	if err != nil {
		return err
	}
	if pre.Kind != KindProposal || pre.Proposal == nil {
		return fmt.Errorf("%w: %s is a %s request: Admit approves a proposal", ErrInvalid, id, pre.Kind)
	}
	if !bytes.Equal(canon, pre.Proposal.Canon) {
		return fmt.Errorf("%w: the bytes signed are not %s's proposal", ErrBadSignature, id)
	}
	if len(sig) == 0 {
		return fmt.Errorf("%w: no signature", ErrBadSignature)
	}
	return a.decideWith(ctx, id, d, "decided", bytes.Clone(sig), nil)
}

// ProposalClaim is a claimed proposal as the wire carries it: the
// admission (base64url(canon) "." base64url(sig), unpadded), the action
// as stored, and the result token. ClaimProposal (the package function)
// checks it; nothing else should read it.
type ProposalClaim struct {
	Admission   string          `json:"admission"`
	Name        string          `json:"name"`
	Args        json.RawMessage `json:"args"`
	Summary     string          `json:"summary"`
	ResultToken string          `json:"result_token"`
}

// proposalClaimErr is why proposal r cannot be claimed.
func proposalClaimErr(r Request) error {
	switch r.State {
	case StatePending:
		return fmt.Errorf("%w: proposal %s waits for a person", ErrNotYet, r.ID)
	case StateRejected, StateResubmit:
		return deniedOf(r)
	case StateRunning:
		return fmt.Errorf("%w: proposal %s was claimed already: a proposal is claimed once", ErrClaimed, r.ID)
	case StateExpired:
		return fmt.Errorf("%w: %w: proposal %s was not claimed in time", ErrGone, ErrExpired, r.ID)
	}
	return fmt.Errorf("%w: proposal %s is %s: nothing to claim", ErrGone, r.ID, r.State)
}

// ClaimProposal is the requester's claim of its approved proposal id,
// once: only who filed it (Requester.ID) claims it, within ClaimWindow of
// the approval; it becomes running, and the result token goes only to
// the claimer. Another's request is ErrNotFound, a pending one ErrNotYet,
// a denied one its *Denied (the person's reason), a claimed one
// ErrClaimed, an expired, revoked or withdrawn one ErrGone. Consumers
// use the package's ClaimProposal, which verifies what this returns.
func (a *Authority) ClaimProposal(ctx context.Context, who Requester, id string) (ProposalClaim, error) {
	if err := checkRequester(who); err != nil {
		return ProposalClaim{}, err
	}
	token := randomHex(32)
	th := sha256.Sum256([]byte(token))
	var out Request
	var cerr error
	err := a.h.Store.Update(ctx, id, func(r *Request) error {
		if r.Requester.ID != who.ID {
			return ErrNotFound // not yours: as if absent
		}
		if r.Kind != KindProposal || r.Proposal == nil {
			return fmt.Errorf("%w: request %s is a %s request, not a proposal", ErrInvalid, id, r.Kind)
		}
		settled := settle(r, a.now())
		out = *r
		if settled || r.State != StateApproved {
			cerr = proposalClaimErr(*r)
			if settled {
				return nil // persist the expiry
			}
			return cerr
		}
		r.State, r.Claimed, r.ClaimedBy, r.TokenHash = StateRunning, a.now(), who.ID, hex.EncodeToString(th[:])
		out = *r
		return nil
	})
	if err != nil {
		return ProposalClaim{}, err
	}
	a.signal(id)
	if cerr != nil {
		a.audit(ctx, out, string(out.State), nil)
		return ProposalClaim{}, cerr
	}
	a.audit(ctx, out, "claimed", nil)
	p := out.Proposal
	return ProposalClaim{Admission: base64.RawURLEncoding.EncodeToString(p.Canon) + "." + base64.RawURLEncoding.EncodeToString(p.Signature),
		Name: p.Name, Args: bytes.Clone(p.Args), Summary: p.Summary, ResultToken: token}, nil
}

// ReportProposal is the claimer's result for proposal id, with the token
// its claim returned: once (ErrConflict after), and in ProposalResult's
// shape (OK with no Error is exit 0; else exit 1; Output in Stdout;
// valid UTF-8 within the caps, or ErrInvalid).
func (a *Authority) ReportProposal(ctx context.Context, who Requester, id, token string, res LiftResult) error {
	if err := checkProposalResult(res); err != nil {
		return err
	}
	th := sha256.Sum256([]byte(token))
	want := hex.EncodeToString(th[:])
	return a.finish(ctx, id, res, func(r *Request) error {
		if r.Kind != KindProposal || r.ClaimedBy != who.ID || subtle.ConstantTimeCompare([]byte(r.TokenHash), []byte(want)) != 1 {
			return fmt.Errorf("%w: not the result token of proposal %s's claim", ErrForbidden, id)
		}
		return nil
	})
}

// ProposalResult is what a consumer did with an admitted proposal, in
// plaintext: OK, its output, and the error when not OK. Stored as given,
// escaped wherever it is shown.
type ProposalResult struct {
	OK     bool   `json:"ok"`
	Output string `json:"output,omitempty"` // at most MaxOutput bytes
	Error  string `json:"error,omitempty"`  // at most MaxResultError bytes; "" when OK
}

func (p ProposalResult) lift() LiftResult {
	if p.OK && p.Error == "" {
		return LiftResult{ExitCode: 0, Stdout: p.Output}
	}
	return LiftResult{ExitCode: 1, Stdout: p.Output, Error: p.Error}
}

// checkProposalResult refuses a report that would not be stored as given.
func checkProposalResult(res LiftResult) error {
	switch {
	case res.ExitCode != 0 && res.ExitCode != 1, res.Stderr != "", res.Truncated:
		return fmt.Errorf("%w: a proposal's result is OK, Output and Error (ProposalResult)", ErrInvalid)
	case res.ExitCode == 0 && res.Error != "":
		return fmt.Errorf("%w: an OK result has no error", ErrInvalid)
	case len(res.Stdout) > MaxOutput || len(res.Error) > MaxResultError:
		return fmt.Errorf("%w: a result's output is at most %d bytes and its error %d", ErrInvalid, MaxOutput, MaxResultError)
	case !utf8.ValidString(res.Stdout) || !utf8.ValidString(res.Error):
		return fmt.Errorf("%w: a result is UTF-8 text", ErrInvalid)
	}
	return nil
}

// ProposalLink is the requester's side of trust for its proposals: a
// *Client, or Authority.ProposalLink in process. Its methods are
// unexported so that the only way to use a claim is ClaimProposal,
// which verifies it.
type ProposalLink interface {
	claimProposal(ctx context.Context, id string) (ProposalClaim, error)
	reportProposal(ctx context.Context, id, token string, res LiftResult) error
	// proposalPin is the admission key claims are verified by.
	proposalPin() (ed25519.PublicKey, error)
}

// ErrNoProposalPin is ClaimProposal's refusal over a Client dialed with
// no TrustKeys.Proposal: there is no key to verify an admission by.
var ErrNoProposalPin = errors.New("trust: no proposal key is pinned: Dial with TrustKeys.Proposal (trust's KeysInfo.Proposal, pinned once)")

func (c *Client) proposalPin() (ed25519.PublicKey, error) {
	if len(c.pin.Proposal) != ed25519.PublicKeySize {
		return nil, ErrNoProposalPin
	}
	return c.pin.Proposal, nil
}

func (c *Client) claimProposal(ctx context.Context, id string) (ProposalClaim, error) {
	var pc ProposalClaim
	return pc, c.Call(ctx, mProposalClaim, idParams{ID: id}, &pc)
}

func (c *Client) reportProposal(ctx context.Context, id, token string, res LiftResult) error {
	return c.Call(ctx, mProposalReport, reportParams{ID: id, Token: token, Result: res}, nil)
}

type localProposals struct {
	a   *Authority
	who Requester
}

func (l localProposals) claimProposal(ctx context.Context, id string) (ProposalClaim, error) {
	return l.a.ClaimProposal(ctx, l.who, id)
}

func (l localProposals) proposalPin() (ed25519.PublicKey, error) { return l.a.ProposalKey(), nil }

func (l localProposals) reportProposal(ctx context.Context, id, token string, res LiftResult) error {
	return l.a.ReportProposal(ctx, l.who, id, token, res)
}

// ProposalLink is who's proposals in process, for an embedder that is
// its own consumer.
func (a *Authority) ProposalLink(who Requester) ProposalLink { return localProposals{a, who} }

// Admitted is a claimed proposal whose admission verified: the action to
// run. Args are canonical (CanonicalJSON): a consumer that checks its own
// body against them canonicalizes its body and compares bytes.
type Admitted struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Args     json.RawMessage `json:"args"`
	Summary  string          `json:"summary"`
	Proposal ProposalBody    `json:"proposal"`
}

// ReportToken is a claim's right to report its result, once.
type ReportToken struct {
	id, token string
}

// ID is the proposal the token reports for.
func (t ReportToken) ID() string { return t.id }

// ParseAdmission checks an admission's signature by pub (the pinned
// proposal key) and that its body is canonical and well formed; it
// returns the body and its canonical bytes.
func ParseAdmission(pub ed25519.PublicKey, admission string) (ProposalBody, []byte, error) {
	var b ProposalBody
	c64, s64, ok := strings.Cut(admission, ".")
	if !ok {
		return b, nil, errors.New("the admission is not canon.sig")
	}
	canon, err1 := base64.RawURLEncoding.DecodeString(c64)
	sig, err2 := base64.RawURLEncoding.DecodeString(s64)
	if err1 != nil || err2 != nil {
		return b, nil, errors.New("the admission is not base64url")
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, append([]byte(DomainProposal), canon...), sig) {
		return b, nil, errors.New("the admission's signature is not the pinned proposal key's")
	}
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return b, nil, fmt.Errorf("the admission: %w", err)
	}
	if dec.More() || !bytes.Equal(b.Canonical(), canon) {
		return b, nil, errors.New("the admission is not in its canonical encoding")
	}
	if b.V != 1 || b.Kind != "proposal" {
		return b, nil, fmt.Errorf("the admission is v%d %q, not a v1 proposal", b.V, b.Kind)
	}
	if !GrantIDRE.MatchString(b.ID) || len(b.Nonce) < 32 || !lowerHex(b.ArgsSHA256, 64) || !lowerHex(b.SummarySHA256, 64) {
		return b, nil, errors.New("the admission's id, nonce or hashes are malformed")
	}
	if _, err := time.Parse(time.RFC3339, b.IssuedAt); err != nil {
		return b, nil, errors.New("the admission's issued_at is malformed")
	}
	return b, canon, nil
}

// verifyClaim is ClaimProposal's check of c for proposal id by pin.
func verifyClaim(pin ed25519.PublicKey, id string, c ProposalClaim) (Admitted, error) {
	b, _, err := ParseAdmission(pin, c.Admission)
	if err != nil {
		return Admitted{}, err
	}
	canon, err := CanonicalJSON(c.Args)
	switch {
	case b.ID != id:
		return Admitted{}, fmt.Errorf("the admission is for %s, not %s", b.ID, id)
	case b.Name != c.Name:
		return Admitted{}, fmt.Errorf("the admission is for %q, not the claimed %q", b.Name, c.Name)
	case err != nil:
		return Admitted{}, fmt.Errorf("the claimed args: %v", err)
	case !bytes.Equal(canon, c.Args) || SHA256Hex(canon) != b.ArgsSHA256:
		return Admitted{}, errors.New("the claimed args are not the admitted args")
	case SHA256Hex([]byte(c.Summary)) != b.SummarySHA256:
		return Admitted{}, errors.New("the claimed summary is not the admitted summary")
	}
	return Admitted{ID: id, Name: c.Name, Args: canon, Summary: c.Summary, Proposal: b}, nil
}

// reportTimeout bounds a report made after ctx was canceled.
const reportTimeout = 30 * time.Second

// detached is ctx's values without its cancel, bounded by reportTimeout:
// a report must reach trust even when the action's ctx was canceled.
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), reportTimeout)
}

// ClaimProposal claims proposal id over link, once, and verifies it by
// the proposal key the link pins (a Client's TrustKeys.Proposal, else
// ErrNoProposalPin before anything is claimed): the admission's
// signature over its canonical bytes, its id, and that the claimed name,
// args (canonical) and summary are the signed ones. It
// returns the verified action and the token to report with; nothing
// runs. A claim that does not verify was claimed all the same, so it is
// reported refused before the error (wrapping ErrNotAdmitted) returns:
// the trail never stays open, and the action never runs.
func ClaimProposal(ctx context.Context, link ProposalLink, id string) (Admitted, ReportToken, error) {
	if !GrantIDRE.MatchString(id) {
		return Admitted{}, ReportToken{}, fmt.Errorf("%w: %q is not a request id", ErrInvalid, id)
	}
	pin, err := link.proposalPin()
	if err != nil {
		return Admitted{}, ReportToken{}, err
	}
	c, err := link.claimProposal(ctx, id)
	if err != nil {
		return Admitted{}, ReportToken{}, err
	}
	ad, verr := verifyClaim(pin, id, c)
	if verr != nil {
		rctx, cancel := detached(ctx)
		defer cancel()
		rerr := link.reportProposal(rctx, id, c.ResultToken, ProposalResult{Error: "refused: " + capText(verr.Error(), MaxResultError)}.lift())
		return Admitted{}, ReportToken{}, errors.Join(fmt.Errorf("%w: proposal %s: %v", ErrNotAdmitted, id, verr), rerr)
	}
	return ad, ReportToken{id: id, token: c.ResultToken}, nil
}

// ReportProposal reports res for the claim t came from: once (a second
// report is ErrConflict), stored as given (valid UTF-8; Output at most
// MaxOutput bytes and Error at most MaxResultError, or ErrInvalid; an OK
// result has no Error).
func ReportProposal(ctx context.Context, link ProposalLink, t ReportToken, res ProposalResult) error {
	if t.id == "" {
		return fmt.Errorf("%w: no claim to report for (ClaimProposal returns the token)", ErrInvalid)
	}
	if res.OK && res.Error != "" {
		return fmt.Errorf("%w: an OK result has no error", ErrInvalid)
	}
	lr := res.lift()
	if err := checkProposalResult(lr); err != nil {
		return err
	}
	return link.reportProposal(ctx, t.id, t.token, lr)
}

// capText is s cut to its first n bytes of valid UTF-8, marked.
func capText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n-len(" (cut)")], "") + " (cut)"
}

// ProposalView is a proposal as a page shows it. Name, Args, Summary and
// the result are ESCAPED already (EscapeLine, EscapeText: a hidden
// character or a look-alike space shows as ‹U+XXXX›), Args pretty-printed
// from the canonical form: print them as they are. Canon is the bytes the
// approval signs (after DomainProposal), for an external ceremony and for
// the device to parse and show.
type ProposalView struct {
	Name          string          `json:"name"`
	Args          string          `json:"args"`
	ArgsSHA256    string          `json:"args_sha256"`
	Summary       string          `json:"summary"`
	SummarySHA256 string          `json:"summary_sha256"`
	Canon         []byte          `json:"canon"`
	Admitted      bool            `json:"admitted"`
	Result        *ProposalResult `json:"result,omitempty"`
}

func proposalView(r Request) *ProposalView {
	s := *r.Proposal
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, s.Args, "", "  "); err != nil {
		pretty.Reset()
		pretty.Write(s.Args)
	}
	v := &ProposalView{Name: EscapeLine(s.Name), Args: EscapeText(pretty.String()), ArgsSHA256: SHA256Hex(s.Args),
		Summary: EscapeText(s.Summary), SummarySHA256: SHA256Hex([]byte(s.Summary)), Canon: bytes.Clone(s.Canon), Admitted: len(s.Signature) > 0}
	if res := r.Result; res != nil {
		v.Result = &ProposalResult{OK: res.ExitCode == 0 && res.Error == "", Output: EscapeText(res.Stdout), Error: EscapeText(res.Error)}
	}
	return v
}
