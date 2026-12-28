package trust

// View is a request as its asker sees it: trust's run view (wire §2), so
// `trust status --json` prints the fields it always did, plus the
// decision fields of wire §5 and the non-run kinds' asks. It never holds
// a value, a signed grant or a token.

import (
	"context"
	"time"
)

// View is the asker's view of a request.
type View struct {
	ID  string `json:"id"`
	URL string `json:"url"`
	// Fingerprint is the request's (fingerprint.go): every place that
	// shows a request to a person shows it beside what is asked, and an
	// approval that needs a fresh code gives it with the code.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Fresh is what approving this pending request needs from the person,
	// by the Authority's Policy: "code+fingerprint", "code", or "" (none,
	// or not pending). Set by Authority.View only (ViewOf has no Policy).
	Fresh        string   `json:"fresh,omitempty"`
	State        State    `json:"state"`
	Kind         Kind     `json:"kind"`
	From         string   `json:"from"`
	Reason       string   `json:"reason,omitempty"`
	Host         string   `json:"host,omitempty"`
	RunAs        string   `json:"run_as,omitempty"`
	Args         []string `json:"args"`
	Secrets      []string `json:"secrets"`
	Script       string   `json:"script,omitempty"`
	ScriptSHA256 string   `json:"script_sha256,omitempty"`
	Unusual      int      `json:"unusual_chars"`
	Created      string   `json:"created"`
	Expires      string   `json:"expires"`
	GrantExpires string   `json:"grant_expires,omitempty"`
	// GrantDraft is a PENDING run's drafted grant (Authority.Draft),
	// the canonical bytes an external signer signs: unsigned, so not a
	// grant anyone can run. Empty until drafted, and once decided.
	GrantDraft   []byte `json:"grant_draft,omitempty"`
	ApprovedBy   string `json:"approved_by,omitempty"`
	RevokedBy    string `json:"revoked_by,omitempty"`
	ClaimedFrom  string `json:"claimed_from,omitempty"`
	ClaimVouched string `json:"claim_vouched,omitempty"` // "vouched: <how>": the claim rests on the embedder's word (cut-over)
	// HostKeyed: a run whose claim rests on the host's own pinned key. For
	// a claimed run, a securelink claim (not vouched); for an unclaimed
	// one (Authority.View), that an enrolled host answers to its host
	// name, so only that key can claim it. False for a vouched claim, a
	// run no enrolled host answers to, and every other kind.
	HostKeyed bool        `json:"host_keyed"`
	Result    *LiftResult `json:"result,omitempty"`
	// Refusal is Request.Refusal: why an approved enrollment or
	// replacement was not stored. Never set for a run (its failure is
	// Result).
	Refusal string `json:"refusal,omitempty"`

	Decision       string `json:"decision,omitempty"` // approved | denied | resubmit
	DecisionReason string `json:"decision_reason,omitempty"`
	DecidedBy      string `json:"decided_by,omitempty"`
	ResubmitOf     string `json:"resubmit_of,omitempty"`
	// OriginalRemoved: the request this one refined was swept
	// (Request.OriginalRemoved); a page shows "original removed" where
	// it would link resubmit_of.
	OriginalRemoved bool `json:"original_removed,omitempty"`

	Ref    string   `json:"ref,omitempty"`
	Aud    string   `json:"aud,omitempty"`
	Method string   `json:"method,omitempty"`
	Path   string   `json:"path,omitempty"`
	Box    string   `json:"box,omitempty"`
	For    string   `json:"for,omitempty"`
	Diff   []Change `json:"diff,omitempty"`
	// Asked is what a decision may narrow, each with its Kind and Ask
	// (a permit's path and ttl, a grant's diff and ttl): `trust decide
	// --narrow D=V` restates the one it narrows from here.
	Asked []Change `json:"asked,omitempty"`
	// Askers names every requester merged into a run request.
	Askers []string `json:"askers,omitempty"`
	// AskerContexts is each asker's own account (its context as it asked),
	// in Askers' order: merged askers keep theirs, not only the first's.
	AskerContexts []AskerView `json:"asker_contexts,omitempty"`
	// Merged, on RequestRun's answer only: this ask joined an identical
	// waiting run rather than filing a new one.
	Merged bool `json:"merged,omitempty"`
	// Enroll is an enrollment's or replacement's host, its names first
	// and prominent: each is a name it will claim runs for.
	Enroll *EnrollView `json:"enroll,omitempty"`
	// Sign is a sign request's artifact and key: what the person signs.
	Sign *SignView `json:"sign,omitempty"`
	// Proposal is a proposal's action, its args pretty-printed and its
	// summary (escaped already), and the bytes its approval signs. The
	// call is Aud, Method and Path above.
	Proposal *ProposalView `json:"proposal,omitempty"`
	// Warnings is Explain: where the requester's claims disagree with
	// what is authenticated.
	Warnings []string `json:"warnings,omitempty"`
}

// AskerView is one asker as a page shows it.
type AskerView struct {
	From    string  `json:"from"`
	Context Context `json:"context"`
}

// EnrollView is the host an enrollment would store.
type EnrollView struct {
	Name        string   `json:"name"`
	Names       []string `json:"names"` // every name it will answer to
	Fingerprint string   `json:"fingerprint"`
	Previous    string   `json:"previous,omitempty"` // a replacement: the key it replaces
}

// SignView is a sign request as a page shows it: the product, version,
// file, hash and trusted comment, the key that signs, and whether the
// approval signed it yet. Signed stays true once it is: an approved sign
// request holds its signature until Sweep, and never turns "expired"
// (State is approved until its asker claims it, then claimed).
type SignView struct {
	Product string `json:"product"`
	// Version is "" when the ask gave none; a page shows "-".
	Version string `json:"version"`
	File    string `json:"file,omitempty"`
	// FileSHA256 and FileSize are the REQUESTER's statement of the file's
	// SHA-256 and size (0: not given), shown to help the person recognize
	// the artifact. NOT trusted: the signature covers Prehash only, and
	// nothing checks that they describe the same file. A page should say
	// "as the requester states it".
	FileSHA256 string `json:"file_sha256,omitempty"`
	FileSize   int64  `json:"file_size,omitempty"`
	Prehash    string `json:"prehash"` // BLAKE2b-512, hex: what is signed
	Comment    string `json:"comment"`
	KeyID      string `json:"key_id"`
	Signed     bool   `json:"signed"`
}

// unusual counts characters in a script that are not printable ASCII, tab
// or newline (trust's unusual_chars: the page flags them).
func unusual(s string) int {
	n := 0
	for _, c := range s {
		if (c < 0x20 && c != '\n' && c != '\t') || c > 0x7e {
			n++
		}
	}
	return n
}

func rfc(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// View.Fresh's values.
const (
	FreshCodeAndFingerprint = "code+fingerprint"
	FreshCodeOnly           = "code"
)

// ViewOf is r as its asker sees it, its page at url.
func ViewOf(r Request, url string) View {
	v := View{ID: r.ID, URL: url, Fingerprint: r.Fingerprint, State: r.State, Kind: r.Kind, From: r.Requester.Label(), Reason: r.Reason,
		Args: []string{}, Secrets: []string{}, Created: rfc(r.Created), Expires: rfc(r.Expires),
		GrantExpires: rfc(r.GrantExpires), ClaimedFrom: r.ClaimedBy, RevokedBy: r.RevokedBy, ClaimVouched: r.Vouched, Result: r.Result, Refusal: r.Refusal,
		ResubmitOf: r.ResubmitOf, OriginalRemoved: r.OriginalRemoved, Ref: r.Ref, Aud: r.Aud, Method: r.Method, Path: r.Path, Box: r.Ctx.Box, For: r.Ctx.For, Diff: r.Diff}
	if r.Kind == KindRun && r.State == StatePending && len(r.GrantSig) == 0 {
		v.GrantDraft = r.GrantCanon
	}
	if r.Run != nil {
		v.Host, v.RunAs, v.Script, v.ScriptSHA256 = r.Run.Host, r.Run.RunAs, r.Run.Script, r.Run.ScriptSHA256
		v.Args, v.Secrets, v.Unusual = append(v.Args, r.Run.Args...), append(v.Secrets, r.Run.Secrets...), unusual(r.Run.Script)
	}
	if r.Decision != nil {
		v.DecisionReason, v.DecidedBy = r.Decision.Reason, r.Decision.By
		switch r.Decision.Verdict {
		case Approve:
			v.Decision, v.ApprovedBy = "approved", r.Decision.By
		case Deny:
			v.Decision = "denied"
		case Resubmit:
			v.Decision = "resubmit"
		}
	}
	v.Asked = r.asked()
	v.HostKeyed = r.Kind == KindRun && r.ClaimedBy != "" && r.Vouched == ""
	for _, a := range r.Askers {
		v.Askers = append(v.Askers, a.Requester.Label())
		v.AskerContexts = append(v.AskerContexts, AskerView{From: a.Requester.Label(), Context: a.Ctx})
	}
	if r.Enroll != nil {
		v.Enroll = &EnrollView{Name: r.Enroll.Name, Names: append([]string{r.Enroll.Name}, r.Enroll.Names...),
			Fingerprint: r.Enroll.Fingerprint(), Previous: r.Enroll.Previous}
	}
	if r.Sign != nil {
		s := r.Sign
		v.Sign = &SignView{Product: s.Product, Version: s.Version, File: s.File, FileSHA256: s.FileSHA256, FileSize: s.FileSize,
			Prehash: s.Prehash, Comment: s.Comment, KeyID: s.KeyID, Signed: len(s.Signature) > 0}
	}
	if r.Proposal != nil {
		v.Proposal = proposalView(r)
	}
	v.Warnings = Explain(r)
	return v
}

// View is request r as its asker sees it. An unclaimed run is HostKeyed
// when an enrolled host answers to its host name (Hosts.LookupName). ctx
// reaches the embedder's hooks (Policy for Fresh, Hosts for HostKeyed): an
// embedder's hook may do I/O, and it should run under the caller's deadline.
func (a *Authority) View(ctx context.Context, r Request) View {
	v := ViewOf(r, a.url(r))
	if r.State == StatePending {
		v.Fresh = a.FreshNeed(ctx, r)
	}
	if r.Kind == KindRun && r.ClaimedBy == "" {
		_, err := a.h.Hosts.LookupName(ctx, r.Run.Host)
		v.HostKeyed = err == nil
	}
	return v
}

// FreshNeed is what a person's Approve of pending r needs, as View.Fresh
// says it: "" (no code), FreshCodeOnly, or FreshCodeAndFingerprint. It asks
// only the Policy (no host lookup), so an approval UI can label its prompt
// without building a whole View (dun asked, v0.55.0-rc.1).
func (a *Authority) FreshNeed(ctx context.Context, r Request) string {
	switch fresh, bound := a.freshNeed(ctx, r); {
	case bound:
		return FreshCodeAndFingerprint
	case fresh:
		return FreshCodeOnly
	}
	return ""
}
