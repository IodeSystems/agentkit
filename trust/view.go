package trust

// View is a request as its asker sees it: trust's run view (wire §2), so
// `trust status --json` prints the fields it always did, plus the
// decision fields of wire §5 and the non-run kinds' asks. It never holds
// a value, a signed grant or a token.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iodesystems/agentkit/securelink"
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
	// HostKeys is a run's target host's link key as the Authority knows
	// it (Authority.View, when an enrolled host answers to the run's
	// host; ViewOf has no Hosts): the key a page seals the run's secrets
	// to (SealSecret). A page pins it trust-on-first-use and accepts a
	// change only through an approved replacement naming it (ReplaceKey):
	// a lying trust could hand the page its own key here.
	HostKeys []HostKeyView `json:"host_keys,omitempty"`
	// ReplaceKey is a replacement's (KindReplace) NEW key, with the key id
	// it replaces (OldKeyID): what a page that pinned the old key matches
	// an approved replacement against.
	ReplaceKey *HostKeyView `json:"replace_key,omitempty"`
	// Warnings is Explain: where the requester's claims disagree with
	// what is authenticated. Authority.View adds one per run secret a
	// SealedSecretStore has no box of for the target host (a warning
	// only: the value may be sealed after the approval).
	Warnings []string `json:"warnings,omitempty"`
}

// HostKeyView is a host's link key: its enrolled name, securelink.KeyID
// (SealedSecret.KeyID's form) and securelink.Fingerprint (what a person
// compares). OldKeyID is set on View.ReplaceKey only: the key replaced.
// Exec is the host's trust exec as it said at enrollment (HostRecord.Exec;
// absent: before v0.56), for a page that shows which hosts need an update:
// self-reported, so a label, never a check.
type HostKeyView struct {
	Host        string   `json:"host"`
	KeyID       string   `json:"key_id"`
	Fingerprint string   `json:"fingerprint"`
	OldKeyID    string   `json:"old_key_id,omitempty"`
	Exec        ExecInfo `json:"exec,omitzero"`
}

func hostKeyView(h HostRecord) HostKeyView {
	return HostKeyView{Host: h.Name, KeyID: securelink.KeyID(h.Pub[:]), Fingerprint: h.Fingerprint(), Exec: h.Exec}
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
		if r.Kind == KindReplace {
			k := hostKeyView(*r.Enroll)
			k.OldKeyID = r.Enroll.PreviousKeyID
			v.ReplaceKey = &k
		}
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
	if r.Kind == KindRun && r.Run != nil {
		rec, err := a.h.Hosts.LookupName(ctx, r.Run.Host)
		if r.ClaimedBy == "" {
			v.HostKeyed = err == nil
		}
		if err == nil {
			v.HostKeys = []HostKeyView{hostKeyView(rec)}
			if r.State == StatePending || r.State == StateApproved {
				v.Warnings = append(v.Warnings, a.unsealedWarnings(ctx, r, rec)...)
			}
		}
	}
	return v
}

// unsealedWarnings is a warning per secret of run r that the
// SealedSecretStore (if Hooks.Secrets is one) holds no box of for host
// rec's key: its claim would send the plaintext value, or fail on an old
// box. Only a warning, never a refusal: the page may seal it after the
// approval. A secret sent out of band, or a store error, warns nothing.
func (a *Authority) unsealedWarnings(ctx context.Context, r Request, rec HostRecord) []string {
	ss, ok := a.h.Secrets.(SealedSecretStore)
	if !ok {
		return nil
	}
	var out []string
	who := HostRequester(rec)
	for _, name := range r.Run.Secrets {
		if a.h.RunSecretsOutOfBand != nil && a.h.RunSecretsOutOfBand(ctx, r, name) {
			continue
		}
		_, err := ss.GetSealed(ctx, name, who)
		var old *SealedToOldKeyError
		switch {
		case errors.Is(err, ErrSecretNotSealed):
			out = append(out, fmt.Sprintf("secret %s is not sealed to %s's key %s: a claim now gets the plaintext value from the secret store, if it has one", name, rec.Name, securelink.KeyID(rec.Pub[:])))
		case errors.As(err, &old):
			out = append(out, fmt.Sprintf("%s: a claim now fails", old.Error()))
		}
	}
	return out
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
