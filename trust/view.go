package trust

// View is a request as its asker sees it: trust's run view (wire §2), so
// `trust status --json` prints the fields it always did, plus the
// decision fields of wire §5 and the non-run kinds' asks. It never holds
// a value, a grant or a token.

import "time"

// View is the asker's view of a request.
type View struct {
	ID           string      `json:"id"`
	URL          string      `json:"url"`
	State        State       `json:"state"`
	Kind         Kind        `json:"kind"`
	From         string      `json:"from"`
	Reason       string      `json:"reason,omitempty"`
	Host         string      `json:"host,omitempty"`
	RunAs        string      `json:"run_as,omitempty"`
	Args         []string    `json:"args"`
	Secrets      []string    `json:"secrets"`
	Script       string      `json:"script,omitempty"`
	ScriptSHA256 string      `json:"script_sha256,omitempty"`
	Unusual      int         `json:"unusual_chars"`
	Created      string      `json:"created"`
	Expires      string      `json:"expires"`
	GrantExpires string      `json:"grant_expires,omitempty"`
	ApprovedBy   string      `json:"approved_by,omitempty"`
	ClaimedFrom  string      `json:"claimed_from,omitempty"`
	ClaimVouched string      `json:"claim_vouched,omitempty"` // "vouched: <how>": the claim rests on the embedder's word (cut-over)
	HostKeyed    bool        `json:"host_keyed"`              // only the host's own key can claim it: always, over securelink
	Result       *LiftResult `json:"result,omitempty"`

	Decision       string `json:"decision,omitempty"` // approved | denied | resubmit
	DecisionReason string `json:"decision_reason,omitempty"`
	DecidedBy      string `json:"decided_by,omitempty"`
	ResubmitOf     string `json:"resubmit_of,omitempty"`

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
	// Enroll is an enrollment's or replacement's host, its names first
	// and prominent: each is a name it will claim runs for.
	Enroll *EnrollView `json:"enroll,omitempty"`
	// Warnings is Explain: where the requester's claims disagree with
	// what is authenticated.
	Warnings []string `json:"warnings,omitempty"`
}

// EnrollView is the host an enrollment would store.
type EnrollView struct {
	Name        string   `json:"name"`
	Names       []string `json:"names"` // every name it will answer to
	Fingerprint string   `json:"fingerprint"`
	Previous    string   `json:"previous,omitempty"` // a replacement: the key it replaces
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

// ViewOf is r as its asker sees it, its page at url.
func ViewOf(r Request, url string) View {
	v := View{ID: r.ID, URL: url, State: r.State, Kind: r.Kind, From: r.Requester.Label(), Reason: r.Reason,
		Args: []string{}, Secrets: []string{}, Created: rfc(r.Created), Expires: rfc(r.Expires),
		GrantExpires: rfc(r.GrantExpires), ClaimedFrom: r.ClaimedBy, ClaimVouched: r.Vouched, HostKeyed: true, Result: r.Result,
		ResubmitOf: r.ResubmitOf, Ref: r.Ref, Aud: r.Aud, Method: r.Method, Path: r.Path, Box: r.Ctx.Box, For: r.Ctx.For, Diff: r.Diff}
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
	for _, a := range r.Askers {
		v.Askers = append(v.Askers, a.Requester.Label())
	}
	if r.Enroll != nil {
		v.Enroll = &EnrollView{Name: r.Enroll.Name, Names: append([]string{r.Enroll.Name}, r.Enroll.Names...),
			Fingerprint: r.Enroll.Fingerprint(), Previous: r.Enroll.Previous}
	}
	v.Warnings = Explain(r)
	return v
}

// View is request r as its asker sees it.
func (a *Authority) View(r Request) View { return ViewOf(r, a.url(r.ID)) }
