package trust

// PolicyFile: the local agent's Policy, a standing-policy file a person
// writes. With none, nothing is standing, everything is askable, a person
// decides each request, and every approval needs a fresh TOTP code with
// the request's fingerprint.
//
//	{
//	  "fresh":    {"no_code": ["secret"], "code_only": false},
//	  "standing": [{"kind": "secret", "ref": "GITHUB/token", "host": "laptop"}],
//	  "refuse":   [{"kind": "run", "run_as": "root", "reason": "root runs go through hz's trust"}]
//	}
//
// A rule matches when every field it sets matches; "*" at the end of ref,
// path or aud is a prefix. "refuse" is checked first: a refused request is
// never shown (Askable). "standing" approves with no person, and so with
// no code: standing rules are the usability path for routine work.
//
// "fresh" is what a PERSON's approval needs (NeedsFresh, CodeOnly). By
// default (no "fresh", no file, a nil Agent.Policy) every class of
// FreshClasses needs a fresh code AND the request's fingerprint: an agent
// that holds the owner's key (the same user's client.key) cannot approve
// its own ask with it alone. "no_code" names the classes a person approves
// with no code; "code_only" drops the fingerprint for the rest. What each
// gives up is in docs/trust.md "Approving with a code".
import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

// PolicyRule is one rule.
type PolicyRule struct {
	Kind    Kind   `json:"kind,omitempty"`
	Host    string `json:"host,omitempty"` // the requester's name (an enrolled host's)
	Box     string `json:"box,omitempty"`
	For     string `json:"for,omitempty"`
	Ref     string `json:"ref,omitempty"`
	Aud     string `json:"aud,omitempty"`
	Method  string `json:"method,omitempty"`
	Path    string `json:"path,omitempty"`
	RunHost string `json:"run_host,omitempty"`
	RunAs   string `json:"run_as,omitempty"`
	// Product matches a sign request's product (refuse rules only: a
	// standing rule never signs).
	Product string `json:"product,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// PolicyFile is a Policy read from a file. Its zero value is the safe
// default: a fresh code with the fingerprint for every approval.
type PolicyFile struct {
	Fresh         FreshPolicy  `json:"fresh"`
	StandingRules []PolicyRule `json:"standing"`
	RefuseRules   []PolicyRule `json:"refuse"`
}

// FreshPolicy is the policy file's "fresh": the opt-outs from a fresh
// code. Its zero value opts out of nothing.
type FreshPolicy struct {
	// NoCode is the classes (FreshClasses) a person approves with no
	// code: the unlocked socket's owner key alone approves them.
	NoCode []string `json:"no_code,omitempty"`
	// CodeOnly: a code alone approves, without the request's fingerprint.
	// A code pasted into a chat then approves whichever pending request
	// the agent holding it chooses.
	CodeOnly bool `json:"code_only,omitempty"`
}

// The fresh-code classes: every Kind a person decides, with a run split
// by its user. RootRun is a run whose run_as is "root"; FreshRun every
// other run. trust knows the user NAME only, so a target's other uid-0
// account (toor) is a FreshRun: opting out of "run" but not "root_run"
// trusts that the targets' allow lists (trust exec's run_as) name no
// such account.
const (
	FreshSecret   = "secret"
	FreshPermit   = "permit"
	FreshGrant    = "grant"
	FreshRun      = "run"
	FreshRootRun  = "root_run"
	FreshSign     = "sign"
	FreshEnroll   = "enroll"
	FreshReplace  = "replace"
	FreshProposal = "proposal"
)

// FreshClasses is every class, in the order docs/trust.md lists them.
var FreshClasses = []string{FreshRootRun, FreshRun, FreshGrant, FreshPermit, FreshSign, FreshEnroll, FreshReplace, FreshProposal, FreshSecret}

// FreshClass is r's class in FreshClasses ("" for a kind no person
// decides: KindKeys).
func FreshClass(r Request) string {
	switch r.Kind {
	case KindRun:
		if r.Run != nil && r.Run.RunAs == "root" {
			return FreshRootRun
		}
		return FreshRun
	case KindSecret, KindPermit, KindGrant, KindSign, KindEnroll, KindReplace, KindProposal:
		return string(r.Kind)
	}
	return ""
}

// LoadPolicy reads path; a missing file is the empty policy.
func LoadPolicy(path string) (*PolicyFile, error) {
	p := &PolicyFile{}
	if path == "" {
		return p, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(p); err != nil {
		return nil, fmt.Errorf("trust: policy %s: %w", path, err)
	}
	for _, c := range p.Fresh.NoCode {
		if !slices.Contains(FreshClasses, c) {
			return nil, fmt.Errorf("trust: policy %s: fresh.no_code %q: one of %s", path, c, strings.Join(FreshClasses, ", "))
		}
	}
	for _, r := range p.StandingRules {
		if r.Kind == KindEnroll || r.Kind == KindReplace || r.Kind == "" {
			return nil, fmt.Errorf("trust: policy %s: a standing rule needs a kind, and enrollment is never standing", path)
		}
		if r.Kind == KindSign {
			return nil, fmt.Errorf("trust: policy %s: a product signature is never standing: each one reaches a person", path)
		}
		if r.Kind == KindProposal {
			return nil, fmt.Errorf("trust: policy %s: a proposal is never standing: each one reaches a person", path)
		}
	}
	return p, nil
}

// hostName is a host requester's name; a token never matches a host rule
// (a proposer named "hz" is not hz).
func hostName(r Requester) string {
	if r.Kind != RequesterHost {
		return "\x00token"
	}
	return r.Name
}

func globMatch(pat, s string) bool {
	if pat == "" {
		return true
	}
	if p, ok := strings.CutSuffix(pat, "*"); ok {
		return strings.HasPrefix(s, p)
	}
	return pat == s
}

func (rule PolicyRule) match(r Request) bool {
	run := r.Run
	if run == nil {
		run = &RunSpec{}
	}
	product := ""
	if r.Sign != nil {
		product = r.Sign.Product
	}
	return (rule.Kind == "" || rule.Kind == r.Kind) && globMatch(rule.Host, hostName(r.Requester)) && globMatch(rule.Box, r.Ctx.Box) &&
		globMatch(rule.For, r.Ctx.For) && globMatch(rule.Ref, r.Ref) && globMatch(rule.Aud, r.Aud) &&
		globMatch(rule.Method, r.Method) && globMatch(rule.Path, r.Path) && globMatch(rule.RunHost, run.Host) && globMatch(rule.RunAs, run.RunAs) &&
		globMatch(rule.Product, product)
}

// Standing approves a request a standing rule matches. A nil PolicyFile
// is the empty one, for every method (a typed nil in Hooks.Policy).
func (p *PolicyFile) Standing(_ context.Context, r Request) (Decision, bool) {
	if p == nil {
		return Decision{}, false
	}
	if r.Kind == KindEnroll || r.Kind == KindReplace || r.Kind == KindSign || r.Kind == KindProposal {
		return Decision{}, false
	}
	for _, rule := range p.StandingRules {
		if rule.match(r) {
			return Decision{Verdict: Approve, Reason: "standing policy", By: "policy"}, true
		}
	}
	return Decision{}, false
}

// Askable refuses a request a refuse rule matches.
func (p *PolicyFile) Askable(_ context.Context, r Request) error {
	if p == nil {
		return nil
	}
	for _, rule := range p.RefuseRules {
		if rule.match(r) {
			why := rule.Reason
			if why == "" {
				why = "refused by policy"
			}
			return errors.New(why)
		}
	}
	return nil
}

// NeedsFresh: a code for every class but fresh.no_code's. A nil
// PolicyFile is the default (a code for every class).
func (p *PolicyFile) NeedsFresh(_ context.Context, r Request) bool {
	c := FreshClass(r)
	if c == "" {
		return false
	}
	return p == nil || !slices.Contains(p.Fresh.NoCode, c)
}

// CodeOnly is fresh.code_only (CodeOnlyPolicy).
func (p *PolicyFile) CodeOnly(context.Context, Request) bool { return p != nil && p.Fresh.CodeOnly }
