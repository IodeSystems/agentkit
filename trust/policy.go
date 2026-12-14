package trust

// PolicyFile: the local agent's Policy, a standing-policy file a person
// writes. With none, nothing is standing, everything is askable, and a
// person decides each request.
//
//	{
//	  "require_totp": true,
//	  "standing": [{"kind": "secret", "ref": "GITHUB/token", "host": "laptop"}],
//	  "refuse":   [{"kind": "run", "run_as": "root", "reason": "root runs go through hz's trust"}]
//	}
//
// A rule matches when every field it sets matches; "*" at the end of ref,
// path or aud is a prefix. "refuse" is checked first: a refused request is
// never shown (Askable). "standing" approves with no person. require_totp
// makes every approval through the agent need a fresh code
// (NeedsFresh); a standing approval needs none (no person decides).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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

// PolicyFile is a Policy read from a file.
type PolicyFile struct {
	RequireTOTP   bool         `json:"require_totp"`
	StandingRules []PolicyRule `json:"standing"`
	RefuseRules   []PolicyRule `json:"refuse"`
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

// Standing approves a request a standing rule matches.
func (p *PolicyFile) Standing(_ context.Context, r Request) (Decision, bool) {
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

// NeedsFresh is require_totp.
func (p *PolicyFile) NeedsFresh(context.Context, Request) bool { return p.RequireTOTP }
