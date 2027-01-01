package trust

// version.go: which trust exec is on a host, and the embedder's say over
// it. An exec is updated by whoever runs the host, on their schedule, so
// the Authority meets every version still in the field at once. Before
// v0.56 it could not tell them apart: a fix that needs a new exec (sealed
// boxes, cb04d6b) could only fail closed per feature. Now exec states its
// version and architecture on every claim and at enrollment (ExecInfo),
// and an embedder's Hooks.ClaimPolicy may refuse a claim from an exec it
// no longer supports (ErrUnsupportedExec), before anything is spent, while
// still letting that exec claim the one run that updates it: the policy
// gets the whole Request, script included.
//
// ExecInfo is the host's own word: the link authenticates WHO says it, not
// that it is true. A host whose root lies about its version runs what it
// likes anyway (it is root), so this is hygiene, a way to retire old
// builds, never a security boundary. docs/trust.md "Compatibility: what
// every supported exec can always do" is the other half: the update path
// itself must keep working for every exec a policy still lets claim.

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// ExecVersion is the version `trust exec` reports (ExecInfo.Version). It
// is a constant in the source, not read from the build: embedders build
// cmd/trust from `git archive` with no VCS info, so neither
// debug.ReadBuildInfo nor -ldflags can be relied on to say anything. The
// rule: on the commit that is tagged it is the exact tag ("v0.56.0"); on
// the next commit it goes back to "<tag>-dev" of the next version, so a
// build from between tags never claims to be a release. cmd/trust's
// `version` variable starts as this and -ldflags "-X main.version=..." may
// still override it where a build does set one.
const ExecVersion = "v0.56.0-rc.1-dev"

// ExecInfo is what a trust exec says about itself: on every run.claim
// (ClaimOptions.Exec, what Hooks.ClaimPolicy sees) and at host.enroll
// (HostRecord.Exec, shown by View). The zero value is an exec from before
// v0.56, which sent neither field: Version "" is honest, not unknown.
// Self-reported by an authenticated host: see the file comment.
type ExecInfo struct {
	// Version is the exec's ExecVersion (or its -ldflags override).
	Version string `json:"version,omitempty"`
	// Arch is the exec's runtime.GOARCH: which build an update run fetches.
	Arch string `json:"arch,omitempty"`
}

// orZero is a wire field's ExecInfo: absent is the zero value, an exec
// from before v0.56.
func (e *ExecInfo) orZero() ExecInfo {
	if e == nil {
		return ExecInfo{}
	}
	return *e
}

// wire is e for a request's params: nil (absent) when zero, so a Client
// with no ExecInfo sends the bytes it always did.
func (e ExecInfo) wire() *ExecInfo {
	if e == (ExecInfo{}) {
		return nil
	}
	return &e
}

// MaxExecInfoField caps each ExecInfo field: it is stored on the host
// record and shown on a page, so it is a label, checked like one.
const MaxExecInfoField = 64

// check refuses an ExecInfo that is not a short printable label, before it
// reaches a hook, the Store or a page.
func (e ExecInfo) check() error {
	for _, f := range []struct{ name, v string }{{"version", e.Version}, {"arch", e.Arch}} {
		if len(f.v) > MaxExecInfoField {
			return fmt.Errorf("%w: exec %s: over %d bytes", ErrInvalid, f.name, MaxExecInfoField)
		}
		if strings.ContainsFunc(f.v, func(c rune) bool { return c < 0x21 || c > 0x7e }) {
			return fmt.Errorf("%w: exec %s %q: printable ASCII with no spaces only", ErrInvalid, f.name, f.v)
		}
	}
	return nil
}

// ErrUnsupportedExec is a claim the embedder's Hooks.ClaimPolicy refused
// for the claiming exec (wire "unsupported_exec", 426): nothing was spent,
// the run stays claimable by an exec the policy accepts. Its text is the
// hook's, which reaches the host: say what to do ("update trust exec on
// HOST").
var ErrUnsupportedExec = errors.New("trust: this trust exec is not supported")

// claimPolicy runs Hooks.ClaimPolicy for host h's exec on run r (nil hook:
// allowed). A refusal is audited as "claim_refused" with the hook's text,
// and answered as ErrUnsupportedExec carrying that text: the hook's error
// is not wrapped, so a sentinel it happens to wrap (ErrForbidden, say)
// does not turn the wire's answer into something else.
func (a *Authority) claimPolicy(ctx context.Context, h HostRecord, exec ExecInfo, r Request) error {
	if a.h.ClaimPolicy == nil {
		return nil
	}
	err := a.h.ClaimPolicy(ctx, h, exec, r)
	if err == nil {
		return nil
	}
	text := strings.TrimPrefix(err.Error(), ErrUnsupportedExec.Error()+": ")
	refused := fmt.Errorf("%w: %s", ErrUnsupportedExec, text)
	a.audit(ctx, r, "claim_refused", &Decision{Reason: fmt.Sprintf("%v (host %s, exec version %q, arch %q)", refused, h.Name, exec.Version, exec.Arch), By: "claim policy"})
	return refused
}
