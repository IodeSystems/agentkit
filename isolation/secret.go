package isolation

// Secrets by reference (design §9). ExecSpec.Secrets carries VALUES, so the
// process that drives the model holds them. A SecretRef names where a
// secret lives instead, and is resolved at the first host agent toward the
// client whose config has a SecretResolver (the LocalHost that owns the
// box, or a fleet Manager, which sends values to the member over its
// link): a RemoteHost's client sends only refs. Each use is authorized
// (OpSecretUse), recorded by ref only, and delivered as env or a 0400 file
// on tmpfs; every delivered value is masked in the output streams flowing
// back (a backstop to egress rules, not a wall).
//
// Wave 1 is types only: any SecretRef, ExecSpec.NoMask, and a configured
// LocalHostConfig.Secrets are ErrNotImplemented.

import (
	"context"
	"fmt"
)

// SecretResolver resolves a ref to its entries. It has the same method set
// as mcpmgr.SecretResolver, so one value satisfies both, with no adapter
// (mcpmgr stays zero-internal-dep).
type SecretResolver interface {
	Resolve(ctx context.Context, ref string) (map[string]string, error)
}

// SecretRef is one secret by reference.
type SecretRef struct {
	// Ref is the resolver's: "op://Dev/github/token", "env:NAME",
	// "file:/p", "aws-sm://…".
	Ref string `json:"ref"`
	// Key is which entry of the resolved map; "" = the only one.
	Key string `json:"key,omitempty"`
	// Env delivers it as this variable, or File as a 0400 file at this box
	// path (tmpfs only, under /run/isolation/secrets/).
	Env  string `json:"env,omitempty"`
	File string `json:"file,omitempty"`
	// Broker is RESERVED (use without the value entering the box):
	// "git-credential", "ssh-agent", "http-header:<host>". Any non-empty
	// value is ErrNotImplemented in v0.50.0.
	Broker string `json:"broker,omitempty"`
	// At is where the ref is resolved: "manager" (default) or "member".
	// With member, the member's own resolver resolves it and the value
	// never crosses the fleet link; a member without one refuses the ref.
	At string `json:"at,omitempty"`
}

// SecretRef.At values.
const (
	SecretAtManager = "manager"
	SecretAtMember  = "member"
)

// unbuiltExec refuses the v0.50 ExecSpec fields not built yet.
func unbuiltExec(ex ExecSpec) error {
	switch {
	case len(ex.SecretRefs) > 0:
		return fmt.Errorf("isolation: ExecSpec.SecretRefs: %w (design §9)", ErrNotImplemented)
	case ex.NoMask:
		return fmt.Errorf("isolation: ExecSpec.NoMask: %w (design §9)", ErrNotImplemented)
	}
	return nil
}
