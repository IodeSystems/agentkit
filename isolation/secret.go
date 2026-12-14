package isolation

// Secrets by reference (design §9). ExecSpec.Secrets carries VALUES, so the
// process that drives the model holds them. A SecretRef names where a
// secret lives instead, and is resolved at the host agent nearest the box
// that has a SecretResolver: a LocalHost resolves the refs that reach it
// (LocalHostConfig.Secrets), so a RemoteHost's client sends only refs and
// never sees a value. Each use is authorized (OpSecretUse, Target the Ref),
// recorded as a "secret.use" event by ref only, and delivered as env or a
// 0400 file on the box's own tmpfs under SecretDir; every delivered value is
// masked in the output flowing back (mask.go).
//
// Where each piece runs:
//
//   - The HOST AGENT authorizes and resolves: Spec.SecretRefs at Acquire
//     (sent to the box agent with box.init, for the box's life), and
//     ExecSpec.SecretRefs at each exec of a box, a workspace or the root box
//     (sent on as ExecSpec.Secrets and ExecSpec.SecretFiles, the refs
//     cleared). A call served on a link (serve.go) is decided by that
//     server's gate, with its identity; an in-process call by the host's
//     Authorizer with the ctx's.
//   - The BOX AGENT delivers and masks: env on top of the exec's, files
//     written 0400 with O_EXCL into SecretDir (refused unless it is a tmpfs)
//     and removed when the exec ends (box files when the box does), and
//     every value joins the box's masker, which every exec's streams,
//     Jobs and the box's record are masked with (mask.go: a guard
//     against accidental spillage, in the forms it names).
//     fs.* refuses every path inside SecretDir, so a file secret is read
//     only by the box's own processes, never over the link. A box agent has
//     no resolver: a ref that reaches it is refused.
//
// A fleet (design §10) splits refs by At: the manager resolves the "manager"
// ones (the default) with ResolveSecretRefs and sends their values to the
// member as Secrets and SecretFiles over its link; the "member" ones go on
// as refs, for the member's LocalHost to resolve with its own resolver (a
// member without one refuses them). SplitSecretRefs is that split. A
// LocalHost resolves every ref that reaches it, whatever its At: with no
// manager in the way, it is both.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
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
	// path: directly under SecretDir, on the box's own tmpfs. Exactly one.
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

// SecretDir is where file secrets live in a box: a tmpfs of the box's own
// (bwrap's /run is one), so a value never reaches a disk.
const SecretDir = "/run/isolation/secrets"

// checkSecretPath refuses a file secret path that is not one plain name
// directly under SecretDir: a path elsewhere could land on a disk, or over
// a file of the box's.
func checkSecretPath(p string) error {
	if filepath.Clean(p) != p || filepath.Dir(p) != SecretDir || filepath.Base(p) == "." || filepath.Base(p) == ".." {
		return fmt.Errorf("isolation: secret file %q: a name directly under %s: %w", p, SecretDir, ErrDenied)
	}
	return nil
}

// checkSecretRefs is everything about refs decidable before any is
// resolved: a ref and exactly one way to deliver it, a known At, no
// Broker (reserved), and no two refs writing one file.
func checkSecretRefs(refs []SecretRef) error {
	files := map[string]bool{}
	for _, r := range refs {
		switch {
		case r.Ref == "":
			return errors.New("isolation: a SecretRef with no Ref")
		case r.Broker != "":
			return fmt.Errorf("isolation: SecretRef %s: Broker %q: %w (design §9: reserved in v0.50.0)", r.Ref, r.Broker, ErrNotImplemented)
		case (r.Env == "") == (r.File == ""):
			return fmt.Errorf("isolation: SecretRef %s: exactly one of Env or File", r.Ref)
		case r.At != "" && r.At != SecretAtManager && r.At != SecretAtMember:
			return fmt.Errorf("isolation: SecretRef %s: At %q is neither %q nor %q", r.Ref, r.At, SecretAtManager, SecretAtMember)
		case r.Env != "" && strings.ContainsAny(r.Env, "=\x00"):
			return fmt.Errorf("isolation: SecretRef %s: Env %q is not a variable name", r.Ref, r.Env)
		}
		if r.File != "" {
			if err := checkSecretPath(r.File); err != nil {
				return err
			}
			if files[r.File] {
				return fmt.Errorf("isolation: SecretRef %s: two refs write %s", r.Ref, r.File)
			}
			files[r.File] = true
		}
	}
	return nil
}

// SplitSecretRefs is refs by where they are resolved (At): a fleet manager
// resolves the first, its member the second.
func SplitSecretRefs(refs []SecretRef) (manager, member []SecretRef) {
	for _, r := range refs {
		if r.At == SecretAtMember {
			member = append(member, r)
		} else {
			manager = append(manager, r)
		}
	}
	return manager, member
}

// ResolveSecretRefs resolves refs with r for delivery: env as KEY=VALUE
// entries (ExecSpec.Secrets' shape), files as box path → value
// (ExecSpec.SecretFiles'). It authorizes nothing (the caller did) and
// returns no value in an error: a resolver's own error is wrapped with the
// ref, and is the resolver's to keep clean. A nil r refuses every ref.
func ResolveSecretRefs(ctx context.Context, r SecretResolver, refs []SecretRef) (env []string, files map[string]string, err error) {
	if err := checkSecretRefs(refs); err != nil {
		return nil, nil, err
	}
	if len(refs) > 0 && r == nil {
		return nil, nil, fmt.Errorf("isolation: SecretRef %s: no SecretResolver here (LocalHostConfig.Secrets), so every ref is refused: %w", refs[0].Ref, ErrDenied)
	}
	for _, ref := range refs {
		m, err := r.Resolve(ctx, ref.Ref)
		if err != nil {
			return nil, nil, fmt.Errorf("isolation: resolve %s: %w", ref.Ref, err)
		}
		v, err := pickEntry(ref, m)
		if err != nil {
			return nil, nil, err
		}
		if ref.Env != "" {
			env = append(env, ref.Env+"="+v)
			continue
		}
		if files == nil {
			files = map[string]string{}
		}
		files[ref.File] = v
	}
	return env, files, nil
}

// pickEntry is ref's entry of m: Key's, or the only one. An error names
// keys, never values.
func pickEntry(ref SecretRef, m map[string]string) (string, error) {
	if ref.Key != "" {
		v, ok := m[ref.Key]
		if !ok {
			return "", fmt.Errorf("isolation: secret %s has no entry %q (it has %s)", ref.Ref, ref.Key, keysOf(m))
		}
		return v, nil
	}
	if len(m) != 1 {
		return "", fmt.Errorf("isolation: secret %s has %d entries (%s): name one with Key", ref.Ref, len(m), keysOf(m))
	}
	for _, v := range m {
		return v, nil
	}
	return "", nil
}

func keysOf(m map[string]string) string {
	ks := slices.Collect(maps.Keys(m))
	sort.Strings(ks)
	return strings.Join(ks, ", ")
}

// checkSecretFiles refuses a SecretFiles path not directly under SecretDir.
func checkSecretFiles(files map[string]string) error {
	for p := range files {
		if err := checkSecretPath(p); err != nil {
			return err
		}
	}
	return nil
}

// unbuiltExec is Command's refusal (a one-shot, command.go): it runs with
// no box agent, so nothing would resolve a ref, write a file to a tmpfs of
// the box's, or mask its output; turning off a mask that is not there is
// refused as well, so a caller never believes one ran.
func unbuiltExec(ex ExecSpec) error {
	switch {
	case len(ex.SecretRefs) > 0:
		return fmt.Errorf("isolation: ExecSpec.SecretRefs: a one-shot Command has no box agent to resolve and mask them: %w (use a box)", ErrNotImplemented)
	case len(ex.SecretFiles) > 0:
		return fmt.Errorf("isolation: ExecSpec.SecretFiles: a one-shot Command has no tmpfs of its own: %w (use a box)", ErrNotImplemented)
	case ex.NoMask:
		return fmt.Errorf("isolation: ExecSpec.NoMask: a one-shot Command does not mask: %w", ErrNotImplemented)
	}
	return nil
}

// writeSecretFiles writes files (box path → value) into dir, the box's
// SecretDir in the agent's namespace: 0400, never over a file that is
// there, and only on a tmpfs. It returns the paths it wrote; on an error
// it removes them.
func writeSecretFiles(dir string, files map[string]string) (written []string, err error) {
	if len(files) == 0 {
		return nil, nil
	}
	if err := checkSecretFiles(files); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("isolation: secret dir: %w", err)
	}
	// The dir as named, never through a link a box process made (it can
	// write /run): fs.* refuses the named dir, and a link would carry the
	// files out of the tmpfs check's sight.
	if r, err := filepath.EvalSymlinks(dir); err != nil || r != filepath.Clean(dir) {
		return nil, fmt.Errorf("isolation: secret dir %s is not a plain directory: %w", dir, ErrDenied)
	}
	if !isTmpfs(dir) {
		return nil, fmt.Errorf("isolation: the box's %s is not a tmpfs, and a file secret is never written to a disk: %w", SecretDir, ErrDenied)
	}
	defer func() {
		if err != nil {
			removeSecretFiles(written)
			written = nil
		}
	}()
	paths := slices.Sorted(maps.Keys(files))
	for _, p := range paths {
		at := filepath.Join(dir, filepath.Base(p))
		f, err := os.OpenFile(at, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o400)
		if err != nil {
			return written, fmt.Errorf("isolation: secret file %s: %w", p, err)
		}
		written = append(written, at)
		_, err = f.WriteString(files[p])
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return written, fmt.Errorf("isolation: secret file %s: %w", p, err)
		}
	}
	return written, nil
}

func removeSecretFiles(paths []string) {
	for _, p := range paths {
		_ = os.Remove(p)
	}
}

// fileValues is files' values, for the masker.
func fileValues(files map[string]string) []string {
	return slices.Collect(maps.Values(files))
}

// secretsGatedKey marks an exec's ctx whose SecretRefs a server's gate
// authorized and recorded already (serve.go exec.start), so the host does
// not ask twice: a Pending decision would ask the person twice.
type secretsGatedKey struct{}

func withSecretsGated(ctx context.Context) context.Context {
	return context.WithValue(ctx, secretsGatedKey{}, true)
}

func secretsGated(ctx context.Context) bool {
	v, _ := ctx.Value(secretsGatedKey{}).(bool)
	return v
}

// SecretRefsAuthorized reports whether ctx is an exec's whose SecretRefs a
// served exec.start already decided and recorded (OpSecretUse, each ref):
// a Host that wraps another (fleet.Manager) and resolves refs itself asks
// its Authorizer only when this is false, so a Pending never asks the
// person twice and an in-process call is never resolved ungated.
func SecretRefsAuthorized(ctx context.Context) bool { return secretsGated(ctx) }

// boxIDKey names the box a SecretResolver resolves for.
type boxIDKey struct{}

// WithBoxID is ctx naming the box whose SecretRefs are resolved on it
// (BoxIDFrom). id must be unique for as long as an ask may wait: LocalHost
// names "<instance>/<box id>" (box ids restart per instance), a fleet
// Manager "<manager instance>/<member>/<box id>", or for an Acquire's refs
// before the box has an id, one minted per Acquire. A Host that resolves
// a box's refs itself sets it; a resolver that asks a person refuses an
// ask with none.
func WithBoxID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, boxIDKey{}, id)
}

// BoxIDFrom is the box whose SecretRefs the host is resolving, on the ctx
// a SecretResolver's Resolve gets ("" elsewhere): "<instance>/<box id>"
// on a LocalHost. A resolver that asks a person (trust.Resolver, BoxOf:
// isolation.BoxIDFrom) names the box from it, so two boxes' asks for one
// ref are two asks, never merged into one approval, and a new instance's
// box-3 never merges with an old instance's box-3.
func BoxIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(boxIDKey{}).(string)
	return id
}

// resolvedSecretsKey carries a Spec's box-lifetime values that a fleet
// manager resolved (its SecretRefs with At "manager"), to the member's
// LocalHost.Acquire, which hands them to box.init beside its own.
type resolvedSecretsKey struct{}

type resolvedSecrets struct {
	env   []string
	files map[string]string
}

// WithResolvedSecrets is ctx carrying box-lifetime secret VALUES for the
// next Acquire: env as KEY=VALUE, files as SecretDir path → value. A fleet
// Manager resolves a Spec's manager refs (SplitSecretRefs,
// ResolveSecretRefs) and sets them here; a RemoteHost with
// RemoteHostOptions.Forward sends them on host.acquire, and a ServeHost
// with ServeHostConfig.Forwarded (the member's end of a fleet link) puts
// them on the Acquire's ctx. A LocalHost.Acquire delivers them as it
// delivers its own resolved refs (box.init, masked); they are never stored
// in the box's Spec, and no other link's host.acquire can set them.
func WithResolvedSecrets(ctx context.Context, env []string, files map[string]string) context.Context {
	return context.WithValue(ctx, resolvedSecretsKey{}, resolvedSecrets{env: slices.Clone(env), files: maps.Clone(files)})
}

func resolvedSecretsFrom(ctx context.Context) (env []string, files map[string]string) {
	r, _ := ctx.Value(resolvedSecretsKey{}).(resolvedSecrets)
	return r.env, r.files
}

// secretTarget is what an OpSecretUse is decided about: the box the
// value goes into.
type secretTarget struct {
	box, ws, owner string
	root           bool
	labels         map[string]string
	guarantees     []Guarantee
}

// authorizeSecretRefs decides each ref (OpSecretUse, Target the Ref) and
// records it by ref only, to the host's OnEvent. A ref a server's gate
// decided already (secretsGated) is only recorded here.
func (h *LocalHost) authorizeSecretRefs(ctx context.Context, t secretTarget, refs []SecretRef) error {
	who := IdentityFrom(ctx)
	sideways := !(who.Owner || t.owner == "" || who.ID == t.owner)
	if t.root {
		sideways = !who.Owner
	}
	gated := secretsGated(ctx)
	for _, r := range refs {
		a := Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: OpSecretUse, Box: t.box, Workspace: t.ws, Target: r.Ref,
			Owner: t.owner, Sideways: sideways, TargetLabels: t.labels, TargetGuarantees: t.guarantees}
		var err error
		if !gated {
			err = authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions, a)
		}
		ev := Event{Kind: "secret.use", Access: &a, Workspace: t.ws}
		if err != nil {
			ev.Denied = err.Error()
		}
		h.event(ev)
		if err != nil {
			return err
		}
	}
	return nil
}

// execSecrets is ex with its SecretRefs authorized, resolved and delivered
// as Secrets and SecretFiles, the refs cleared: what goes on to the box
// agent. Nothing is resolved unless every ref is allowed.
func (h *LocalHost) execSecrets(ctx context.Context, t secretTarget, ex ExecSpec) (ExecSpec, error) {
	if len(ex.SecretRefs) == 0 {
		return ex, nil
	}
	if err := checkSecretRefs(ex.SecretRefs); err != nil {
		return ExecSpec{}, err
	}
	if err := checkSecretFiles(ex.SecretFiles); err != nil {
		return ExecSpec{}, err
	}
	if h.cfg.Secrets == nil {
		_, _, err := ResolveSecretRefs(ctx, nil, ex.SecretRefs)
		return ExecSpec{}, err
	}
	if t.root {
		for _, r := range ex.SecretRefs {
			if r.File != "" {
				return ExecSpec{}, fmt.Errorf("isolation: SecretRef %s: the root box is the host, with no tmpfs of its own for a file secret: deliver it as Env", r.Ref)
			}
		}
	}
	if err := h.authorizeSecretRefs(ctx, t, ex.SecretRefs); err != nil {
		return ExecSpec{}, err
	}
	env, files, err := ResolveSecretRefs(WithBoxID(ctx, h.boxKey(t.box)), h.cfg.Secrets, ex.SecretRefs)
	if err != nil {
		return ExecSpec{}, err
	}
	for p := range files {
		if _, dup := ex.SecretFiles[p]; dup {
			return ExecSpec{}, fmt.Errorf("isolation: secret file %s is both a SecretRef's and in SecretFiles", p)
		}
	}
	out := ex
	out.SecretRefs = nil
	out.Secrets = append(slices.Clone(ex.Secrets), env...)
	if len(files) > 0 {
		out.SecretFiles = maps.Clone(ex.SecretFiles)
		if out.SecretFiles == nil {
			out.SecretFiles = map[string]string{}
		}
		maps.Copy(out.SecretFiles, files)
	}
	return out, nil
}

// Exec resolves the exec's SecretRefs here, at the host agent, and sends
// on only values (secret.go).
func (x *boxHandle) Exec(ctx context.Context, spec ExecSpec) (Process, error) {
	pa, err := x.b.profileExec(ctx, &spec)
	if err != nil {
		return nil, err
	}
	spec, err = x.b.h.execSecrets(ctx, x.b.secretTarget(""), spec)
	if err != nil {
		return nil, err
	}
	if err := profileArgv(pa, spec); err != nil {
		return nil, err
	}
	return x.b.flushOnWait(x.RemoteScope.Exec(ctx, spec))
}

// Exec resolves the exec's SecretRefs at the host agent, as the box's.
func (w *hostWorkspace) Exec(ctx context.Context, spec ExecSpec) (Process, error) {
	pa, err := w.b.profileExec(ctx, &spec)
	if err != nil {
		return nil, err
	}
	spec, err = w.b.h.execSecrets(ctx, w.b.secretTarget(w.spec.Name), spec)
	if err != nil {
		return nil, err
	}
	if err := profileArgv(pa, spec); err != nil {
		return nil, err
	}
	return w.b.flushOnWait(w.RemoteScope.Exec(ctx, spec))
}

// Exec resolves the exec's SecretRefs for the root box (env only).
func (r *rootBox) Exec(ctx context.Context, spec ExecSpec) (Process, error) {
	if len(spec.SecretRefs) > 0 {
		if r.h == nil {
			return nil, fmt.Errorf("isolation: SecretRef %s: no host to resolve it: %w", spec.SecretRefs[0].Ref, ErrDenied)
		}
		var err error
		if spec, err = r.h.execSecrets(ctx, secretTarget{box: "root", root: true}, spec); err != nil {
			return nil, err
		}
	}
	return r.LocalScope.Exec(ctx, spec)
}

func (b *localBox) secretTarget(ws string) secretTarget {
	return secretTarget{box: b.id, ws: ws, owner: b.owner, labels: b.spec.Labels, guarantees: b.pv.Guarantees}
}

// boxSecrets is a Spec's SecretRefs authorized and resolved at Acquire,
// for box.init: the box's own, for its life.
// Values a fleet manager resolved already (WithResolvedSecrets) join
// them: the manager decided those refs, so they are not asked again here.
func (h *LocalHost) boxSecrets(ctx context.Context, id string, spec Spec) ([]string, map[string]string, error) {
	fenv, ffiles := resolvedSecretsFrom(ctx)
	if err := checkSecretFiles(ffiles); err != nil {
		return nil, nil, err
	}
	if len(spec.SecretRefs) == 0 {
		return fenv, ffiles, nil
	}
	if err := h.checkSpecSecrets(spec); err != nil {
		return nil, nil, err
	}
	t := secretTarget{box: id, owner: boxOwnerFor(ctx, IdentityFrom(ctx)), labels: spec.Labels}
	if err := h.authorizeSecretRefs(ctx, t, spec.SecretRefs); err != nil {
		return nil, nil, err
	}
	env, files, err := ResolveSecretRefs(WithBoxID(ctx, h.boxKey(id)), h.cfg.Secrets, spec.SecretRefs)
	if err != nil {
		return nil, nil, err
	}
	for p := range files {
		if _, dup := ffiles[p]; dup {
			return nil, nil, fmt.Errorf("isolation: secret file %s is both the manager's and the member's", p)
		}
	}
	if len(ffiles) > 0 {
		files = maps.Clone(files)
		if files == nil {
			files = map[string]string{}
		}
		maps.Copy(files, ffiles)
	}
	return append(fenv, env...), files, nil
}

// checkSpecSecrets is Resolve's and Acquire's check of Spec.SecretRefs,
// before a probe or a lease: well formed, and a resolver to take them.
func (h *LocalHost) checkSpecSecrets(spec Spec) error {
	if len(spec.SecretRefs) == 0 {
		return nil
	}
	if err := checkSecretRefs(spec.SecretRefs); err != nil {
		return err
	}
	if h.cfg.Secrets == nil {
		_, _, err := ResolveSecretRefs(context.Background(), nil, spec.SecretRefs)
		return err
	}
	return nil
}
