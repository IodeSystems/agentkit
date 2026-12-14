package isolation

// Workspaces, built (design v0.50 §3; the types are workspace.go's). A
// workspace is one agent's slice of a box, and it lives in two places:
//
//   - The HOST AGENT runs the lease providers (LocalHostConfig.Leases):
//     aw4's authority over a database or a port is host-side, and a box
//     process must never be able to talk a provider into a grant. The host
//     decides the workspace's Dir from the Spec, the Tree and the grants,
//     then hands the box agent the rendered grants with ws.start.
//   - The BOX AGENT makes the Dir (a default one in the box's own scratch,
//     never a shared /tmp) and the workspace's tmp, writes the grants'
//     Files, and runs the workspace's execs from an engine of its own whose
//     base env is the box's, then WorkspaceSpec.Env, then TMPDIR, then the
//     grants' Env and Secrets; the exec's own goes on top.
//
// The wire: ws.start {spec} from a client to a host agent (grants, dir and
// roots are REFUSED from a client: only the host agent may say what was
// granted and where a workspace may live), ws.start {spec, grants, dir,
// roots} from the host agent to the box agent, ws.list, ws.info {ws},
// ws.leases {ws}, ws.port {ws, name}, ws.close {ws}, and ws.call {ws,
// method, params}, which carries any Scope or tree method into the
// workspace. Each is decided by the serving side's gate like every other
// call, with Access.Workspace set.
//
// Mounts: a running bwrap (or docker) box cannot take a new bind, so a
// grant with Mounts is refused on a running box (an UnavailableError, the
// grants released) and joins the box's binds only when the workspace comes
// with the box (Spec.Workspace at Acquire). All or none at Acquire: a lease
// that fails releases the granted ones in reverse, and the box too.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// maxWorkspaceName bounds a workspace's name: it is a path component.
const maxWorkspaceName = 64

// checkName refuses a workspace or lease name that is not one plain path
// component: a workspace's name becomes <box scratch>/ws/<name>, so "..",
// "a/b" or a leading dot would walk out of (or hide in) the scratch.
func checkName(what, name string) error {
	if name == "" || len(name) > maxWorkspaceName {
		return fmt.Errorf("isolation: %s name %q: 1 to %d characters", what, name, maxWorkspaceName)
	}
	for i, c := range name {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || (i > 0 && (c == '-' || c == '_' || c == '.'))
		if !ok {
			return fmt.Errorf("isolation: %s name %q: letters, digits, and - _ . after the first: %w", what, name, ErrDenied)
		}
	}
	return nil
}

// checkEnv refuses an entry with no "=" or an empty key, as Spec.Env does,
// and one with a NUL anywhere: never skipped, so a caller that wants
// leniency filters first. The error names the entry by its index, never
// its text: an entry is often a secret (a value pasted without its KEY=).
func checkEnv(what string, env []string) error {
	for i, kv := range env {
		if err := checkNUL(what, i, kv); err != nil {
			return err
		}
		if k, _, ok := strings.Cut(kv, "="); !ok || k == "" {
			return fmt.Errorf("isolation: %s entry %d (of %d) is not KEY=VALUE", what, i+1, len(env))
		}
	}
	return nil
}

// checkNUL refuses a NUL in an env entry. An env entry ends at a NUL in
// every form it travels in below Go: execve's envp, and the NUL-separated
// --args file a one-shot's secrets reach bwrap through (bwrap.go), where
// "x\x00--ro-bind\x00/host/file\x00/etc/hostname" became bwrap arguments
// (security review 2026-12-13: a host file bound into the box).
func checkNUL(what string, i int, kv string) error {
	if strings.IndexByte(kv, 0) >= 0 {
		return fmt.Errorf("isolation: %s entry %d holds a NUL byte", what, i+1)
	}
	return nil
}

// checkWorkspaceSpec is everything about spec decidable before a lease is
// asked for or a box started. What is not built fails closed: Parent (open
// with Carl), Uses and Orphan, so a setting is never accepted and ignored.
func checkWorkspaceSpec(spec WorkspaceSpec) error {
	if err := checkName("workspace", spec.Name); err != nil {
		return err
	}
	unbuilt := func(field, why string) error {
		return fmt.Errorf("isolation: WorkspaceSpec.%s: %w (%s)", field, ErrNotImplemented, why)
	}
	switch {
	case spec.Parent != "":
		return unbuilt("Parent", "design §3, §12: open with Carl")
	case len(spec.Uses) > 0:
		return unbuilt("Uses", "endpoints are not built")
	case spec.Orphan != 0:
		return unbuilt("Orphan", "a workspace ends with Close or its box")
	}
	if err := checkEnv("WorkspaceSpec.Env", spec.Env); err != nil {
		return err
	}
	if err := checkMedium("WorkspaceSpec.Medium", spec.Medium); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, l := range spec.Leases {
		if err := checkName("lease", l.Name); err != nil {
			return err
		}
		if seen[l.Name] {
			return fmt.Errorf("isolation: workspace %s: lease %q twice", spec.Name, l.Name)
		}
		seen[l.Name] = true
		if l.Provider == "" {
			return fmt.Errorf("isolation: workspace %s: lease %q names no provider", spec.Name, l.Name)
		}
		switch l.Mode {
		case Exclusive, Shared, Fork:
		default:
			return fmt.Errorf("isolation: workspace %s: lease %q: mode %q is not exclusive, shared or fork", spec.Name, l.Name, l.Mode)
		}
		if l.Wait < 0 {
			return fmt.Errorf("isolation: workspace %s: lease %q: a negative wait", spec.Name, l.Name)
		}
	}
	mcp := map[string]bool{}
	for _, m := range spec.MCP {
		if m.Name == "" || (len(m.Command) == 0) == (m.URL == "") {
			return fmt.Errorf("isolation: workspace %s: MCP server %q needs a name and exactly one of command or url", spec.Name, m.Name)
		}
		if mcp[m.Name] {
			return fmt.Errorf("isolation: workspace %s: MCP server %q twice", spec.Name, m.Name)
		}
		mcp[m.Name] = true
		if err := m.checkTransport(); err != nil {
			return err
		}
	}
	return nil
}

// checkRel refuses a grant file path that is not relative and inside its
// workspace: a provider is the host owner's code, but a rendered file is
// written, then removed, so a path out of the Dir would remove someone
// else's file at release.
func checkRel(p string) error {
	c := filepath.Clean(p)
	if p == "" || filepath.IsAbs(p) || c == "." || c == ".." || strings.HasPrefix(c, ".."+string(filepath.Separator)) {
		return fmt.Errorf("isolation: rendered file %q is not a path inside the workspace: %w", p, ErrDenied)
	}
	return nil
}

// checkGrant is a provider's answer checked before it is used.
func checkGrant(g *Grant) error {
	if err := checkEnv("grant "+g.Name+" Env", g.Env); err != nil {
		return err
	}
	if err := checkEnv("grant "+g.Name+" Secrets", g.Secrets); err != nil {
		return err
	}
	for _, f := range g.Files {
		if err := checkRel(f.Path); err != nil {
			return err
		}
	}
	for _, m := range g.Mounts {
		if !filepath.IsAbs(m.Src) || (m.Dst != "" && !filepath.IsAbs(m.Dst)) {
			return fmt.Errorf("isolation: grant %s: mount %q -> %q is not absolute", g.Name, m.Src, m.Dst)
		}
	}
	return nil
}

func mountDst(m Mount) string {
	if m.Dst != "" {
		return filepath.Clean(m.Dst)
	}
	return filepath.Clean(m.Src)
}

// insideRoots reports whether p is under one of roots, lexically and with
// its symlinks followed (each link's target checked before it is looked at:
// lookup.go's resolvesWithin), roots matched as spelled and as resolved
// (macOS /tmp is /private/tmp).
func insideRoots(p string, roots []string) bool {
	var rs []string
	for _, r := range roots {
		if filepath.IsAbs(r) {
			rs = append(rs, filepath.Clean(r))
		}
	}
	for _, r := range slices.Clone(rs) {
		if rr, err := filepath.EvalSymlinks(r); err == nil && rr != r {
			rs = append(rs, rr)
		}
	}
	p = filepath.Clean(p)
	return len(rs) > 0 && underAny(p, rs) && resolvesWithin(p, rs)
}

// wireGrant is a Grant as the host agent sends it to the box agent:
// Grant.Secrets is never marshaled (a listing must not carry it), so this
// hop, the host agent's own link to its box, names it explicitly.
type wireGrant struct {
	Grant
	Secrets []string `json:"secrets,omitempty"`
}

// wsStartParams is ws.start's. Grants, Dir and Roots are the host agent's
// to send: a host agent refuses them from a client (wsFromBox).
type wsStartParams struct {
	Spec   WorkspaceSpec `json:"spec"`
	Grants []wireGrant   `json:"grants,omitempty"`
	// Dir is the host's resolution of Spec.Dir, absolute; "" is the box
	// agent's default (<box scratch>/ws/<name>).
	Dir string `json:"dir,omitempty"`
	// Roots are where an explicit Dir may be: the box's Tree and the
	// grants' mounts.
	Roots []string `json:"roots,omitempty"`
}

// wsParams addresses one workspace.
type wsParams struct {
	WS   string `json:"ws"`
	Name string `json:"name,omitempty"`
}

// wsCall is a Scope method addressed to a workspace (RemoteScope.ws).
type wsCall struct {
	WS     string          `json:"ws"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// workspaceSource is what serve.go's ws.* handlers serve from: a box
// agent's own workspaces (agentWorkspaces), or a host's Box
// (boxWorkspaces).
type workspaceSource interface {
	wsStart(ctx context.Context, in wsStartParams) (WorkspaceInfo, error)
	wsGet(ctx context.Context, name string) (Workspace, error)
	wsList(ctx context.Context) ([]WorkspaceInfo, error)
}

// leaseInfos is grants as a listing shows them: env redacted, never a
// secret.
func leaseInfos(gs []*Grant, at []time.Time, ws, owner string) []LeaseInfo {
	out := make([]LeaseInfo, 0, len(gs))
	for i, g := range gs {
		li := LeaseInfo{Name: g.Name, Provider: g.Provider, Mode: g.Mode, Holder: owner, Workspace: ws,
			Env: RedactEnv(g.Env), Ports: g.Ports}
		if i < len(at) {
			li.Acquired = at[i]
		}
		for _, m := range g.Mounts {
			li.Paths = append(li.Paths, mountDst(m))
		}
		for _, f := range g.Files {
			li.Paths = append(li.Paths, f.Path)
		}
		out = append(out, li)
	}
	return out
}

// portOf is a leased port's box-side address by name.
func portOf(gs []*Grant, ws, name string) (string, error) {
	for _, g := range gs {
		if p, ok := g.Ports[name]; ok {
			return "127.0.0.1:" + strconv.Itoa(p), nil
		}
	}
	return "", fmt.Errorf("isolation: workspace %s: port %q: %w", ws, name, ErrNotFound)
}

// ---- the box agent's side ----

// agentWorkspaces is a box agent's workspaces.
type agentWorkspaces struct {
	box *LocalScope

	mu      sync.Mutex
	scratch string // the box's private scratch, in the box's namespace
	// scratchMed is scratch's medium; mem the box's memory dir (medium.go).
	scratchMed Medium
	mem        *BoxMemory
	ws         map[string]*agentWorkspace
}

func (a *agentWorkspaces) setMemory(scratch Medium, mem *BoxMemory) {
	a.mu.Lock()
	if scratch != "" {
		a.scratchMed = scratch
	}
	if mem != nil {
		a.mem = mem
	}
	a.mu.Unlock()
}

// workspaceBase is where a workspace of medium m puts its tmp and default
// Dir: the box's scratch for "" (its own medium), the scratch only if it
// is disk for disk, the box's memory dir, checked to be a tmpfs no bigger
// than the host said, for memory. Never a quiet substitute.
func (a *agentWorkspaces) workspaceBase(spec WorkspaceSpec, dir string, scratch string, scratchMed Medium, mem *BoxMemory) (string, error) {
	kind := a.box.exec.provided.Kind
	switch mediumOf(spec.Medium) {
	case MediumDisk:
		if spec.Medium == "" || mediumOf(scratchMed) == MediumDisk {
			return scratch, nil
		}
		return "", &UnavailableError{Kind: kind, Reason: "workspace " + spec.Name + ": medium disk: the box's scratch is memory (Spec.ScratchMedium) and it has no disk of its own"}
	}
	if dir != "" {
		return "", memoryUnavailable(kind, "workspace "+spec.Name, "its Dir "+dir+" is the tree's, on the tree's medium: a memory workspace has its Dir in the box's memory dir")
	}
	if mem == nil || mem.Dir == "" {
		why := "the host named no memory dir for this box"
		if mem != nil && mem.Refused != "" {
			why = mem.Refused
		}
		return "", memoryUnavailable(kind, "workspace "+spec.Name, why)
	}
	if err := os.MkdirAll(mem.Dir, 0o700); err != nil {
		return "", memoryUnavailable(kind, "workspace "+spec.Name, err.Error())
	}
	if err := checkMemDir(mem.Dir, mem.Size); err != nil {
		return "", memoryUnavailable(kind, "workspace "+spec.Name, err.Error())
	}
	return mem.Dir, nil
}

// checkMemDir is the box agent's own check of a memory dir: a tmpfs, and
// no bigger than size (rounded up to a page): an unsized tmpfs is half the
// RAM, so a driver that forgot --size is caught here.
func checkMemDir(dir string, size int64) error {
	if !isTmpfs(dir) {
		return fmt.Errorf("%s is not a tmpfs", dir)
	}
	_, total, _, err := statfsOf(dir)
	if err != nil {
		return err
	}
	if size <= 0 || total <= 0 || total > size+int64(os.Getpagesize()) {
		return fmt.Errorf("the tmpfs at %s is %s, not the hard size %s the host set: unsized or not the box's", dir, humanBytes(total), humanBytes(size))
	}
	return nil
}

func newAgentWorkspaces(box *LocalScope, scratch string) *agentWorkspaces {
	return &agentWorkspaces{box: box, scratch: scratch, ws: map[string]*agentWorkspace{}}
}

func (a *agentWorkspaces) setScratch(dir string) {
	if dir == "" {
		return
	}
	a.mu.Lock()
	a.scratch = dir
	a.mu.Unlock()
}

// agentWorkspace is one workspace inside the box: a LocalScope sharing the
// box's files, record and MCP config, with an exec engine of its own (its
// env, its Dir, its jobs: killed at Close).
type agentWorkspace struct {
	*LocalScope
	a       *agentWorkspaces
	spec    WorkspaceSpec
	dir     string // resolved, in the box's namespace
	tmp     string
	files   []string
	grants  []*Grant
	created time.Time
	once    sync.Once
}

// wsStart makes the workspace. Nothing it made survives a failure.
func (a *agentWorkspaces) wsStart(ctx context.Context, in wsStartParams) (info WorkspaceInfo, err error) {
	spec := in.Spec
	if err := checkWorkspaceSpec(spec); err != nil {
		return WorkspaceInfo{}, err
	}
	grants := make([]*Grant, len(in.Grants))
	for i := range in.Grants {
		g := in.Grants[i].Grant
		g.Secrets = in.Grants[i].Secrets
		if err := checkGrant(&g); err != nil {
			return WorkspaceInfo{}, err
		}
		grants[i] = &g
	}
	a.mu.Lock()
	scratch, scratchMed, mem := a.scratch, a.scratchMed, a.mem
	if a.ws[spec.Name] != nil {
		a.mu.Unlock()
		return WorkspaceInfo{}, fmt.Errorf("isolation: workspace %s exists in this box: %w", spec.Name, ErrBusy)
	}
	a.ws[spec.Name] = nil // reserved
	a.mu.Unlock()
	defer func() {
		if err != nil {
			a.mu.Lock()
			delete(a.ws, spec.Name)
			a.mu.Unlock()
		}
	}()
	// A workspace's tmp (and its default Dir) is the box's OWN scratch.
	// With none named, there is nowhere private to put it: a shared /tmp
	// would let another box (or the host) see it, so it is refused.
	if scratch == "" && mediumOf(spec.Medium) != MediumMemory {
		return WorkspaceInfo{}, &UnavailableError{Kind: a.box.exec.provided.Kind,
			Reason: "the box names no private scratch (BoxAgentConfig.Scratch) for a workspace's tmp"}
	}
	if scratch, err = a.workspaceBase(spec, in.Dir, scratch, scratchMed, mem); err != nil {
		return WorkspaceInfo{}, err
	}
	var undo []func()
	defer func() {
		if err != nil {
			for i := len(undo) - 1; i >= 0; i-- {
				undo[i]()
			}
		}
	}()
	tmp := filepath.Join(scratch, "ws-tmp", spec.Name)
	if err := os.MkdirAll(filepath.Dir(tmp), 0o700); err != nil {
		return WorkspaceInfo{}, err
	}
	_ = os.RemoveAll(tmp) // a crashed workspace's leftover
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return WorkspaceInfo{}, err
	}
	undo = append(undo, func() { _ = os.RemoveAll(tmp) })
	dir := in.Dir
	if dir == "" {
		dir = filepath.Join(scratch, "ws", spec.Name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return WorkspaceInfo{}, err
		}
	} else {
		// Checked BEFORE anything is made, then again as resolved once it
		// exists: a link in the tree must not carry the Dir out of it.
		if !filepath.IsAbs(dir) || !insideRoots(dir, in.Roots) {
			return WorkspaceInfo{}, fmt.Errorf("isolation: workspace %s: dir %s is outside the box's tree: %w", spec.Name, dir, ErrDenied)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return WorkspaceInfo{}, err
		}
	}
	rdir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return WorkspaceInfo{}, err
	}
	if in.Dir != "" && !insideRoots(rdir, in.Roots) {
		return WorkspaceInfo{}, fmt.Errorf("isolation: workspace %s: dir %s resolves outside the box's tree: %w", spec.Name, dir, ErrDenied)
	}
	var files []string
	for _, g := range grants {
		for _, f := range g.Files {
			p, err := writeRendered(rdir, f)
			if err != nil {
				return WorkspaceInfo{}, fmt.Errorf("isolation: workspace %s: grant %s: %w", spec.Name, g.Name, err)
			}
			files = append(files, p)
			undo = append(undo, func() { _ = os.Remove(p) })
		}
	}
	// What the host rendered is never box output: Changes leaves it out for
	// the box's life (a .env.local holding a lease's DSN would otherwise
	// ride a pushed tree back to the engine's worktree at Release).
	a.box.localFS.addRendered(files...)
	box := a.box
	box.exec.mu.Lock()
	env := slices.Clone(box.exec.env)
	ring, pv := box.exec.ring, box.exec.provided
	secrets := slices.Clone(box.exec.secrets)
	box.exec.mu.Unlock()
	env = append(env, spec.Env...)
	env = append(env, "TMPDIR="+tmp)
	for _, g := range grants {
		env = append(env, g.Env...)
	}
	for _, g := range grants {
		env = append(env, g.Secrets...)
		// A grant's secrets are delivered like ExecSpec.Secrets, so they
		// join the box's masker like them: masked in every exec of the box
		// and its workspaces and in the box's record, which they share.
		secrets = append(secrets, secretValues(g.Secrets)...)
	}
	box.rec.mask.Extend(secrets)
	box.mu.Lock()
	mcp := slices.Clone(box.mcp)
	box.mu.Unlock()
	for _, m := range spec.MCP {
		if slices.ContainsFunc(mcp, func(b MCPServer) bool { return b.Name == m.Name }) {
			return WorkspaceInfo{}, fmt.Errorf("isolation: workspace %s: MCP server %q is the box's", spec.Name, m.Name)
		}
	}
	mcp = append(mcp, spec.MCP...)
	sc := &LocalScope{localFS: box.localFS, rec: box.rec, mcp: mcp}
	sc.exec = newExecEngine(env, rdir, func(ev Event) { ev.Workspace = spec.Name; box.rec.add(ev) })
	sc.exec.ring, sc.exec.provided = ring, pv
	sc.exec.secrets, sc.exec.secretDir, sc.exec.mask = secrets, box.exec.secretDir, box.rec.mask
	sc.exec.sys = box.exec.sys
	sc.exec.recordEv = func(ev Event) Event { ev.Workspace = spec.Name; return box.rec.add(ev) }
	// The box's resources reach the workspace's execs too, and count them
	// as users (resourceagent.go).
	box.resources().attach(sc.exec)
	w := &agentWorkspace{LocalScope: sc, a: a, spec: spec, dir: rdir, tmp: tmp, files: files, grants: grants, created: time.Now()}
	a.mu.Lock()
	a.ws[spec.Name] = w
	a.mu.Unlock()
	box.rec.add(Event{Kind: "workspace.start", Workspace: spec.Name, Time: w.created})
	return w.Info(ctx)
}

// writeRendered writes f into dir: never through a symlink, never over a
// file that is there (it is removed at release, and it may be the user's).
func writeRendered(dir string, f RenderedFile) (string, error) {
	if err := checkRel(f.Path); err != nil {
		return "", err
	}
	rel := filepath.Clean(f.Path)
	if err := noSymlinkParents(dir, rel); err != nil {
		return "", err
	}
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", err
	}
	perm := f.Perm.Perm()
	if perm == 0 {
		perm = 0o600
	}
	out, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return "", fmt.Errorf("render %s: %w", f.Path, err)
	}
	_, err = out.Write(f.Content)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(p)
		return "", err
	}
	return p, nil
}

func (a *agentWorkspaces) wsGet(ctx context.Context, name string) (Workspace, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if w := a.ws[name]; w != nil {
		return w, nil
	}
	return nil, fmt.Errorf("isolation: workspace %s: %w", name, ErrNotFound)
}

func (a *agentWorkspaces) wsList(ctx context.Context) ([]WorkspaceInfo, error) {
	a.mu.Lock()
	ws := make([]*agentWorkspace, 0, len(a.ws))
	for _, w := range a.ws {
		if w != nil {
			ws = append(ws, w)
		}
	}
	a.mu.Unlock()
	out := make([]WorkspaceInfo, 0, len(ws))
	for _, w := range ws {
		if i, err := w.Info(ctx); err == nil {
			out = append(out, i)
		}
	}
	slices.SortFunc(out, func(x, y WorkspaceInfo) int { return x.Created.Compare(y.Created) })
	return out, nil
}

// closeAll ends every workspace: the box agent's link is gone.
func (a *agentWorkspaces) closeAll() {
	a.mu.Lock()
	ws := make([]*agentWorkspace, 0, len(a.ws))
	for _, w := range a.ws {
		if w != nil {
			ws = append(ws, w)
		}
	}
	a.mu.Unlock()
	for _, w := range ws {
		_ = w.Close(context.Background())
	}
}

func (w *agentWorkspace) Name() string { return w.spec.Name }

func (w *agentWorkspace) Info(ctx context.Context) (WorkspaceInfo, error) {
	jobs, _ := w.Jobs(ctx)
	return WorkspaceInfo{Name: w.spec.Name, Owner: w.spec.Owner, Dir: w.dir, Created: w.created,
		Leases: leaseInfos(w.grants, nil, w.spec.Name, w.spec.Owner), Jobs: len(jobs), Labels: w.spec.Labels}, nil
}

func (w *agentWorkspace) Leases(ctx context.Context) ([]LeaseInfo, error) {
	return leaseInfos(w.grants, nil, w.spec.Name, w.spec.Owner), nil
}

func (w *agentWorkspace) Port(ctx context.Context, name string) (string, error) {
	return portOf(w.grants, w.spec.Name, name)
}

// Exec refuses Main: a box's main job ending releases the box, and a
// workspace is one agent's slice of it, not the box.
func (w *agentWorkspace) Exec(ctx context.Context, spec ExecSpec) (Process, error) {
	if spec.Main {
		return nil, fmt.Errorf("isolation: workspace %s: a workspace has no main job: %w", w.spec.Name, ErrDenied)
	}
	return w.LocalScope.Exec(ctx, spec)
}

// treeDir is a workspace tree call's directory: "" is the Dir, a relative
// one is under it, and either way it must stay inside the Dir.
func (w *agentWorkspace) treeDir(dir string) (string, error) {
	p := w.dir
	switch {
	case dir == "":
	case filepath.IsAbs(dir):
		p = filepath.Clean(dir)
	default:
		p = filepath.Join(w.dir, dir)
	}
	if !insideRoots(p, []string{w.dir}) {
		return "", fmt.Errorf("isolation: workspace %s: %s is outside its dir %s: %w", w.spec.Name, dir, w.dir, ErrDenied)
	}
	return p, nil
}

func (w *agentWorkspace) PushTree(ctx context.Context, dir string, tar io.Reader) error {
	p, err := w.treeDir(dir)
	if err != nil {
		return err
	}
	return w.localFS.PushTree(ctx, p, tar)
}

func (w *agentWorkspace) Changes(ctx context.Context, dir string, tar io.Writer) ([]string, error) {
	p, err := w.treeDir(dir)
	if err != nil {
		return nil, err
	}
	return w.localFS.Changes(ctx, p, tar)
}

// Close kills the workspace's jobs and removes what it rendered and its
// tmp. Its Dir stays: it is the checkout, or the box scratch's (removed
// with the box), and a tree pushed into it comes back at Release.
func (w *agentWorkspace) Close(ctx context.Context) error {
	w.once.Do(func() {
		w.exec.killAll()
		for i := len(w.files) - 1; i >= 0; i-- {
			_ = os.Remove(w.files[i])
		}
		_ = os.RemoveAll(w.tmp)
		w.a.mu.Lock()
		if w.a.ws[w.spec.Name] == w {
			delete(w.a.ws, w.spec.Name)
		}
		w.a.mu.Unlock()
		w.a.box.rec.add(Event{Kind: "workspace.end", Workspace: w.spec.Name})
	})
	return nil
}

var _ Workspace = (*agentWorkspace)(nil)

// ---- the host agent's side ----

// boxScratcher is a driver that names where, in ITS boxes' namespace, a
// box's private scratch is (BoxAgentConfig.Scratch). A driver that does
// not cannot hold a workspace that needs one.
type boxScratcher interface{ boxScratch() string }

// boxScratchOf is the in-box scratch kind's driver names, or "".
func boxScratchOf(k Kind) string {
	if d, ok := driverOf(k).(boxScratcher); ok {
		return d.boxScratch()
	}
	return ""
}

// boxScratch: a bwrap box's /tmp is its own (scratch/tmp on the host,
// removed at Release), never the host's /tmp. A workspace lives in
// /tmp/ws/<name> there; another box, and the host's /tmp, never see it.
func (bwrapDriver) boxScratch() string { return "/tmp" }

// leaseProviders checks and indexes LocalHostConfig.Leases.
func leaseProviders(ps []LeaseProvider) (map[string]LeaseProvider, error) {
	out := map[string]LeaseProvider{}
	for i, p := range ps {
		if p == nil {
			return nil, fmt.Errorf("isolation: LocalHostConfig.Leases[%d] is nil", i)
		}
		n := p.Name()
		if n == "" {
			return nil, fmt.Errorf("isolation: LocalHostConfig.Leases[%d] has no name", i)
		}
		if out[n] != nil {
			return nil, fmt.Errorf("isolation: LocalHostConfig.Leases: provider %q twice", n)
		}
		out[n] = p
	}
	return out, nil
}

// heldGrants is a workspace's grants in the order they were granted.
type heldGrants struct {
	gs []*Grant
	at []time.Time
}

// acquireLeases asks the providers for every lease of spec, in order, all
// or none: on a failure the granted ones are released in reverse.
func (h *LocalHost) acquireLeases(ctx context.Context, box string, spec WorkspaceSpec) (heldGrants, error) {
	var held heldGrants
	fail := func(err error) (heldGrants, error) {
		if rerr := h.releaseGrants(box, spec.Name, held); rerr != nil {
			err = errors.Join(err, rerr)
		}
		return heldGrants{}, err
	}
	for _, l := range spec.Leases {
		p := h.leases[l.Provider]
		if p == nil {
			// The default: no providers registered, so every lease is this.
			return fail(fmt.Errorf("isolation: workspace %s: lease %s: provider %q: %w", spec.Name, l.Name, l.Provider, ErrNotFound))
		}
		g, err := p.Acquire(ctx, LeaseRequest{Lease: l, Box: box, Workspace: spec.Name, Owner: spec.Owner})
		if err != nil {
			return fail(fmt.Errorf("isolation: workspace %s: lease %s: %w", spec.Name, l.Name, err))
		}
		if g == nil {
			return fail(fmt.Errorf("isolation: workspace %s: lease %s: provider %q granted nothing", spec.Name, l.Name, l.Provider))
		}
		if g.Name == "" {
			g.Name = l.Name
		}
		if g.Provider == "" {
			g.Provider = l.Provider
		}
		if g.Mode == "" {
			g.Mode = l.Mode
		}
		held.gs, held.at = append(held.gs, g), append(held.at, time.Now())
		if err := checkGrant(g); err != nil {
			return fail(fmt.Errorf("isolation: workspace %s: %w", spec.Name, err))
		}
		li := leaseInfos([]*Grant{g}, held.at[len(held.at)-1:], spec.Name, spec.Owner)[0]
		h.event(Event{Kind: "lease.acquire", Access: &Access{Box: box, Workspace: spec.Name}, Workspace: spec.Name, Lease: &li})
	}
	return held, nil
}

// releaseGrants gives held back in reverse. It outlives the caller's ctx:
// a canceled call must not leave a lease held.
func (h *LocalHost) releaseGrants(box, ws string, held heldGrants) error {
	var errs []error
	for i := len(held.gs) - 1; i >= 0; i-- {
		g := held.gs[i]
		if g.Release != nil {
			if err := g.Release(context.Background()); err != nil {
				errs = append(errs, fmt.Errorf("isolation: workspace %s: release lease %s: %w", ws, g.Name, err))
			}
		}
		li := leaseInfos([]*Grant{g}, held.at[i:i+1], ws, "")[0]
		h.event(Event{Kind: "lease.release", Access: &Access{Box: box, Workspace: ws}, Workspace: ws, Lease: &li})
	}
	return errors.Join(errs...)
}

func grantMounts(held heldGrants) []Mount {
	var out []Mount
	for _, g := range held.gs {
		out = append(out, g.Mounts...)
	}
	return out
}

// workspaceDir is where spec's workspace lives, as the host decides it, and
// the roots an explicit Dir must stay under (the box agent checks it again,
// resolved, in the box's namespace). "" is the box agent's default.
//
// Default: the forked worktree lease's path (a grant of Provider
// "worktree", Mode Fork, with a mount), else the box's Tree, else the box
// scratch's ws/<name>. A relative Dir is under the checkout (that worktree,
// else the Tree): with neither it is refused. An absolute Dir must be
// inside the Tree or a grant's mount.
func workspaceDir(tree string, spec WorkspaceSpec, held heldGrants) (dir string, roots []string, err error) {
	checkout := tree
	for _, g := range held.gs {
		if g.Provider == "worktree" && g.Mode == Fork && len(g.Mounts) > 0 {
			checkout = mountDst(g.Mounts[0])
			break
		}
	}
	if tree != "" {
		roots = append(roots, filepath.Clean(tree))
	}
	for _, m := range grantMounts(held) {
		roots = append(roots, mountDst(m))
	}
	switch {
	case spec.Dir == "":
		dir = checkout
	case filepath.IsAbs(spec.Dir):
		dir = filepath.Clean(spec.Dir)
	case checkout == "":
		return "", nil, fmt.Errorf("isolation: workspace %s: relative dir %q with no tree or worktree to put it in: %w", spec.Name, spec.Dir, ErrDenied)
	default:
		dir = filepath.Join(checkout, spec.Dir)
	}
	if dir != "" && !underAny(dir, roots) {
		return "", nil, fmt.Errorf("isolation: workspace %s: dir %s is outside the box's tree: %w", spec.Name, dir, ErrDenied)
	}
	return dir, roots, nil
}

// hostWorkspace is a workspace of a LocalHost box: its leases are held
// here, its execs run in the box (a RemoteScope addressed to it).
type hostWorkspace struct {
	*RemoteScope
	b    *localBox
	spec WorkspaceSpec
	info WorkspaceInfo // the box agent's answer: Dir, Created
	held heldGrants

	once     sync.Once
	closeErr error
}

func (b *localBox) workspaceNamed(name string) (Workspace, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if w := b.ws[name]; w != nil {
		return w, nil
	}
	return nil, fmt.Errorf("isolation: workspace %s: %w", name, ErrNotFound)
}

// startWorkspace starts spec's workspace in b, or reattaches to it (same
// Name and Owner). held, when set, is the grants Acquire took before the
// box started (their mounts are the box's binds); otherwise the leases
// are acquired now, and a grant with mounts is refused: a running box
// cannot take a new bind.
func (b *localBox) startWorkspace(ctx context.Context, spec WorkspaceSpec, held *heldGrants) (_ *hostWorkspace, err error) {
	h := b.h
	if held == nil {
		if err := checkWorkspaceSpec(spec); err != nil {
			return nil, err
		}
	}
	b.mu.Lock()
	if b.released {
		b.mu.Unlock()
		return nil, fmt.Errorf("isolation: box %s: %w", b.id, ErrClosed)
	}
	if w := b.ws[spec.Name]; w != nil {
		b.mu.Unlock()
		if w.spec.Owner == spec.Owner {
			return w, nil
		}
		return nil, fmt.Errorf("isolation: workspace %s is another owner's: %w", spec.Name, ErrBusy)
	}
	if b.wsPending[spec.Name] {
		b.mu.Unlock()
		return nil, fmt.Errorf("isolation: workspace %s is starting: %w", spec.Name, ErrBusy)
	}
	b.wsPending[spec.Name] = true
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.wsPending, spec.Name)
		b.mu.Unlock()
	}()

	var g heldGrants
	if held != nil {
		g = *held
	} else {
		if g, err = h.acquireLeases(ctx, b.id, spec); err != nil {
			return nil, err
		}
	}
	// From here a failure gives every grant back. At Acquire the caller
	// does that (it releases the box first), so only a running box's own.
	defer func() {
		if err != nil && held == nil {
			if rerr := h.releaseGrants(b.id, spec.Name, g); rerr != nil {
				err = errors.Join(err, rerr)
			}
		}
	}()
	if held == nil {
		for _, gr := range g.gs {
			if len(gr.Mounts) > 0 {
				return nil, &UnavailableError{Kind: b.pv.Kind,
					Reason: fmt.Sprintf("workspace %s: lease %s grants mounts, and a running box cannot take a new bind: start the box with Spec.Workspace", spec.Name, gr.Name)}
			}
		}
	}
	dir, roots, err := workspaceDir(b.spec.Tree, spec, g)
	if err != nil {
		return nil, err
	}
	in := wsStartParams{Spec: spec, Dir: dir, Roots: roots}
	for _, gr := range g.gs {
		in.Grants = append(in.Grants, wireGrant{Grant: *gr, Secrets: gr.Secrets})
	}
	var info WorkspaceInfo
	if err := b.scope.call(ctx, "ws.start", in, &info); err != nil {
		return nil, err
	}
	w := &hostWorkspace{RemoteScope: &RemoteScope{mux: b.scope.mux, parent: b.scope, ws: spec.Name},
		b: b, spec: spec, info: info, held: g}
	b.mu.Lock()
	if b.released {
		b.mu.Unlock()
		// The box is going; its agent takes the workspace with it.
		return nil, fmt.Errorf("isolation: box %s: %w", b.id, ErrClosed)
	}
	b.ws[spec.Name] = w
	b.wsOrder = append(b.wsOrder, w)
	b.mu.Unlock()
	who := IdentityFrom(ctx)
	h.event(Event{Kind: "workspace.start", Access: &Access{Who: who, Box: b.id, Workspace: spec.Name, Op: "workspace.start"}, Workspace: spec.Name})
	return w, nil
}

// endWorkspaces is the box's end: every workspace's leases given back, the
// newest workspace first, each in reverse. The box is already dead, so
// nothing is asked of its agent.
func (b *localBox) endWorkspaces() error {
	b.mu.Lock()
	ws := b.wsOrder
	b.wsOrder, b.ws = nil, map[string]*hostWorkspace{}
	b.mu.Unlock()
	var errs []error
	for i := len(ws) - 1; i >= 0; i-- {
		w := ws[i]
		w.once.Do(func() {
			w.closeErr = b.h.releaseGrants(b.id, w.spec.Name, w.held)
			b.h.event(Event{Kind: "workspace.end", Access: &Access{Box: b.id, Workspace: w.spec.Name}, Workspace: w.spec.Name})
		})
		if w.closeErr != nil {
			errs = append(errs, w.closeErr)
		}
	}
	return errors.Join(errs...)
}

func (w *hostWorkspace) Name() string { return w.spec.Name }

func (w *hostWorkspace) Info(ctx context.Context) (WorkspaceInfo, error) {
	i := w.info
	i.Leases = leaseInfos(w.held.gs, w.held.at, w.spec.Name, w.spec.Owner)
	if js, err := w.Jobs(ctx); err == nil {
		i.Jobs = len(js)
	}
	return i, nil
}

func (w *hostWorkspace) Leases(ctx context.Context) ([]LeaseInfo, error) {
	return leaseInfos(w.held.gs, w.held.at, w.spec.Name, w.spec.Owner), nil
}

func (w *hostWorkspace) Port(ctx context.Context, name string) (string, error) {
	return portOf(w.held.gs, w.spec.Name, name)
}

// treeRef is where a push into the workspace lands, as Release's Apply
// names it: the workspace, and the absolute directory in the box (the box
// agent refuses one outside the Dir).
func (w *hostWorkspace) treeRef(dir string) TreeRef {
	p := w.info.Dir
	switch {
	case dir == "":
	case filepath.IsAbs(dir):
		p = filepath.Clean(dir)
	default:
		p = filepath.Join(w.info.Dir, dir)
	}
	return TreeRef{Workspace: w.spec.Name, Dir: p}
}

// PushTree marks the tree pushed: the box's Release then wants Apply or
// Discard, and Apply is told the workspace.
func (w *hostWorkspace) PushTree(ctx context.Context, dir string, tar io.Reader) error {
	rec, tee := newPushRecorder(w.treeRef(dir).Dir, tar)
	err := w.RemoteScope.PushTree(ctx, dir, tee)
	w.b.recordPushed(rec.done(err != nil))
	if err != nil {
		return err
	}
	w.b.mu.Lock()
	w.b.pushed[w.treeRef(dir)] = true
	w.b.mu.Unlock()
	return nil
}

// Close ends the workspace: its jobs killed and its files and tmp removed
// by the box agent, then its leases given back in reverse. Idempotent.
func (w *hostWorkspace) Close(ctx context.Context) error {
	w.once.Do(func() {
		b := w.b
		var errs []error
		if err := b.scope.call(context.WithoutCancel(ctx), "ws.close", wsParams{WS: w.spec.Name}, nil); err != nil &&
			!errors.Is(err, ErrNotFound) && !errors.Is(err, ErrClosed) {
			errs = append(errs, err)
		}
		if err := b.h.releaseGrants(b.id, w.spec.Name, w.held); err != nil {
			errs = append(errs, err)
		}
		b.mu.Lock()
		if b.ws[w.spec.Name] == w {
			delete(b.ws, w.spec.Name)
		}
		b.wsOrder = slices.DeleteFunc(b.wsOrder, func(x *hostWorkspace) bool { return x == w })
		b.mu.Unlock()
		b.h.event(Event{Kind: "workspace.end", Access: &Access{Who: IdentityFrom(ctx), Box: b.id, Workspace: w.spec.Name}, Workspace: w.spec.Name})
		w.closeErr = errors.Join(errs...)
	})
	return w.closeErr
}

var _ Workspace = (*hostWorkspace)(nil)

func (x *boxHandle) Workspace(ctx context.Context, spec WorkspaceSpec) (Workspace, error) {
	w, err := x.b.startWorkspace(ctx, spec, nil)
	if err != nil {
		return nil, err
	}
	return w, nil
}

func (x *boxHandle) Workspaces(ctx context.Context) ([]WorkspaceInfo, error) {
	x.b.mu.Lock()
	ws := slices.Clone(x.b.wsOrder)
	x.b.mu.Unlock()
	out := make([]WorkspaceInfo, 0, len(ws))
	for _, w := range ws {
		i, _ := w.Info(ctx)
		out = append(out, i)
	}
	return out, nil
}

func (x *boxHandle) workspaceNamed(name string) (Workspace, error) { return x.b.workspaceNamed(name) }

// boxWorkspaces serves a Box's workspaces on a host agent's link.
type boxWorkspaces struct{ b Box }

// wsStart refuses what only a host agent may say: the grants, and where a
// workspace may live. A client names a spec; the host's providers decide.
func (s boxWorkspaces) wsStart(ctx context.Context, in wsStartParams) (WorkspaceInfo, error) {
	if len(in.Grants) > 0 || in.Dir != "" || len(in.Roots) > 0 {
		return WorkspaceInfo{}, fmt.Errorf("%w: ws.start: grants, dir and roots are the host agent's, not a client's", ErrDenied)
	}
	w, err := s.b.Workspace(ctx, in.Spec)
	if err != nil {
		return WorkspaceInfo{}, err
	}
	return w.Info(ctx)
}

func (s boxWorkspaces) wsGet(ctx context.Context, name string) (Workspace, error) {
	if n, ok := s.b.(interface {
		workspaceNamed(string) (Workspace, error)
	}); ok {
		return n.workspaceNamed(name)
	}
	// Another Box (a RemoteHost's, served again): reattach by name and
	// owner, the Box interface's own rule.
	list, err := s.b.Workspaces(ctx)
	if err != nil {
		return nil, err
	}
	for _, i := range list {
		if i.Name == name {
			return s.b.Workspace(ctx, WorkspaceSpec{Name: name, Owner: i.Owner})
		}
	}
	return nil, fmt.Errorf("isolation: workspace %s: %w", name, ErrNotFound)
}

func (s boxWorkspaces) wsList(ctx context.Context) ([]WorkspaceInfo, error) {
	return s.b.Workspaces(ctx)
}

// ---- the client's side, over a RemoteHost ----

func (b *remoteBox) Workspace(ctx context.Context, spec WorkspaceSpec) (Workspace, error) {
	if b.root {
		return nil, fmt.Errorf("isolation: workspaces in the root box: %w", ErrNotImplemented)
	}
	var info WorkspaceInfo
	if err := b.RemoteScope.call(ctx, "ws.start", wsStartParams{Spec: spec}, &info); err != nil {
		return nil, err
	}
	return b.remoteWorkspace(spec.Name), nil
}

func (b *remoteBox) Workspaces(ctx context.Context) ([]WorkspaceInfo, error) {
	var out []WorkspaceInfo
	return out, b.RemoteScope.call(ctx, "ws.list", nil, &out)
}

func (b *remoteBox) workspaceNamed(name string) (Workspace, error) {
	return b.remoteWorkspace(name), nil
}

// remoteWorkspace is name's one value on b: a host agent serving b again
// keeps a workspace's procs on its server for that value (wsServer).
func (b *remoteBox) remoteWorkspace(name string) *remoteWorkspace {
	b.wsMu.Lock()
	defer b.wsMu.Unlock()
	if w := b.wss[name]; w != nil {
		return w
	}
	if b.wss == nil {
		b.wss = map[string]*remoteWorkspace{}
	}
	w := &remoteWorkspace{RemoteScope: &RemoteScope{mux: b.mux, parent: b.RemoteScope, ws: name}, box: b.RemoteScope, name: name}
	b.wss[name] = w
	return w
}

// remoteWorkspace is a workspace over a link: its Scope calls go in
// ws.call, its own calls (info, leases, port, close) beside them. It
// follows its box's link across a reconnect (RemoteScope.parent).
type remoteWorkspace struct {
	*RemoteScope
	box  *RemoteScope
	name string
}

func (w *remoteWorkspace) Name() string { return w.name }

func (w *remoteWorkspace) Info(ctx context.Context) (WorkspaceInfo, error) {
	var out WorkspaceInfo
	return out, w.box.call(ctx, "ws.info", wsParams{WS: w.name}, &out)
}

func (w *remoteWorkspace) Leases(ctx context.Context) ([]LeaseInfo, error) {
	var out []LeaseInfo
	return out, w.box.call(ctx, "ws.leases", wsParams{WS: w.name}, &out)
}

func (w *remoteWorkspace) Port(ctx context.Context, name string) (string, error) {
	var out struct {
		Addr string `json:"addr"`
	}
	return out.Addr, w.box.call(ctx, "ws.port", wsParams{WS: w.name, Name: name}, &out)
}

func (w *remoteWorkspace) Close(ctx context.Context) error {
	return w.box.call(ctx, "ws.close", wsParams{WS: w.name}, nil)
}

var _ Workspace = (*remoteWorkspace)(nil)
