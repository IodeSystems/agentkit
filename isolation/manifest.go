package isolation

// The built-in MANIFEST provider (design §4b): each verb is a command, JSON
// on stdin, JSON on stdout, so a provider is a directory of scripts (the
// Postgres catalog, design §4c) rather than Go code linked into the host.
//
// Where it runs decides how a verb is run:
//
//   - host (NewManifestProvider, registered by the host owner): argv runs
//     directly on the host, no shell, under VerbTimeout, in its own process
//     group (a timeout kills what the script started, psql included), with
//     a minimal environment (PATH, HOME, TMPDIR, LANG, USER plus
//     Manifest.Env: the host agent's own environment, which may hold a
//     credential, never reaches a script by default), stdout capped. The
//     owner's registration file is argv[1] of every verb, so the server and
//     every shared object come from the owner, never from a request.
//   - box (a Spec's Resource.Manifest): argv runs INSIDE the box as an exec
//     of the box agent, in its namespaces and cgroup, contained like Main.
//
// Every verb gets the whole request on stdin, the handle-only verbs
// included (check, clean, release, destroy, usage): the handle the library
// keeps is the request plus the script's own handle, so a script names
// what it acts on from Key and its handle, never from anything a client
// sends later. Params ride stdin as JSON only (never argv, never env): a
// script that quotes nothing still cannot be handed a shell word.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// ExitAtCapacity is the exit code of an acquire verb with no free slot
// (EX_TEMPFAIL), with {"at_capacity": {"retry_after": <seconds>,
// "position": <n>}} on stdout.
const ExitAtCapacity = 75

// maxVerbOutput caps a verb's stdout: a handle and facts, never a dump.
const maxVerbOutput = 8 << 20

// NewManifestProvider is m as a host-side ResourceProvider named name, for
// a HostPolicy.Resources registration. An m that is not a valid host
// manifest is refused by NewLocalHost (naming why) and fails every verb.
func NewManifestProvider(name string, m Manifest) ResourceProvider {
	p := &manifestProvider{name: name, m: m}
	if err := checkManifest(m); err != nil {
		p.bad = err
	} else if m.Where != WhereHost {
		p.bad = fmt.Errorf("isolation: resource %s: NewManifestProvider is a host provider: Where must be host (a box manifest is a Spec's Resource.Manifest)", name)
	}
	p.run = p.runHost
	return p
}

// LoadManifest reads a manifest.json, Dir set to its directory (so its
// verbs' relative argv[0] are the catalog entry's own scripts).
func LoadManifest(path string) (Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, fmt.Errorf("isolation: manifest %s: %w", path, err)
	}
	if m.Where == WhereHost && m.Dir == "" {
		abs, err := filepath.Abs(filepath.Dir(path))
		if err != nil {
			return Manifest{}, err
		}
		m.Dir = abs
	}
	return m, checkManifest(m)
}

// boxManifestProvider is a Spec's box manifest, its verbs run in sc (the
// box's own Scope, as the host agent holds it).
func boxManifestProvider(name string, m Manifest, sc Scope) ResourceProvider {
	p := &manifestProvider{name: name, m: m, box: sc}
	p.run = p.runBox
	return p
}

type manifestProvider struct {
	name string
	m    Manifest
	bad  error
	box  Scope
	run  func(ctx context.Context, argv []string, stdin []byte) (out []byte, code int, stderr string, err error)
}

func (p *manifestProvider) Name() string       { return p.name }
func (p *manifestProvider) manifestErr() error { return p.bad }

func (p *manifestProvider) readyTimeout() time.Duration {
	if p.m.ReadyTimeout > 0 {
		return p.m.ReadyTimeout
	}
	return DefaultReadyTimeout
}

// manifestHandle is the handle the library keeps for a manifest resource:
// the request it was made for, and the script's own handle.
type manifestHandle struct {
	Box    string            `json:"box"`
	Name   string            `json:"name"`
	Key    string            `json:"key"`
	Owner  string            `json:"owner,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
	Params map[string]string `json:"params,omitempty"`
	Handle json.RawMessage   `json:"handle,omitempty"`
	// DataDir and Medium are the library's data dir (resourcedata.go).
	DataDir string `json:"data_dir,omitempty"`
	Medium  Medium `json:"medium,omitempty"`
}

// verbInput is a verb's stdin.
type verbInput struct {
	Verb   string            `json:"verb"`
	Box    string            `json:"box,omitempty"`
	Name   string            `json:"name,omitempty"`
	Key    string            `json:"key,omitempty"`
	Owner  string            `json:"owner,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
	Params map[string]string `json:"params,omitempty"`
	Handle json.RawMessage   `json:"handle,omitempty"`
	// DataDir and Medium: the library's data dir (Manifest.DataDir), the
	// same on every verb.
	DataDir string `json:"data_dir,omitempty"`
	Medium  Medium `json:"medium,omitempty"`
}

// acquireOutput is acquire's stdout. Secrets are read here (they are not
// in ResourceFacts' JSON, which never carries them).
type acquireOutput struct {
	Handle   json.RawMessage   `json:"handle"`
	Env      map[string]string `json:"env"`
	Secrets  map[string]string `json:"secrets"`
	Addrs    []string          `json:"addrs"`
	Provided ResourceProvided  `json:"provided"`
	Mounts   []Mount           `json:"mounts"`
}

func (p *manifestProvider) verb(ctx context.Context, verb string, in verbInput, out any) error {
	if p.bad != nil {
		return p.bad
	}
	argv := p.m.Verbs[verb]
	if len(argv) == 0 {
		return fmt.Errorf("isolation: resource %s: the manifest has no %s verb: %w", p.name, verb, ErrNotImplemented)
	}
	if p.box == nil && p.m.Registration != "" {
		argv = append([]string{argv[0], p.m.Registration}, argv[1:]...)
	}
	in.Verb = verb
	stdin, err := json.Marshal(in)
	if err != nil {
		return err
	}
	t := p.m.VerbTimeout
	if t <= 0 {
		t = DefaultVerbTimeout
	}
	vctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	stdout, code, stderr, err := p.run(vctx, argv, stdin)
	fail := func(why string) error {
		msg := fmt.Sprintf("isolation: resource %s: %s: %s", p.name, verb, why)
		if s := strings.TrimSpace(stderr); s != "" {
			msg += ": " + s
		}
		return errors.New(msg)
	}
	switch {
	case err != nil && ctx.Err() != nil:
		return ctx.Err()
	case err != nil && vctx.Err() == context.DeadlineExceeded:
		return fail(fmt.Sprintf("timed out after %s", t))
	case err != nil:
		return fail(err.Error())
	case code == ExitAtCapacity && verb == VerbAcquire:
		var ac struct {
			AtCapacity *struct {
				RetryAfter float64 `json:"retry_after"`
				Position   int     `json:"position"`
			} `json:"at_capacity"`
		}
		e := &AtCapacityError{Name: p.name}
		if json.Unmarshal(stdout, &ac) == nil && ac.AtCapacity != nil {
			if ac.AtCapacity.RetryAfter > 0 {
				e.RetryAfter = time.Duration(ac.AtCapacity.RetryAfter * float64(time.Second))
			}
			e.Position = ac.AtCapacity.Position
		}
		return e
	case code != 0:
		return fail(fmt.Sprintf("exit %d", code))
	}
	if out == nil {
		return nil
	}
	if len(bytes.TrimSpace(stdout)) == 0 {
		stdout = []byte("{}")
	}
	if err := json.Unmarshal(stdout, out); err != nil {
		return fail("unparsable stdout: " + err.Error())
	}
	return nil
}

func (p *manifestProvider) input(h ResourceHandle) (verbInput, error) {
	var mh manifestHandle
	if err := json.Unmarshal(h, &mh); err != nil {
		return verbInput{}, fmt.Errorf("isolation: resource %s: not this provider's handle: %w", p.name, err)
	}
	return verbInput{Box: mh.Box, Name: mh.Name, Key: mh.Key, Owner: mh.Owner, Labels: mh.Labels, Params: mh.Params, Handle: mh.Handle, DataDir: mh.DataDir, Medium: mh.Medium}, nil
}

func (p *manifestProvider) Acquire(ctx context.Context, req ResourceRequest) (ResourceHandle, ResourceFacts, error) {
	in := verbInput{Box: req.Box, Name: req.Name, Key: req.Key, Owner: req.Owner, Labels: req.Labels, Params: req.Params, DataDir: req.DataDir, Medium: req.Medium}
	var out acquireOutput
	if err := p.verb(ctx, VerbAcquire, in, &out); err != nil {
		return nil, ResourceFacts{}, err
	}
	h, err := json.Marshal(manifestHandle{Box: req.Box, Name: req.Name, Key: req.Key, Owner: req.Owner, Labels: req.Labels, Params: req.Params, Handle: out.Handle, DataDir: req.DataDir, Medium: req.Medium})
	if err != nil {
		return nil, ResourceFacts{}, err
	}
	return ResourceHandle(h), ResourceFacts{Env: out.Env, Secrets: out.Secrets, Addrs: out.Addrs, Provided: out.Provided, Mounts: out.Mounts}, nil
}

// PreHandle is the handle of req with no script handle yet: every verb
// still gets the request (Key above all), which is all a script that names
// its objects from Key needs to destroy a half-made one.
func (p *manifestProvider) PreHandle(req ResourceRequest) ResourceHandle {
	h, _ := json.Marshal(manifestHandle{Box: req.Box, Name: req.Name, Key: req.Key, Owner: req.Owner, Labels: req.Labels, Params: req.Params, DataDir: req.DataDir, Medium: req.Medium})
	return ResourceHandle(h)
}

func (p *manifestProvider) Check(ctx context.Context, h ResourceHandle) (bool, string, error) {
	in, err := p.input(h)
	if err != nil {
		return false, "", err
	}
	var out struct {
		Ready  bool   `json:"ready"`
		Reason string `json:"reason"`
	}
	if err := p.verb(ctx, VerbCheck, in, &out); err != nil {
		return false, "", err
	}
	return out.Ready, out.Reason, nil
}

func (p *manifestProvider) handleVerb(ctx context.Context, verb string, h ResourceHandle) error {
	in, err := p.input(h)
	if err != nil {
		return err
	}
	return p.verb(ctx, verb, in, &struct{}{})
}

func (p *manifestProvider) Clean(ctx context.Context, h ResourceHandle) error {
	return p.handleVerb(ctx, VerbClean, h)
}
func (p *manifestProvider) Release(ctx context.Context, h ResourceHandle) error {
	return p.handleVerb(ctx, VerbRelease, h)
}
func (p *manifestProvider) Destroy(ctx context.Context, h ResourceHandle) error {
	return p.handleVerb(ctx, VerbDestroy, h)
}

func (p *manifestProvider) Usage(ctx context.Context, h ResourceHandle) (ResourceUsage, error) {
	in, err := p.input(h)
	if err != nil {
		return ResourceUsage{}, err
	}
	var u ResourceUsage
	return u, p.verb(ctx, VerbUsage, in, &u)
}

// Capacity is the optional capacity verb; a manifest without it says so
// with ErrNotImplemented (the inventory then reports -1).
func (p *manifestProvider) Capacity(ctx context.Context) (int, int, error) {
	var out struct {
		Free  int `json:"free"`
		InUse int `json:"in_use"`
	}
	if err := p.verb(ctx, VerbCapacity, verbInput{}, &out); err != nil {
		return -1, -1, err
	}
	return out.Free, out.InUse, nil
}

// hostVerbEnv is what a host verb inherits of the host agent's
// environment.
var hostVerbEnv = []string{"PATH", "HOME", "TMPDIR", "LANG", "USER"}

// runHost runs argv on the host: no shell, its own process group (killed
// whole at the timeout), the minimal environment, stdout capped.
func (p *manifestProvider) runHost(ctx context.Context, argv []string, stdin []byte) ([]byte, int, string, error) {
	bin := argv[0]
	if !filepath.IsAbs(bin) && strings.Contains(bin, "/") && p.m.Dir != "" {
		bin = filepath.Join(p.m.Dir, bin)
	}
	cmd := exec.Command(bin, argv[1:]...)
	cmd.Dir = p.m.Dir
	var env []string
	for _, k := range hostVerbEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	cmd.Env = append(env, p.m.Env...)
	cmd.Stdin = bytes.NewReader(stdin)
	stdout := &verbOut{max: maxVerbOutput}
	stderr := &tailBuf{max: 2 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, 0, "", err
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		case <-done:
		}
	}()
	err := cmd.Wait()
	close(done)
	// Whatever the script left in its group goes with it.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if ctx.Err() != nil {
		return nil, 0, stderr.String(), ctx.Err()
	}
	if stdout.over {
		return nil, 0, stderr.String(), fmt.Errorf("stdout over %d bytes", maxVerbOutput)
	}
	var xe *exec.ExitError
	if errors.As(err, &xe) {
		if xe.ExitCode() < 0 {
			return nil, 0, stderr.String(), err
		}
		return stdout.buf.Bytes(), xe.ExitCode(), stderr.String(), nil
	}
	if err != nil {
		return nil, 0, stderr.String(), err
	}
	return stdout.buf.Bytes(), 0, stderr.String(), nil
}

// runBox runs argv in the box, as one of its execs.
func (p *manifestProvider) runBox(ctx context.Context, argv []string, stdin []byte) ([]byte, int, string, error) {
	stdout := &verbOut{max: maxVerbOutput}
	stderr := &tailBuf{max: 2 << 10}
	t := p.m.VerbTimeout
	if t <= 0 {
		t = DefaultVerbTimeout
	}
	proc, err := p.box.Exec(ctx, ExecSpec{Argv: argv, Stdin: bytes.NewReader(stdin), Stdout: stdout, Stderr: stderr, Timeout: t})
	if err != nil {
		return nil, 0, "", err
	}
	waited := make(chan struct{})
	var st ExitStatus
	go func() { st, err = proc.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-ctx.Done():
		_ = proc.Signal(syscall.SIGKILL)
		<-waited
		return nil, 0, stderr.String(), ctx.Err()
	}
	if err != nil {
		return nil, 0, stderr.String(), err
	}
	switch {
	case st.Bootstrap:
		return nil, 0, stderr.String(), errors.New(st.Reason)
	case st.TimedOut:
		return nil, 0, stderr.String(), context.DeadlineExceeded
	case st.Signal != "":
		return nil, 0, stderr.String(), fmt.Errorf("killed by %s", st.Signal)
	case stdout.over:
		return nil, 0, stderr.String(), fmt.Errorf("stdout over %d bytes", maxVerbOutput)
	}
	return stdout.buf.Bytes(), st.Code, stderr.String(), nil
}

// verbOut keeps at most max bytes; over it the output is unusable.
type verbOut struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (w *verbOut) Write(b []byte) (int, error) {
	if w.buf.Len()+len(b) > w.max {
		w.over = true
		return 0, io.ErrShortWrite
	}
	return w.buf.Write(b)
}
