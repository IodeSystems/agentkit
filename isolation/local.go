package isolation

// LocalScope is the Scope surface on this machine's processes and files:
// what a box agent serves from inside its box, and what a test drives in
// process. It decides nothing: identity, owner-only operations and the
// Authorizer are the serving side's (serve.go), and the box's walls are its
// provider's.

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// LocalConfig configures a LocalScope.
type LocalConfig struct {
	// Env is the scope's base environment; Dir its default working
	// directory.
	Env []string
	Dir string
	// RingSize is a background job's kept output; 0 is DefaultRingSize.
	RingSize int
	// Provided is what the scope is isolated by, stamped on every
	// ExitStatus: a box agent gets it from its host (box.init), the root
	// box is KindHost.
	Provided Provided
	// MCP is the scope's configured servers.
	MCP []MCPServer
	// Allow is the fs path policy (nil: whatever the box lets the agent
	// reach). It is asked about the RESOLVED path, symlinks followed (or
	// the link itself, for an op on a link), never the one the caller
	// named: compare it with roots resolved the same way
	// (filepath.EvalSymlinks). On macOS /var and /tmp are links to
	// /private/..., so an unresolved root there denies everything under it.
	Allow func(path string, write bool) error
	// Scratch is a box agent's private scratch (BoxAgentConfig.Scratch):
	// a box main that knows its own sets it here.
	Scratch string

	// secretDir is where SecretDir's files are in this namespace: SecretDir
	// itself in a box; a test's own tmpfs in a box with no /run of its own.
	secretDir string
	// resourcesParent, when set, is where a test-proc box makes its own
	// facts directory (resourceagent.go); "" = ResourcesDir.
	resourcesParent string
}

// LocalScope implements Scope on local processes and files, plus the
// box-level tree operations.
type LocalScope struct {
	exec *execEngine
	*localFS
	rec *record

	mu  sync.Mutex
	mcp []MCPServer
	// secretFiles are the box's own file secrets (box.init), removed at
	// Close.
	secretFiles []string
	// relay is set on a host agent's root box only (NewLocalHost): nil
	// refuses every "http" server (errHTTPNotHere).
	relay *mcpRelayHost
	// res is the box's delivered resources, made at box.init when the host
	// says the box takes them (BoxAgentConfig.Resources); resParent is
	// LocalConfig.resourcesParent.
	res       *boxResources
	resParent string
}

// NewLocalScope makes a scope.
func NewLocalScope(cfg LocalConfig) *LocalScope {
	sd := cfg.secretDir
	if sd == "" {
		sd = SecretDir
	}
	s := &LocalScope{localFS: &localFS{allow: cfg.Allow, secretDir: sd}, rec: newRecord(), mcp: cfg.MCP, resParent: cfg.resourcesParent}
	s.exec = newExecEngine(cfg.Env, cfg.Dir, func(ev Event) { s.rec.add(ev) })
	s.exec.secretDir, s.exec.mask = sd, s.rec.mask
	s.exec.recordEv = s.rec.add
	_ = s.apply(BoxAgentConfig{RingSize: cfg.RingSize, Provided: cfg.Provided})
	return s
}

// apply sets what a BoxAgentConfig carries; zero fields keep theirs. The
// box's secrets join the base env and the masks (secret.go); its files
// are written before anything runs.
func (s *LocalScope) apply(c BoxAgentConfig) error {
	if err := checkEnv("box secret", c.Secrets); err != nil {
		return err
	}
	files, err := writeSecretFiles(s.exec.secretDir, c.SecretFiles)
	if err != nil {
		return err
	}
	values := append(secretValues(c.Secrets), fileValues(c.SecretFiles)...)
	s.rec.mask.Extend(values)
	s.mu.Lock()
	s.secretFiles = append(s.secretFiles, files...)
	var resDir string
	if c.Resources && s.res == nil {
		// The facts directory, fixed for the box's life: every exec gets
		// its path, so one already running can read a later acquire's.
		r := newBoxResources(s.rec)
		r.dir = factsDir(s.resParent)
		resDir = r.dir
		if resDir != "" {
			s.localFS.resDir.Store(&resDir)
		}
		s.res = r
		r.attach(s.exec)
	}
	s.mu.Unlock()
	s.exec.mu.Lock()
	defer s.exec.mu.Unlock()
	if resDir != "" {
		s.exec.env = append(s.exec.env, ResourcesEnv+"="+resDir)
	}
	if c.RingSize > 0 {
		s.exec.ring = c.RingSize
	}
	if c.Provided.Kind != "" {
		s.exec.provided = c.Provided
	}
	s.exec.env = append(s.exec.env, c.Secrets...)
	s.exec.secrets = append(s.exec.secrets, values...)
	return nil
}

func (s *LocalScope) Exec(ctx context.Context, spec ExecSpec) (Process, error) {
	return s.exec.Exec(ctx, spec)
}

func (s *LocalScope) Job(ctx context.Context, id string, from int64, out io.Writer) (Process, error) {
	return s.exec.Job(ctx, id, from, out)
}

func (s *LocalScope) Jobs(ctx context.Context) ([]JobInfo, error) { return s.exec.Jobs(ctx) }

func (s *LocalScope) Dial(ctx context.Context, network, addr string) (Conn, error) {
	return localDial(ctx, network, addr)
}

func (s *LocalScope) Expose(ctx context.Context, network, addr string, dial func(context.Context) (Conn, error)) (io.Closer, error) {
	return localExpose(ctx, network, addr, dial)
}

func (s *LocalScope) Listeners(ctx context.Context) ([]Listener, error) {
	return listenersOf(ctx, s.ownerOf)
}

// ownerOf maps a pid to the job whose process group holds it.
func (s *LocalScope) ownerOf(pid int) (ws, job string) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", ""
	}
	// pid (comm) state ppid pgrp ...: comm may hold spaces, so cut at the
	// last ')'.
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 {
		return "", ""
	}
	f := strings.Fields(string(b)[i+1:])
	if len(f) < 3 {
		return "", ""
	}
	pgrp, _ := strconv.Atoi(f[2])
	s.exec.mu.Lock()
	defer s.exec.mu.Unlock()
	for id, p := range s.exec.procs {
		// An ended job's id may be another group's now (group.go): a
		// listener there is not that job's.
		if p.lead != nil && p.lead.pid == pgrp && !p.lead.reaped() {
			return "", id
		}
	}
	return "", ""
}

func (s *LocalScope) Events(ctx context.Context, from int64, fn func(Event)) error {
	return s.rec.events(ctx, from, fn)
}

// Record adds an event to the scope's record (the serving side records
// access decisions here).
func (s *LocalScope) Record(ev Event) Event { return s.rec.add(ev) }

func (s *LocalScope) MCPServers(ctx context.Context) ([]MCPServerInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]MCPServerInfo, len(s.mcp))
	for i, m := range s.mcp {
		out[i] = MCPServerInfo{MCPServer: m.Redacted(), State: "stopped"}
	}
	return out, nil
}

func (s *LocalScope) SetMCPServers(ctx context.Context, servers []MCPServer) error {
	for _, m := range servers {
		if m.Name == "" || (len(m.Command) == 0) == (m.URL == "") {
			return fmt.Errorf("isolation: MCP server %q needs a name and exactly one of command or url", m.Name)
		}
		if err := m.checkTransport(); err != nil {
			return err
		}
		if m.Transport == MCPHTTP && s.relay == nil {
			return errHTTPNotHere(m.Name)
		}
	}
	s.mu.Lock()
	s.mcp = append([]MCPServer(nil), servers...)
	s.mu.Unlock()
	return nil
}

// mcpServer is name's configuration.
func (s *LocalScope) mcpServer(name string) (MCPServer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.mcp {
		if m.Name == name {
			return m, nil
		}
	}
	return MCPServer{}, fmt.Errorf("isolation: MCP server %q: %w", name, ErrNotFound)
}

// MCP starts name: a stdio server as a process of its own group (killed on
// Close), a dial one as a dialer to its URL from here, and an http one (the
// root box's) as a relay HERE, Stdio-shaped, so the credentials stay in
// this process (mcpRelayHost).
func (s *LocalScope) MCP(ctx context.Context, name string) (MCPConn, error) {
	m, err := s.mcpServer(name)
	if err != nil {
		return MCPConn{}, err
	}
	if m.Transport == MCPHTTP {
		// Never fall back to dial, which would hand the client the server
		// and need it to hold the token.
		if s.relay == nil {
			return MCPConn{}, errHTTPNotHere(name)
		}
		rw, err := s.relay.open(ctx, m)
		if err != nil {
			return MCPConn{}, err
		}
		return MCPConn{Stdio: rw}, nil
	}
	if m.URL != "" {
		u, err := url.Parse(m.URL)
		if err != nil {
			return MCPConn{}, err
		}
		host := u.Host
		if u.Port() == "" {
			if u.Scheme == "https" {
				host += ":443"
			} else {
				host += ":80"
			}
		}
		return MCPConn{URL: m.URL, Dial: func(ctx context.Context) (Conn, error) { return localDial(ctx, "tcp", host) }}, nil
	}
	env := append(append([]string(nil), s.exec.env...), m.Env...)
	dir := m.Dir
	if dir == "" {
		dir = s.exec.dir
	}
	if dir == "" {
		dir = "/"
	}
	bin, reason := lookArgv0(m.Command[0], dir, env)
	if reason != "" {
		return MCPConn{}, fmt.Errorf("isolation: start MCP server %q: %s", name, reason)
	}
	cmd := commandAt(bin, m.Command)
	cmd.Env, cmd.Dir = env, dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	// Through the box's filter, like every exec (secreview-3 C2): a stdio
	// server is code the box runs, and one started around the trampoline
	// ran unfiltered in a box claiming proc.syscalls. Its denials are the
	// box's record's, under the exec id "mcp:<name>", recorded when the
	// server ends (its listener does) or at the box's release.
	sx, err := s.exec.sys.prepare("mcp:"+name, cmd, ExecSpec{}, s.exec.recordSys)
	if err != nil {
		return MCPConn{}, fmt.Errorf("isolation: start MCP server %q: %w", name, err)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		sx.abort()
		return MCPConn{}, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		sx.abort()
		return MCPConn{}, err
	}
	if err := cmd.Start(); err != nil {
		sx.abort()
		return MCPConn{}, fmt.Errorf("isolation: start MCP server %q: %w", name, err)
	}
	if sx != nil {
		if err := sx.started(); err != nil {
			// Refused its filter: it must not run unfiltered.
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return MCPConn{}, fmt.Errorf("isolation: start MCP server %q: %w", name, err)
		}
	}
	return MCPConn{Stdio: &procRWC{cmd: cmd, in: in, out: out}}, nil
}

// procRWC is a process's stdio as one ReadWriteCloser.
type procRWC struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  io.Reader
	once sync.Once
}

func (p *procRWC) Read(b []byte) (int, error)  { return p.out.Read(b) }
func (p *procRWC) Write(b []byte) (int, error) { return p.in.Write(b) }
func (p *procRWC) Close() error {
	p.once.Do(func() {
		p.in.Close()
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		_ = p.cmd.Wait()
	})
	return nil
}

// Close ends every process the scope started, jobs included.
func (s *LocalScope) Close() error {
	s.exec.killAll()
	s.exec.sys.close()
	s.mu.Lock()
	files := s.secretFiles
	s.secretFiles = nil
	res := s.res
	s.mu.Unlock()
	removeSecretFiles(files)
	if res != nil {
		res.close()
	}
	return nil
}

// resources is the box's delivered resources, nil before box.init made
// them.
func (s *LocalScope) resources() *boxResources {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.res
}

var _ Scope = (*LocalScope)(nil)
