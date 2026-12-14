package isolation

// Keep-boxes handovers across a REAL exec in place: a child process (this
// test binary, handover-child mode) runs a LocalHost served on a unix
// socket; the test drives it as a RemoteHost, and tells it on stdin to
// hand over and exec itself (Handover.Exec: the same pid, a new image), or
// to exec a path that does not exist (the exec fails, and the boxes are
// thawed in the same image). Per driver where the driver is here: bwrap
// (with domain rules and a resource), docker, lima (the fake limactl,
// with a real bwrap box in the "guest"). The child says what it does as
// JSON lines on stdout, its events among them, from both images.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	handoverChildArg = "handover-child"
	// hoFdEnv names the descriptor the successor reads its handover from.
	hoFdEnv = "ISOLATION_TEST_HANDOVER_FD"
)

// hoChildConfig is the child's LocalHost, as the test sets it.
type hoChildConfig struct {
	Socket      string       `json:"socket"`
	Agent       string       `json:"agent"`
	ScratchDir  string       `json:"scratch_dir"`
	StateDir    string       `json:"state_dir,omitempty"`
	Docker      DockerConfig `json:"docker"`
	DockerState string       `json:"docker_state,omitempty"`
	Lima        *LimaConfig  `json:"lima,omitempty"`
	LimaBin     string       `json:"lima_bin,omitempty"`
	LimaEnv     []string     `json:"lima_env,omitempty"`
	// ResDir, set, registers resource "pg" (fileRes) there.
	ResDir string `json:"res_dir,omitempty"`
}

// hoMsg is one line of the child's stdout.
type hoMsg struct {
	Kind    string  `json:"kind"`
	Pid     int     `json:"pid,omitempty"`
	Adopted int     `json:"adopted,omitempty"`
	Error   string  `json:"error,omitempty"`
	Ms      int64   `json:"ms,omitempty"`
	Event   *Event  `json:"event,omitempty"`
	Report  *string `json:"report,omitempty"`
}

// fileRes is a resource provider whose state is files (it is the same in
// both images of the child): Acquire makes <dir>/<key>, Release and
// Destroy remove it, and every verb is a line of <dir>/log.
type fileRes struct{ dir string }

func (p fileRes) Name() string { return "pg" }
func (p fileRes) log(verb, key string) {
	f, err := os.OpenFile(filepath.Join(p.dir, "log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		fmt.Fprintf(f, "%s %s %d\n", verb, key, os.Getpid())
		f.Close()
	}
}
func (p fileRes) key(h ResourceHandle) string {
	var k struct {
		Key string `json:"key"`
	}
	_ = json.Unmarshal(h, &k)
	return strings.ReplaceAll(k.Key, "/", "_")
}
func (p fileRes) Acquire(_ context.Context, req ResourceRequest) (ResourceHandle, ResourceFacts, error) {
	h, _ := json.Marshal(map[string]string{"key": req.Key})
	_ = os.WriteFile(filepath.Join(p.dir, p.key(h)), nil, 0o600)
	p.log("acquire", p.key(h))
	return h, ResourceFacts{Env: map[string]string{"PG": "pg-" + req.Box}, Provided: ResourceProvided{Isolation: "logical", Provenance: Declared}}, nil
}
func (p fileRes) Check(context.Context, ResourceHandle) (bool, string, error) { return true, "", nil }
func (p fileRes) Clean(context.Context, ResourceHandle) error                 { return nil }
func (p fileRes) Release(_ context.Context, h ResourceHandle) error {
	p.log("release", p.key(h))
	_ = os.Remove(filepath.Join(p.dir, p.key(h)))
	return nil
}
func (p fileRes) Destroy(_ context.Context, h ResourceHandle) error {
	p.log("destroy", p.key(h))
	_ = os.Remove(filepath.Join(p.dir, p.key(h)))
	return nil
}
func (p fileRes) Usage(context.Context, ResourceHandle) (ResourceUsage, error) {
	return ResourceUsage{}, nil
}

// hoServer serves a LocalHost on the child's socket.
type hoServer struct {
	ln    *net.UnixListener
	mu    sync.Mutex
	peers []*Peer
}

func serveHO(path string, h *LocalHost) (*hoServer, error) {
	_ = os.Remove(path)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	s := &hoServer{ln: ln}
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			id, err := UnixPeerIdentity(c)
			if err != nil {
				c.Close()
				continue
			}
			s.mu.Lock()
			s.peers = append(s.peers, ServeHost(c, id, h, ServeHostConfig{}))
			s.mu.Unlock()
		}
	}()
	return s, nil
}

// stop closes the listener and every link (the links of an image about to
// be replaced).
func (s *hoServer) stop() {
	s.ln.Close()
	s.mu.Lock()
	ps := s.peers
	s.peers = nil
	s.mu.Unlock()
	for _, p := range ps {
		p.Close()
	}
}

// handoverChild is the child: one image of the LocalHost process.
func handoverChild(path string) int {
	fail := func(err error) int { fmt.Fprintln(os.Stderr, "handover-child:", err); return 1 }
	raw, err := os.ReadFile(path)
	if err != nil {
		return fail(err)
	}
	var cfg hoChildConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fail(err)
	}
	var omu sync.Mutex
	enc := json.NewEncoder(os.Stdout)
	say := func(m hoMsg) { omu.Lock(); _ = enc.Encode(m); omu.Unlock() }
	var ho *Handover
	if s := os.Getenv(hoFdEnv); s != "" {
		fd, _ := strconv.Atoi(s)
		f := os.NewFile(uintptr(fd), "handover")
		ho = &Handover{}
		err := json.NewDecoder(f).Decode(ho)
		f.Close()
		os.Unsetenv(hoFdEnv)
		if err != nil {
			return fail(err)
		}
	}
	lcfg := LocalHostConfig{AgentPath: cfg.Agent, Orphan: time.Hour, ScratchDir: cfg.ScratchDir, StateDir: cfg.StateDir, Docker: cfg.Docker,
		OnEvent: func(ev Event) { say(hoMsg{Kind: "event", Event: &ev}) }}
	if cfg.Lima != nil {
		lcfg.Lima = *cfg.Lima
	}
	if cfg.ResDir != "" {
		lcfg.Policy.Resources = map[string]ResourceRegistration{"pg": {Provider: fileRes{cfg.ResDir}}}
	}
	h, err := AdoptLocalHost(lcfg, ho)
	if err != nil {
		return fail(err)
	}
	if cfg.Lima != nil {
		h.lima.bin, h.lima.env, h.lima.goos = cfg.LimaBin, cfg.LimaEnv, "darwin"
	}
	if h.docker.carried() == nil && cfg.DockerState != "" {
		h.docker.stateDir = cfg.DockerState
	}
	srv, err := serveHO(cfg.Socket, h)
	if err != nil {
		return fail(err)
	}
	ready := func() {
		h.mu.Lock()
		n := len(h.boxes)
		h.mu.Unlock()
		say(hoMsg{Kind: "ready", Pid: os.Getpid(), Adopted: n})
	}
	ready()
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Fields(in.Text())
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "handover":
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			err := h.BeginHandover(ctx)
			var ho *Handover
			if err == nil {
				srv.stop()
				ho, err = h.Handover(ctx)
			}
			cancel()
			if err != nil {
				h.EndHandover()
				say(hoMsg{Kind: "error", Error: err.Error()})
				if srv, err = serveHO(cfg.Socket, h); err != nil {
					return fail(err)
				}
				ready()
				continue
			}
			say(hoMsg{Kind: "frozen"})
			if !in.Scan() {
				return fail(errors.New("stdin ended in a handover"))
			}
			argv0, err := os.Executable()
			if err != nil {
				return fail(err)
			}
			if in.Text() == "fail" {
				argv0 = "/nonexistent/isolation-handover-test" // a real exec that fails
			}
			var env []string
			for _, kv := range os.Environ() {
				if !strings.HasPrefix(kv, hoFdEnv+"=") {
					env = append(env, kv)
				}
			}
			err = ho.Exec(argv0, os.Args, env, func(dup func(*os.File) (int, error)) ([]string, error) {
				b, err := json.Marshal(ho)
				if err != nil {
					return nil, err
				}
				tf, err := os.CreateTemp(cfg.ScratchDir, "handover-")
				if err != nil {
					return nil, err
				}
				defer tf.Close()
				_ = os.Remove(tf.Name())
				if _, err := tf.Write(b); err != nil {
					return nil, err
				}
				if _, err := tf.Seek(0, 0); err != nil {
					return nil, err
				}
				fd, err := dup(tf)
				if err != nil {
					return nil, err
				}
				return []string{hoFdEnv + "=" + strconv.Itoa(fd)}, nil
			})
			say(hoMsg{Kind: "exec-failed", Error: err.Error()})
			if err := h.Thaw(ho); err != nil {
				return fail(err)
			}
			if srv, err = serveHO(cfg.Socket, h); err != nil {
				return fail(err)
			}
			ready()
		case "flush":
			b := h.box(f[1])
			start := time.Now()
			if b != nil && b.st.NetFlush != nil {
				b.st.NetFlush()
			}
			say(hoMsg{Kind: "flushed", Ms: time.Since(start).Milliseconds()})
		case "quit":
			srv.stop()
			err := h.Close()
			e := ""
			if err != nil {
				e = err.Error()
			}
			say(hoMsg{Kind: "closed", Error: e})
			return 0
		}
	}
	srv.stop()
	_ = h.Close()
	return 0
}

// hoProc is the child, as the test drives it.
type hoProc struct {
	t    *testing.T
	cmd  *exec.Cmd
	in   io.WriteCloser
	msgs chan hoMsg
	evs  *hostEvents
	log  *syncBuf
	cfg  hoChildConfig
	pid  int
	rh   *RemoteHost
}

func startHO(t *testing.T, cfg hoChildConfig) *hoProc {
	t.Helper()
	dir := t.TempDir()
	cfg.Socket = filepath.Join(sockDir(t), "host.sock")
	cfg.Agent = agentPath(t)
	if cfg.ScratchDir == "" {
		cfg.ScratchDir = t.TempDir()
	}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c := &hoProc{t: t, msgs: make(chan hoMsg, 1024), evs: newHostEvents(), log: &syncBuf{}, cfg: cfg}
	c.cmd = exec.Command(agentPath(t), handoverChildArg, path)
	c.cmd.Stderr = c.log
	var err error
	if c.in, err = c.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() {
		defer close(c.msgs)
		dec := json.NewDecoder(out)
		for {
			var m hoMsg
			if err := dec.Decode(&m); err != nil {
				return
			}
			if m.Kind == "event" {
				c.evs.add(*m.Event)
				continue
			}
			c.msgs <- m
		}
	}()
	go func() { _ = c.cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		c.in.Close() // the child closes its host (releasing what is left) at stdin's end
		select {
		case <-exited:
		case <-time.After(60 * time.Second):
			_ = c.cmd.Process.Kill() // ours: the pid this test started
			<-exited
		}
		if t.Failed() {
			t.Logf("child stderr:\n%s", c.log.String())
		}
	})
	m := c.expect("ready")
	c.pid = m.Pid
	if c.pid != c.cmd.Process.Pid {
		t.Fatalf("the child says pid %d, started as %d", c.pid, c.cmd.Process.Pid)
	}
	c.rh = remoteHost(t, &hostLink{path: cfg.Socket}, RemoteHostOptions{As: "session-a"})
	return c
}

func (c *hoProc) send(line string) {
	c.t.Helper()
	if _, err := io.WriteString(c.in, line+"\n"); err != nil {
		c.t.Fatal(err)
	}
}

// expect is the child's next message, of kind (an "error" fails the test).
func (c *hoProc) expect(kind string) hoMsg {
	c.t.Helper()
	select {
	case m, ok := <-c.msgs:
		if !ok {
			c.t.Fatalf("the child ended waiting for %q; stderr:\n%s", kind, c.log.String())
		}
		if m.Kind != kind {
			c.t.Fatalf("the child said %+v, want %q", m, kind)
		}
		return m
	case <-time.After(90 * time.Second):
		c.t.Fatalf("no %q from the child; stderr:\n%s", kind, c.log.String())
	}
	return hoMsg{}
}

// handover hands the child's boxes over: window runs while it is frozen,
// then the exec (fail: one that fails, and a thaw). It returns once the
// image serving is ready again, with the boxes it holds.
func (c *hoProc) handover(fail bool, window func()) int {
	c.t.Helper()
	c.send("handover")
	c.expect("frozen")
	if window != nil {
		window()
	}
	if fail {
		c.send("fail")
		if m := c.expect("exec-failed"); !strings.Contains(m.Error, "no such file") {
			c.t.Fatalf("the exec failed with %q", m.Error)
		}
	} else {
		c.send("exec")
	}
	m := c.expect("ready")
	if m.Pid != c.pid {
		c.t.Fatalf("after the exec the child is pid %d, was %d: not an exec in place", m.Pid, c.pid)
	}
	// A new client (the old one's link ended with the image): the box is
	// opened again on it, as a manager's session does after a restart.
	c.rh = remoteHost(c.t, &hostLink{path: c.cfg.Socket}, RemoteHostOptions{As: "session-a"})
	return m.Adopted
}

// keepCase is one driver's box through a real handover.
type keepCase struct {
	spec Spec
	dns  bool // the box has domain rules: a denial is raised in the window
	tree string
}

// runKeep acquires the case's box with a counter job (and, with dns, a
// job that asks a refused name once the window opens), hands over (or
// fails the exec), and checks the job whole and the replay, the denial
// delivered once and in the record, and a clean release.
func runKeep(t *testing.T, c *hoProc, kc keepCase, fail bool) Box {
	t.Helper()
	b, _, err := c.rh.Acquire(t.Context(), kc.spec)
	if err != nil {
		t.Fatal(err)
	}
	id := b.ID()
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: counter, Background: true, Name: "counter", Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	agent := agentInBox
	if kc.spec.Kind == KindDocker {
		agent = dockerAgentInBox
	}
	if kc.dns {
		ask := fmt.Sprintf("while [ ! -e %s/go ]; do sleep 0.02; done; %s dnsask pypi.org; touch %s/asked", kc.tree, agent, kc.tree)
		if _, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", ask}, Background: true, Name: "ask"}); err != nil {
			t.Fatal(err)
		}
	}
	waitOut(t, &out, 5)
	n := c.handover(fail, func() {
		if !kc.dns {
			return
		}
		if err := os.WriteFile(filepath.Join(kc.tree, "go"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if !waitFor(30*time.Second, func() bool { _, err := os.Stat(filepath.Join(kc.tree, "asked")); return err == nil }) {
			t.Fatal("the box's query was never answered")
		}
		if n := denials(c.evs, id, "pypi.org"); n != 0 {
			t.Fatalf("a frozen host delivered %d denials", n)
		}
	})
	if n != 1 {
		t.Fatalf("the serving image holds %d boxes", n)
	}
	b2, err := c.rh.Open(t.Context(), id)
	if err != nil {
		t.Fatalf("the box after the handover: %v", err)
	}
	t.Cleanup(func() { b2.Close() })
	jobWhole(t, b2, p.ID(), &out)
	if kc.spec.Kind == KindBwrap {
		scratchSurvivesASweep(t, b2, c.cfg.ScratchDir)
		// The box's own /etc/hosts (hostsfile.go: a file in its scratch,
		// bound at the start) is still bound, its loopback line there.
		if _, err := os.Stat("/etc/hosts"); err == nil {
			if out := strings.TrimSpace(runIn(t, b2, "grep -c 'loopback only (isolation)' /etc/hosts")); out != "1" {
				t.Errorf("the box's own /etc/hosts after the handover: %q", out)
			}
		}
	}
	if kc.dns {
		if !waitFor(30*time.Second, func() bool { return denials(c.evs, id, "pypi.org") > 0 }) {
			t.Fatal("the denial raised in the handover's window was never delivered")
		}
		c.send("flush " + id)
		if m := c.expect("flushed"); time.Duration(m.Ms)*time.Millisecond >= netFlushTimeout {
			t.Errorf("a flush after the handover ran out (%dms): the control channel did not come across", m.Ms)
		}
		if !denialInRecord(t, b2, "pypi.org") {
			t.Error("the denial is not in the box's record")
		}
		if n := denials(c.evs, id, "pypi.org"); n != 1 {
			t.Errorf("the denial was delivered %d times", n)
		}
	}
	return b2
}

// release releases the box through the serving image: clean.
func (c *hoProc) release(t *testing.T, id string) {
	t.Helper()
	rep, err := c.rh.Release(t.Context(), id, ReleaseOptions{Discard: true})
	if err != nil || !rep.Clean {
		t.Fatalf("the release after the handover: %v %+v", err, rep)
	}
}

// bwrapKeep is a bwrap box with domain rules and the resource pg.
func bwrapKeep(t *testing.T, ttl time.Duration) (hoChildConfig, keepCase) {
	needDomainBwrap(t)
	tree := t.TempDir()
	cfg := hoChildConfig{StateDir: t.TempDir(), ResDir: t.TempDir()}
	spec := Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"}, Tree: tree,
		Policy: &Policy{Require: []Guarantee{GNetDomains}}, Rules: []Rule{allowRule("*.github.io")},
		Resources: []Resource{{Name: "pg", TTL: ttl}}}
	return cfg, keepCase{spec: spec, dns: true, tree: tree}
}

// scratchSurvivesASweep is a peer's disk sweep (reapScratch of the child's
// scratch root, from this process) right after the
// handover: the box's scratch, its lock held by the image that has the
// box, is left, and a file the box wrote there is still there.
func scratchSurvivesASweep(t *testing.T, b Box, root string) {
	t.Helper()
	if out := runIn(t, b, "echo here > /tmp/.ho-mark && echo ok"); strings.TrimSpace(out) != "ok" {
		t.Fatalf("the box's /tmp: %q", out)
	}
	marks, _ := filepath.Glob(filepath.Join(root, "box-*", "tmp", ".ho-mark"))
	if len(marks) != 1 {
		t.Fatalf("the box's scratch on the host: %v", marks)
	}
	reapScratch(root)
	if _, err := os.Stat(marks[0]); err != nil {
		t.Fatalf("a disk sweep after the handover removed the live box's scratch (its lock was not carried): %v", err)
	}
}

// resLog is fileRes's log: "verb key pid" lines.
func resLog(t *testing.T, dir string) []string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, "log"))
	return strings.Fields(strings.ReplaceAll(string(b), "\n", " | "))
}

func resVerbs(t *testing.T, dir string) []string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, "log"))
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if f := strings.Fields(l); len(f) == 3 {
			out = append(out, f[0])
		}
	}
	return out
}

// A bwrap box across a real exec in place: the counter job's output whole
// (written all through the exec) and its ring replayed from an offset; a
// DNS denial raised while frozen, delivered once by the new image and
// flushed there; its resource's TTL kept (the new image expires it at
// the deadline the old one set, releasing it once, never destroying it);
// the box released clean by the new image.
func TestAKeepBoxesExecCarriesABwrapBoxWhole(t *testing.T) {
	const ttl = 8 * time.Second
	cfg, kc := bwrapKeep(t, ttl)
	c := startHO(t, cfg)
	acquired := time.Now()
	b := runKeep(t, c, kc, false)
	id := b.ID()
	ev := c.evs.waitFor(t, "resource.expired", id)
	if late := ev.Time.Sub(acquired.Add(ttl)); late < -time.Second || late > 3*time.Second {
		t.Fatalf("the resource expired %s from the deadline its acquire set", late)
	}
	// The counter job got the resource's env: its expiry finds it in use
	// and taints (OnExpire's default), so nothing was given back yet, and
	// nothing was destroyed by either image's reaper.
	if v := resVerbs(t, cfg.ResDir); !slices.Equal(v, []string{"acquire"}) {
		t.Fatalf("the resource's verbs at its expiry: %q", v)
	}
	c.release(t, id)
	if v := resVerbs(t, cfg.ResDir); len(v) != 2 || v[0] != "acquire" || (v[1] != "release" && v[1] != "destroy") {
		t.Fatalf("the resource's verbs after the release: %q", v)
	}
}

// A failed exec (a path that is not there) thaws the bwrap box in the same
// image: the job whole, the denial raised while frozen delivered once,
// the resource still held at its deadline, and a clean release.
func TestAFailedReexecThawsTheBwrapBoxWhole(t *testing.T) {
	const ttl = 6 * time.Second
	cfg, kc := bwrapKeep(t, ttl)
	c := startHO(t, cfg)
	acquired := time.Now()
	b := runKeep(t, c, kc, true)
	if v := resVerbs(t, cfg.ResDir); !slices.Equal(v, []string{"acquire"}) {
		t.Fatalf("the resource's verbs after the thaw: %q", v)
	}
	// The thaw re-armed the lease's timer, on the deadline its acquire set.
	ev := c.evs.waitFor(t, "resource.expired", b.ID())
	if late := ev.Time.Sub(acquired.Add(ttl)); late < -time.Second || late > 3*time.Second {
		t.Fatalf("the thawed resource expired %s from the deadline its acquire set", late)
	}
	c.release(t, b.ID())
	if v := resVerbs(t, cfg.ResDir); len(v) != 2 || v[0] != "acquire" || (v[1] != "release" && v[1] != "destroy") {
		t.Fatalf("the resource's verbs after the release: %q", v)
	}
}

// dockerKeep is a docker box (with domain rules when the nft helper is
// here), its instance lock in the test's dir.
func dockerKeep(t *testing.T) (hoChildConfig, keepCase) {
	env := needDocker(t)
	tree := t.TempDir()
	cfg := hoChildConfig{Docker: DockerConfig{AgentPath: env.agent, NetHelper: env.helper}, DockerState: t.TempDir()}
	spec := dockerSpec(NetNone)
	spec.Tree = tree
	kc := keepCase{spec: spec, tree: tree}
	if env.helper != "" {
		kc.spec.Rules, kc.dns = []Rule{allowRule("*.github.io")}, true
	} else {
		t.Logf("no nft helper image (%s): the docker box has no resolver here", env.noNft)
	}
	return cfg, kc
}

// A docker box across a real exec in place: the attach (the link) and the
// resolver sidecar carried, the job whole, the denial delivered once; the
// instance kept (its lock never let go: no reaper, the new image's or a
// peer's, takes the box's containers), and a clean release.
func TestAKeepBoxesExecCarriesADockerBoxWhole(t *testing.T) {
	cfg, kc := dockerKeep(t)
	c := startHO(t, cfg)
	b := runKeep(t, c, kc, false)
	// A peer's reaper (a new driver on the same state dir) finds the
	// instance alive: the box's containers stay.
	peer := newDockerDriver(cfg.Docker, cfg.Agent)
	peer.stateDir = cfg.DockerState
	cli, _, err := peer.cli()
	if err != nil {
		t.Fatal(err)
	}
	in, err := peer.instance()
	if err != nil {
		t.Fatal(err)
	}
	reaped, err := peer.reapDead(t.Context(), cli, in)
	peer.close()
	if err != nil || len(reaped) != 0 {
		t.Fatalf("a peer's reaper after the exec reaped %v (%v)", reaped, err)
	}
	if out := strings.TrimSpace(runIn(t, b, "echo alive")); out != "alive" {
		t.Fatalf("the box after a peer's reap: %q", out)
	}
	c.release(t, b.ID())
}

func TestAFailedReexecThawsTheDockerBoxWhole(t *testing.T) {
	cfg, kc := dockerKeep(t)
	c := startHO(t, cfg)
	b := runKeep(t, c, kc, true)
	c.release(t, b.ID())
}

// limaKeep is a lima box on the fake limactl (lima_test.go), whose guest
// helper runs a real bwrap box here.
func limaKeep(t *testing.T) (hoChildConfig, keepCase) {
	needBwrap(t, NetNone)
	f := newLimaFake(t, "running", LimaConfig{})
	lc := f.d.cfg
	cfg := hoChildConfig{Lima: &lc, LimaBin: f.d.bin, LimaEnv: f.d.env}
	spec := Spec{Kind: KindLima, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"}}
	return cfg, keepCase{spec: spec}
}

// A lima box across a real exec in place: limactl (and the guest) run on,
// the demux goes on mid-stream in the new image, the job whole; a clean
// release (the guest's report, through the new image's demux).
func TestAKeepBoxesExecCarriesALimaBoxWhole(t *testing.T) {
	cfg, kc := limaKeep(t)
	c := startHO(t, cfg)
	b := runKeep(t, c, kc, false)
	c.release(t, b.ID())
}

func TestAFailedReexecThawsTheLimaBoxWhole(t *testing.T) {
	cfg, kc := limaKeep(t)
	c := startHO(t, cfg)
	b := runKeep(t, c, kc, true)
	c.release(t, b.ID())
}
