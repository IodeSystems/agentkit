package isolation

// The exec engine a box agent runs (and a test drives in-process): the
// exec contract of exec.go on this machine's processes.
//
// Pipes are the engine's own (os.Pipe, copied by its goroutines), never
// os/exec's: os/exec waits for its copiers inside Wait, and the group kill
// has to land BETWEEN the command's exit and that wait, or a leftover that
// holds stdout blocks the exit forever (aw4's 47-minute call).
//
// Order at a foreground exit: the process is reaped (rusage taken), the
// whole group is SIGKILLed (nothing it started outlives it), the copiers
// drain up to OutputGrace, then Wait returns. A background job skips the
// group kill at exit until it is destroyed with its box.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// DefaultRingSize is a background job's kept output when the host agent's
// config sets none (LocalConfig.RingSize).
const DefaultRingSize = 1 << 20

type execEngine struct {
	// env is the scope's base environment; dir its default cwd.
	env  []string
	dir  string
	ring int
	// onEvent records (job ends).
	onEvent func(Event)

	mu    sync.Mutex
	procs map[string]*localProc
	next  int
	main  *localProc
}

func newExecEngine(env []string, dir string, onEvent func(Event)) *execEngine {
	if onEvent == nil {
		onEvent = func(Event) {}
	}
	return &execEngine{env: env, dir: dir, ring: DefaultRingSize, onEvent: onEvent, procs: map[string]*localProc{}}
}

// localProc is one exec.
type localProc struct {
	e    *execEngine
	id   string
	spec ExecSpec
	cmd  *exec.Cmd
	pgid int
	pty  *os.File // the master, for a pty exec

	start time.Time
	sink  *outSink
	stdin io.WriteCloser // for Stdin(): a pipe or the pty master

	mu         sync.Mutex
	background bool
	name       string
	status     *ExitStatus
	done       chan struct{}
	killed     bool
}

// outSink fans a process's output to the attached writers and, for a job,
// the ring.
type outSink struct {
	mu      sync.Mutex
	stdout  io.Writer
	stderr  io.Writer
	ring    []byte // nil until it is a job
	cap     int
	start   int64 // offset of ring[0]
	end     int64 // all bytes ever written
	last    time.Time
	attach  []io.Writer
	errOnly bool
}

func (s *outSink) write(stream int, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = time.Now()
	if s.ring != nil || s.attach != nil {
		s.keep(b)
	}
	w := s.stdout
	if stream == 2 {
		w = s.stderr
	}
	if w != nil {
		_, _ = w.Write(b)
	}
	for _, a := range s.attach {
		_, _ = a.Write(b)
	}
}

func (s *outSink) keep(b []byte) {
	if s.ring == nil {
		s.ring = []byte{}
	}
	s.ring = append(s.ring, b...)
	s.end += int64(len(b))
	if over := len(s.ring) - s.cap; over > 0 {
		s.ring = append([]byte(nil), s.ring[over:]...)
		s.start += int64(over)
	}
}

// replayAttach writes the ring from offset from to w and attaches it,
// atomically: nothing is missed or doubled between replay and live.
func (s *outSink) replayAttach(from int64, w io.Writer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if from < s.start {
		from = s.start
	}
	if from < s.end {
		_, _ = w.Write(s.ring[from-s.start:])
	}
	s.attach = append(s.attach, w)
}

func (s *outSink) detach(w io.Writer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, a := range s.attach {
		if a == w {
			s.attach = append(s.attach[:i], s.attach[i+1:]...)
			return
		}
	}
}

func (s *outSink) detachAll() {
	s.mu.Lock()
	s.stdout, s.stderr, s.attach = nil, nil, nil
	s.mu.Unlock()
}

// Exec starts spec. A command that cannot start is not an error: it is a
// Process that exited ExitBootstrap with Bootstrap set.
func (e *execEngine) Exec(ctx context.Context, spec ExecSpec) (Process, error) {
	if len(spec.Argv) == 0 || spec.Argv[0] == "" {
		return nil, errors.New("isolation: no command")
	}
	e.mu.Lock()
	if spec.Main && e.main != nil && e.main.status == nil {
		e.mu.Unlock()
		return nil, fmt.Errorf("isolation: the box already has a main job (%s)", e.main.id)
	}
	e.next++
	id := "p" + strconv.Itoa(e.next)
	e.mu.Unlock()

	p := &localProc{e: e, id: id, spec: spec, start: time.Now(), done: make(chan struct{}),
		background: spec.Background || spec.Main, name: spec.Name,
		sink: &outSink{stdout: spec.Stdout, stderr: spec.Stderr, cap: e.ring}}
	if p.background {
		p.sink.ring = []byte{}
	}
	env := append(append(append([]string(nil), e.env...), spec.Env...), spec.Secrets...)
	dir := spec.Dir
	if dir == "" {
		dir = e.dir
	}
	if dir == "" {
		dir = "/"
	}
	if reason := bootstrapCheck(spec.Argv[0], dir, env); reason != "" {
		p.finish(ExitStatus{Code: ExitBootstrap, Bootstrap: true, Reason: reason})
		e.register(p)
		return p, nil
	}
	cmd := exec.Command(spec.Argv[0], spec.Argv[1:]...)
	cmd.Env = env
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	p.cmd = cmd

	var parentEnds []*os.File // closed after Start
	var copiers sync.WaitGroup
	copyOut := func(r *os.File, stream int) {
		copiers.Add(1)
		go func() {
			defer copiers.Done()
			defer r.Close()
			buf := make([]byte, 32<<10)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					p.sink.write(stream, buf[:n])
				}
				if err != nil {
					return
				}
			}
		}()
	}
	fail := func(err error) (Process, error) {
		for _, f := range parentEnds {
			f.Close()
		}
		p.finish(ExitStatus{Code: ExitBootstrap, Bootstrap: true, Reason: err.Error()})
		e.register(p)
		return p, nil
	}
	if spec.Pty != nil {
		master, slave, err := openPty()
		if err != nil {
			return fail(fmt.Errorf("no pty: %w", err))
		}
		_ = setWinsize(master, *spec.Pty)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
		cmd.SysProcAttr.Setctty = true
		cmd.SysProcAttr.Ctty = 0
		parentEnds = append(parentEnds, slave)
		p.pty = master
		p.stdin = master
		copyOut(master, 1)
		if spec.Stdin != nil {
			go func() { _, _ = io.Copy(master, spec.Stdin) }()
		}
	} else {
		or, ow, err := os.Pipe()
		if err != nil {
			return fail(err)
		}
		er, ew, err := os.Pipe()
		if err != nil {
			or.Close()
			ow.Close()
			return fail(err)
		}
		cmd.Stdout, cmd.Stderr = ow, ew
		parentEnds = append(parentEnds, ow, ew)
		switch {
		case spec.Stdin != nil:
			ir, iw, err := os.Pipe()
			if err != nil {
				return fail(err)
			}
			cmd.Stdin = ir
			parentEnds = append(parentEnds, ir)
			go func() { _, _ = io.Copy(iw, spec.Stdin); iw.Close() }()
		case p.background:
			ir, iw, err := os.Pipe()
			if err != nil {
				return fail(err)
			}
			cmd.Stdin = ir
			parentEnds = append(parentEnds, ir)
			p.stdin = iw
		}
		copyOut(or, 1)
		copyOut(er, 2)
	}
	if err := cmd.Start(); err != nil {
		if p.pty != nil {
			p.pty.Close()
		}
		return fail(err)
	}
	for _, f := range parentEnds {
		f.Close()
	}
	p.pgid = cmd.Process.Pid
	e.register(p)

	stop := make(chan struct{})
	if spec.Timeout > 0 {
		t := time.AfterFunc(spec.Timeout, func() { p.kill(true) })
		go func() { <-stop; t.Stop() }()
	}
	if !p.background {
		go func() {
			select {
			case <-ctx.Done():
				p.mu.Lock()
				bg := p.background
				p.mu.Unlock()
				if !bg {
					p.kill(false)
				}
			case <-stop:
			}
		}()
	}
	go func() {
		err := cmd.Wait()
		close(stop)
		st := statusOf(cmd.ProcessState, err)
		st.Usage.WallMS = time.Since(p.start).Milliseconds()
		p.mu.Lock()
		st.TimedOut = p.killed
		bg := p.background
		p.mu.Unlock()
		if !bg {
			// Nothing a foreground exec started outlives it.
			_ = syscall.Kill(-p.pgid, syscall.SIGKILL)
		}
		grace := spec.OutputGrace
		if grace == 0 {
			grace = DefaultOutputGrace
		}
		drained := make(chan struct{})
		go func() { copiers.Wait(); close(drained) }()
		if grace > 0 {
			select {
			case <-drained:
			case <-time.After(grace):
			}
		} else {
			<-drained
		}
		if p.pty != nil {
			p.pty.Close()
		}
		if p.stdin != nil && p.pty == nil {
			p.stdin.Close()
		}
		p.finish(st)
	}()
	return p, nil
}

// bootstrapCheck says why argv0 cannot start in dir, or "": the answers
// that make an exit ExitBootstrap rather than the command's own.
func bootstrapCheck(argv0, dir string, env []string) string {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return "no such working directory in the box: " + dir
	}
	if filepath.IsAbs(argv0) || filepathHasSep(argv0) {
		return ""
	}
	path := ""
	for _, kv := range env {
		if len(kv) > 5 && kv[:5] == "PATH=" {
			path = kv[5:]
		}
	}
	for _, d := range filepath.SplitList(path) {
		if d == "" {
			d = "."
		}
		p := filepath.Join(d, argv0)
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, p)
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return ""
		}
	}
	return fmt.Sprintf("%s: not found on the exec's PATH (%q)", argv0, path)
}

func filepathHasSep(s string) bool {
	for _, c := range s {
		if c == '/' {
			return true
		}
	}
	return false
}

func statusOf(ps *os.ProcessState, err error) ExitStatus {
	var st ExitStatus
	if ps == nil {
		return ExitStatus{Code: ExitBootstrap, Bootstrap: true, Reason: fmt.Sprint(err)}
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		st.Signal = ws.Signal().String()
		st.Code = 128 + int(ws.Signal())
	} else {
		st.Code = ps.ExitCode()
	}
	st.Usage.CPUMS = (ps.UserTime() + ps.SystemTime()).Milliseconds()
	if ru, ok := ps.SysUsage().(*syscall.Rusage); ok {
		st.Usage.MemoryPeak = ru.Maxrss * 1024
	}
	return st
}

func (e *execEngine) register(p *localProc) {
	e.mu.Lock()
	e.procs[p.id] = p
	if p.spec.Main {
		e.main = p
	}
	e.mu.Unlock()
}

func (p *localProc) finish(st ExitStatus) {
	p.mu.Lock()
	if p.status != nil {
		p.mu.Unlock()
		return
	}
	p.status = &st
	bg := p.background
	p.mu.Unlock()
	close(p.done)
	if bg {
		info := p.info()
		p.e.onEvent(Event{Kind: "job.end", Job: &info})
		if p.spec.Main {
			p.e.onEvent(Event{Kind: "job.main-exit", Job: &info})
		}
	}
	if !bg {
		p.e.mu.Lock()
		delete(p.e.procs, p.id)
		p.e.mu.Unlock()
	}
}

// kill is the ladder: SIGTERM to the group then SIGKILL after KillGrace,
// or SIGKILL at once.
func (p *localProc) kill(timeout bool) {
	p.mu.Lock()
	if p.status != nil || p.pgid == 0 {
		p.mu.Unlock()
		return
	}
	p.killed = p.killed || timeout
	p.mu.Unlock()
	if g := p.spec.KillGrace; g > 0 {
		_ = syscall.Kill(-p.pgid, syscall.SIGTERM)
		select {
		case <-p.done:
			return
		case <-time.After(g):
		}
	}
	_ = syscall.Kill(-p.pgid, syscall.SIGKILL)
}

func (p *localProc) ID() string { return p.id }

func (p *localProc) Wait() (ExitStatus, error) {
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return *p.status, nil
}

func (p *localProc) Signal(sig syscall.Signal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.status != nil || p.pgid == 0 {
		return nil
	}
	return syscall.Kill(-p.pgid, sig)
}

func (p *localProc) Resize(size PtySize) error {
	if p.pty == nil {
		return fmt.Errorf("isolation: resize: %w (not a pty exec)", ErrNotImplemented)
	}
	return setWinsize(p.pty, size)
}

func (p *localProc) Stdin() io.WriteCloser { return p.stdin }

func (p *localProc) Background(name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.status != nil {
		return fmt.Errorf("isolation: %s has exited", p.id)
	}
	p.background = true
	if name != "" {
		p.name = name
	}
	p.sink.mu.Lock()
	if p.sink.ring == nil {
		p.sink.ring = []byte{}
	}
	p.sink.mu.Unlock()
	return nil
}

func (p *localProc) Detach() error {
	p.mu.Lock()
	bg := p.background
	p.mu.Unlock()
	if !bg {
		return p.Signal(syscall.SIGKILL)
	}
	p.sink.detachAll()
	return nil
}

func (p *localProc) info() JobInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sink.mu.Lock()
	defer p.sink.mu.Unlock()
	return JobInfo{ID: p.id, Name: p.name, Argv: p.spec.Argv, Started: p.start, Pty: p.pty != nil,
		RingStart: p.sink.start, RingEnd: p.sink.end, LastOutput: p.sink.last, Exit: p.status}
}

// Job reattaches to a background job.
func (e *execEngine) Job(ctx context.Context, id string, from int64, out io.Writer) (Process, error) {
	e.mu.Lock()
	p := e.procs[id]
	e.mu.Unlock()
	if p == nil || !p.isBackground() {
		return nil, fmt.Errorf("isolation: job %s: %w", id, ErrNotFound)
	}
	h := &jobHandle{localProc: p, out: out}
	if out != nil {
		p.sink.replayAttach(from, out)
	}
	return h, nil
}

func (p *localProc) isBackground() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.background
}

// jobHandle is one attachment to a job: Detach drops only its writer.
type jobHandle struct {
	*localProc
	out io.Writer
}

func (h *jobHandle) Detach() error {
	if h.out != nil {
		h.sink.detach(h.out)
	}
	return nil
}

// Jobs lists the background jobs, running and ended.
func (e *execEngine) Jobs(ctx context.Context) ([]JobInfo, error) {
	e.mu.Lock()
	ps := make([]*localProc, 0, len(e.procs))
	for _, p := range e.procs {
		ps = append(ps, p)
	}
	e.mu.Unlock()
	var out []JobInfo
	for _, p := range ps {
		if p.isBackground() {
			out = append(out, p.info())
		}
	}
	sortJobs(out)
	return out, nil
}

func sortJobs(js []JobInfo) {
	for i := 1; i < len(js); i++ {
		for j := i; j > 0 && js[j].Started.Before(js[j-1].Started); j-- {
			js[j], js[j-1] = js[j-1], js[j]
		}
	}
}

// killAll ends every process the engine started, jobs included (Release).
func (e *execEngine) killAll() {
	e.mu.Lock()
	ps := make([]*localProc, 0, len(e.procs))
	for _, p := range e.procs {
		ps = append(ps, p)
	}
	e.mu.Unlock()
	for _, p := range ps {
		if p.pgid != 0 {
			_ = syscall.Kill(-p.pgid, syscall.SIGKILL)
		}
	}
	for _, p := range ps {
		<-p.done
	}
}

// openPty opens a pseudo-terminal pair with the standard library only.
func openPty() (master, slave *os.File, err error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	var unlock int32
	if err := ioctl(m.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); err != nil {
		m.Close()
		return nil, nil, err
	}
	var n uint32
	if err := ioctl(m.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); err != nil {
		m.Close()
		return nil, nil, err
	}
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(int(n)), os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, s, nil
}

func setWinsize(f *os.File, sz PtySize) error {
	ws := struct{ Row, Col, X, Y uint16 }{sz.Rows, sz.Cols, 0, 0}
	return ioctl(f.Fd(), syscall.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
}

func ioctl(fd, req, arg uintptr) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg); e != 0 {
		return e
	}
	return nil
}
