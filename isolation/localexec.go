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
// group kill at exit until it is destroyed with its box. A KeepBackground
// exec skips it too: what is left is adopted as stray jobs (stray.go), the
// pipes' unread bytes are read into the exec's own sink, the copiers go on
// into the strays' ring (pipehandover.go), and Wait returns without the
// drain.
//
// Secrets (secret.go, mask.go): an exec's Secrets join its env, its
// SecretFiles are written into the box's SecretDir before it starts and
// removed when it ends, and its values join the box's masker. Its stdout
// and stderr are masked with that masker's whole set (every value
// delivered in the box so far, the exec's own left out only under NoMask)
// BEFORE either is written or kept in a job's ring, so the caller, a Job
// replay and every viewer see "***" for the forms mask.go names: a guard
// against accidental spillage, not a wall. A SecretRef that reaches the
// engine was resolved by nobody on the way: it is refused.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/iodesystems/agentkit/secretmask"
)

// DefaultRingSize is a background job's kept output when the host agent's
// config sets none (LocalConfig.RingSize).
const DefaultRingSize = 1 << 20

type execEngine struct {
	// env is the scope's base environment; dir its default cwd.
	env  []string
	dir  string
	ring int // under mu: box.init sets it after the engine is made
	// provided is stamped on every ExitStatus (under mu, as ring).
	provided Provided
	// onEvent records (job ends).
	onEvent func(Event)
	// secrets are the values of the base env's secrets (the box's, a
	// workspace grant's): never left out of an exec's masking by NoMask
	// (under mu).
	secrets []string
	// secretDir is SecretDir in this namespace. mask is the box's masker
	// (its record's, mask.go): every value delivered joins it, and every
	// exec's streams are masked with all of it. Never nil.
	secretDir string
	mask      *secretmask.Masker
	// sys is the box's system-call filter (seccompagent.go), shared with
	// every workspace's engine; nil in a scope that is not a box agent's.
	// recordEv records an event and returns it with its seq (the filter's
	// events; nil: onEvent, unsequenced).
	sys      *sysAgent
	recordEv func(Event) Event
	// res is the box's delivered resources (resourceagent.go), shared with
	// every workspace's engine; nil takes none (the root box, a test's
	// scope).
	res *boxResources

	mu    sync.Mutex
	procs map[string]*localProc
	next  int
	main  *localProc

	// The stray jobs still running (stray.go), the membership check's
	// wake-up, and whether that check runs. strayMu is taken with no other
	// lock held, and nothing else is taken under it.
	strayMu      sync.Mutex
	strays       []*localProc
	strayPoke    chan struct{}
	strayRunning bool
}

// recordSys is recordEv, or onEvent for an engine with no record of its own.
func (e *execEngine) recordSys(ev Event) Event {
	if e.recordEv != nil {
		return e.recordEv(ev)
	}
	e.onEvent(ev)
	return ev
}

func newExecEngine(env []string, dir string, onEvent func(Event)) *execEngine {
	if onEvent == nil {
		onEvent = func(Event) {}
	}
	return &execEngine{env: env, dir: dir, ring: DefaultRingSize, onEvent: onEvent, procs: map[string]*localProc{}, mask: secretmask.New(nil)}
}

// localProc is one exec.
type localProc struct {
	e    *execEngine
	id   string
	spec ExecSpec
	cmd  *exec.Cmd
	lead *leader  // the exec's process group; nil before it started
	pty  *os.File // the master, for a pty exec

	start time.Time
	sink  *outSink
	stdin io.WriteCloser // for Stdin(): a pipe or the pty master

	// out is where the copiers write: sink, until a KeepBackground exit
	// moves it to its strays' ring (under outMu, so no byte lands in both
	// or neither).
	outMu sync.Mutex
	out   *outSink
	// ptyIdle is ptyIdleFlush for a pty exec, 0 otherwise; idleTimer is
	// its timer, under outMu (armIdle).
	ptyIdle   time.Duration
	idleTimer *time.Timer
	// seen is a KeepBackground exec's descendants, recorded while it runs
	// (pid → start time; stray.go).
	seenMu sync.Mutex
	seen   map[int]uint64
	// stray is set on a stray job: its members; from is the exec it was
	// adopted from.
	stray *strayGroup
	from  string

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
	attach  []*attachment
	cond    *sync.Cond // on mu: wakes viewers
	errOnly bool
	// ended: the job's output is complete; a later attach gets the replay
	// and ends.
	ended bool
	// masks are stdout's and stderr's masking (mask.go), indexed by
	// stream; nil when the sink masks nothing (a test's). Each holds its
	// stream's carry-over, so they run under mu, in the order written.
	// They follow the box's masker: a value delivered while the exec runs
	// (a resource, another exec's secret) is masked from then on.
	masks [3]*secretmask.Stream
}

func (s *outSink) setMasker(m *secretmask.Masker) {
	if m == nil {
		return
	}
	s.masks[1], s.masks[2] = m.Stream(), m.Stream()
}

// write keeps b and hands it on. Nothing is written under s.mu: a writer
// that blocks (a link stream out of credit, a viewer that stopped reading)
// must not freeze Jobs, attach or detach. The caller's own writers
// (ExecSpec.Stdout/Stderr) are written in line: they are the process's
// pipe, and a slow one slows the process, as a pipe would. An attached
// viewer (Job) is a cursor into the ring with its own goroutine
// (attachment): it never slows the job.
func (s *outSink) write(stream int, b []byte) {
	s.mu.Lock()
	if s.ended {
		// After finish the output is complete: its carry-over was flushed
		// as final, so a late writer (a setsid straggler past
		// OutputGrace) would complete a value whose start already went
		// out in clear. Dropped, never written.
		s.mu.Unlock()
		return
	}
	s.last = time.Now()
	if ms := s.masks[stream]; ms != nil {
		// Masked before anything sees it: the writer, the ring, a viewer.
		if b = ms.Write(b); len(b) == 0 {
			s.mu.Unlock()
			return
		}
	}
	s.pass(stream, b)
}

// pass keeps b and hands it to stream's writer: with s.mu held, which it
// releases (the writer is written outside it, see write).
func (s *outSink) pass(stream int, b []byte) {
	if s.ring != nil || len(s.attach) > 0 {
		s.keep(b)
	}
	w := s.stdout
	if stream == 2 {
		w = s.stderr
	}
	if s.cond != nil {
		s.cond.Broadcast()
	}
	s.mu.Unlock()
	if w != nil {
		_, _ = w.Write(b)
	}
}

// pending is whether stream's masking holds a carry-over back.
func (s *outSink) pending(stream int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ms := s.masks[stream]
	return !s.ended && ms != nil && ms.Pending()
}

// flushIdle writes stream's held carry-over, masked as final, if no write
// came for after (secretmask's Stream.Idle), and says whether a carry is
// still held (a write came meanwhile). After finish it does nothing
// (finish flushed the carry; a timer may still fire after it).
func (s *outSink) flushIdle(stream int, after time.Duration) (pending bool) {
	s.mu.Lock()
	ms := s.masks[stream]
	if s.ended || ms == nil {
		s.mu.Unlock()
		return false
	}
	b := ms.Idle(after)
	pending = ms.Pending()
	if len(b) == 0 {
		s.mu.Unlock()
		return pending
	}
	s.pass(stream, b)
	return pending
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

// replayAttach starts a viewer at offset from: it writes the ring from
// there, then live output, with nothing missed or doubled.
func (s *outSink) replayAttach(from int64, w io.Writer) *attachment {
	s.mu.Lock()
	if s.cond == nil {
		s.cond = sync.NewCond(&s.mu)
	}
	a := &attachment{s: s, w: w, off: from, done: make(chan struct{})}
	s.attach = append(s.attach, a)
	s.mu.Unlock()
	go a.run()
	return a
}

func (s *outSink) detach(a *attachment) {
	s.mu.Lock()
	a.stopped = true
	s.drop(a)
	s.cond.Broadcast()
	s.mu.Unlock()
}

// drop: with s.mu held.
func (s *outSink) drop(a *attachment) {
	for i, x := range s.attach {
		if x == a {
			s.attach = append(s.attach[:i], s.attach[i+1:]...)
			return
		}
	}
}

// finish marks the output complete: each stream's held carry-over is
// written (masked as final), then viewers write what is left and end.
// Every write after it is dropped (write).
func (s *outSink) finish() {
	type tail struct {
		w io.Writer
		b []byte
	}
	var tails []tail
	s.mu.Lock()
	for stream, ms := range s.masks {
		if ms == nil {
			continue
		}
		b := ms.Flush()
		if len(b) == 0 {
			continue
		}
		if s.ring != nil || len(s.attach) > 0 {
			s.keep(b)
		}
		w := s.stdout
		if stream == 2 {
			w = s.stderr
		}
		if w != nil {
			tails = append(tails, tail{w, b})
		}
	}
	s.ended = true
	if s.cond != nil {
		s.cond.Broadcast()
	}
	s.mu.Unlock()
	for _, t := range tails {
		_, _ = t.w.Write(t.b)
	}
}

func (s *outSink) detachAll() {
	s.mu.Lock()
	for _, a := range s.attach {
		a.stopped = true
	}
	s.stdout, s.stderr, s.attach = nil, nil, nil
	if s.cond != nil {
		s.cond.Broadcast()
	}
	s.mu.Unlock()
}

// attachment is one viewer: a cursor (off) into the sink's ring, written
// by its own goroutine, so a viewer that stops reading holds only its
// cursor. A viewer that falls more than a ring behind skips to the oldest
// byte still kept (Skipped counts what it missed), as a reattach from that
// offset would; JobInfo's RingStart/RingEnd let a careful viewer see it.
type attachment struct {
	s       *outSink
	w       io.Writer
	off     int64
	written int64 // what Write returned for, under s.mu
	stopped bool  // under s.mu
	Skipped int64
	done    chan struct{}
}

func (a *attachment) run() {
	defer close(a.done)
	s := a.s
	for {
		s.mu.Lock()
		for !a.stopped && a.off >= s.end && !s.ended {
			s.cond.Wait()
		}
		if a.stopped || (a.off >= s.end && s.ended) {
			s.drop(a)
			s.mu.Unlock()
			return
		}
		if a.off < s.start {
			a.Skipped += s.start - a.off
			a.off = s.start
		}
		chunk := append([]byte(nil), s.ring[a.off-s.start:]...)
		a.off += int64(len(chunk))
		s.mu.Unlock()
		if _, err := a.w.Write(chunk); err != nil {
			s.mu.Lock()
			a.stopped = true
			s.drop(a)
			s.mu.Unlock()
			return
		}
		s.mu.Lock()
		a.written = a.off
		s.cond.Broadcast()
		s.mu.Unlock()
	}
}

// waitWritten returns once a has written everything the sink holds now
// (or stopped, or the sink ended and a with it), then detaches it: the
// end of a viewer of a sink that goes on (a stray's, shared).
func (s *outSink) waitWritten(a *attachment) {
	s.mu.Lock()
	target := s.end
	for !a.stopped && a.written < target && !s.ended {
		s.cond.Wait()
	}
	ended := s.ended
	s.mu.Unlock()
	if ended {
		<-a.done
		return
	}
	s.detach(a)
	<-a.done
}

// Exec starts spec. A command that cannot start is not an error: it is a
// Process that exited ExitBootstrap with Bootstrap set.
func (e *execEngine) Exec(ctx context.Context, spec ExecSpec) (Process, error) {
	if len(spec.Argv) == 0 || spec.Argv[0] == "" {
		return nil, errors.New("isolation: no command")
	}
	if len(spec.SecretRefs) > 0 {
		return nil, fmt.Errorf("isolation: SecretRef %s reached the box unresolved: only a host agent with a SecretResolver (LocalHostConfig.Secrets) resolves refs: %w", spec.SecretRefs[0].Ref, ErrDenied)
	}
	if err := checkEnv("exec secret", spec.Secrets); err != nil {
		return nil, err
	}
	for i, kv := range spec.Env {
		if err := checkNUL("exec env", i, kv); err != nil {
			return nil, err
		}
	}
	if err := checkSecretFiles(spec.SecretFiles); err != nil {
		return nil, err
	}
	if spec.KeepBackground {
		if spec.Pty != nil {
			return nil, errors.New("isolation: KeepBackground with Pty: the terminal hangs up on the session leader's exit, so nothing would be kept")
		}
		if err := strayCheck(); err != nil {
			return nil, err
		}
	}
	if e.res != nil {
		// Held until the exec runs (or fails to): a resource's release
		// never decides who uses it while an exec is between taking its
		// facts and starting (resourceagent.go).
		e.res.start.RLock()
		defer e.res.start.RUnlock()
	}
	e.mu.Lock()
	if spec.Main && e.main != nil && e.main.status == nil {
		e.mu.Unlock()
		return nil, fmt.Errorf("isolation: the box already has a main job (%s)", e.main.id)
	}
	e.next++
	id := "p" + strconv.Itoa(e.next)
	ring := e.ring
	base := slices.Clone(e.secrets)
	e.mu.Unlock()
	own := append(secretValues(spec.Secrets), fileValues(spec.SecretFiles)...)
	// The box's set, before the exec can print anything: every exec's
	// streams and the record are masked with it, whatever NoMask says.
	e.mask.Extend(own)

	p := &localProc{e: e, id: id, spec: spec, start: time.Now(), done: make(chan struct{}),
		background: spec.Background || spec.Main, name: spec.Name,
		sink: &outSink{cap: ring}}
	// One writer for both streams is written one call at a time
	// (streams.go). p.write's outMu serializes them today; this keeps the
	// promise when that lock stops covering the caller's writers.
	p.sink.stdout, p.sink.stderr = shareStreams(spec.Stdout, spec.Stderr)
	p.out = p.sink
	if p.background {
		p.sink.ring = []byte{}
	}
	// The box's resources (resourceagent.go): after the box's env, before
	// the exec's own; their secrets masked whatever NoMask says (they are
	// the box's, not the exec's).
	resEnv, resSecrets, resValues := e.res.take(p)
	mask := e.mask
	if spec.NoMask {
		// Only what this exec alone brought: a value that is also the
		// box's, a grant's or a resource's stays masked.
		keep := append(base, resValues...)
		var mine []string
		for _, v := range own {
			if !slices.Contains(keep, v) {
				mine = append(mine, v)
			}
		}
		mask = mask.Without(mine)
	}
	p.sink.setMasker(mask)
	files, err := writeSecretFiles(e.secretDir, spec.SecretFiles)
	if err != nil {
		return nil, err
	}
	env := append(append([]string(nil), e.env...), resEnv...)
	env = append(append(append(env, resSecrets...), spec.Env...), spec.Secrets...)
	dir := spec.Dir
	if dir == "" {
		dir = e.dir
	}
	if dir == "" {
		dir = "/"
	}
	bin, reason := sysSelfPath, ""
	if !spec.sysSelf {
		bin, reason = lookArgv0(spec.Argv[0], dir, env)
	}
	if reason != "" {
		removeSecretFiles(files)
		p.finish(ExitStatus{Code: ExitBootstrap, Bootstrap: true, Reason: reason})
		e.register(p)
		return p, nil
	}
	cmd := commandAt(bin, spec.Argv)
	cmd.Env = env
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	p.cmd = cmd
	// The exec's filter, when the box has one or the exec adds layers: it
	// starts through the trampoline (seccompagent.go).
	sx, err := e.sys.prepare(id, cmd, spec, e.recordSys)
	if err != nil {
		removeSecretFiles(files)
		return nil, err
	}

	var parentEnds []*os.File // closed after Start
	var copiers sync.WaitGroup
	var pipes []*outPipe // the output pipes (not a pty's master): the hand-over's
	copyOut := func(r *os.File, stream int) *outPipe {
		op := newOutPipe(r)
		copiers.Add(1)
		go func() {
			defer copiers.Done()
			defer close(op.done)
			defer r.Close()
			buf := make([]byte, 32<<10)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					p.write(stream, buf[:n])
				}
				if err != nil {
					if errors.Is(err, os.ErrDeadlineExceeded) && op.halting() {
						op.drain(buf, func(b []byte) { p.write(stream, b) })
						continue
					}
					return
				}
			}
		}()
		return op
	}
	fail := func(err error) (Process, error) {
		for _, f := range parentEnds {
			f.Close()
		}
		removeSecretFiles(files)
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
		p.ptyIdle = ptyIdleFlush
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
		pipes = append(pipes, copyOut(or, 1), copyOut(er, 2))
	}
	if err := cmd.Start(); err != nil {
		if p.pty != nil {
			p.pty.Close()
		}
		sx.abort()
		return fail(err)
	}
	for _, f := range parentEnds {
		f.Close()
	}
	var sysErr error
	if sx != nil {
		if sysErr = sx.started(); sysErr != nil {
			// Refused its filter: it must not run unfiltered.
			_ = cmd.Process.Kill()
		}
	}
	p.lead = ownedLeader(cmd.Process.Pid)
	e.register(p)

	stop := make(chan struct{})
	if spec.KeepBackground {
		go p.watchDescendants(stop)
	}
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
		// Nothing a foreground exec started outlives it: its group is
		// killed at the exit, while the unreaped leader still holds the
		// group's id. Killed after the reap, the id may be another's
		// (group.go); a kill, Signal or killAll after it sends nothing.
		// KeepBackground reads what is left instead, at the same moment
		// and for the same reason (stray.go). Where the exit cannot be
		// waited for without reaping, atExit is not run: nothing is killed
		// and nothing adopted, as no group signal follows a reap.
		var left map[int]map[int]uint64
		err := p.lead.reap(func() syscall.Signal {
			if spec.KeepBackground {
				left = p.strayScan()
				return 0
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.background {
				return 0
			}
			return syscall.SIGKILL
		}, cmd.Wait)
		close(stop)
		st := statusOf(cmd.ProcessState, err)
		st.Usage.WallMS = time.Since(p.start).Milliseconds()
		p.mu.Lock()
		st.TimedOut = p.killed
		p.mu.Unlock()
		grace := spec.OutputGrace
		if grace == 0 {
			grace = DefaultOutputGrace
		}
		drained := make(chan struct{})
		go func() { copiers.Wait(); close(drained) }()
		// Before the switch to the strays' ring, the hand-over: what the
		// pipes hold now (everything the exec wrote before its exit among
		// it) is written to the exec's own Stdout/Stderr, and the copiers
		// wait; after it, they read on into the ring (pipeHandover).
		if len(left) > 0 {
			for _, op := range pipes {
				op.halt()
			}
		}
		strays := e.adoptStrays(p, left, drained, grace)
		for _, op := range pipes {
			op.resume()
		}
		if len(strays) > 0 {
			// The strays hold the pipes: the copiers read on into their
			// ring, and the exit does not wait on them.
		} else if grace > 0 {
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
		// The exec's file secrets end with it, before Wait returns: a
		// caller that saw the exit never finds one still there.
		removeSecretFiles(files)
		if sysErr != nil {
			st = ExitStatus{Code: ExitBootstrap, Bootstrap: true, Reason: sysErr.Error(), Usage: st.Usage}
		}
		// Its filter's denials, recorded before Wait returns.
		st.Syscalls = sx.flush()
		p.finish(st)
	}()
	return p, nil
}

// lookArgv0 finds argv0 the way the exec's own environment would: on ITS
// PATH, relative entries against its dir. It returns the path to run, or
// why it cannot start (a bootstrap failure, not the command's). The binary
// found here is the one run (commandAt): exec.Command would look a bare
// name up again on the AGENT's PATH, which is neither the contract (nothing
// of the agent's environment applies) nor, often, the same file
// (node_modules/.bin on the exec's PATH only).
func lookArgv0(argv0, dir string, env []string) (string, string) {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return "", "no such working directory in the box: " + dir
	}
	if filepath.IsAbs(argv0) || filepathHasSep(argv0) {
		return argv0, "" // a path: exec resolves a relative one against Dir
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
			return p, ""
		}
	}
	return "", fmt.Sprintf("%s: not found on the exec's PATH (%q)", argv0, path)
}

// commandAt runs bin with argv (argv[0] kept as the caller spelled it), and
// never consults the agent's PATH.
func commandAt(bin string, argv []string) *exec.Cmd {
	cmd := &exec.Cmd{Path: bin, Args: append([]string(nil), argv...)}
	return cmd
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

// write hands b to the current sink (out).
func (p *localProc) write(stream int, b []byte) {
	p.outMu.Lock()
	p.out.write(stream, b)
	if p.ptyIdle > 0 && p.out.pending(stream) {
		p.armIdle(stream)
	}
	p.outMu.Unlock()
}

// ptyIdleFlush is how long a pty exec's output may hold a possible start
// of a secret back (the masker's carry-over) with nothing more arriving
// before it is written anyway. A pipe holds it until the next write or
// the exit: free there, nothing waits on it. A terminal does wait: a
// prompt that ends in what could start a value ("$ " for a value that
// starts so, a "-" for a PEM) would not show until the user typed blind.
// 50ms is under what a person notices and over the gap between the writes
// of one print. The cost (secretmask's Stream.Idle): a value printed with
// a pause of 50ms or more inside it goes out in two parts, neither caught,
// e.g. a value typed at an echoing prompt, one key at a time.
const ptyIdleFlush = 50 * time.Millisecond

// armIdle (re)starts the pty's idle timer: with p.outMu held. Its flush
// takes p.outMu too, so it is ordered with the copier's writes and never
// writes the caller's writer at the same time.
func (p *localProc) armIdle(stream int) {
	if p.idleTimer != nil {
		p.idleTimer.Reset(p.ptyIdle)
		return
	}
	p.idleTimer = time.AfterFunc(p.ptyIdle, func() {
		p.outMu.Lock()
		defer p.outMu.Unlock()
		if p.out.flushIdle(stream, p.ptyIdle) {
			// A write came meanwhile (Idle found it too recent):
			// wait for a quiet after it.
			p.idleTimer.Reset(p.ptyIdle)
		}
	})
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
	if st.Provided.Kind == "" {
		p.e.mu.Lock()
		st.Provided = p.e.provided
		p.e.mu.Unlock()
		st.Provided.Guarantees = slices.Clone(st.Provided.Guarantees)
		st.Provided.Provenance = maps.Clone(st.Provided.Provenance)
		st.Provided.Basis = maps.Clone(st.Provided.Basis)
	}
	p.status = &st
	bg := p.background
	p.mu.Unlock()
	if p.stray == nil {
		p.sink.finish() // a stray's is shared: the last of its exec's ends it
	}
	// The events before done: a Wait that returned sees them recorded.
	if bg {
		info := p.info()
		p.e.onEvent(Event{Kind: "job.end", Job: &info})
		if p.spec.Main {
			p.e.onEvent(Event{Kind: "job.main-exit", Job: &info})
		}
	}
	close(p.done)
	if !bg {
		p.e.mu.Lock()
		delete(p.e.procs, p.id)
		p.e.mu.Unlock()
	}
}

// kill is the ladder: SIGTERM to the group then SIGKILL after KillGrace,
// or SIGKILL at once. Each step is sent only while the leader is unreaped
// (signalGroup): status is set well after the reap (the output grace), and
// a SIGKILL a KillGrace after the SIGTERM could otherwise reach whatever
// took the id in between.
func (p *localProc) kill(timeout bool) {
	p.mu.Lock()
	if p.status != nil || p.lead == nil {
		p.mu.Unlock()
		return
	}
	p.killed = p.killed || timeout
	p.mu.Unlock()
	if g := p.spec.KillGrace; g > 0 {
		_, _ = p.lead.signalGroup(syscall.SIGTERM)
		select {
		case <-p.done:
			return
		case <-time.After(g):
		}
	}
	_, _ = p.lead.signalGroup(syscall.SIGKILL)
}

func (p *localProc) ID() string { return p.id }

func (p *localProc) Wait() (ExitStatus, error) {
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return *p.status, nil
}

// Signal sends sig to the exec's group while its leader is unreaped.
// p.mu is not held across the send: the reap's at-exit kill takes the
// leader's lock, then p.mu.
func (p *localProc) Signal(sig syscall.Signal) error {
	p.mu.Lock()
	done := p.status != nil || (p.lead == nil && p.stray == nil)
	p.mu.Unlock()
	if done {
		return nil
	}
	if p.stray != nil {
		return p.e.signalStray(p, sig) // by pid, never the group (stray.go)
	}
	_, err := p.lead.signalGroup(sig)
	return err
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
	var kind string
	var pids, argv = []int(nil), []string(nil)
	if p.stray != nil {
		kind = "stray"
		pids, argv = p.e.strayView(p.stray)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sink.mu.Lock()
	defer p.sink.mu.Unlock()
	if argv == nil {
		argv = p.spec.Argv
	}
	// Masked with the box's whole set, NoMask or not: a listing (Jobs, a
	// job.end, a host's job.drop-kill) is as public as the record, and a
	// stray's argv, read from /proc, holds its exec's expanded values.
	return maskJobInfo(p.e.mask, JobInfo{ID: p.id, Name: p.name, Argv: argv, Started: p.start, Pty: p.pty != nil,
		RingStart: p.sink.start, RingEnd: p.sink.end, LastOutput: p.sink.last, Exit: p.status,
		Kind: kind, From: p.from, PIDs: pids})
}

// Job reattaches to a background job.
func (e *execEngine) Job(ctx context.Context, id string, from int64, out io.Writer) (Process, error) {
	e.mu.Lock()
	p := e.procs[id]
	e.mu.Unlock()
	if p == nil || !p.isBackground() {
		return nil, fmt.Errorf("isolation: job %s: %w", id, ErrNotFound)
	}
	h := &jobHandle{localProc: p}
	if out != nil {
		h.att = p.sink.replayAttach(from, out)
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
	att *attachment
}

func (h *jobHandle) Detach() error {
	if h.att != nil {
		h.sink.detach(h.att)
	}
	return nil
}

// Wait returns once the job ended AND this viewer's queue is written, so a
// caller that closes its writer after Wait loses nothing.
//
// A stray job's ring is its exec's, shared with its sibling strays (and
// still read while one runs), so its viewer waits only for what was kept
// when the job ended.
func (h *jobHandle) Wait() (ExitStatus, error) {
	st, err := h.localProc.Wait()
	if h.att != nil {
		if h.stray != nil {
			h.sink.waitWritten(h.att)
		} else {
			<-h.att.done
		}
	}
	return st, err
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
// A KeepBackground exec ended here adopts what its group kill missed (a
// setsid'd child) before its done closes, so the round repeats until no
// proc is new: those strays are ended too.
func (e *execEngine) killAll() {
	ended := map[*localProc]bool{}
	for {
		e.mu.Lock()
		ps := make([]*localProc, 0, len(e.procs))
		for _, p := range e.procs {
			if !ended[p] {
				ps = append(ps, p)
			}
		}
		e.mu.Unlock()
		if len(ps) == 0 {
			return
		}
		for _, p := range ps {
			// A job that ended long ago is still listed: its id is not
			// signalled (signalGroup), it may be another group's by now.
			// A stray is signalled by pid (stray.go).
			switch {
			case p.stray != nil:
				_ = p.Signal(syscall.SIGKILL)
			case p.lead != nil:
				_, _ = p.lead.signalGroup(syscall.SIGKILL)
			}
		}
		for _, p := range ps {
			<-p.done
			ended[p] = true
		}
	}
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
