//go:build linux

// Command boxrun runs one heavy command (go test ./..., a build) in an
// agentkit isolation box, under a machine-wide budget of slots.
//
//	boxrun [flags] -- cmd args...
//	boxrun -status
//
// Why it exists: on a shared dev machine many agent sessions each run
// `go test ./...` at full parallelism at once, and the machine sat at load
// 110 on 24 cores. Every run was slower than if they had taken turns.
// boxrun makes them take turns (N slots, flock files every process on the
// machine agrees on: slots.go) and makes each one fit its turn (a cgroup
// capped at -cpus with GOMAXPROCS and -p to match: cgroup.go, env.go). It
// is also agentkit dogfooding its own isolation layer: the command runs in
// a bwrap box from isolation.LocalHost, with the current directory as the
// writable tree, no network by default, and the Go caches (and the
// go.mod's local replace targets: replace.go) mounted in. A command that
// makes boxes of its own runs unboxed with -nest (nest.go says why a box
// cannot nest here, and how boxrun spots one that needs it).
//
// boxrun is its own box agent: isolation starts `<boxrun> box` as each
// box's first process, so main serves that before anything else.
//
// Exit status: the command's own code (128+signal when a signal ended it).
// 125 is boxrun's: it could not run the command (no slot dir, no box here,
// the box never started it), the same "never ran" code as the isolation
// exec contract.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

// exitNeverRan is boxrun's own failure: the command did not run.
const exitNeverRan = isolation.ExitBootstrap

func main() {
	isolation.MaybeServeBoxAgent() // `boxrun box`: serve the box, exit
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "boxrun:", err)
		os.Exit(exitNeverRan)
	}
	code := run(ctx, os.Args[1:], env{os.Getenv, os.Environ()}, cwd, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// env is the caller's environment, a parameter so tests set their own.
type env struct {
	get func(string) string
	all []string
}

type stringsFlag []string

func (s *stringsFlag) String() string     { return strings.Join(*s, ",") }
func (s *stringsFlag) Set(v string) error { *s = append(*s, v); return nil }

type options struct {
	slots   int
	slotDir string
	cpus    int
	mem     int64
	pids    int64
	weight  int64
	net     string
	host    bool
	nest    bool
	status  bool
	tree    string
	// warmCache is -warm-cache: "go" shares the host's GOCACHE read-write
	// (a SharedRW named mount), "none" gives the box its own.
	warmCache string
	verbose   bool
	extraEnv  stringsFlag
	ro, rw    stringsFlag
	// hostPorts are host loopback ports the box reaches (Spec.HostPorts).
	hostPorts portsFlag
	argv      []string
}

// portsFlag is a repeatable -host-port.
type portsFlag []int

func (p *portsFlag) String() string { return fmt.Sprint([]int(*p)) }
func (p *portsFlag) Set(v string) error {
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 || n > 65535 {
		return fmt.Errorf("%q is not a port", v)
	}
	*p = append(*p, n)
	return nil
}

func parse(args []string, e env, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("boxrun", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: boxrun [flags] -- cmd args...\n       boxrun -status")
		fs.PrintDefaults()
	}
	defSlots := max(1, runtime.NumCPU()/4)
	if v := e.get("BOXRUN_SLOTS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return o, fmt.Errorf("BOXRUN_SLOTS=%q: want a positive integer", v)
		}
		defSlots = n
	}
	fs.IntVar(&o.slots, "slots", defSlots, "machine-wide slots (env BOXRUN_SLOTS; default nproc/4)")
	fs.StringVar(&o.slotDir, "slot-dir", defaultSlotDir(e.get), "directory of the slot files")
	fs.StringVar(&o.warmCache, "warm-cache", "go", "go: share the host's GOCACHE read-write (the box loses cache.no-poison); none: the box's own, cold, in its /tmp. GOMODCACHE is shared read-only either way")
	fs.IntVar(&o.cpus, "cpus", 4, "CPUs the command may use: cpu.max, GOMAXPROCS, go -p (0: no cap)")
	mem := fs.String("mem", "8G", "memory.max of the box (bytes, or K/M/G/T; 0: none)")
	fs.Int64Var(&o.pids, "pids", 4096, "pids.max of the box, threads included (0: none)")
	fs.Int64Var(&o.weight, "weight", 50, "cpu.weight against the other sessions' cgroups (1..10000, kernel default 100)")
	fs.StringVar(&o.net, "net", "none", "network: none, egress (internet, no LAN or host loopback) or full (the host's)")
	fs.BoolVar(&o.host, "host", false, "run unboxed (no bwrap here), still under the slot budget and a cgroup")
	fs.BoolVar(&o.nest, "nest", false, "the command makes boxes of its own (isolation tests): run it unboxed, still under the slot budget and a cgroup, with its runtime's environment")
	fs.BoolVar(&o.status, "status", false, "list the slots' holders and exit")
	fs.StringVar(&o.tree, "tree", "", "the box's writable tree (default: the current directory)")
	fs.BoolVar(&o.verbose, "v", false, "say what the box got and what the run used")
	fs.Var(&o.extraEnv, "env", "pass this variable through too (repeat)")
	fs.Var(&o.ro, "ro", "bind this host path read-only (repeat)")
	fs.Var(&o.rw, "rw", "bind this host path read-write (repeat)")
	fs.Var(&o.hostPorts, "host-port", "reach this host loopback TCP port at 127.0.0.1 (repeat; implies -net egress)")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	n, err := parseSize(*mem)
	if err != nil {
		return o, fmt.Errorf("-mem: %w", err)
	}
	o.mem = n
	o.argv = fs.Args()
	if !o.status && len(o.argv) == 0 {
		fs.Usage()
		return o, errors.New("no command")
	}
	switch o.net {
	case "none", "egress", "full":
	default:
		return o, fmt.Errorf("-net %q: want none, egress or full", o.net)
	}
	switch o.warmCache {
	case "go", "none":
	default:
		return o, fmt.Errorf("-warm-cache %q: want go or none", o.warmCache)
	}
	if len(o.hostPorts) > 0 {
		// A host port is forwarded by egress networking only (pasta's
		// loopback map): the narrowest way for a DB test to reach a host
		// postgres, where -net full would hand it every host port and the
		// LAN. -net none asked outright contradicts it; full needs none.
		netSet := false
		fs.Visit(func(f *flag.Flag) { netSet = netSet || f.Name == "net" })
		switch {
		case o.net == "full":
			return o, errors.New("-host-port with -net full: full already reaches every host port (drop one)")
		case o.net == "none" && netSet:
			return o, errors.New("-host-port needs egress networking, and -net none was asked")
		}
		o.net = "egress"
	}
	return o, nil
}

// run is boxrun, returning its exit code.
func run(ctx context.Context, args []string, e env, cwd string, stdout, stderr io.Writer) int {
	o, err := parse(args, e, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, "boxrun:", err)
		return 2
	}
	slots := isolation.Slots{Dir: o.slotDir, N: o.slots, OnWait: func(hs []isolation.SlotHolder) {
		// Once per wait, with the count it found: an agent reading a log
		// wants one line that explains the pause, not one per tick.
		fmt.Fprintf(stderr, "boxrun: waiting for a slot (%d running)\n", len(hs))
	}}
	if o.status {
		if err := slots.Check(); err != nil {
			fmt.Fprintln(stderr, "boxrun:", err)
			return 1
		}
		hs, err := slots.Status()
		if err != nil {
			fmt.Fprintln(stderr, "boxrun:", err)
			return 1
		}
		writeStatus(stdout, slots, hs)
		return 0
	}
	if o.tree == "" {
		o.tree = cwd
	}
	extra := slices.Clone(o.extraEnv)
	if o.nest {
		extra = append(extra, nestExtra(e.all)...)
	}
	unboxed := o.host || o.nest
	cmdEnv := boxEnv(e.all, extra, o.cpus, o.net == "none" && !unboxed)
	if !unboxed && o.warmCache == "none" {
		cmdEnv = coldCache(cmdEnv)
	}
	// Before the slot: a refusal should not wait its turn.
	if !unboxed && makesBoxes(o.argv, cwd, cmdEnv) {
		fmt.Fprintf(stderr, "%s (a tested package depends on %s; a box in a boxrun box cannot make a user namespace)\n", nestAdvice, isolationPkg)
		return exitNeverRan
	}
	// The whole run holds the slot, cgroup and release included: boxrun
	// takes it itself rather than through LocalHostConfig.Admission so
	// that -host and -nest, which make no box, are under it too.
	slot, err := slots.Acquire(ctx, isolation.SlotHolder{PID: os.Getpid(), Cwd: cwd, Argv: o.argv, Start: time.Now()})
	if err != nil {
		fmt.Fprintln(stderr, "boxrun:", err)
		return exitNeverRan
	}
	defer slot.Release()

	cg, err := newRunCgroup(o.weight)
	if err != nil {
		fmt.Fprintf(stderr, "boxrun: running WITHOUT cpu, memory or pids limits (the slot budget still applies): %v\n", err)
	} else {
		defer cg.remove()
	}
	argv := goArgv(o.argv, e.get("GOFLAGS"), o.cpus)
	if unboxed {
		if o.nest && o.verbose {
			fmt.Fprintln(stderr, "boxrun: -nest: unboxed (a bwrap box's descendants are denied the capabilities a nested box needs), under the slot and the run's cgroup")
		}
		return runHost(ctx, o, cg, argv, cmdEnv, cwd, stdout, stderr)
	}
	return runBox(ctx, o, cg, argv, cmdEnv, cwd, stdout, stderr)
}

// runBox runs argv in a bwrap box of an in-process isolation.LocalHost.
func runBox(ctx context.Context, o options, cg *runCgroup, argv, cmdEnv []string, cwd string, stdout, stderr io.Writer) int {
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(stderr, "boxrun:", err)
		return exitNeverRan
	}
	cfg := isolation.LocalHostConfig{AgentPath: self}
	spec := isolation.Spec{
		Kind:    isolation.KindBwrap,
		Tree:    o.tree,
		Network: isolation.Network(o.net),
		Env:     cmdEnv,
		// Only with egress (parse made sure).
		HostPorts: o.hostPorts,
		Labels:    map[string]string{"boxrun.pid": strconv.Itoa(os.Getpid())},
	}
	if cg != nil {
		cfg.CgroupParent = cg.dir
		spec.Limits = runLimits(o)
	}
	g := goDirs(cmdEnv, cwd, stderr, o.verbose)
	ro := slices.Clone(o.ro)
	if g.bin != "" {
		reps, err := replaceDirs(g.bin, g.mod, cmdEnv)
		if err != nil {
			fmt.Fprintln(stderr, "boxrun:", err)
			return exitNeverRan
		}
		for _, r := range reps {
			if within(r.Dir, o.tree) {
				continue
			}
			ro = append(ro, r.Dir)
			if o.verbose {
				fmt.Fprintf(stderr, "boxrun: go.mod replace %s => %s: %s bound read-only\n", r.Old, r.New, r.Dir)
			}
		}
	}
	spec.Mounts = mounts(g, o.tree, ro, o.rw)
	cfg.Policy.Mounts, spec.Named = goCaches(g, o.tree, o.warmCache)
	if o.verbose {
		if _, ok := cfg.Policy.Mounts["gocache"]; ok {
			fmt.Fprintf(stderr, "boxrun: GOCACHE %s shared read-write (-warm-cache go): the box does not claim cache.no-poison\n", g.cache)
		} else if o.warmCache == "none" {
			fmt.Fprintf(stderr, "boxrun: GOCACHE is the box's own (%s), cold\n", boxGoCache)
		}
	}
	h, err := isolation.NewLocalHost(cfg)
	if err != nil {
		fmt.Fprintln(stderr, "boxrun:", err)
		return exitNeverRan
	}
	defer h.Close()
	box, res, err := h.Acquire(ctx, spec)
	if err != nil {
		if errors.Is(err, isolation.ErrUnavailable) {
			fmt.Fprintf(stderr, "boxrun: no bwrap box here: %v\nboxrun: rerun with -host to run unboxed (still under the slot budget)\n", err)
		} else {
			fmt.Fprintln(stderr, "boxrun:", err)
		}
		return exitNeverRan
	}
	if o.verbose {
		fmt.Fprintf(stderr, "boxrun: box %s (%s), %d hints\n", box.ID(), res.Kind, len(res.Hints))
	}
	// The release must run whatever ended the command: a canceled ctx is
	// the caller stopping the RUN, not asking to leak the box.
	defer func() {
		_ = box.Close()
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if rep, err := h.Release(rctx, box.ID(), isolation.ReleaseOptions{}); err != nil {
			fmt.Fprintf(stderr, "boxrun: release: %v\n", err)
		} else if o.verbose {
			b, _ := json.Marshal(rep)
			fmt.Fprintf(stderr, "boxrun: released: %s\n", b)
		}
	}()
	var refused atomic.Bool
	p, err := box.Exec(ctx, isolation.ExecSpec{
		Argv: argv, Dir: cwd,
		Stdout: &refusalWatch{w: stdout, hit: &refused},
		Stderr: &refusalWatch{w: stderr, hit: &refused},
		// A Ctrl-C gives the command a moment to clean up (go test
		// removes its temp dirs on SIGTERM) before the group is killed.
		KillGrace: 3 * time.Second,
	})
	if err != nil {
		fmt.Fprintln(stderr, "boxrun:", err)
		return exitNeverRan
	}
	st, err := p.Wait()
	if err != nil {
		fmt.Fprintln(stderr, "boxrun:", err)
		return exitNeverRan
	}
	if st.Bootstrap {
		fmt.Fprintf(stderr, "boxrun: the box never ran %s: %s\n", argv[0], st.Reason)
	}
	if st.Code != 0 && refused.Load() {
		fmt.Fprintf(stderr, "%s (it failed, and said it %s: exit %d)\n", nestAdvice, nestRefusal, st.Code)
		return exitNeverRan
	}
	if o.verbose {
		fmt.Fprintf(stderr, "boxrun: exit %d, cpu %v, peak memory %d MiB\n", st.Code, time.Duration(st.Usage.CPUMS)*time.Millisecond, st.Usage.MemoryPeak>>20)
	}
	return st.Code
}

// runLimits are the box's limits: memory.max, pids.max and the -cpus cap
// as cpu.max (Limits.CPUMax is thousandths of a CPU). cpu.weight is the
// run directory's (cgroup.go).
func runLimits(o options) isolation.Limits {
	return isolation.Limits{MemoryMax: o.mem, Pids: o.pids, CPUMax: int64(o.cpus) * 1000}
}

// runHost runs argv as isolation's KindHost: a plain child, no box, but the
// slot is held and, when a delegated cgroup was had, the child is cloned
// straight into a cgroup of its own under the run's directory with the
// limits (KindHost takes them through a cgroup; Release kills what is left
// in it, a setsid escapee included, and removes it).
func runHost(ctx context.Context, o options, cg *runCgroup, argv, cmdEnv []string, cwd string, stdout, stderr io.Writer) int {
	spec := isolation.Spec{Kind: isolation.KindHost}
	if cg != nil {
		spec.CgroupParent, spec.Limits = cg.dir, runLimits(o)
	}
	one, err := isolation.Command(context.WithoutCancel(ctx), spec, isolation.ExecSpec{Argv: argv, Env: cmdEnv, Dir: cwd})
	if err != nil && cg != nil {
		fmt.Fprintf(stderr, "boxrun: -host: running WITHOUT cpu, memory or pids limits: %v\n", err)
		one, err = isolation.Command(context.WithoutCancel(ctx), isolation.Spec{Kind: isolation.KindHost}, isolation.ExecSpec{Argv: argv, Env: cmdEnv, Dir: cwd})
	}
	if err != nil {
		fmt.Fprintln(stderr, "boxrun:", err)
		return exitNeverRan
	}
	cmd := one.Cmd
	cmd.Stdout, cmd.Stderr, cmd.Stdin = stdout, stderr, nil
	if lp, err := exec.LookPath(argv[0]); err == nil {
		cmd.Path = lp
	}
	defer func() {
		use, _, err := one.Release()
		switch {
		case err != nil:
			fmt.Fprintf(stderr, "boxrun: release: %v\n", err)
		case o.verbose:
			fmt.Fprintf(stderr, "boxrun: cpu %v, peak memory %d MiB\n", time.Duration(use.CPUMS)*time.Millisecond, use.MemoryPeak>>20)
		}
	}()
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, "boxrun:", err)
		return exitNeverRan
	}
	waited := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			// A Ctrl-C gives the command a moment to clean up before the
			// group is killed (one.Kill), as the box path's KillGrace.
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			select {
			case <-waited:
			case <-time.After(3 * time.Second):
				_ = one.Kill()
			}
		case <-waited:
		}
	}()
	err = cmd.Wait()
	close(waited)
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		fmt.Fprintln(stderr, "boxrun:", err)
		return exitNeverRan
	}
	return cmd.ProcessState.ExitCode()
}

// goDirs asks the go on the box's PATH where its directories are. No go
// (the command is not a Go one): none, and nothing is mounted for it.
func goDirs(cmdEnv []string, cwd string, stderr io.Writer, verbose bool) goPaths {
	path, err := exec.LookPath("go")
	if err != nil {
		return goPaths{}
	}
	c := exec.Command(path, "env", "-json", "GOROOT", "GOMODCACHE", "GOCACHE", "GOMOD")
	c.Env, c.Dir = cmdEnv, cwd
	out, err := c.Output()
	if err != nil {
		if verbose {
			fmt.Fprintf(stderr, "boxrun: go env: %v (no Go directories mounted)\n", err)
		}
		return goPaths{}
	}
	var v struct{ GOROOT, GOMODCACHE, GOCACHE, GOMOD string }
	if json.Unmarshal(out, &v) != nil {
		return goPaths{}
	}
	return goPaths{bin: path, root: v.GOROOT, modCache: v.GOMODCACHE, cache: v.GOCACHE, mod: v.GOMOD}
}

// mounts are the box's binds: GOROOT, then -ro and -rw (made first where a
// fresh machine has none yet: a missing Src fails the box). A directory
// inside the tree is skipped: the tree is already mounted read-write at
// its path. The Go caches are named mounts (goCaches).
func mounts(g goPaths, tree string, ro, rw []string) []isolation.Mount {
	var out []isolation.Mount
	add := func(p string, w bool) {
		if p == "" || within(p, tree) {
			return
		}
		if _, err := os.Stat(p); err != nil {
			if !w || os.MkdirAll(p, 0o755) != nil {
				return
			}
		}
		out = append(out, isolation.Mount{Src: p, RW: w})
	}
	add(g.root, false)
	for _, p := range ro {
		add(p, false)
	}
	for _, p := range rw {
		add(p, true)
	}
	return out
}

// boxGoCache is GOCACHE under -warm-cache none: in the box's own /tmp, so
// it dies with the box.
const boxGoCache = "/tmp/boxrun-gocache"

// goCaches are the Go caches as the host owner's named mounts (boxrun is
// the owner of its in-process LocalHost) and the names the box uses:
//
//   - gomodcache: GOMODCACHE, shared READ-ONLY. Safe to share: the module
//     cache is content-addressed and every module is checked against
//     go.sum (and the checksum DB) when it is first downloaded, and it is
//     never edited in place, so a box cannot change what another build
//     reads. A read-only bind keeps cache.no-poison. (A box that must
//     download a module cannot write it: -net egress -- go mod download
//     fills the host's cache only under -host.)
//   - gocache (-warm-cache go): GOCACHE, the host's directory itself,
//     read-write, SharedRW. This is the poisonable one: the build cache
//     has no content verification, keys are hashes of inputs, and a box
//     that writes an action entry for a key decides what every later
//     build with that key links, the host's included. boxrun runs the
//     user's own code, which they would run unboxed anyway, so the
//     default is the warm cache, and the box says it does not claim
//     cache.no-poison. -warm-cache none gives the box its own GOCACHE in
//     its /tmp (coldCache): cold, slow, and unpoisonable.
//
// A cache inside the tree is the tree's already; a missing GOCACHE is
// made (a fresh machine), a missing GOMODCACHE is skipped.
func goCaches(g goPaths, tree, warm string) (map[string]isolation.NamedMount, []string) {
	ms := map[string]isolation.NamedMount{}
	var names []string
	if p := g.modCache; p != "" && !within(p, tree) {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			ms["gomodcache"] = isolation.NamedMount{Src: p, Scope: isolation.ScopeShared}
			names = append(names, "gomodcache")
		}
	}
	if p := g.cache; warm == "go" && p != "" && !within(p, tree) {
		if os.MkdirAll(p, 0o755) == nil {
			ms["gocache"] = isolation.NamedMount{Src: p, Scope: isolation.ScopeShared, RW: true, SharedRW: true}
			names = append(names, "gocache")
		}
	}
	if len(ms) == 0 {
		return nil, nil
	}
	return ms, names
}

// coldCache is env with GOCACHE pointed at the box's own /tmp.
func coldCache(env []string) []string {
	env = slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return strings.HasPrefix(kv, "GOCACHE=") })
	return append(env, "GOCACHE="+boxGoCache)
}

func within(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// parseSize reads "8G", "512M", "1073741824".
func parseSize(s string) (int64, error) {
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "K"):
		mult, s = 1<<10, strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "M"):
		mult, s = 1<<20, strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "G"):
		mult, s = 1<<30, strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "T"):
		mult, s = 1<<40, strings.TrimSuffix(s, "T")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%q is not a size", s)
	}
	return n * mult, nil
}
