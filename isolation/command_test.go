package isolation

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// countDriver is a provider whose box-start probe a test counts and turns
// off, and whose one-shot is a plain child: the reuse, the failure channel
// and the timeout are Command's, the same for every driver.
type countDriver struct {
	kind      Kind
	reprobes  *atomic.Int32
	reprobeOn *atomic.Bool
	// startGone makes the driver's Command find the host short of what the
	// probe said (its binary gone since): an *UnavailableError.
	startGone *atomic.Bool
	// claimGone makes recheck say a kept claim no longer holds (bwrap's
	// nft removed under a kept net.policy).
	claimGone *atomic.Bool
	// path is the one-shot's binary: a missing one does not start.
	path string
}

func (d countDriver) recheck(Spec, Probe) bool { return !d.claimGone.Load() }

func (d countDriver) Kind() Kind { return d.kind }

// Probe, the process-wide cached one, is always available: what a test
// turns off is the box-start Reprobe, which is what ProbeMaxAge keeps.
func (d countDriver) Probe() Probe {
	gs := []Guarantee{GEnvClean}
	return Probe{Kind: d.kind, Implemented: true, Available: true, Guarantees: gs, Provenance: probedAll(gs)}
}

func (d countDriver) Reprobe() Probe {
	d.reprobes.Add(1)
	p := d.Probe()
	if !d.reprobeOn.Load() {
		p.Available, p.Reason, p.Guarantees, p.Provenance = false, "off", nil, nil
	}
	return p
}

func (d countDriver) Command(ctx context.Context, spec Spec, ex ExecSpec) (*OneShot, error) {
	if d.startGone.Load() {
		return nil, &UnavailableError{Kind: d.kind, Reason: "its binary is gone"}
	}
	argv := ex.Argv
	if d.path != "" {
		argv = append([]string{d.path}, argv[1:]...)
	}
	cmd, err := hostCmd(ctx, argv, ex.Env, "/")
	if err != nil {
		return nil, err
	}
	lead := func() *leader {
		if cmd.Process == nil {
			return nil
		}
		return hostWaitedLeader(cmd.Process)
	}
	cmd.Cancel = func() error { return killGroup(lead()) }
	return &OneShot{Cmd: cmd,
		Kill:      func() error { return killGroup(lead()) },
		Bootstrap: func() error { return nil },
		Release:   func() (Usage, CleanupReport, error) { _ = killGroup(lead()); return Usage{}, notChecked(""), nil },
	}, nil
}

func (d countDriver) Start(context.Context, Spec, string) (*Started, error) {
	return nil, ErrNotImplemented
}

func registerCount(t *testing.T, path string) countDriver {
	t.Helper()
	d := countDriver{kind: Kind("test-count"), reprobes: &atomic.Int32{}, reprobeOn: &atomic.Bool{}, startGone: &atomic.Bool{}, claimGone: &atomic.Bool{}, path: path}
	d.reprobeOn.Store(true)
	Register(d)
	clearProbes()
	t.Cleanup(func() {
		driversMu.Lock()
		delete(drivers, d.kind)
		driversMu.Unlock()
		clearProbes()
	})
	return d
}

// moveReuseClock makes the kept probe's age a test's to set.
func moveReuseClock(t *testing.T) *time.Time {
	t.Helper()
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	reuseMu.Lock()
	old := reuseClock
	reuseClock = func() time.Time { return now }
	reuseMu.Unlock()
	t.Cleanup(func() { reuseMu.Lock(); reuseClock = old; reuseMu.Unlock() })
	return &now
}

// holdAutoReprobe keeps a pick's miss from clearing the probe caches (it
// does at most once a minute, process-wide): a test that counts probes
// would otherwise count that one too.
func holdAutoReprobe(t *testing.T) {
	t.Helper()
	autoMu.Lock()
	oldClock, oldLast := clock, lastAuto
	now := time.Now()
	clock, lastAuto = func() time.Time { return now }, now
	autoMu.Unlock()
	t.Cleanup(func() { autoMu.Lock(); clock, lastAuto = oldClock, oldLast; autoMu.Unlock() })
}

func runTrue(t *testing.T, k Kind, opts ...CommandOptions) error {
	t.Helper()
	one, err := Command(t.Context(), Spec{Kind: k}, ExecSpec{Argv: []string{"true"}}, opts...)
	if err != nil {
		return err
	}
	defer one.Release()
	_, err = one.Run()
	return err
}

// The default is today's: every call measures the provider again, so a
// host change is seen at the next call.
func TestProbeMaxAgeZeroReprobesAtEveryCall(t *testing.T) {
	d := registerCount(t, "")
	moveReuseClock(t)
	for i := range 3 {
		if err := runTrue(t, d.kind); err != nil {
			t.Fatal(err)
		}
		if err := runTrue(t, d.kind, CommandOptions{}); err != nil {
			t.Fatal(err)
		}
		if got := d.reprobes.Load(); got != int32(2*(i+1)) {
			t.Fatalf("after %d calls the provider was probed %d times: a zero ProbeMaxAge reused a probe", 2*(i+1), got)
		}
	}
	reuseMu.Lock()
	n := len(reused)
	reuseMu.Unlock()
	if n != 0 {
		t.Errorf("a zero ProbeMaxAge kept %d probes", n)
	}
}

// Within the window one measurement serves every call; past it, the next
// call measures again.
func TestProbeMaxAgeReusesAProbeOnlyWithinItsAge(t *testing.T) {
	d := registerCount(t, "")
	now := moveReuseClock(t)
	opt := CommandOptions{ProbeMaxAge: time.Minute}
	for range 5 {
		if err := runTrue(t, d.kind, opt); err != nil {
			t.Fatal(err)
		}
	}
	if got := d.reprobes.Load(); got != 1 {
		t.Fatalf("5 calls inside the window probed %d times, want 1", got)
	}
	reuseMu.Lock()
	*now = now.Add(time.Minute)
	reuseMu.Unlock()
	if err := runTrue(t, d.kind, opt); err != nil {
		t.Fatal(err)
	}
	if got := d.reprobes.Load(); got != 1 {
		t.Fatalf("a probe exactly ProbeMaxAge old was not reused (%d probes)", got)
	}
	reuseMu.Lock()
	*now = now.Add(time.Nanosecond)
	reuseMu.Unlock()
	if err := runTrue(t, d.kind, opt); err != nil {
		t.Fatal(err)
	}
	if got := d.reprobes.Load(); got != 2 {
		t.Fatalf("a probe past ProbeMaxAge was reused (%d probes, want 2)", got)
	}
}

// A provider measured unavailable is not kept: the next call measures it
// again, so a fixed host is seen at once, and a refusal is never served
// from memory as if it were current.
func TestAnUnavailableProbeIsNeverReused(t *testing.T) {
	d := registerCount(t, "")
	moveReuseClock(t)
	holdAutoReprobe(t)
	opt := CommandOptions{ProbeMaxAge: time.Hour}
	d.reprobeOn.Store(false)
	err := runTrue(t, d.kind, opt)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an unavailable provider gave %v, want ErrUnavailable", err)
	}
	d.reprobeOn.Store(true)
	if err := runTrue(t, d.kind, opt); err != nil {
		t.Fatalf("the provider back, the call still failed (a kept unavailable probe?): %v", err)
	}
	if got := d.reprobes.Load(); got != 2 {
		t.Errorf("probed %d times, want 2: the failed probe was reused", got)
	}
	// And an available one kept, then off: the kept one still serves (the
	// documented tradeoff) until a start shows it stale.
	d.reprobeOn.Store(false)
	if err := runTrue(t, d.kind, opt); err != nil {
		t.Errorf("inside the window the kept probe was not served: %v", err)
	}
}

// A start that finds the host short of what a kept probe said drops it:
// that start is ErrUnavailable, and the next call measures again.
func TestAFailedStartDropsTheKeptProbe(t *testing.T) {
	d := registerCount(t, "")
	moveReuseClock(t)
	opt := CommandOptions{ProbeMaxAge: time.Hour}
	if err := runTrue(t, d.kind, opt); err != nil {
		t.Fatal(err)
	}
	d.startGone.Store(true)
	if err := runTrue(t, d.kind, opt); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a start on a gone binary gave %v, want ErrUnavailable", err)
	}
	reuseMu.Lock()
	_, kept := reused[d.kind]
	reuseMu.Unlock()
	if kept {
		t.Fatal("the stale probe outlived the failed start")
	}
	d.startGone.Store(false)
	if err := runTrue(t, d.kind, opt); err != nil {
		t.Fatal(err)
	}
	if got := d.reprobes.Load(); got != 2 {
		t.Errorf("probed %d times, want 2: the call after the failed start did not measure again", got)
	}
}

// A kept probe whose claim a box would run without rather than fail on
// (bwrap's net.policy, resting on nft) is checked at each reuse, and a
// claim gone is measured again, not served.
func TestAKeptClaimThatNoLongerHoldsIsMeasuredAgain(t *testing.T) {
	d := registerCount(t, "")
	moveReuseClock(t)
	opt := CommandOptions{ProbeMaxAge: time.Hour}
	for range 2 {
		if err := runTrue(t, d.kind, opt); err != nil {
			t.Fatal(err)
		}
	}
	if got := d.reprobes.Load(); got != 1 {
		t.Fatalf("probed %d times, want 1", got)
	}
	d.claimGone.Store(true)
	if err := runTrue(t, d.kind, opt); err != nil {
		t.Fatal(err)
	}
	if got := d.reprobes.Load(); got != 2 {
		t.Errorf("a kept probe whose claim is gone was served (%d probes, want 2)", got)
	}
}

// A Cmd that cannot start (the binary went away between the probe and the
// start) is ErrUnavailable from Run, not os/exec's error, and drops the
// kept probe.
func TestRunOfACmdThatCannotStartIsUnavailable(t *testing.T) {
	d := registerCount(t, filepath.Join(t.TempDir(), "gone"))
	moveReuseClock(t)
	one, err := Command(t.Context(), Spec{Kind: d.kind}, ExecSpec{Argv: []string{"true"}}, CommandOptions{ProbeMaxAge: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	_, err = one.Run()
	var ue *UnavailableError
	if !errors.Is(err, ErrUnavailable) || !errors.As(err, &ue) || ue.Kind != d.kind {
		t.Fatalf("Run = %v, want an *UnavailableError of %s", err, d.kind)
	}
	reuseMu.Lock()
	_, kept := reused[d.kind]
	reuseMu.Unlock()
	if kept {
		t.Error("a Cmd that did not start left its probe kept")
	}
}

// Kept probes are bounded by the providers: hundreds of calls keep one.
func TestKeptProbesDoNotGrowWithCalls(t *testing.T) {
	d := registerCount(t, "")
	now := moveReuseClock(t)
	for range 200 {
		if err := runTrue(t, d.kind, CommandOptions{ProbeMaxAge: time.Second}); err != nil {
			t.Fatal(err)
		}
		reuseMu.Lock()
		*now = now.Add(700 * time.Millisecond)
		reuseMu.Unlock()
	}
	reuseMu.Lock()
	n := len(reused)
	reuseMu.Unlock()
	if n != 1 {
		t.Errorf("%d kept probes after 200 calls, want 1", n)
	}
}

func TestCommandRefusesTwoOptionSets(t *testing.T) {
	d := registerCount(t, "")
	if _, err := Command(t.Context(), Spec{Kind: d.kind}, ExecSpec{Argv: []string{"true"}}, CommandOptions{}, CommandOptions{}); err == nil {
		t.Error("two CommandOptions were taken")
	}
}

// One failure channel: no provider meeting the policy is the same test as
// a provider that cannot run.
func TestAnUnmetPolicyMatchesErrUnavailable(t *testing.T) {
	d := registerCount(t, "")
	holdAutoReprobe(t)
	_, err := Command(t.Context(), Spec{Policy: &Policy{Require: []Guarantee{GLimitsCgroup}, Providers: []Kind{d.kind}}}, ExecSpec{Argv: []string{"true"}})
	var me *UnmetError
	if !errors.Is(err, ErrUnavailable) || !errors.As(err, &me) {
		t.Errorf("an unmet policy gave %v, want an *UnmetError matching ErrUnavailable", err)
	}
	if _, err := Command(t.Context(), Spec{Kind: "no-such-kind"}, ExecSpec{Argv: []string{"true"}}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("an unknown kind gave %v, want ErrUnavailable", err)
	}
}

// A command that ran and exited nonzero is its status, never an error.
func TestRunOfANonzeroExitIsItsStatusNotAnError(t *testing.T) {
	one, err := Command(t.Context(), Spec{Kind: KindHost}, ExecSpec{Argv: []string{"/bin/sh", "-c", "exit 3"}})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	st, err := one.Run()
	if err != nil || st.Code != 3 || st.Bootstrap || st.TimedOut {
		t.Errorf("Run = %+v, %v; want code 3 and no error", st, err)
	}
}

// ExecSpec.Timeout bounds a one-shot (it was ignored: only ctx did): the
// box is killed and the status says TimedOut, through Run and through a
// caller's own Cmd.Run alike. A run that ends first is not TimedOut.
func TestAOneShotTimeoutKillsItAndSaysSo(t *testing.T) {
	// The ctx is a backstop only: an ignored Timeout fails in seconds,
	// not at the 600 s sleep.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	m := marker(t)
	argv := []string{"/bin/sh", "-c", "sleep 600; : " + m}
	one, err := Command(ctx, Spec{Kind: KindHost}, ExecSpec{Argv: argv, Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	st, err := one.Run()
	if err != nil || !st.TimedOut || st.Signal == "" {
		t.Fatalf("Run = %+v, %v; want TimedOut by a signal and no error", st, err)
	}
	if hostHasProcess(m) {
		t.Error("the timed-out command is still running")
	}

	// The caller's own Run (aw4's process runner) gets the same kill.
	one, err = Command(ctx, Spec{Kind: KindHost}, ExecSpec{Argv: argv, Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	if err := one.Cmd.Run(); err == nil {
		t.Fatal("a timed-out Cmd exited 0")
	}
	if !one.TimedOut() {
		t.Error("TimedOut is false after the timeout killed the Cmd")
	}
	if err := one.Bootstrap(); err != nil {
		t.Errorf("a timed-out box read as a bootstrap failure: %v", err)
	}

	one, err = Command(ctx, Spec{Kind: KindHost}, ExecSpec{Argv: []string{"true"}, Timeout: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	if st, err := one.Run(); err != nil || st.TimedOut || st.Code != 0 {
		t.Errorf("a run inside its timeout = %+v, %v", st, err)
	}
}

// A caller's cancel is the caller's ending, not the timeout's.
func TestACanceledOneShotIsNotTimedOut(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	one, err := Command(ctx, Spec{Kind: KindHost}, ExecSpec{Argv: []string{"/bin/sh", "-c", "echo up; exec sleep 600"}, Timeout: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	out, _ := one.Cmd.StdoutPipe()
	if err := one.Cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	out.Read(buf)
	cancel()
	_ = one.Cmd.Wait()
	if one.TimedOut() {
		t.Error("a canceled run read as timed out")
	}
}

// The bwrap box's timeout ends the whole box (pasta, both bwraps, the
// command), the same kill as a cancel.
func TestABwrapOneShotTimeoutLeavesNoProcessOfItsBox(t *testing.T) {
	needBwrap(t, NetEgress)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second) // a backstop
	defer cancel()
	m := marker(t)
	for _, n := range []Network{NetEgress, NetNone} {
		one, err := Command(ctx, Spec{Kind: KindBwrap, Network: n},
			ExecSpec{Argv: []string{"sh", "-c", "sleep 600; : " + m}, Env: []string{"PATH=/usr/bin:/bin"}, Timeout: 300 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		st, err := one.Run()
		if err != nil || !st.TimedOut {
			t.Errorf("%s: Run = %+v, %v; want TimedOut", n, st, err)
		}
		one.Release()
		tick := time.NewTicker(10 * time.Millisecond)
		for deadline := time.Now().Add(5 * time.Second); hostHasProcess(m); <-tick.C {
			if time.Now().After(deadline) {
				t.Errorf("%s: the box's command outlived its timeout", n)
				break
			}
		}
		tick.Stop()
	}
}

// Run says a box that never started the command is ErrBootstrap, and so
// does Bootstrap for a caller that ran Cmd itself: both paths, one answer.
func TestRunAndBootstrapBothSayABoxThatNeverStartedIsErrBootstrap(t *testing.T) {
	needBwrap(t, NetEgress)
	ex := ExecSpec{Argv: []string{"true"}, Dir: "/nonexistent-isolation-dir"}
	one, err := Command(t.Context(), Spec{Kind: KindBwrap}, ex)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	st, err := one.Run()
	var be *BootstrapError
	if !errors.Is(err, ErrBootstrap) || !errors.As(err, &be) || be.Kind != KindBwrap {
		t.Errorf("Run = %v, want a *BootstrapError", err)
	}
	if !st.Bootstrap || st.Code != ExitBootstrap {
		t.Errorf("Run's status = %+v, want Bootstrap at %d", st, ExitBootstrap)
	}

	one, err = Command(t.Context(), Spec{Kind: KindBwrap}, ex)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	_ = one.Cmd.Run()
	if err := one.Bootstrap(); !errors.Is(err, ErrBootstrap) {
		t.Errorf("Cmd.Run then Bootstrap = %v, want ErrBootstrap", err)
	}

	one, err = Command(t.Context(), Spec{Kind: KindBwrap}, ExecSpec{Argv: []string{"sh", "-c", "exit 7"}, Env: BaseEnv()})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	if st, err := one.Run(); err != nil || st.Code != 7 || st.Bootstrap {
		t.Errorf("a command that ran and exited 7 = %+v, %v", st, err)
	}
}

// A real box with a kept probe: bwrap gone from PATH after the probe was
// kept is ErrUnavailable at the next start (not an exec error), the probe
// is dropped, and the call after measures again.
func TestABwrapStartWithBwrapGoneDropsTheKeptProbe(t *testing.T) {
	needBwrap(t, NetNone)
	clearProbes()
	t.Cleanup(clearProbes)
	moveReuseClock(t)
	holdAutoReprobe(t)
	opt := CommandOptions{ProbeMaxAge: time.Hour}
	if err := runTrue(t, KindBwrap, opt); err != nil {
		t.Fatal(err)
	}
	reuseMu.Lock()
	_, kept := reused[KindBwrap]
	reuseMu.Unlock()
	if !kept {
		t.Fatal("the probe was not kept")
	}
	path := os.Getenv("PATH")
	t.Setenv("PATH", t.TempDir())
	_, err := Command(t.Context(), Spec{Kind: KindBwrap, Network: NetNone}, ExecSpec{Argv: []string{"/bin/true"}}, opt)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("bwrap gone gave %v, want ErrUnavailable", err)
	}
	reuseMu.Lock()
	_, kept = reused[KindBwrap]
	reuseMu.Unlock()
	if kept {
		t.Fatal("the stale probe outlived the failed start")
	}
	os.Setenv("PATH", path)
	one, err := Command(t.Context(), Spec{Kind: KindBwrap, Network: NetNone}, ExecSpec{Argv: []string{"/bin/true"}}, opt)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	if _, err := one.Run(); err != nil {
		t.Fatal(err)
	}
	reuseMu.Lock()
	_, kept = reused[KindBwrap]
	reuseMu.Unlock()
	if !kept {
		t.Error("the call after the failed start did not measure (and keep) a probe")
	}
}

func TestBaseEnvSkipsRelativeAndSplittingDirs(t *testing.T) {
	got := BaseEnv("/opt/go/bin/", "bin", "./x", "/a:/b", "", "/opt/tool")
	want := []string{"PATH=/opt/go/bin:/opt/tool:/usr/local/bin:/usr/bin:/bin", "HOME=" + BoxHome, "XDG_CACHE_HOME=" + BoxHome + "/.cache", "TMPDIR=/tmp", "LANG=C.UTF-8"}
	if !slices.Equal(got, want) {
		t.Errorf("BaseEnv = %q, want %q", got, want)
	}
	if got := BaseEnv(); got[0] != "PATH=/usr/local/bin:/usr/bin:/bin" {
		t.Errorf("BaseEnv() PATH = %q", got[0])
	}
}

// A box run with BaseEnv alone finds the system tools by PATH and has a
// HOME it can write (a tool's config and cache), on the box's disk scratch,
// not a RAM tmpfs: the host's homes stay hidden, and nothing it writes
// there reaches the host's /tmp or outlives the box.
func TestABoxWithBaseEnvHasAWritableHomeOnDiskAndFindsSystemTools(t *testing.T) {
	needBwrap(t, NetNone)
	one, err := Command(t.Context(), Spec{Kind: KindBwrap, Network: NetNone, Env: BaseEnv()},
		ExecSpec{Argv: []string{"sh", "-c", `set -e
			echo "$HOME $XDG_CACHE_HOME $TMPDIR $LANG"
			command -v ls
			test -d "$XDG_CACHE_HOME"
			mkdir -p "$XDG_CACHE_HOME/x" && echo hi > "$XDG_CACHE_HOME/x/f" && cat "$XDG_CACHE_HOME/x/f"
			echo t > "$TMPDIR/f" && cat "$TMPDIR/f"
			stat -f -c %T "$HOME"`}})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	var out, errb bytes.Buffer
	one.Cmd.Stdout, one.Cmd.Stderr = &out, &errb
	st, err := one.Run()
	if err != nil || st.Code != 0 {
		t.Fatalf("Run = %+v, %v\n%s%s", st, err, out.String(), errb.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 || lines[0] != BoxHome+" "+BoxHome+"/.cache /tmp C.UTF-8" || !strings.HasPrefix(lines[1], "/usr/") || lines[2] != "hi" || lines[3] != "t" {
		t.Fatalf("box said:\n%s", out.String())
	}
	if lines[4] == "tmpfs" {
		t.Errorf("the box's HOME is on a tmpfs (RAM), not the disk scratch")
	}
	if _, err := os.Stat(filepath.Join(BoxHome, ".cache/x/f")); err == nil {
		t.Error("the box's HOME write reached the host's /tmp")
	}
}

// A Mount under the hidden $HOME (a toolchain at ~/.local/go) is visible at
// its path, read-only, while its sibling (~/.local/secret) and the rest of
// $HOME stay hidden; RW makes only it writable.
func TestAMountUnderTheHiddenHomeShowsOnlyItself(t *testing.T) {
	needBwrap(t, NetNone)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	// Under the real $HOME, so the walls in play are the box's own
	// (/home's tmpfs, then $HOME's), not a test's Spec.Hide.
	fake, err := os.MkdirTemp(home, ".agentkit-mount-test-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(fake) })
	for _, d := range []string{".local/go/bin", ".local/secret", "other"} {
		if err := os.MkdirAll(filepath.Join(fake, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tool := filepath.Join(fake, ".local/go/bin/tool")
	os.WriteFile(tool, []byte("#!/bin/sh\necho tool-ran\n"), 0o755)
	os.WriteFile(filepath.Join(fake, ".local/secret/key"), []byte("SECRET"), 0o600)
	os.WriteFile(filepath.Join(fake, "other/f"), []byte("x"), 0o600)
	goDir := filepath.Join(fake, ".local/go")
	script := `tool; ls -A "$1/.local"; ls -A "$1"; ls -A "$2"; cat "$1/.local/secret/key" 2>/dev/null && echo SECRET-SEEN
		if touch "$1/.local/go/w" 2>/dev/null; then echo wrote; else echo ro; fi`
	for _, c := range []struct {
		rw   bool
		want string
	}{{false, "ro"}, {true, "wrote"}} {
		one, err := Command(t.Context(), Spec{Kind: KindBwrap, Network: NetNone, Env: BaseEnv(filepath.Join(goDir, "bin")),
			Mounts: []Mount{{Src: goDir, RW: c.rw}}},
			ExecSpec{Argv: []string{"sh", "-c", script, "sh", fake, home}})
		if err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		one.Cmd.Stdout, one.Cmd.Stderr = &out, &errb
		_, err = one.Run()
		one.Release()
		if err != nil {
			t.Fatalf("Run: %v\n%s", err, errb.String())
		}
		got := strings.Split(strings.TrimSpace(out.String()), "\n")
		want := []string{"tool-ran", "go", ".local", filepath.Base(fake), c.want}
		if !slices.Equal(got, want) {
			t.Errorf("rw=%v: the box saw %q, want %q (only the Mount, and the path to it)\n%s", c.rw, got, want, errb.String())
		}
		os.Remove(filepath.Join(goDir, "w"))
	}
}

// BenchmarkATrivialOneShot is the per-call cost of a `true` one-shot, with
// the box-start probe measured every call (the default) and kept
// (ProbeMaxAge), for the two networks; pick is the probe-and-resolve part
// alone.
func BenchmarkATrivialOneShot(b *testing.B) {
	if _, err := readHostFacts(NetEgress); err != nil {
		b.Skipf("no bwrap box here: %v", err)
	}
	for _, n := range []Network{NetNone, NetEgress} {
		for _, c := range []struct {
			name string
			opt  CommandOptions
		}{{"reprobe", CommandOptions{}}, {"reuse", CommandOptions{ProbeMaxAge: time.Hour}}} {
			b.Run(string(n)+"/"+c.name, func(b *testing.B) {
				for b.Loop() {
					one, err := Command(context.Background(), Spec{Kind: KindBwrap, Network: n}, ExecSpec{Argv: []string{"/usr/bin/true"}}, c.opt)
					if err != nil {
						b.Fatal(err)
					}
					if _, err := one.Run(); err != nil {
						b.Fatal(err)
					}
					one.Release()
				}
			})
		}
	}
	for _, c := range []struct {
		name string
		hr   *hostRules
	}{{"pick/reprobe", nil}, {"pick/reuse", &hostRules{probeMaxAge: time.Hour}}} {
		b.Run(c.name, func(b *testing.B) {
			for b.Loop() {
				if _, _, err := pick(Spec{Kind: KindBwrap}, c.hr); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Every driver starts its agent with an argv IsBoxAgent recognises, so an
// embedding binary's MaybeServeBoxAgent serves in every kind of box; and a
// process started any other way is not an agent.
func TestEveryDriversAgentArgvIsRecognisedAsABoxAgent(t *testing.T) {
	// docker: the container runs entrypoint + the args after the image.
	a, err := dockerCreateArgs(Spec{Kind: KindDocker, Image: "img@sha256:" + strings.Repeat("0", 64), Network: NetNone}, "n", "", "/agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.Index(a, "--entrypoint")
	if i < 0 || i+3 > len(a) {
		t.Fatalf("docker's create argv has no entrypoint and image: %q", a)
	}
	docker := append([]string{a[i+1]}, a[i+3:]...) // entrypoint, then what follows the image
	for name, argv := range map[string][]string{
		"bwrap":  boxAgentArgv(agentInBox),
		"host":   boxAgentArgv("/opt/dun/bin/dun"),
		"docker": docker,
	} {
		if !isBoxAgentArgs(argv) {
			t.Errorf("%s's agent argv %q is not recognised", name, argv)
		}
	}
	for _, argv := range [][]string{{"dun"}, {"dun", "serve"}, {"dun", "box", "x"}, {"box-agent", "dial", "/s"}} {
		if isBoxAgentArgs(argv) {
			t.Errorf("%q read as a box agent", argv)
		}
	}
	// The resolver a domain-rule box starts from the same AgentPath
	// (bwrap.go, docker.go): an embedding binary must serve it too, or its
	// boxes' domain rules could never be enforced.
	for _, argv := range [][]string{{"/opt/dun/bin/dun", "dns", "/s/dns.json", "--", "bwrap"}, {dockerAgentInBox, "dns", `{"rules":[]}`}} {
		if !isDNSAgentArgs(argv) {
			t.Errorf("the resolver's argv %q is not recognised", argv)
		}
	}
	for _, argv := range [][]string{{"dun", "dns"}, {"dun", "box"}} {
		if isDNSAgentArgs(argv) {
			t.Errorf("%q read as the resolver", argv)
		}
	}
	if IsBoxAgent() {
		t.Error("the test process itself read as a box agent")
	}
}

// maybeServeEnv makes the test binary call MaybeServeBoxAgent first.
const maybeServeEnv = "ISOLATION_TEST_MAYBE_SERVE"

// MaybeServeBoxAgent serves a box's scope on stdio when the process was
// started as an agent, and returns (here: exit 3) when it was not.
func TestMaybeServeBoxAgentServesOnlyABoxStart(t *testing.T) {
	self := agentPath(t)
	notAgent := exec.Command(self, "not-box")
	notAgent.Env = []string{maybeServeEnv + "=1"}
	if err := notAgent.Run(); err == nil || notAgent.ProcessState.ExitCode() != 3 {
		t.Fatalf("a non-agent start: %v (want MaybeServeBoxAgent to return: exit 3)", err)
	}

	agent := exec.Command(self, boxAgentArgv(self)[1:]...)
	agent.Env = []string{maybeServeEnv + "=1", "PATH=/usr/bin:/bin"}
	agent.Dir = t.TempDir()
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	agent.Stdin, agent.Stdout = inR, outW
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	inR.Close()
	outW.Close()
	link := &pipeLink{r: outR, w: inW}
	defer func() { link.Close(); agent.Wait() }()
	r, err := Connect(t.Context(), link)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var out bytes.Buffer
	p, err := r.Exec(t.Context(), ExecSpec{Argv: []string{"echo", "served"}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Wait(); err != nil || out.String() != "served\n" {
		t.Errorf("the served agent ran echo: %q %v", out.String(), err)
	}
}
