package isolation

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// The lima tests run everywhere through a fake limactl: the test binary
// re-exec'd (TestMain, fakeLimaEnv), whose `shell` runs the guest's command
// right here, so `box-agent run` and `box-agent probe` (this binary's run
// and probe modes) are the real guest half, over the real bwrap driver when
// this machine has one. The real-VM test (TestALimaBoxOnARealInstance) runs
// only on a Mac told which instance to use.

// fakeLimaEnv makes the test binary limactl (TestMain), its value the
// scenario; the _LOG, _STATE and _MOUNTS variables are its argv log, the
// instance's state file and its mounts (JSON).
const fakeLimaEnv = "ISOLATION_FAKE_LIMA"

// limaTestInstance is the one instance the fake knows.
const limaTestInstance = "agentkit-test-1"

// limaGuestModeEnv, in a `run` helper's environment, makes TestMain rewrite
// the helper's end frame (limaRewriteEnd): "dirty" adds a process left,
// "noreport" drops it.
const limaGuestModeEnv = "ISOLATION_FAKE_LIMA_GUEST"

type fakeLimaMount struct {
	Location   string  `json:"location"`
	MountPoint *string `json:"mountPoint,omitempty"`
	Writable   *bool   `json:"writable,omitempty"`
}

// fakeLima is limactl for a scenario: "running" (the default state) or
// "stopped"; "9p" is a running instance whose mounts are not virtiofs,
// "x86" one of the other arch. It logs every argv.
func fakeLima(scenario string, args []string) int {
	if log := os.Getenv(fakeLimaEnv + "_LOG"); log != "" {
		f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err == nil {
			json.NewEncoder(f).Encode(append([]string{os.Args[0]}, args...))
			f.Close()
		}
	}
	if len(args) < 2 || args[0] != "--tty=false" {
		fmt.Fprintln(os.Stderr, "fake limactl: not --tty=false first")
		return 2
	}
	state := os.Getenv(fakeLimaEnv + "_STATE")
	status := func() string {
		b, err := os.ReadFile(state)
		if err != nil {
			if scenario == "stopped" {
				return "Stopped"
			}
			return "Running"
		}
		return strings.TrimSpace(string(b))
	}
	unmatched := func(name string) int {
		fmt.Fprintf(os.Stderr, "time=\"x\" level=warning msg=\"No instance matching %s found.\"\ntime=\"x\" level=fatal msg=\"unmatched instances\"\n", name)
		return 1
	}
	switch args[1] {
	case "--version":
		fmt.Println("limactl version 9.9.9-fake")
		return 0
	case "list":
		if len(args) != 4 || args[2] != "--json" {
			return 2
		}
		if args[3] != limaTestInstance {
			return unmatched(args[3])
		}
		arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
		if scenario == "x86" {
			arch = map[string]string{"amd64": "aarch64", "arm64": "x86_64"}[runtime.GOARCH]
		}
		mt := "virtiofs"
		if scenario == "9p" {
			mt = "9p"
		}
		var mounts []fakeLimaMount
		_ = json.Unmarshal([]byte(os.Getenv(fakeLimaEnv+"_MOUNTS")), &mounts)
		// Another instance's line first: the driver reads only its own.
		json.NewEncoder(os.Stdout).Encode(map[string]any{"name": "exec", "status": "Running"})
		json.NewEncoder(os.Stdout).Encode(map[string]any{"name": limaTestInstance, "hostname": "lima-" + limaTestInstance,
			"status": status(), "vmType": "vz", "arch": arch,
			"config": map[string]any{"mountType": mt, "mounts": mounts}})
		return 0
	case "start":
		if len(args) != 5 || args[2] != "--timeout" || args[4] != limaTestInstance {
			return 2
		}
		_ = os.WriteFile(state, []byte("Running"), 0o600)
		return 0
	case "shell":
		// shell --workdir / <inst> -- <cmd...>
		if len(args) < 7 || args[2] != "--workdir" || args[3] != "/" || args[5] != "--" {
			return 2
		}
		if args[4] != limaTestInstance {
			return unmatched(args[4])
		}
		if status() != "Running" {
			fmt.Fprintln(os.Stderr, "fake limactl: the instance is not running")
			return 1
		}
		cmd := exec.Command(args[6], args[7:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.Dir = "/"
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, fakeLimaEnv) {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		if g := os.Getenv(fakeLimaEnv + "_GUEST"); g != "" {
			cmd.Env = append(cmd.Env, limaGuestModeEnv+"="+g)
		}
		if err := cmd.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return ee.ExitCode()
			}
			return 1
		}
		return 0
	}
	fmt.Fprintf(os.Stderr, "fake limactl: %s is not faked\n", args[1])
	return 1
}

// limaGuestTestMode is the run mode as TestMain runs it: LimaGuestRun,
// its end frame rewritten for a scenario.
func limaGuestTestMode() error {
	mode := os.Getenv(limaGuestModeEnv)
	os.Unsetenv(limaGuestModeEnv)
	if mode == "" {
		return LimaGuestRun(os.Stdin, os.Stdout)
	}
	if mode == "hang" {
		// A helper that starts and then never ends: it ignores its stdin
		// closing, and blocks until it is killed.
		io.WriteString(os.Stdout, limaMagic)
		(&limaFrames{w: os.Stdout}).json(limaFrameStart, limaStart{Arch: runtime.GOARCH, Hostname: "hang"})
		select {}
	}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- limaRewriteEnd(pr, os.Stdout, mode) }()
	err := LimaGuestRun(os.Stdin, pw)
	pw.Close()
	if rerr := <-done; err == nil {
		err = rerr
	}
	return err
}

// limaRewriteEnd copies the helper's stream, rewriting its end frame.
func limaRewriteEnd(r io.Reader, w io.Writer, mode string) error {
	br := bufio.NewReader(r)
	magic := make([]byte, len(limaMagic))
	if _, err := io.ReadFull(br, magic); err != nil {
		return err
	}
	w.Write(magic)
	out := &limaFrames{w: w}
	for {
		t, p, err := readLimaFrame(br)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if t == limaFrameEnd {
			if mode == "noreport" {
				continue
			}
			var e limaEnd
			json.Unmarshal(p, &e)
			e.Report.ProcessesLeft = append(e.Report.ProcessesLeft, LeftProcess{PID: 4242, Argv: []string{"sleep", "inf"}})
			e.Report.Clean = false
			p, _ = json.Marshal(e)
		}
		if err := out.frame(t, p); err != nil {
			return err
		}
	}
}

// testBin is the test binary's absolute path: the fake limactl, and the
// guest's box-agent (a guest agent path is absolute).
func testBin(t *testing.T) string {
	t.Helper()
	p, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// limaFake is a lima driver for scenario through the fake limactl, with a
// writable virtiofs mount (returned) and a read-only one, and the argv log.
type limaFake struct {
	d        *limaDriver
	writable string
	ro       string
	log      string
	state    string
}

func newLimaFake(t *testing.T, scenario string, cfg LimaConfig) *limaFake {
	t.Helper()
	dir := t.TempDir()
	f := &limaFake{writable: filepath.Join(dir, "rw"), ro: filepath.Join(dir, "ro"), log: filepath.Join(dir, "argv"), state: filepath.Join(dir, "state")}
	os.MkdirAll(f.writable, 0o755)
	os.MkdirAll(f.ro, 0o755)
	yes, no := true, false
	mounts, _ := json.Marshal([]fakeLimaMount{
		{Location: f.writable, MountPoint: &f.writable, Writable: &yes},
		{Location: f.ro, Writable: &no},
	})
	if cfg.Instance == "" {
		cfg.Instance = limaTestInstance
	}
	if cfg.AgentPath == "" {
		cfg.AgentPath = testBin(t)
	}
	f.d = newLimaDriver(cfg)
	f.d.bin, f.d.goos = testBin(t), "darwin"
	f.d.env = []string{fakeLimaEnv + "=" + scenario, fakeLimaEnv + "_LOG=" + f.log, fakeLimaEnv + "_STATE=" + f.state,
		fakeLimaEnv + "_MOUNTS=" + string(mounts), "PATH=" + os.Getenv("PATH")}
	return f
}

// argvs is every limactl argv the fake saw, each after the binary and
// --tty=false, checked to be the absolute binary with no shell.
func (f *limaFake) argvs(t *testing.T) [][]string {
	t.Helper()
	raw, _ := os.ReadFile(f.log)
	var out [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var a []string
		if json.Unmarshal([]byte(line), &a) != nil || len(a) < 3 || !filepath.IsAbs(a[0]) || a[1] != "--tty=false" {
			t.Errorf("argv %s", line)
			continue
		}
		out = append(out, a[2:])
	}
	return out
}

// verbs is the limactl subcommands run, in order.
func (f *limaFake) verbs(t *testing.T) []string {
	var v []string
	for _, a := range f.argvs(t) {
		v = append(v, a[0])
	}
	return v
}

// limaWriteVerbs are limactl's subcommands that change an instance: the
// driver runs none of them, and `start` only with Manage.
var limaWriteVerbs = []string{"create", "edit", "stop", "delete", "rm", "remove", "factory-reset", "prune", "clone", "rename", "snapshot", "disk", "copy", "cp", "protect", "unprotect"}

func (f *limaFake) noWrites(t *testing.T) {
	t.Helper()
	for _, v := range f.verbs(t) {
		if slices.Contains(limaWriteVerbs, v) {
			t.Errorf("the driver ran limactl %s", v)
		}
	}
}

func TestALimaProbeIsTheGuestsBwrapWithLimasVersion(t *testing.T) {
	f := newLimaFake(t, "running", LimaConfig{})
	p := f.d.Probe()
	bw := withSyscallProbe(bwrapDriver{}.Probe()) // the guest adds its kernel's filter support
	if !bw.Available {
		// The guest is this machine: its bwrap's gap (or, on a Mac, its
		// OS) is the guest's.
		if p.Available || !slices.Equal(p.Missing, []string{"service:lima-guest"}) {
			t.Errorf("a guest with no bwrap: %+v", p)
		}
		t.Skipf("no bwrap here (%s): the guest probe's refusal is what was checked", bw.Reason)
	}
	if !p.Available {
		t.Fatalf("unavailable: %s", p.Reason)
	}
	if want := "lima 9.9.9-fake / bwrap " + bw.Version; p.Version != want {
		t.Errorf("Version %q, want %q", p.Version, want)
	}
	if !slices.Equal(p.Guarantees, bw.Guarantees) {
		t.Errorf("guarantees %v, the guest's bwrap %v", p.Guarantees, bw.Guarantees)
	}
	for _, g := range p.Guarantees {
		if p.Provenance[g] != Probed {
			t.Errorf("%s is %q, not probed", g, p.Provenance[g])
		}
	}
	if p.Detail["vm.state"] != "Running" || p.Detail["arch"] != runtime.GOARCH || p.Detail["vm.type"] != "vz" || p.Detail["mount.type"] != "virtiofs" {
		t.Errorf("detail: %v", p.Detail)
	}
	var w []string
	json.Unmarshal([]byte(p.Detail["mounts.writable"]), &w)
	if !slices.Equal(w, []string{f.writable}) {
		t.Errorf("writable mounts %v, want only %s (the other is read-only)", w, f.writable)
	}
	// The commands: --version, list of the ONE instance, the guest probe.
	got := f.argvs(t)
	want := [][]string{{"--version"}, {"list", "--json", limaTestInstance},
		{"shell", "--workdir", "/", limaTestInstance, "--", testBin(t), "probe"}}
	if len(got) != len(want) {
		t.Fatalf("argv %q, want %q", got, want)
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Errorf("argv %d: %q, want %q", i, got[i], want[i])
		}
	}
	f.noWrites(t)
}

func TestAStoppedInstanceIsUnavailableAndNeverStartedWithoutManage(t *testing.T) {
	f := newLimaFake(t, "stopped", LimaConfig{})
	p := f.d.Probe()
	if p.Available || p.Reason != "instance "+limaTestInstance+" is Stopped" || p.Detail["vm.state"] != "Stopped" || !slices.Equal(p.Missing, []string{"service:lima"}) {
		t.Errorf("a stopped instance: %+v", p)
	}
	_, err := f.d.Start(t.Context(), Spec{Tree: f.writable}, "")
	var ue *UnavailableError
	if !errors.As(err, &ue) || !strings.Contains(ue.Reason, "is Stopped") {
		t.Errorf("Start on a stopped instance: %v", err)
	}
	for _, v := range f.verbs(t) {
		if v == "start" || v == "shell" {
			t.Errorf("Manage is false, and the driver ran limactl %s", v)
		}
	}
	f.noWrites(t)
}

func TestManageStartsAStoppedInstanceAndNothingMore(t *testing.T) {
	f := newLimaFake(t, "stopped", LimaConfig{Manage: true})
	p := f.d.Probe()
	if p.Detail["vm.state"] != "Running" {
		t.Errorf("after Manage's start: %+v", p)
	}
	var starts [][]string
	for _, a := range f.argvs(t) {
		if a[0] == "start" {
			starts = append(starts, a)
		}
	}
	if want := []string{"start", "--timeout", limaBootTimeout.String(), limaTestInstance}; len(starts) != 1 || !slices.Equal(starts[0], want) {
		t.Errorf("starts %q, want one %q", starts, want)
	}
	f.noWrites(t)
	// Running now: a second probe starts nothing.
	os.Remove(f.log)
	f.d.Probe()
	if slices.Contains(f.verbs(t), "start") {
		t.Error("a running instance was started again")
	}
}

func TestALimaProbeRefusesAnUnknownInstanceAnEmulatedOneAndNoLimactl(t *testing.T) {
	f := newLimaFake(t, "running", LimaConfig{Instance: "agentkit-test-9"})
	if p := f.d.Probe(); p.Available || !strings.Contains(p.Reason, "there is no lima instance agentkit-test-9") {
		t.Errorf("an unknown instance: %+v", p)
	}
	if p := newLimaFake(t, "x86", LimaConfig{}).d.Probe(); p.Available || !strings.Contains(p.Reason, "it would be emulated") {
		t.Errorf("another arch: %+v", p)
	}
	d := newLimaDriver(LimaConfig{Instance: limaTestInstance, AgentPath: "/opt/box-agent"})
	d.goos, d.bin = "darwin", ""
	t.Setenv("PATH", t.TempDir())
	if _, err := os.Stat("/opt/homebrew/bin/limactl"); err != nil {
		if p := d.Probe(); p.Available || !slices.Equal(p.Missing, []string{"bin:limactl"}) {
			t.Errorf("no limactl: %+v", p)
		}
	}
	// No instance adopted (the default), and Linux: unavailable, saying so.
	if p := newLimaDriver(LimaConfig{}).probeOn("darwin"); p.Available || !strings.Contains(p.Reason, "no lima instance is adopted") {
		t.Errorf("no instance: %+v", p)
	}
	if p := newLimaDriver(LimaConfig{Instance: limaTestInstance}).probeOn("linux"); p.Available || !strings.Contains(p.Reason, "macOS's") || !p.Implemented {
		t.Errorf("on linux: %+v", p)
	}
}

// probeOn is d's probe as if on goos.
func (d *limaDriver) probeOn(goos string) Probe {
	d.goos = goos
	return d.probe()
}

func TestATreeOutsideAWritableLimaMountIsRefused(t *testing.T) {
	f := newLimaFake(t, "running", LimaConfig{})
	p := f.d.Probe()
	if p.Detail["mounts.writable"] == "" {
		t.Fatalf("the probe read no mounts: %+v", p)
	}
	// The mounts are what is checked here, not the guest's bwrap (a Mac
	// running this test has none).
	p.Available = true
	outside := t.TempDir()
	for name, c := range map[string]struct {
		spec Spec
		want string
	}{
		"a tree outside every mount":  {Spec{Tree: outside}, "the tree " + outside + " is not under a writable mount of " + limaTestInstance},
		"a tree in a read-only mount": {Spec{Tree: filepath.Join(f.ro, "x")}, "the tree " + filepath.Join(f.ro, "x") + " is not under a writable mount of " + limaTestInstance},
		"a tree beside the mount":     {Spec{Tree: f.writable + "-not"}, "the tree " + f.writable + "-not is not under a writable mount of " + limaTestInstance},
		"a relative tree":             {Spec{Tree: "rw/x"}, "the tree rw/x is not under a writable mount of " + limaTestInstance},
		"a mount outside":             {Spec{Tree: f.writable, Mounts: []Mount{{Src: outside}}}, "the mount " + outside + " is not under a writable mount of " + limaTestInstance},
		"a read-only mount's source":  {Spec{Tree: f.writable, Mounts: []Mount{{Src: f.ro}}}, "the mount " + f.ro + " is not under a writable mount of " + limaTestInstance},
		"an overlay lower outside":    {Spec{Tree: f.writable, Overlays: []Overlay{{Lower: outside, Dst: "/x"}}}, "the overlay lower " + outside + " is not under a writable mount of " + limaTestInstance},
		"host ports":                  {Spec{Tree: f.writable, HostPorts: []int{5432}}, "Spec.HostPorts"},
		"an image":                    {Spec{Tree: f.writable, Image: "x@sha256:" + strings.Repeat("0", 64)}, "Spec.Image"},
	} {
		if q := f.d.narrowBox(p, c.spec); q.Available || !strings.Contains(q.Reason, c.want) {
			t.Errorf("%s: %v %q, want %q", name, q.Available, q.Reason, c.want)
		}
		os.Remove(f.log)
		_, err := f.d.Start(t.Context(), c.spec, "")
		var ue *UnavailableError
		if !errors.As(err, &ue) || !strings.Contains(ue.Reason, c.want) {
			t.Errorf("%s: Start: %v", name, err)
		}
		if slices.Contains(f.verbs(t), "shell") {
			t.Errorf("%s: Start ran the guest before refusing", name)
		}
	}
	for name, spec := range map[string]Spec{
		"the mount itself": {Tree: f.writable},
		"a tree under it":  {Tree: filepath.Join(f.writable, "a", "b"), Mounts: []Mount{{Src: filepath.Join(f.writable, "c")}}},
		"no tree":          {},
	} {
		if q := f.d.narrowBox(p, spec); !q.Available {
			t.Errorf("%s: refused: %s", name, q.Reason)
		}
	}
	// A mount type other than virtiofs carries no tree at all.
	g := newLimaFake(t, "9p", LimaConfig{})
	gp := g.d.Probe()
	gp.Available = true
	if q := g.d.narrowBox(gp, Spec{Tree: g.writable}); q.Available || !strings.Contains(q.Reason, "is not under a writable mount") || gp.Detail["mounts.why"] == "" {
		t.Errorf("a 9p mount: %+v", q)
	}
}

func TestTheGuestSpecHidesEveryMountPoint(t *testing.T) {
	pt := "/Users/someone"
	f := limaFactsOf(limaInstance{})
	f.points = []string{pt, "/tmp/lima"}
	g := guestSpec(Spec{Kind: KindLima, Tree: pt + "/w", Hide: []string{"/srv/x", pt}}, f)
	if g.Kind != KindBwrap || !slices.Equal(g.Hide, []string{"/srv/x", pt, "/tmp/lima"}) || g.Tree != pt+"/w" {
		t.Errorf("guest spec: %+v", g)
	}
}

func TestALimaConfigIsCheckedAtNewLocalHost(t *testing.T) {
	for name, c := range map[string]LimaConfig{
		"an agent with no instance": {AgentPath: "/opt/box-agent"},
		"manage with no instance":   {Manage: true},
		"no agent":                  {Instance: "vm"},
		"a relative agent":          {Instance: "vm", AgentPath: "box-agent"},
		"an unclean agent":          {Instance: "vm", AgentPath: "/opt/../box-agent"},
		"a shell word in the agent": {Instance: "vm", AgentPath: "/opt/box agent;rm"},
		"a bad instance name":       {Instance: "-vm", AgentPath: "/opt/box-agent"},
		"an instance with a slash":  {Instance: "a/b", AgentPath: "/opt/box-agent"},
	} {
		if h, err := NewLocalHost(LocalHostConfig{Lima: c}); err == nil {
			h.Close()
			t.Errorf("%s: accepted", name)
		}
	}
	h, err := NewLocalHost(LocalHostConfig{Lima: LimaConfig{Instance: "agentkit-test-1", AgentPath: "/opt/box-agent", Manage: true}})
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
}

func TestTheGuestProbeModeWritesTheBwrapProbe(t *testing.T) {
	out, err := exec.Command(testBin(t), "probe").Output()
	if err != nil {
		t.Fatal(err)
	}
	var gp limaGuestProbe
	if err := json.Unmarshal(out, &gp); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	bw := withSyscallProbe(bwrapDriver{}.Probe())
	if gp.Probe.Kind != KindBwrap || gp.Probe.Available != bw.Available || gp.Arch != runtime.GOARCH || gp.OS != runtime.GOOS || !slices.Equal(gp.Probe.Guarantees, bw.Guarantees) {
		t.Errorf("probe mode: %+v", gp)
	}
}

func TestTheRunModeReportsARefusedStartInItsFirstFrame(t *testing.T) {
	for name, req := range map[string][]byte{
		"a docker box":    limaRequest(t, Spec{Kind: KindDocker}),
		"no request":      nil,
		"a short frame":   {0, 0, 0, 9, '{'},
		"a huge request":  {0xff, 0xff, 0xff, 0xff},
		"a relative tree": limaRequest(t, Spec{Kind: KindBwrap, Tree: "rel"}),
	} {
		var out bytes.Buffer
		err := LimaGuestRun(bytes.NewReader(req), &out)
		if err == nil {
			t.Errorf("%s: ran", name)
		}
		br := bufio.NewReader(&out)
		magic := make([]byte, len(limaMagic))
		io.ReadFull(br, magic)
		typ, p, ferr := readLimaFrame(br)
		var st limaStart
		json.Unmarshal(p, &st)
		if string(magic) != limaMagic || ferr != nil || typ != limaFrameStart || st.Error == "" {
			t.Errorf("%s: %q %c %v %+v", name, magic, typ, ferr, st)
		}
	}
}

func limaRequest(t *testing.T, s Spec) []byte {
	b, err := json.Marshal(limaRunRequest{Spec: s})
	if err != nil {
		t.Fatal(err)
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

// limaHost is a LocalHost whose lima driver is f's, with the test binary
// as every agent.
func limaHost(t *testing.T, f *limaFake) *LocalHost {
	t.Helper()
	h, err := NewLocalHost(LocalHostConfig{AgentPath: testBin(t), Lima: f.d.cfg})
	if err != nil {
		t.Fatal(err)
	}
	h.lima = f.d
	t.Cleanup(func() { h.Close() })
	return h
}

func TestALimaBoxRunsThroughTheGuestHelperAndReportsItsRelease(t *testing.T) {
	needBwrap(t, NetNone)
	f := newLimaFake(t, "running", LimaConfig{})
	h := limaHost(t, f)
	tree := filepath.Join(f.writable, "tree")
	os.MkdirAll(tree, 0o755)
	os.WriteFile(filepath.Join(tree, "in.txt"), []byte("from the host\n"), 0o644)
	os.WriteFile(filepath.Join(f.writable, "beside.txt"), []byte("not the box's\n"), 0o644)
	b, res, err := h.Acquire(t.Context(), Spec{Kind: KindLima, Tree: tree, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != KindLima {
		t.Errorf("resolved %s", res.Kind)
	}
	info, _ := b.Info(t.Context())
	if info.Provided.Kind != KindLima || info.Provided.Arch != runtime.GOARCH || !strings.HasPrefix(info.Provided.Version, "lima 9.9.9-fake / bwrap ") || info.Hostname == "" {
		t.Errorf("info: %+v", info)
	}
	out, code := sh(t, b, `cat in.txt; pwd; ls `+f.writable+`; echo from the box > out.txt`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	// The tree is there, and nothing else of the mount it is under.
	if out != "from the host\n"+tree+"\ntree\n" {
		t.Errorf("the box saw:\n%s", out)
	}
	if got, _ := os.ReadFile(filepath.Join(tree, "out.txt")); string(got) != "from the box\n" {
		t.Errorf("the host reads %q", got)
	}
	rep, err := h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	if err != nil {
		t.Fatalf("release: %v (%+v)", err, rep)
	}
	// The guest's own checks: every one ran (NotChecked empty).
	if len(rep.NotChecked) != 0 || !rep.Reaped || !rep.ScratchRemoved || rep.Dirty() {
		t.Errorf("report: %+v", rep)
	}
	if ts, _ := h.Taints(t.Context()); len(ts) != 0 {
		t.Errorf("tainted: %+v", ts)
	}
	f.noWrites(t)
}

func TestADirtyGuestReportTaintsTheHost(t *testing.T) {
	needBwrap(t, NetNone)
	f := newLimaFake(t, "running", LimaConfig{})
	f.d.env = append(f.d.env, fakeLimaEnv+"_GUEST=dirty")
	h := limaHost(t, f)
	b, _, err := h.Acquire(t.Context(), Spec{Kind: KindLima, Tree: f.writable, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	if !errors.Is(err, ErrDirty) || !rep.Dirty() || rep.Left.Processes != 1 {
		t.Fatalf("a dirty guest: %v %+v", err, rep)
	}
	if ts, _ := h.Taints(t.Context()); len(ts) != 1 || ts[0].Box != b.ID() {
		t.Errorf("taints: %+v", ts)
	}
	if _, _, err := h.Acquire(t.Context(), Spec{Kind: KindLima, Tree: f.writable, Network: NetNone}); !errors.Is(err, ErrDirty) {
		t.Errorf("a tainted host took a box: %v", err)
	}
}

func TestAGuestThatSendsNoReportIsNotCheckedNotClean(t *testing.T) {
	needBwrap(t, NetNone)
	f := newLimaFake(t, "running", LimaConfig{})
	f.d.env = append(f.d.env, fakeLimaEnv+"_GUEST=noreport")
	h := limaHost(t, f)
	b, _, err := h.Acquire(t.Context(), Spec{Kind: KindLima, Tree: f.writable, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	if err == nil || errors.Is(err, ErrDirty) || rep.Clean || rep.Dirty() || !slices.Equal(rep.NotChecked, AllChecks) {
		t.Errorf("no report: %v %+v", err, rep)
	}
	if ts, _ := h.Taints(t.Context()); len(ts) != 0 {
		t.Errorf("an unchecked release tainted: %+v", ts)
	}
}

func TestAHelperThatIgnoresTheClosedLinkIsKilledAfterTheGrace(t *testing.T) {
	old := limaKillGrace
	limaKillGrace = 100 * time.Millisecond
	t.Cleanup(func() { limaKillGrace = old })
	f := newLimaFake(t, "running", LimaConfig{})
	f.d.env = append(f.d.env, fakeLimaEnv+"_GUEST=hang")
	st, err := f.d.Start(t.Context(), Spec{Tree: f.writable}, "")
	if err != nil {
		t.Fatal(err)
	}
	if st.Hostname != "hang" || st.Provided.Arch != runtime.GOARCH {
		t.Errorf("started: %+v", st)
	}
	_ = st.Kill()
	// Wait returns once limactl is waited AND its stream drained: the
	// helper holds that stream and never ends on its own, so only the
	// group's kill gets here.
	_ = st.Wait()
	rep, err := st.Release()
	if err == nil || errors.Is(err, ErrDirty) || !slices.Equal(rep.NotChecked, AllChecks) || !strings.Contains(rep.Errors[0], "without a cleanup report") {
		t.Errorf("a killed helper: %v %+v", err, rep)
	}
}

func TestALimaBoxThatFailsInTheGuestIsABootstrapError(t *testing.T) {
	f := newLimaFake(t, "running", LimaConfig{})
	// The fake's shell runs this "agent": it exits before any frame.
	f.d.cfg.AgentPath = "/bin/false"
	_, err := f.d.Start(t.Context(), Spec{Tree: f.writable}, "")
	var be *BootstrapError
	if !errors.As(err, &be) || be.Kind != KindLima || !strings.Contains(be.Reason, "ended before it started the box") {
		t.Errorf("a helper that died: %v", err)
	}
}

// ---- a real instance (macOS) ----------------------------------------------

// TestALimaBoxOnARealInstance runs against a real lima instance, named by
// ISOLATION_LIMA_INSTANCE (the guest's box-agent at ISOLATION_LIMA_AGENT,
// a writable virtiofs mount at ISOLATION_LIMA_MOUNT), and skips without
// one.
func TestALimaBoxOnARealInstance(t *testing.T) {
	inst, agent, mount := os.Getenv("ISOLATION_LIMA_INSTANCE"), os.Getenv("ISOLATION_LIMA_AGENT"), os.Getenv("ISOLATION_LIMA_MOUNT")
	if runtime.GOOS != "darwin" || inst == "" || agent == "" || mount == "" {
		t.Skip("set ISOLATION_LIMA_INSTANCE, _AGENT and _MOUNT on a Mac to run against a real instance")
	}
	h, err := NewLocalHost(LocalHostConfig{AgentPath: testBin(t), Lima: LimaConfig{Instance: inst, AgentPath: agent}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	p := h.lima.Probe()
	if !p.Available {
		t.Fatalf("unavailable: %s (%v)", p.Reason, p.Detail)
	}
	t.Logf("probe: %s %v %v", p.Version, p.Guarantees, p.Detail)
	if !strings.HasPrefix(p.Version, "lima ") || !strings.Contains(p.Version, " / bwrap ") {
		t.Errorf("version %q", p.Version)
	}
	tree := filepath.Join(mount, "tree")
	os.RemoveAll(tree)
	os.MkdirAll(tree, 0o755)
	defer os.RemoveAll(tree)
	os.WriteFile(filepath.Join(tree, "in.txt"), []byte("from the mac\n"), 0o644)
	home, _ := os.UserHomeDir()
	// Host data beside the tree, in the writable mount and above it: the
	// guest sees it (lima mounts it), no box does.
	os.WriteFile(filepath.Join(mount, "beside.txt"), []byte("not the box's\n"), 0o644)
	defer os.Remove(filepath.Join(mount, "beside.txt"))
	sentinel := filepath.Join(filepath.Dir(mount), "sentinel")
	os.WriteFile(sentinel, []byte("not the box's\n"), 0o644)
	defer os.Remove(sentinel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	// reached is whether bash's /dev/tcp connects to host.lima.internal at
	// port, from b, or (b nil) from the guest itself.
	reached := func(t *testing.T, b Box, port string) string {
		script := `timeout 5 bash -c 'exec 3<>/dev/tcp/host.lima.internal/` + port + `' 2>/dev/null && echo reached || echo refused`
		if b == nil {
			out, err := exec.Command("limactl", "shell", "--workdir", "/", inst, "--", "bash", "-c", script).CombinedOutput()
			if err != nil {
				t.Logf("limactl shell: %v %s", err, out)
			}
			return strings.TrimSpace(string(out))
		}
		out, _ := sh(t, b, script)
		return strings.TrimSpace(out)
	}
	for _, n := range []Network{NetNone, NetEgress} {
		b, _, err := h.Acquire(t.Context(), Spec{Kind: KindLima, Tree: tree, Network: n, Env: []string{"PATH=/usr/bin:/bin"}})
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		info, _ := b.Info(t.Context())
		t.Logf("%s: provided %+v hostname %s", n, info.Provided, info.Hostname)
		if info.Provided.Kind != KindLima || info.Provided.Arch != runtime.GOARCH || info.Hostname == "" {
			t.Errorf("info: %+v", info)
		}
		// The tree; nothing else of the mount, nor of the Mac's home; the
		// guest's kernel.
		out, code := sh(t, b, `cat in.txt; uname -s; ls -A `+mount+`; test -e `+home+`/.ssh && echo ssh-visible; test -e `+sentinel+` && echo sentinel-visible; echo hi > out.txt`)
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", n, code, out)
		}
		if out != "from the mac\nLinux\ntree\n" {
			t.Errorf("%s: the box saw:\n%s", n, out)
		}
		if got, _ := os.ReadFile(filepath.Join(tree, "out.txt")); string(got) != "hi\n" {
			t.Errorf("%s: the mac reads %q", n, got)
		}
		// The Mac's loopback, which lima serves the guest at
		// host.lima.internal (a private address): the guest itself reaches
		// it (so a refusal is the box's), no box does.
		if reached(t, nil, port) != "reached" {
			t.Errorf("the guest does not reach the mac's 127.0.0.1:%s: nothing measured", port)
		} else if got := reached(t, b, port); got != "refused" {
			t.Errorf("%s: the box reaches the mac's loopback: %q", n, got)
		}
		rep, err := h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
		t.Logf("%s: report %+v", n, rep)
		if err != nil || len(rep.NotChecked) != 0 || rep.Dirty() || !rep.Reaped {
			t.Errorf("%s: release %v %+v", n, err, rep)
		}
	}
	// A tree outside every writable mount: refused, naming it.
	if _, _, err := h.Acquire(t.Context(), Spec{Kind: KindLima, Tree: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "is not under a writable mount of "+inst) {
		t.Errorf("a tree outside: %v", err)
	}
}

// TestARealStoppedInstanceIsStartedOnlyWithManage runs against a real
// lima instance that is Stopped when it begins (ISOLATION_LIMA_STOPPED=1,
// and the instance and agent of TestALimaBoxOnARealInstance), and leaves
// it Running: the one thing Manage may do.
func TestARealStoppedInstanceIsStartedOnlyWithManage(t *testing.T) {
	inst, agent := os.Getenv("ISOLATION_LIMA_INSTANCE"), os.Getenv("ISOLATION_LIMA_AGENT")
	if runtime.GOOS != "darwin" || inst == "" || agent == "" || os.Getenv("ISOLATION_LIMA_STOPPED") != "1" {
		t.Skip("set ISOLATION_LIMA_STOPPED=1 with a Stopped ISOLATION_LIMA_INSTANCE on a Mac")
	}
	d := newLimaDriver(LimaConfig{Instance: inst, AgentPath: agent})
	p := d.Probe()
	if p.Available || p.Reason != "instance "+inst+" is Stopped" || p.Detail["vm.state"] != "Stopped" {
		t.Fatalf("a stopped instance, no Manage: %+v", p)
	}
	if p := d.Probe(); p.Detail["vm.state"] != "Stopped" {
		t.Fatalf("a probe without Manage started it: %+v", p)
	}
	d = newLimaDriver(LimaConfig{Instance: inst, AgentPath: agent, Manage: true})
	p = d.Probe()
	t.Logf("with Manage: %+v", p)
	if p.Detail["vm.state"] != "Running" || !p.Available {
		t.Errorf("Manage did not start it, or the guest is not ready: %+v", p)
	}
}
