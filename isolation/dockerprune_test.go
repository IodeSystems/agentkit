package isolation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// pruneFake is a docker CLI that ignores every filter (the worst daemon):
// each list returns one row of the driver's and one that is NOT, so only
// the client-side label check keeps the unlabeled one alive.
const pruneFake = `#!/bin/sh
echo "$*" >> "$LOG"
shift 2
case "$1 $2" in
"ps -a") printf 'c-unlabeled\t2020-01-01 00:00:00 +0000 UTC\t\t\texited\nc-ours\t2020-01-01 00:00:00 +0000 UTC\tdeadbeef\t/nonexistent/instance-deadbeef.lock\tcreated\n' ;;
"volume ls") echo v-unlabeled v-ours ;;
"volume inspect") printf 'v-unlabeled\t2020-01-01T00:00:00Z\t\t\t\nv-ours\t2020-01-01T00:00:00Z\tdeadbeef\t/nonexistent/instance-deadbeef.lock\tbox-1\n' ;;
"images -q") echo i-unlabeled i-ours ;;
"image inspect") printf 'i-unlabeled\t2020-01-01T00:00:00Z\t100\t\ni-ours\t2020-01-01T00:00:00Z\t100\tdeadbeef\n' ;;
esac
exit 0
`

func fakePruneDriver(t *testing.T, b CacheBudget, buildCache bool) (*dockerDriver, string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("rootless docker is Linux's")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	bin := filepath.Join(dir, "docker")
	if err := os.WriteFile(bin, []byte(pruneFake), 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "log")
	d := newDockerDriver(DockerConfig{Host: "unix://" + sock, Prune: &b, PruneBuildCache: buildCache}, "")
	d.bin, d.env = bin, []string{"LOG=" + log, "PATH=/usr/bin:/bin"}
	return d, log
}

// A prune never removes an unlabeled object, even from a daemon that
// ignored its label filter: every row is checked for the driver's label
// again before anything is removed.
func TestADockerPruneNeverRemovesAnUnlabeledObject(t *testing.T) {
	d, log := fakePruneDriver(t, CacheBudget{MaxAge: time.Hour}, false)
	n, err := d.prune(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(log)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		switch {
		case f[2] == "ps" || f[2] == "images" || (f[2] == "volume" && f[3] == "ls"):
			if !strings.Contains(l, "--filter label=agentkit.isolation.") {
				t.Errorf("a list without the driver's label filter: %s", l)
			}
		case f[2] == "rm" || f[2] == "rmi" || (f[2] == "volume" && f[3] == "rm"):
			if strings.Contains(l, "unlabeled") {
				t.Fatalf("an unlabeled object was removed: %s", l)
			}
		case f[2] == "builder":
			t.Errorf("the build cache was pruned without PruneBuildCache: %s", l)
		}
	}
	want := []string{"container=c-ours", "volume=v-ours", "image=i-ours"}
	if !slices.Equal(n.Objects, want) {
		t.Errorf("pruned %q, want %q", n.Objects, want)
	}
}

func TestTheBuildCacheIsPrunedOnlyWhenAsked(t *testing.T) {
	d, log := fakePruneDriver(t, CacheBudget{MaxAge: time.Hour, MaxBytes: 1 << 30}, true)
	if _, err := d.prune(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(log)
	if !strings.Contains(string(raw), "builder prune -f --filter until=1h0m0s --max-used-space 1073741824") {
		t.Errorf("no bounded builder prune: %s", raw)
	}
	if err := checkDockerPrune(DockerConfig{PruneBuildCache: true}); err == nil {
		t.Error("PruneBuildCache with no Prune budget was accepted")
	}
	if err := checkDockerPrune(DockerConfig{Prune: &CacheBudget{Kind: CacheGoBuild}}); err == nil {
		t.Error("a docker prune of kind go-build was accepted")
	}
}

// Against the real daemon: the driver's own dead objects go; every
// unlabeled object (this test's, and everything that was there before)
// survives. Every object the test made is removed after.
func TestADockerPruneOnTheRealDaemonSparesUnlabeledObjects(t *testing.T) {
	env := needDocker(t)
	cli := env.cli
	ctx := context.Background()
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	tag := "agentkit-prune-test-" + hex.EncodeToString(rb[:])
	scope := "agentkit.isolation.test-prune=" + tag
	lock := filepath.Join(t.TempDir(), "instance-deadbeef"+tag[len(tag)-8:]+".lock") // never made: a dead instance
	inst := "deadbeef" + tag[len(tag)-8:]
	run := func(args ...string) string {
		t.Helper()
		out, err := cli.run(ctx, nil, args...)
		if err != nil {
			t.Fatalf("docker %s: %v", strings.Join(args, " "), err)
		}
		return strings.TrimSpace(string(out))
	}
	list := func() (cs, vs []string) {
		cs = strings.Fields(run("ps", "-a", "-q", "--no-trunc"))
		vs = strings.Fields(run("volume", "ls", "-q"))
		return
	}
	beforeC, beforeV := list()
	t.Cleanup(func() {
		for _, n := range []string{tag + "-c-unlab", tag + "-c-exited", tag + "-c-ours"} {
			_, _ = cli.run(ctx, nil, "rm", "-f", n)
		}
		for _, n := range []string{tag + "-v-unlab", tag + "-v-ours"} {
			_, _ = cli.run(ctx, nil, "volume", "rm", "-f", n)
		}
	})
	unlabC := run("create", "--name", tag+"-c-unlab", "--network", "none", testDockerBase, "true")
	run("run", "--name", tag+"-c-exited", "--network", "none", testDockerBase, "true")
	exitedC := run("inspect", "--format", "{{.Id}}", tag+"-c-exited")
	run("volume", "create", tag+"-v-unlab")
	labels := []string{"--label", dockerLabelHost + "=" + inst, "--label", dockerLabelLock + "=" + lock, "--label", dockerLabelBox + "=box-1", "--label", scope}
	oursC := run(append(append([]string{"create", "--name", tag + "-c-ours", "--network", "none"}, labels...), testDockerBase, "true")...)
	run(append(append([]string{"volume", "create"}, labels...), tag+"-v-ours")...)

	d := newDockerDriver(DockerConfig{Prune: &CacheBudget{MinAge: 1000 * time.Hour}}, "")
	d.pruneScope = scope // never another run's objects
	n, err := d.prune(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	afterC, afterV := list()
	// What this prune removed is exactly the dead instance's two objects:
	// nothing that was there before (others' containers come and go on a
	// shared daemon, so absence alone is not the prune's), and not this
	// test's unlabeled ones, which are still there.
	if want := []string{"container=" + oursC, "volume=" + tag + "-v-ours"}; !slices.Equal(n.Objects, want) {
		t.Errorf("pruned %q, want %q", n.Objects, want)
	}
	for _, o := range n.Objects {
		id := o[strings.IndexByte(o, '=')+1:]
		if slices.Contains(beforeC, id) || slices.Contains(beforeV, id) {
			t.Errorf("the prune removed %s, which was there before the test", o)
		}
	}
	for _, c := range []string{unlabC, exitedC} {
		if !slices.Contains(afterC, c) {
			t.Errorf("unlabeled container %s is gone", c)
		}
	}
	if !slices.Contains(afterV, tag+"-v-unlab") {
		t.Error("the unlabeled volume is gone")
	}
	if slices.Contains(afterC, oursC) || slices.Contains(afterV, tag+"-v-ours") {
		t.Errorf("a dead instance's container or volume was kept: pruned %q", n.Objects)
	}
}

// Two removers of one container (a peer's reaper and this prune, or two
// hosts on one daemon): the second rm is answered "removal ... is already
// in progress", then the container is gone. That was an error, so a prune
// or a reap failed because a peer was faster (seen as
// TestADockerPruneOnTheRealDaemonSparesUnlabeledObjects and
// TestTheReaperRemovesADeadHostsContainers failing with several test
// binaries on one daemon). Gone is what the caller asked for: the
// in-progress answer is waited out until the daemon says "no such
// container", and only a container that stays, or a real refusal, is an
// error.
func TestARemovalAlreadyInProgressIsWaitedOutNotAnError(t *testing.T) {
	log := filepath.Join(t.TempDir(), "argv")
	self, err := os.Executable() // absolute: run starts the CLI in /
	if err != nil {
		t.Fatal(err)
	}
	cli := func(scenario string) dockerCLI {
		return dockerCLI{bin: self, host: "unix:///nonexistent.sock",
			env: []string{fakeDockerEnv + "=" + scenario, fakeDockerEnv + "_LOG=" + log}}
	}
	if err := cli("in-progress").removeContainers(t.Context(), removeWait, true, "c1"); err != nil {
		t.Fatalf("a peer's removal that finished: %v", err)
	}
	// It asked the daemon after the rm, not merely ignored the answer.
	raw, _ := os.ReadFile(log)
	var cmds []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var argv []string
		if json.Unmarshal([]byte(line), &argv) == nil && len(argv) > 3 {
			cmds = append(cmds, argv[3])
		}
	}
	if !slices.Equal(cmds, []string{"rm", "inspect"}) {
		t.Errorf("commands %v, want rm then inspect", cmds)
	}
	// A removal that never finishes is reported at the bound, naming the
	// container: "in progress" is not taken as gone.
	if err := cli("stuck").removeContainers(t.Context(), time.Millisecond, false, "c2"); err == nil ||
		!removalInProgress(err) || !strings.Contains(err.Error(), "still there") || !strings.Contains(err.Error(), "c2") {
		t.Errorf("a removal that never ends: %v", err)
	}
	// Any other refusal is returned as is, with no wait.
	if err := cli("refused").removeContainers(t.Context(), removeWait, true, "c3"); err == nil ||
		removalInProgress(err) || !strings.Contains(err.Error(), "busy") {
		t.Errorf("a refusal: %v", err)
	}
}
