//go:build linux

package main

// Commands that make boxes of their own (-nest).
//
// agentkit's own isolation tests, corrallm's sandbox tests and dun's box
// tests start bwrap (or docker) boxes. In a boxrun box they fail with
// "bwrap cannot make a user namespace here", and the cause is not a bwrap
// flag: on Ubuntu 24.04 (kernel.apparmor_restrict_unprivileged_userns=1)
// bwrap runs under AppArmor's `bwrap` profile, which moves every process
// it starts onto the `unpriv_bwrap` stack, and that profile has `audit
// deny capability`. A nested bwrap may still unshare a user namespace,
// but is denied CAP_SYS_ADMIN inside it (measured: apparmor="DENIED"
// operation="capable" profile="unpriv_bwrap" comm="bwrap"
// capname="sys_admin"), so it can mount nothing and gives up. No argument
// of the outer bwrap lifts a profile that applies to its descendants, and
// isolation's Spec has no nesting knob either (it never passes
// --disable-userns, so on a host without that profile nesting may already
// work). So -nest runs the command the way -host does: unboxed, under the
// slot budget and the run's cgroup. boxrun's point is fairness between
// sessions, not containment, and the command's own boxes are its walls.
//
// A box-making command is spotted two ways, cheapest first:
//   - up front, for `go test`: a tested package that depends on
//     agentkit/isolation (go list -deps -test, about 0.5 s) is refused
//     before any of it runs, so a long suite is not run to find out;
//   - after the fact, for anything: the command's output carried the
//     refusal and it failed. The run already happened; boxrun says why
//     and returns its own 125, because the code was the box's doing.
//
// Either way the answer is the same line: use boxrun -nest.

import (
	"bytes"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
)

// isolationPkg is the package whose importers make boxes.
const isolationPkg = "github.com/iodesystems/agentkit/isolation"

// nestRefusal is the text a box-making command prints when its box could
// not make a user namespace: isolation's bwrap probe reason, and the
// "cannot make a user namespace" a caller quotes from it.
const nestRefusal = "cannot make a user namespace"

// nestAdvice is the one line both detections end with.
const nestAdvice = "boxrun: this command makes its own boxes: use boxrun -nest"

// nestEnv are the variables a -nest command gets beyond passEnv: what a
// box-making command needs to find its runtime (the rootless docker
// socket, the user manager for systemd-run, its state dirs).
var nestEnv = []string{"XDG_RUNTIME_DIR", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
	"DBUS_SESSION_BUS_ADDRESS", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "LIMA_HOME"}

// nestPrefix are the families a -nest command gets whole (isolation's
// ISOLATION_LIMA_* among them).
var nestPrefix = []string{"ISOLATION_"}

// nestExtra is the names of environ that nestEnv and nestPrefix pass, for
// boxEnv's extra list.
func nestExtra(environ []string) []string {
	var out []string
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		if slices.Contains(nestEnv, k) || slices.ContainsFunc(nestPrefix, func(p string) bool { return strings.HasPrefix(k, p) }) {
			out = append(out, k)
		}
	}
	return out
}

func isGo(arg0 string) bool { return filepath.Base(arg0) == "go" }

// goTestValueFlags are the go test and build flags that take a value as
// the next argument, so the argument after one is not a package.
var goTestValueFlags = []string{
	"C", "asmflags", "bench", "benchtime", "blockprofile", "blockprofilerate", "buildmode",
	"compiler", "count", "covermode", "coverpkg", "coverprofile", "cpu", "cpuprofile", "exec",
	"fuzz", "fuzzminimizetime", "fuzztime", "gccgoflags", "gcflags", "installsuffix", "ldflags",
	"list", "memprofile", "memprofilerate", "mod", "modfile", "mutexprofile",
	"mutexprofilefraction", "o", "outputdir", "overlay", "p", "parallel", "pgo", "pkgdir", "run",
	"shuffle", "skip", "tags", "timeout", "toolexec", "trace", "vet",
}

// goTestPackages splits a `go test` command line (argv without "go
// test") into its package arguments and the flags go list must see too
// to load the same packages (-C, -tags, -mod, -modfile). No package
// argument is ".", as go test reads it. Only the arguments before -args
// are go's.
func goTestPackages(args []string) (pkgs, listFlags []string) {
	if i := slices.Index(args, "-args"); i >= 0 {
		args = args[:i]
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			pkgs = append(pkgs, a)
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !hasVal && slices.Contains(goTestValueFlags, name) && i+1 < len(args) {
			i++
			val, hasVal = args[i], true
		}
		if hasVal && slices.Contains([]string{"C", "tags", "mod", "modfile"}, name) {
			listFlags = append(listFlags, "-"+name+"="+val)
		}
	}
	if len(pkgs) == 0 {
		pkgs = []string{"."}
	}
	return pkgs, listFlags
}

// makesBoxes reports whether argv is a `go test` of a package that
// depends, in its test build, on agentkit/isolation. It is a guess on
// the safe side: a package that imports isolation only for its types is
// called box-making too (-nest runs it fine). A go list that fails (a
// pattern it cannot load, a flag this misread) is no answer, false: the
// run then goes ahead and the output check still applies.
func makesBoxes(argv []string, dir string, cmdEnv []string) bool {
	if len(argv) < 2 || !isGo(argv[0]) || argv[1] != "test" {
		return false
	}
	goBin, err := exec.LookPath(argv[0])
	if err != nil {
		return false
	}
	pkgs, flags := goTestPackages(argv[2:])
	c := exec.Command(goBin, append(append(append([]string{"list"}, flags...), "-deps", "-test", "-f", "{{.ImportPath}}"), pkgs...)...)
	c.Env, c.Dir = cmdEnv, dir
	out, err := c.Output()
	if err != nil {
		return false
	}
	return dependsOnIsolation(out)
}

// dependsOnIsolation reads go list -deps -test's import paths. A package
// recompiled for a test is listed as "path [pkg.test]".
func dependsOnIsolation(list []byte) bool {
	for line := range strings.Lines(string(list)) {
		ip, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		if ip == isolationPkg {
			return true
		}
	}
	return false
}

// refusalWatch passes writes through and notes whether nestRefusal went
// by, a write boundary inside it included. One per stream; the hit is
// shared.
type refusalWatch struct {
	w    io.Writer
	tail []byte
	hit  *atomic.Bool
}

func (r *refusalWatch) Write(p []byte) (int, error) {
	if !r.hit.Load() {
		buf := append(r.tail, p...)
		if bytes.Contains(buf, []byte(nestRefusal)) {
			r.hit.Store(true)
		}
		keep := min(len(buf), len(nestRefusal)-1)
		r.tail = append(r.tail[:0], buf[len(buf)-keep:]...)
	}
	return r.w.Write(p)
}
