//go:build linux

package main

// What the command sees of the caller's environment, and the Go knobs that
// make it fit its slot.
//
// A box's environment starts EMPTY (the isolation exec contract), and
// boxrun does not hand the caller's whole environment back: an agent
// session's environment holds API keys, and the commands boxrun is for
// (tests, builds) need none of them. It passes a short allowlist (passEnv,
// the GO*/CGO_* families) plus whatever -env names.
//
// GOMAXPROCS is set to -cpus: Go sizes its scheduler from the CPUs it can
// see (affinity), not from cpu.max, so a box capped at 4 CPUs on a 24-core
// machine would otherwise run 24 Ps into a 4-CPU quota and spend the run
// throttled. `go test` and `go build` get -p too, because -p defaults to
// GOMAXPROCS of the go command itself (which the env already sets), but a
// test binary's own GOMAXPROCS and -p are separate: -p bounds how many
// packages build and test at once, each of which then runs with
// GOMAXPROCS. Both default from the same number and both are left alone
// when the caller set them.

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// passEnv are the variables a command gets from the caller unchanged.
var passEnv = []string{"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ", "CC", "CXX", "PKG_CONFIG_PATH"}

// passPrefix are the variable families passed whole.
var passPrefix = []string{"GO", "CGO_"}

// boxEnv is the command's environment: the allowlist, -env's names, then
// GOMAXPROCS (unless the caller set it) and, with no network, GOPROXY=off
// (a module missing from the cache then fails by name, "module lookup
// disabled by GOPROXY=off", instead of as a DNS error in a box that has
// no DNS).
func boxEnv(environ []string, extra []string, cpus int, netNone bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" || seen[k] {
			continue
		}
		pass := slices.Contains(passEnv, k) || slices.Contains(extra, k)
		for _, p := range passPrefix {
			pass = pass || strings.HasPrefix(k, p)
		}
		if pass {
			seen[k] = true
			out = append(out, kv)
		}
	}
	if cpus > 0 && !seen["GOMAXPROCS"] {
		out = append(out, "GOMAXPROCS="+strconv.Itoa(cpus))
	}
	if netNone {
		out = slices.DeleteFunc(out, func(kv string) bool { return strings.HasPrefix(kv, "GOPROXY=") })
		out = append(out, "GOPROXY=off")
	}
	return out
}

// goArgv adds -p=cpus to a `go test` or `go build` that has no -p of its
// own, on the command line or in GOFLAGS. It is inserted right after the
// subcommand, so a later -p the caller wrote (none, here) would still win.
// Only the arguments before -args are the go command's: what follows is
// the test binary's.
func goArgv(argv []string, goflags string, cpus int) []string {
	if cpus <= 0 || len(argv) < 2 || filepath.Base(argv[0]) != "go" {
		return argv
	}
	if argv[1] != "test" && argv[1] != "build" {
		return argv
	}
	own := argv[2:]
	if i := slices.Index(own, "-args"); i >= 0 {
		own = own[:i]
	}
	if hasP(own) || hasP(strings.Fields(goflags)) {
		return argv
	}
	out := append([]string{}, argv[:2]...)
	out = append(out, "-p="+strconv.Itoa(cpus))
	return append(out, argv[2:]...)
}

func hasP(args []string) bool {
	for _, a := range args {
		a = strings.TrimPrefix(a, "-")
		a = strings.TrimPrefix(a, "-")
		if a == "p" || strings.HasPrefix(a, "p=") {
			return true
		}
	}
	return false
}

// goPaths are the Go directories a go command in the box needs at the
// same paths: GOROOT read-only, the module cache read-only (a warm cache
// is what lets a test run with no network; the module cache is
// content-verified by go.sum and never edited in place), and the build
// cache read-write (the whole point of a warm cache is that the box's
// compiles land in it). Asked of the go on PATH, so GOENV and go.env
// files are honored. bin is that go and mod its GOMOD, for the replace
// targets (replace.go).
type goPaths struct{ bin, root, modCache, cache, mod string }
