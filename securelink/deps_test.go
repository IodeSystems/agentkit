package securelink

// TestSecurelinkAddsNoThirdPartyDependency guards agentkit's zero-third-party-
// dependency invariant (CLAUDE.md invariant 0) for this package: `go list
// -deps` over it must list only the Go standard library.
//
// go test runs with the working directory at the package source directory,
// so "." is the package under test. The package's own import path
// (github.com/iodesystems/agentkit/securelink) is by definition not
// standard-library and is excluded by exact path; the test asserts it IS
// present and reported Standard=false, so the pass cannot come from a
// classifier that never flags anything. Positive controls (packages the
// package certainly imports) prove the enumeration is real and parsed.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// goBinary locates the go tool: the one in the running Go's GOROOT, falling
// back to PATH. The test skips only when neither exists.
func goBinary(t *testing.T) string {
	t.Helper()
	if root := runtime.GOROOT(); root != "" {
		if p := filepath.Join(root, "bin", "go"); fileExists(p) {
			return p
		}
	}
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	t.Skip("no go tool found in GOROOT/bin or on PATH")
	return ""
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// listedDep is one line of `go list -deps` output: an import path and
// whether the go tool itself reports it as standard library.
type listedDep struct {
	path string
	std  bool
}

// listedDeps returns the package's own import path and its dependency
// closure (`go list -deps`, which includes the named package itself).
func listedDeps(t *testing.T) (string, []listedDep) {
	t.Helper()
	goBin := goBinary(t)

	rootOut, err := exec.Command(goBin, "list", "-f", "{{.ImportPath}}", ".").Output()
	if err != nil {
		t.Fatalf("go list -f {{.ImportPath}} .: %v", err)
	}
	root := strings.TrimSpace(string(rootOut))
	if root == "" {
		t.Fatal("go list reported an empty import path")
	}

	depsOut, err := exec.Command(goBin, "list", "-deps", "-f", "{{.ImportPath}}\t{{.Standard}}", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps .: %v", err)
	}
	var deps []listedDep
	for _, line := range strings.Split(strings.TrimSpace(string(depsOut)), "\n") {
		if line == "" {
			continue
		}
		path, stdStr, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("go list -deps printed a line without a Standard field: %q", line)
		}
		deps = append(deps, listedDep{path: path, std: stdStr == "true"})
	}
	return root, deps
}

func TestSecurelinkAddsNoThirdPartyDependency(t *testing.T) {
	root, deps := listedDeps(t)

	if len(deps) == 0 {
		t.Fatal("go list -deps enumerated nothing: the check never ran")
	}

	var thirdParty []string
	sawRoot := false
	for _, d := range deps {
		if d.path == root {
			sawRoot = true
			// The package's own path is the one non-stdlib entry in its
			// closure; the go tool must report it as such. If this ever
			// flips, the Standard-based classification below is not
			// flagging anything and the pass is vacuous.
			if d.std {
				t.Errorf("go list reports the package itself (%s) as standard library; the classifier cannot fail", root)
			}
			continue
		}
		if !d.std {
			thirdParty = append(thirdParty, d.path)
		}
	}
	if !sawRoot {
		t.Errorf("go list -deps did not include the package itself (%s); enumeration is wrong", root)
	}
	if len(thirdParty) > 0 {
		t.Errorf("securelink adds third-party dependency(s); go list -deps must list only the standard library:\n%s",
			strings.Join(thirdParty, "\n"))
	}

	// Positive controls: packages this package certainly imports must be in
	// the enumeration, so an empty or misparsed list cannot pass.
	for _, want := range []string{"crypto/sha256", "context", "encoding/binary"} {
		found := false
		for _, d := range deps {
			if d.path == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s is certainly imported by securelink but absent from go list -deps; the enumeration is wrong", want)
		}
	}
}
