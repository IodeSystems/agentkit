// Package fmtcheck holds the repository-wide formatting guard: a test that
// runs gofmt over the whole module and fails on any unformatted file, so a
// formatting defect cannot reach review. It is part of the declared test
// suite (go test ./...), which is the deterministic enforcement point —
// testplan shell blocks that tried the same thing were nondeterministic.
package fmtcheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// gofmtPath locates the gofmt binary: the one in the running Go's GOROOT,
// falling back to PATH. It skips the test only when neither exists.
func gofmtPath(t *testing.T) string {
	t.Helper()
	if root := runtime.GOROOT(); root != "" {
		if p := filepath.Join(root, "bin", "gofmt"); fileExists(p) {
			return p
		}
	}
	if p, err := exec.LookPath("gofmt"); err == nil {
		return p
	}
	t.Skip("no gofmt found in GOROOT/bin or on PATH")
	return ""
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// unformatted runs `gofmt -l` over dir and returns the files it lists, one
// path per line. gofmt walks directories recursively and skips hidden
// directories, _-prefixed files and testdata, which is the standard scope.
func unformatted(t *testing.T, dir string) []string {
	t.Helper()
	out, err := exec.Command(gofmtPath(t), "-l", dir).Output()
	if err != nil {
		t.Fatalf("gofmt -l %s: %v", dir, err)
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

// moduleRoot is the directory holding go.mod, derived from this file's own
// location (<root>/fmtcheck/fmtcheck_test.go) so the test works regardless
// of where the suite is run from.
func moduleRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(filepath.Dir(thisFile))
}

// TestTreeIsGofmtClean is the formatting guard. It asserts two things:
//
//  1. the whole module tree is gofmt-clean — `gofmt -l` over the module root
//     lists nothing; and
//  2. the guard can actually fail — a deliberately misformatted file planted
//     in a temp directory IS listed by the same check, so an empty result
//     above means "clean", not "the check never ran or never sees files".
//
// Fix any failure with: gofmt -w .
func TestTreeIsGofmtClean(t *testing.T) {
	root := moduleRoot(t)

	if files := unformatted(t, root); len(files) > 0 {
		t.Errorf("the tree is not gofmt-clean; %d file(s) listed by gofmt -l (fix with: gofmt -w .):\n%s",
			len(files), strings.Join(files, "\n"))
	}

	// The check can fail: plant one unformatted file and confirm it is caught.
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.go")
	// Missing trailing newline, wrong indentation, stray blank line after the
	// package clause — any one of these makes gofmt -l list the file.
	if err := os.WriteFile(bad, []byte("package bad\n\n\nfunc f() {\nreturn\n}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if files := unformatted(t, dir); len(files) != 1 || files[0] != bad {
		t.Errorf("guard cannot fail: gofmt -l over a directory holding one unformatted file listed %v, want [%s]", files, bad)
	}

	// And a formatted file is not listed (the absence case of the check).
	good := filepath.Join(dir, "good.go")
	if err := os.WriteFile(good, []byte("package bad\n\nfunc f() {\n\treturn\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if files := unformatted(t, dir); len(files) != 1 || files[0] != bad {
		t.Errorf("gofmt -l listed %v after planting a clean file, want only [%s]", files, bad)
	}
}
