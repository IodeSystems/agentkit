// Package fmtcheck holds the repository-wide formatting guard: a test that
// runs gofmt over the whole module and fails on any unformatted file, so a
// formatting defect cannot reach review. It is part of the declared test
// suite (go test ./...), which is the deterministic enforcement point —
// testplan shell blocks that tried the same thing were nondeterministic.
package fmtcheck

import (
	"errors"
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

// unformatted runs `gofmt -l` over the module's Go files under dir and
// returns the files it lists. The files are collected here, not by gofmt's
// own walk: gofmt descends into hidden directories, and an agent's git
// worktree under .claude/worktrees is a whole second copy of the module,
// half-edited, that is not this tree. Skipped, as the go tool skips them:
// directories starting with "." or "_", and testdata.
func unformatted(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if p != dir && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(name, ".go") && !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "_") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", dir, err)
	}
	var listed []string
	for len(files) > 0 {
		n := min(len(files), 200) // keep each argv well under the OS limit
		out, err := exec.Command(gofmtPath(t), append([]string{"-l"}, files[:n]...)...).Output()
		if err != nil {
			t.Fatalf("gofmt -l: %v", err)
		}
		if trimmed := strings.TrimSpace(string(out)); trimmed != "" {
			listed = append(listed, strings.Split(trimmed, "\n")...)
		}
		files = files[n:]
	}
	return listed
}

// moduleRoot is the directory holding go.mod, derived from this file's own
// location (<root>/fmtcheck/fmtcheck_test.go) so the test works regardless
// of where the suite is run from. The path is the one compiled in, so a
// test binary run on another machine (cross-compiled for a Mac) has no
// tree there: the test skips, naming the path, rather than fail on a
// missing source it was never meant to see. Only a missing go.mod skips;
// a tree that is there but unreadable still fails the walk.
func moduleRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Dir(filepath.Dir(thisFile))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); errors.Is(err, os.ErrNotExist) {
		t.Skipf("the module source this binary was built from (%s) is not on this machine: run the test from the tree", root)
	}
	return root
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
