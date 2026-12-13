//go:build linux

package main

// The main module's local `replace` targets, bound into the box.
//
// The box sees the host's / read-only, but $HOME is an empty tmpfs: a
// tree under ~/src whose go.mod says `replace example.com/sib => ../sib`
// builds on the host and fails in the box with "../sib/go.mod: no such
// file", because the sibling is under the hidden home. The fix is the
// same bind a caller would write with -ro, made from go.mod so nobody has
// to: each filesystem target (./x, ../x, or an absolute path: Go's own
// rule for "a directory, not a module path") is bound read-only at its
// own path. Read-only because the box's tree is the one place it may
// write; a test that writes into a replaced sibling is writing into
// another checkout. A target inside the tree is skipped (the tree is
// already bound read-write there).
//
// A missing target is an error that names it, before the box starts:
// go would fail too, but with a path relative to a directory the reader
// has to work out, and a bind of a missing Src fails the box with less.
//
// Only the main module's go.mod counts: Go ignores replace directives in
// dependencies' go.mod files, and so does this. go.work files are not
// read (their `use` and `replace` would want the same treatment); a
// workspace outside the tree needs -ro for now.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// replaceDir is one local replace target: what go.mod wrote and where it
// is on the host.
type replaceDir struct {
	Old, New string // the module path replaced, the target as written
	Dir      string // New, absolute (relative to go.mod's directory)
}

// localPath is Go's test for a replacement that is a directory, not a
// module path (modfile.IsDirectoryPath).
func localPath(p string) bool {
	return p == "." || p == ".." || strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") || filepath.IsAbs(p)
}

// replaceDirs reads gomod's replace directives with `go mod edit -json`
// (Go's own parser: quoting, comments and blocks are its business) and
// returns the local ones, each checked to exist. No go.mod ("" or
// /dev/null, what `go env GOMOD` says outside a module): none.
func replaceDirs(goBin, gomod string, cmdEnv []string) ([]replaceDir, error) {
	if gomod == "" || gomod == os.DevNull {
		return nil, nil
	}
	c := exec.Command(goBin, "mod", "edit", "-json", gomod)
	c.Env = cmdEnv
	c.Dir = filepath.Dir(gomod)
	out, err := c.Output()
	if err != nil {
		return nil, fmt.Errorf("reading %s: %v", gomod, err)
	}
	var mf struct {
		Replace []struct{ Old, New struct{ Path string } }
	}
	if err := json.Unmarshal(out, &mf); err != nil {
		return nil, fmt.Errorf("reading %s: %v", gomod, err)
	}
	var dirs []replaceDir
	for _, r := range mf.Replace {
		if !localPath(r.New.Path) {
			continue
		}
		dir := r.New.Path
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(filepath.Dir(gomod), dir)
		}
		dir = filepath.Clean(dir)
		if _, err := os.Stat(dir); err != nil {
			return nil, fmt.Errorf("go.mod replace %s => %s: the target %s is not there (%s)", r.Old.Path, r.New.Path, dir, gomod)
		}
		dirs = append(dirs, replaceDir{Old: r.Old.Path, New: r.New.Path, Dir: dir})
	}
	return dirs, nil
}
