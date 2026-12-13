package fmtcheck

// The repository rule "tests must not shell out to build binaries", as a
// guard beside the formatting one: a test that runs `go build` (or
// install) is slow, needs the toolchain and a writable build cache where
// the suite runs, and tests a binary other than the one under test. A
// package that needs an agent or a helper re-execs its own test binary
// (isolation's TestMain is the box agent and the resolver; mcpmgr's
// fakeserver_test.go is an MCP server).

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// buildCalls lists the exec.Command/CommandContext calls in src that pass
// "build" or "install" as an argument: the go tool asked to make a binary.
func buildCalls(t *testing.T, fset *token.FileSet, name string, src []byte) []string {
	t.Helper()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	var found []string
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Command" && sel.Sel.Name != "CommandContext") {
			return true
		}
		if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "exec" {
			return true
		}
		for _, a := range call.Args {
			lit, ok := a.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			if v, err := strconv.Unquote(lit.Value); err == nil && (v == "build" || v == "install") {
				found = append(found, fset.Position(call.Pos()).String())
				break
			}
		}
		return true
	})
	return found
}

func TestNoTestShellsOutToBuildABinary(t *testing.T) {
	root := moduleRoot(t)
	fset := token.NewFileSet()
	var found []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if p != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, "_test.go") || p == filepath.Join(root, "fmtcheck", "nobuild_test.go") {
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		found = append(found, buildCalls(t, fset, p, src)...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Errorf("a test shells out to build a binary (re-exec the test binary instead):\n%s", strings.Join(found, "\n"))
	}
	// The guard can fail: the call the docker tests once made is caught,
	// and a plain exec of another tool is not.
	planted := []byte("package x\nimport \"os/exec\"\nfunc f(gobin string) {\n\texec.Command(gobin, \"build\", \"-o\", \"a\", \"./cmd/box-agent\")\n\texec.Command(\"ldd\", \"/bin/sh\")\n}\n")
	if got := buildCalls(t, fset, "planted.go", planted); len(got) != 1 {
		t.Errorf("guard cannot fail: a planted go build was found %d times, want 1: %q", len(got), got)
	}
}
