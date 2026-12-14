package isolation

// N13: an earlier Apply's link is walked again when a later Apply changes
// a path it goes through (applylinks.go). Each test names the failure.

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// noLinkLeaves fails for every symlink under tree that the kernel resolves
// out of it or into its .git, but the host's own (except, tree-relative).
func noLinkLeaves(t *testing.T, tree string, except ...string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(tree)
	if err != nil {
		t.Fatal(err)
	}
	filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink == 0 {
			if d != nil && d.IsDir() && d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if r, _ := filepath.Rel(tree, p); slices.Contains(except, r) {
			return nil
		}
		to, err := filepath.EvalSymlinks(p)
		if err != nil {
			return nil // dangling: the kernel fails it
		}
		rel, err := filepath.Rel(root, to)
		if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			t.Errorf("%s resolves out of the tree, to %s", p, to)
		} else if gitComponent(rel) {
			t.Errorf("%s resolves into the tree's .git, to %s", p, to)
		}
		return nil
	})
}

// dirTar is a tar of dir as it is: directories, files and links.
func dirTar(t *testing.T, dir string) io.Reader {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			to, _ := os.Readlink(p)
			return tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeSymlink, Linkname: to, Mode: 0o777})
		case d.IsDir():
			return tw.WriteHeader(&tar.Header{Name: rel + "/", Typeflag: tar.TypeDir, Mode: 0o755})
		default:
			body, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
				return err
			}
			_, err = tw.Write(body)
			return err
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	tw.Close()
	return &b
}

// mkTree makes base/proj with the given directories, files ("" body) and
// links, and base/x, the file a link out of the tree would reach.
func mkTree(t *testing.T, dirs []string, links ...string) string {
	t.Helper()
	base := t.TempDir()
	tree := filepath.Join(base, "proj")
	for _, d := range append([]string{"."}, dirs...) {
		if err := os.MkdirAll(filepath.Join(tree, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < len(links); i += 2 {
		if err := os.Symlink(links[i+1], filepath.Join(tree, links[i])); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "x"), []byte("the tree's parent's\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return tree
}

func refusedPaths(t *testing.T, err error) []string {
	t.Helper()
	if err == nil {
		return nil
	}
	var rc *RefusedChangesError
	if !errors.As(err, &rc) {
		t.Fatalf("not a refusal: %v", err)
	}
	var out []string
	for _, r := range rc.Refused {
		out = append(out, r.Path)
	}
	slices.Sort(out)
	return out
}

func isLink(tree, rel string) bool {
	fi, err := os.Lstat(filepath.Join(tree, rel))
	return err == nil && fi.Mode()&fs.ModeSymlink != 0
}

// N13: l -> e/../x lands while e is an empty directory; a later Apply's
// e -> "." would make l the tree's parent's x. The later link is refused
// and the earlier one stays (resolving as it did, or not at all).
func TestALaterApplysLinkDoesNotTurnAnEarlierOneOutOfTheTree(t *testing.T) {
	tree := mkTree(t, []string{"e"})
	if err := ApplyChanges(tree, symTar(t, "l", "e/../x"), nil); err != nil {
		t.Fatalf("the first apply: %v", err)
	}
	err := ApplyChanges(tree, symTar(t, "e", "."), nil)
	if got := refusedPaths(t, err); !slices.Equal(got, []string{"e"}) {
		t.Errorf("refused %v, want [e]", got)
	}
	if !isLink(tree, "l") {
		t.Error("the earlier link was removed: the later one is the change")
	}
	if isLink(tree, "e") {
		t.Error("e -> . is still in the tree")
	}
	noLinkLeaves(t, tree)
}

// The same through the host's Release, from two boxes that never met,
// applying one after the other into one long-lived worktree (dun's and
// aw4's pattern): box 1 writes l, box 2 replaces e with a link.
func TestTwoBoxesApplyingIntoOneWorktreeLeaveNoLinkOutOfIt(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	work := mkTree(t, []string{"e"})
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var refused []string
	box := func(script string) {
		t.Helper()
		b, _, err := h.Acquire(t.Context(), procSpec(d, "", nil))
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "w")
		if err := b.PushTree(t.Context(), dir, dirTar(t, work)); err != nil {
			t.Fatal(err)
		}
		if out := runIn(t, b, "cd "+dir+" && "+script); out != "" {
			t.Fatalf("%s: %s", script, out)
		}
		_, err = h.Release(t.Context(), b.ID(), ReleaseOptions{Apply: func(_ TreeRef, r io.Reader, del []string) error {
			return ApplyChangesWith(work, r, del, ApplyOptions{OnRefused: func(p, _ string) { refused = append(refused, p) }})
		}})
		if err != nil {
			t.Fatal(err)
		}
	}
	box("ln -s e/../x l")
	if !isLink(work, "l") || len(refused) != 0 {
		t.Fatalf("box 1's in-tree link did not land: refused %v", refused)
	}
	box("rmdir e && ln -s . e")
	if !slices.Equal(refused, []string{"e"}) {
		t.Errorf("refused %v, want [e]", refused)
	}
	if isLink(work, "e") {
		t.Error("box 2's e -> . is still in the worktree")
	}
	noLinkLeaves(t, work)
}

// A later Apply replacing a directory with a link that is in the tree
// alone, and with an older link enters the tree's .git: a/l -> e/../gd
// while a/e is a directory reaches a/gd (not there); a/e -> "." makes it
// the host's own gd -> .git.
func TestALaterLinkOverADirectoryDoesNotComposeIntoTheGitDir(t *testing.T) {
	tree := mkTree(t, []string{"a/e", ".git"}, "gd", ".git")
	if err := os.WriteFile(filepath.Join(tree, ".git", "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ApplyChanges(tree, symTar(t, "a/l", "e/../gd/config"), nil); err != nil {
		t.Fatalf("the first apply: %v", err)
	}
	err := ApplyChanges(tree, symTar(t, "a/e", "."), nil)
	if got := refusedPaths(t, err); !slices.Equal(got, []string{"a/e"}) {
		t.Errorf("refused %v, want [a/e]", got)
	}
	if !isLink(tree, "a/l") || !isLink(tree, "gd") {
		t.Error("the earlier link or the host's own was removed")
	}
	noLinkLeaves(t, tree, "gd")
}

// No later link at all: t -> a/b makes d/l -> ../t/../s/.. stay in the
// tree; t is deleted (the walk stops at the missing name), and a later
// Apply makes t a directory, which turns d/l out through s -> ".". The
// directory is the change, and there is no link of that apply to take
// back, so the older link is removed.
func TestADirectoryMadeWhereAnOlderLinkWasDoesNotTurnALinkOut(t *testing.T) {
	tree := mkTree(t, []string{"a/b", "a/s", "d"})
	if err := ApplyChanges(tree, symTar(t, "t", "a/b", "s", ".", "d/l", "../t/../s/.."), nil); err != nil {
		t.Fatalf("the first apply: %v", err)
	}
	if err := ApplyChanges(tree, tarOf(t, nil, nil), []string{"t"}); err != nil {
		t.Fatal(err)
	}
	err := ApplyChanges(tree, tarOf(t, map[string]string{"t/f": "x"}, nil), nil)
	if got := refusedPaths(t, err); !slices.Equal(got, []string{"d/l"}) {
		t.Errorf("refused %v, want [d/l]", got)
	}
	noLinkLeaves(t, tree)
}

// Benign links stay: pnpm's layout, links through links, a link the
// host made out of the tree (vendor -> /usr), the host's link into its
// .git, an older link that already left (the apply did not change its
// path), all next to an apply that writes links and makes directories.
func TestBenignLinksStayWhenTheTreesLinksAreWalkedAgain(t *testing.T) {
	tree := mkTree(t, []string{"node_modules/.pnpm/foo@1/node_modules/foo/bin", "src", ".git"},
		"vendor", "/usr",
		"gitdir", ".git",
		"parent", "../x",
	)
	if err := ApplyChanges(tree, symTar(t,
		"node_modules/foo", ".pnpm/foo@1/node_modules/foo",
		"s", ".",
		"lib", "src",
	), nil); err != nil {
		t.Fatalf("the first apply: %v", err)
	}
	err := ApplyChanges(tree, symTar(t,
		"node_modules/.bin/foo", "../foo/bin/foo",
		"src/new/l", "../../lib",
		"via", "s/s/src",
	), nil)
	if err != nil {
		t.Fatalf("a benign apply refused: %v", err)
	}
	for _, l := range []string{"vendor", "gitdir", "parent", "node_modules/foo", "s", "lib",
		"node_modules/.bin/foo", "src/new/l", "via"} {
		if !isLink(tree, l) {
			t.Errorf("%s was removed", l)
		}
	}
}

// Over ApplyOptions.MaxTreeLinks the older links are not walked, and the
// apply fails closed on what it can take back: every link it wrote.
func TestOverTheTreeLinkBoundAnApplysLinksAreRefused(t *testing.T) {
	tree := mkTree(t, []string{"e"}, "o1", "e", "o2", "e", "o3", "e")
	err := ApplyChangesWith(tree, symTar(t, "mine", "e"), nil, ApplyOptions{MaxTreeLinks: 3})
	if got := refusedPaths(t, err); !slices.Equal(got, []string{"mine"}) {
		t.Errorf("refused %v, want [mine]", got)
	}
	if isLink(tree, "mine") {
		t.Error("a link written past the bound is in the tree")
	}
	// At the bound the walk is made and the link stays.
	if err := ApplyChangesWith(tree, symTar(t, "mine", "e"), nil, ApplyOptions{MaxTreeLinks: 4}); err != nil {
		t.Errorf("at the bound: %v", err)
	}
}

// An apply that changes no walk (files rewritten in place) walks nothing:
// the cost is paid only by applies that write a link or make a directory.
func TestAnApplyThatMakesNoLinkOrDirectoryWalksNoLinks(t *testing.T) {
	tree := mkTree(t, nil, "o1", "e")
	if err := os.WriteFile(filepath.Join(tree, "f"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := newApplyLinks(tree)
	a.note(&tar.Header{Name: "f", Typeflag: tar.TypeReg}, "f")
	if len(a.made) != 0 {
		t.Errorf("a rewritten file counts as a change to walk: %v", a.made)
	}
	a.note(&tar.Header{Name: "n/m/f", Typeflag: tar.TypeReg}, "n/m/f")
	if !a.made["n"] || len(a.made) != 1 {
		t.Errorf("a file in new directories: made %v, want the topmost, n", a.made)
	}
}

// The cost on a real tree: this repository's files (not .git), copied
// four times (a few thousand files), with a link beside every fourth file,
// then the same with 20000 more links in a pnpm-like store. A
// measurement, not a check: ISOLATION_MEASURE=1 go test -run
// TestReWalkingTheTreesLinksCost -v ./isolation/ prints the numbers.
func TestReWalkingTheTreesLinksCost(t *testing.T) {
	if os.Getenv("ISOLATION_MEASURE") == "" {
		t.Skip("a measurement: ISOLATION_MEASURE=1 runs it")
	}
	src, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	tree := filepath.Join(t.TempDir(), "proj")
	files, links := 0, 0
	for c := 0; c < 4; c++ {
		err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == ".git" || d.Name() == ".claude") {
				return fs.SkipDir
			}
			rel, _ := filepath.Rel(src, p)
			dst := filepath.Join(tree, fmt.Sprintf("c%d", c), rel)
			switch {
			case d.IsDir():
				return os.MkdirAll(dst, 0o755)
			case !d.Type().IsRegular():
				return nil
			}
			if files++; files%4 == 0 {
				links++
				if err := os.Symlink(d.Name(), dst+".l"); err != nil {
					return err
				}
			}
			return os.WriteFile(dst, nil, 0o644)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	measure := func() time.Duration {
		const runs = 5
		start := time.Now()
		for r := 0; r < runs; r++ {
			// a link in a new directory: the walk runs, nothing is removed
			if err := ApplyChanges(tree, symTar(t, fmt.Sprintf("n%d/new", r), "../c0/go.mod"), nil); err != nil {
				t.Fatal(err)
			}
		}
		return time.Since(start) / runs
	}
	t.Logf("%d files, %d links: %v per apply that writes a link", files, links, measure())
	store := filepath.Join(tree, "node_modules", ".pnpm")
	for i := 0; i < 20000; i++ {
		d := filepath.Join(store, fmt.Sprintf("p%d@1", i), "node_modules")
		if err := os.MkdirAll(filepath.Join(d, fmt.Sprintf("p%d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(fmt.Sprintf("../../p%d@1/node_modules/p%d", (i+1)%20000, (i+1)%20000), filepath.Join(d, "dep")); err != nil {
			t.Fatal(err)
		}
	}
	links += 20000
	t.Logf("%d files, %d links: %v per apply that writes a link", files, links, measure())
}
