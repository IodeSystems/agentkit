package isolation

// The links an Apply composes with (N13, R4-H4's residue). ApplyChangesWith
// judges each link a box wrote on its text, then walks it on the tree as
// written (linkLeaves): a chain of the box's own links that leaves the tree
// is removed. That alone misses a link an EARLIER Apply wrote: l -> e/../x
// lands while e is an empty directory (in the tree, as text and as a path),
// and a later Apply, perhaps from another box that never saw l, makes
// e -> "." (also in the tree). l now resolves to the tree's parent's x, and
// the host's own tools follow it. dun and aw4 apply box after box into one
// long-lived worktree, so this is their pattern, not a corner.
//
// So an Apply that changed what a path resolves through walks every link
// in the tree again, not only its own. What can change a walk is narrow:
// a symlink written (anywhere, over a directory included) or a directory
// made where there was none (an entry's, or a parent unpack made for one).
// Deleting only makes a later walk stop at a missing name, a regular file
// only stops one at ENOTDIR, and rewriting a file changes no walk at all;
// an apply that did none of the first two walks nothing.
//
// What is removed:
//
//   - a link this apply wrote that leaves, or enters a .git: as before;
//   - a link already in the tree that leaves now, and whose walk went
//     through a path this apply changed: the links of THIS apply on that
//     walk are removed (they are the change; the older link is left as it
//     was, and resolves as before or not at all), or, with none of them on
//     the walk (a directory made where an older link was deleted), the
//     older link itself.
//
// An older link that leaves but whose walk touches nothing this apply
// changed is not this apply's: a host's own vendor -> /opt/x, or a link
// into the tree's .git the host made, stays. An older link is walked
// leniently on one point: a ".." after a missing name is ENOENT, as the
// kernel has it, not a refusal (the strict walk refuses it because a later
// change could make the name a link; that later change now walks it).
//
// It is bounded: ApplyOptions.MaxTreeLinks links (0 = 50000), the tree's
// .git directories skipped unless ApplyOptions.Git (the box cannot write
// there, and the host's own links there are the host's). Over the bound
// the apply fails closed on what it can still take back: every link it
// wrote is removed and refused. A directory it made is not taken back, so
// over the bound an apply that writes no link but makes a directory where
// an older link was deleted is not checked (docs/isolation-security.md).
//
// The cost is one listing of the tree (directories and links; files are
// not held) and a walk per link, in memory but for the files a walk
// meets: the same order as the Changes scan a Release already made of
// the whole tree (stampTree). Measured 2026-12-13 on this machine
// (TestReWalkingTheTreesLinksCost, ISOLATION_MEASURE=1): this repository
// copied four times, 2972 files and 743 links, ~21 ms per apply that
// writes a link; with a pnpm-like store of 20000 more links in 60000
// directories, ~1.5 s, nearly all of it the listing's directory reads.
// MoveWorkspace needs none of it: a move unpacks into the new box, never
// into the host's tree, and what it carried reaches the host through the
// new box's Release, whose ApplyChangesWith walks it here.

import (
	"archive/tar"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// defaultMaxTreeLinks is ApplyOptions.MaxTreeLinks' 0: a pnpm monorepo's
// node_modules holds tens of thousands of links.
const defaultMaxTreeLinks = 50000

// applyLinks is what one ApplyChangesWith wrote that can change a link's walk.
type applyLinks struct {
	dir   string
	links []string        // the symlinks written, in order (a name may repeat)
	made  map[string]bool // changed names: each link, the topmost directory made
	known map[string]bool // names seen there before their entry was written
}

func newApplyLinks(dir string) *applyLinks {
	return &applyLinks{dir: dir, made: map[string]bool{}, known: map[string]bool{}}
}

// note records entry h at rel, called before unpack writes it.
func (a *applyLinks) note(h *tar.Header, rel string) {
	switch h.Typeflag {
	case tar.TypeSymlink:
		a.links = append(a.links, rel)
		a.made[rel] = true
		a.missingFrom(filepath.Dir(rel))
	case tar.TypeDir:
		if fi, err := os.Stat(filepath.Join(a.dir, rel)); err == nil && fi.IsDir() {
			a.missingFrom(filepath.Dir(rel)) // there: mkdirs makes nothing
			return
		}
		a.missingFrom(rel)
	case tar.TypeReg:
		a.missingFrom(filepath.Dir(rel))
	}
}

// missingFrom marks the topmost name of p (p included) not there yet: the
// directory unpack's mkdirs will make, everything under it new too.
func (a *applyLinks) missingFrom(p string) {
	top := ""
	for q := p; q != "." && q != "" && q != string(filepath.Separator); q = filepath.Dir(q) {
		if a.known[q] {
			break
		}
		if _, err := os.Lstat(filepath.Join(a.dir, q)); err == nil {
			a.known[q] = true
			break
		}
		top = q
	}
	if top != "" {
		a.made[top] = true
	}
}

// changed is whether a walk that Lstat'd rel went through what this apply
// made: rel or one of its parents.
func (a *applyLinks) changed(rel string) bool {
	for q := rel; ; q = filepath.Dir(q) {
		if a.made[q] {
			return true
		}
		if q == "." || q == filepath.Dir(q) {
			return false
		}
	}
}

// errTooManyLinks stops listTree's walk at the bound.
var errTooManyLinks = errors.New("isolation: too many links")

// treeIndex is one listing of a tree: its directories and its symlinks
// (their targets read when a walk first needs one), what a link's walk
// asks of nearly every component. Files are not held (a walk Lstats the
// few it meets), so its size is the tree's directories plus its links.
type treeIndex struct {
	dir   string
	dirs  map[string]bool
	links map[string]*string // nil until read
	order []string           // the links, in walk order
}

func (x *treeIndex) lstat(rel string) (fs.FileMode, bool) {
	if x.dirs[rel] {
		return fs.ModeDir, true
	}
	if _, ok := x.links[rel]; ok {
		return fs.ModeSymlink, true
	}
	return 0, false
}

func (x *treeIndex) readlink(rel string) (string, error) {
	t, ok := x.links[rel]
	if ok && t != nil {
		return *t, nil
	}
	to, err := os.Readlink(filepath.Join(x.dir, rel))
	if err == nil && ok {
		x.links[rel] = &to
	}
	return to, err
}

// listTree is dir's index, .git directories skipped unless git; over is
// true past max links (and the index is partial).
func listTree(dir string, git bool, max int) (x *treeIndex, over bool, err error) {
	x = &treeIndex{dir: dir, dirs: map[string]bool{}, links: map[string]*string{}}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			if p == dir {
				return werr
			}
			return nil // unreadable: a host's own; a walk Lstats under it
		}
		if p == dir {
			return nil
		}
		if !git && strings.EqualFold(d.Name(), ".git") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil {
			return rerr
		}
		switch {
		case d.IsDir():
			x.dirs[rel] = true
		case d.Type()&fs.ModeSymlink != 0:
			if len(x.order) == max {
				return errTooManyLinks
			}
			x.links[rel] = nil
			x.order = append(x.order, rel)
		}
		return nil
	})
	if errors.Is(err, errTooManyLinks) {
		return x, true, nil
	}
	return x, false, err
}

// removeLink removes the symlink at rel, if a symlink is still there.
func (a *applyLinks) removeLink(x *treeIndex, rel string) error {
	if x != nil {
		delete(x.links, rel)
	}
	p := filepath.Join(a.dir, rel)
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return os.Remove(p)
	}
	return nil
}

// recheck walks this apply's links and every link already in the tree
// whose walk it changed, and removes the ones that leave (see the top of
// the file), each refused with why.
func (a *applyLinks) recheck(git bool, max int, refuse func(path, why string)) error {
	if len(a.made) == 0 {
		return nil // nothing a walk goes through changed
	}
	if max <= 0 {
		max = defaultMaxTreeLinks
	}
	mine := map[string]bool{}
	for _, rel := range a.links {
		mine[rel] = true
	}
	x, over, err := listTree(a.dir, git, max)
	if err != nil {
		return err
	}
	if over {
		for _, rel := range a.links {
			if !mine[rel] {
				continue // a name written twice: refused once
			}
			delete(mine, rel)
			if err := a.removeLink(x, rel); err != nil {
				return err
			}
			refuse(rel, fmt.Sprintf("a symlink written into a tree with more than %d symlinks, which are not walked again to show it composes with none of them (ApplyOptions.MaxTreeLinks)", max))
		}
		return nil
	}
	gone := map[string]bool{}
	// Walked again after a removal, until none is left that leaves: a
	// removal only ever makes a walk through it stop at a missing name.
	for {
		removed := false
		for _, rel := range x.order {
			if gone[rel] {
				continue
			}
			own := mine[rel]
			touched := false
			var via []string
			w := linkWalk{git: git, lenient: !own, index: x, visit: func(p string, link bool) {
				if !own && a.changed(p) {
					touched = true
				}
				if !own && link && mine[p] && !gone[p] && !slices.Contains(via, p) {
					via = append(via, p)
				}
			}}
			why := w.leaves(a.dir, rel)
			switch {
			case why == "":
				continue
			case own:
				via = []string{rel}
			case !touched:
				continue // it was so before this apply: not its change
			case len(via) == 0:
				if err := a.removeLink(x, rel); err != nil {
					return err
				}
				gone[rel] = true
				removed = true
				refuse(rel, "a symlink already in the tree, after this apply's changes: "+why)
				continue
			}
			for _, v := range via {
				if err := a.removeLink(x, v); err != nil {
					return err
				}
				gone[v] = true
				removed = true
				if v == rel {
					refuse(v, why)
				} else {
					refuse(v, "a symlink that the tree's link "+rel+" goes through: "+why)
				}
			}
		}
		if !removed {
			return nil
		}
	}
}
