package isolation

// A scope's files on this machine: FS plus PushTree/Changes, behind a path
// policy (allow) so a workspace confines writes to what it was given. Every
// write that replaces a file goes through a temp file beside it and a
// rename: a reader never sees half a file, and mode (and owner, where we
// may) are kept.

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

type localFS struct {
	// allow says whether path may be read (write false) or written; nil
	// allows everything the box itself lets this process reach.
	allow func(path string, write bool) error
	// secretDir is the box's file secrets (secret.go): refused to every
	// fs call, whatever allow says. A file secret is for the box's own
	// processes; over the link it would hand the value to the client.
	secretDir string
	// resDir is the box's facts directory (resourceagent.go), refused the
	// same way: it holds each resource's secrets file. Set once, at
	// box.init.
	resDir atomic.Pointer[string]

	mu        sync.Mutex
	manifests map[string]map[string]fileStamp
	// rendered is every file the agent itself wrote into a tree for the
	// host (a workspace grant's files), by absolute path: never in a
	// Changes, changed or deleted.
	rendered map[string]bool
}

// addRendered marks paths as the host's (rendered).
func (f *localFS) addRendered(paths ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rendered == nil {
		f.rendered = map[string]bool{}
	}
	for _, p := range paths {
		f.rendered[p] = true
	}
}

type fileStamp struct {
	size  int64
	mtime int64
	mode  fs.FileMode
}

// check resolves path and asks allow about the path that will really be
// touched. allow is asked about the RESOLVED path, never the one the caller
// spelled: the scope's own processes can make symlinks, so a lexical check
// of "/ws/l/cron.d/x" would pass while the write lands in /etc (ln -s /etc
// /ws/l). Every existing ancestor is resolved; the final name too when
// follow is set (the op opens it: read, list, edit, watch). Stat, Remove
// and Put act on the final name itself (lstat, unlink, rename over it), so
// a symlink there is the object, not a way out.
//
// What is left is a race: a process that swaps an ancestor for a symlink
// between this check and the open. Closing it needs openat2's
// RESOLVE_BENEATH against a root, which an allow func does not have; the
// box's own walls (bwrap) still bound it.
func (f *localFS) check(path string, write, follow bool) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("isolation: %q is not an absolute path: %w", path, ErrDenied)
	}
	path, err := resolvePath(filepath.Clean(path), follow)
	if err != nil {
		return "", err
	}
	if err := f.refuseSecrets(path, write); err != nil {
		return "", err
	}
	if f.allow != nil {
		if err := f.allow(path, write); err != nil {
			return "", err
		}
	}
	return path, nil
}

// refuseSecrets refuses a resolved path inside the box's secret dir, as
// named or as it resolves now (a box process can make /run/isolation a
// link), and a write over one of its ancestors (a recursive remove, a tree
// pushed over it).
func (f *localFS) refuseSecrets(path string, write bool) error {
	var named []string
	if f.secretDir != "" {
		named = append(named, f.secretDir)
	}
	if d := f.resDir.Load(); d != nil && *d != "" {
		named = append(named, *d)
	}
	for _, n := range named {
		dirs := []string{n}
		if r, err := filepath.EvalSymlinks(n); err == nil && r != n {
			dirs = append(dirs, r)
		}
		for _, d := range dirs {
			if within(path, d) || (write && within(d, path)) {
				return fmt.Errorf("isolation: %s holds the box's secrets: %w", n, ErrDenied)
			}
		}
	}
	return nil
}

// resolvePath resolves the symlinks in path's longest existing prefix (and
// path itself when follow is set and it exists); the names after that
// prefix do not exist yet, so they are kept as spelled.
func resolvePath(path string, follow bool) (string, error) {
	if follow {
		if r, err := filepath.EvalSymlinks(path); err == nil {
			return r, nil
		}
	}
	dir, rest := filepath.Dir(path), []string{filepath.Base(path)}
	if path == "/" {
		return path, nil
	}
	for {
		if _, err := os.Lstat(dir); err == nil {
			r, err := filepath.EvalSymlinks(dir)
			if err != nil {
				return "", err
			}
			for i := len(rest) - 1; i >= 0; i-- {
				r = filepath.Join(r, rest[i])
			}
			return r, nil
		}
		if dir == "/" {
			return path, nil
		}
		dir, rest = filepath.Dir(dir), append(rest, filepath.Base(dir))
	}
}

func notFound(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	return err
}

func (f *localFS) ReadFile(ctx context.Context, path string, off, limit int64) ([]byte, error) {
	path, err := f.check(path, false, true)
	if err != nil {
		return nil, err
	}
	fh, err := os.Open(path)
	if err != nil {
		return nil, notFound(err)
	}
	defer fh.Close()
	if limit <= 0 || limit > MaxRead {
		limit = MaxRead
	}
	if _, err := fh.Seek(off, io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(fh, limit))
}

func (f *localFS) WriteFile(ctx context.Context, path string, data []byte, perm fs.FileMode) error {
	_, err := f.Put(ctx, path, bytes.NewReader(data), perm)
	return err
}

func infoOf(name string, fi fs.FileInfo, full string) FileInfo {
	out := FileInfo{Name: name, Size: fi.Size(), Mode: fi.Mode(), ModTime: fi.ModTime()}
	if fi.Mode()&fs.ModeSymlink != 0 {
		out.Link, _ = os.Readlink(full)
	}
	return out
}

func (f *localFS) Stat(ctx context.Context, path string) (FileInfo, error) {
	path, err := f.check(path, false, false)
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return FileInfo{}, notFound(err)
	}
	return infoOf(filepath.Base(path), fi, path), nil
}

func (f *localFS) ReadDir(ctx context.Context, path string) ([]FileInfo, error) {
	path, err := f.check(path, false, true)
	if err != nil {
		return nil, err
	}
	es, err := os.ReadDir(path)
	if err != nil {
		return nil, notFound(err)
	}
	out := make([]FileInfo, 0, len(es))
	for _, e := range es {
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, infoOf(e.Name(), fi, filepath.Join(path, e.Name())))
	}
	return out, nil
}

func (f *localFS) Remove(ctx context.Context, path string, recursive bool) error {
	path, err := f.check(path, true, false)
	if err != nil {
		return err
	}
	if recursive {
		return os.RemoveAll(path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Put streams r into path through a temp file and a rename.
func (f *localFS) Put(ctx context.Context, path string, r io.Reader, perm fs.FileMode) (Sum, error) {
	path, err := f.check(path, true, false)
	if err != nil {
		return Sum{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return Sum{}, err
	}
	if perm == 0 {
		perm = 0o644
	}
	var uid, gid = -1, -1
	if fi, err := os.Stat(path); err == nil {
		perm = fi.Mode().Perm()
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".put-")
	if err != nil {
		return Sum{}, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), ctxReader{ctx, r})
	if err == nil {
		err = tmp.Chmod(perm)
	}
	if err == nil && uid >= 0 {
		_ = tmp.Chown(uid, gid) // best effort: we may not own the file's owner
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return Sum{}, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return Sum{}, err
	}
	return Sum{SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}, nil
}

// ctxReader stops a copy when ctx is done.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func (f *localFS) Get(ctx context.Context, path string, w io.Writer) (Sum, error) {
	path, err := f.check(path, false, true)
	if err != nil {
		return Sum{}, err
	}
	fh, err := os.Open(path)
	if err != nil {
		return Sum{}, notFound(err)
	}
	defer fh.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), ctxReader{ctx, fh})
	if err != nil {
		return Sum{}, err
	}
	return Sum{SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}, nil
}

func (f *localFS) Edit(ctx context.Context, path string, edits []Edit, expectSHA string) (EditResult, error) {
	path, err := f.check(path, true, true)
	if err != nil {
		return EditResult{}, err
	}
	old, err := os.ReadFile(path)
	if err != nil {
		return EditResult{}, notFound(err)
	}
	cur := sha256.Sum256(old)
	if expectSHA != "" && !strings.EqualFold(expectSHA, hex.EncodeToString(cur[:])) {
		return EditResult{}, &ConflictError{Path: path, CurrentSHA: hex.EncodeToString(cur[:])}
	}
	text := string(old)
	for i, e := range edits {
		if text, err = applyEdit(text, e); err != nil {
			return EditResult{}, fmt.Errorf("isolation: edit %d of %s: %w", i+1, path, err)
		}
	}
	sum, err := f.Put(ctx, path, strings.NewReader(text), 0)
	if err != nil {
		return EditResult{}, err
	}
	return EditResult{SHA256: sum.SHA256, Diff: unifiedDiff(path, string(old), text)}, nil
}

func applyEdit(text string, e Edit) (string, error) {
	switch {
	case e.Lines != nil && e.Old != "":
		return "", errors.New("give old or lines, not both")
	case e.Lines != nil:
		lines := splitLines(text)
		s, end := e.Lines.Start, e.Lines.End
		if s < 1 || s > len(lines)+1 || end > len(lines) {
			return "", fmt.Errorf("lines %d-%d are outside the file's %d", s, end, len(lines))
		}
		if end < s {
			end = s - 1 // insert before s
		}
		repl := splitLines(e.New)
		out := append(append(append([]string(nil), lines[:s-1]...), repl...), lines[end:]...)
		return strings.Join(out, ""), nil
	case e.Old != "":
		switch n := strings.Count(text, e.Old); n {
		case 1:
			return strings.Replace(text, e.Old, e.New, 1), nil
		case 0:
			return "", errors.New("old text not found")
		default:
			return "", fmt.Errorf("old text occurs %d times; include more context", n)
		}
	}
	return "", errors.New("an edit needs old or lines")
}

// splitLines keeps each line's newline.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for s != "" {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			out = append(out, s)
			break
		}
		out = append(out, s[:i+1])
		s = s[i+1:]
	}
	return out
}

// unifiedDiff is a correct (not always minimal) unified diff: the common
// head and tail are trimmed and the middle is one hunk with three lines of
// context. Edits are local, so the one hunk is the usual case.
func unifiedDiff(path, a, b string) string {
	if a == b {
		return ""
	}
	al, bl := splitLines(a), splitLines(b)
	pre := 0
	for pre < len(al) && pre < len(bl) && al[pre] == bl[pre] {
		pre++
	}
	suf := 0
	for suf < len(al)-pre && suf < len(bl)-pre && al[len(al)-1-suf] == bl[len(bl)-1-suf] {
		suf++
	}
	const ctx = 3
	s := max(pre-ctx, 0)
	ea, eb := min(len(al)-suf+ctx, len(al)), min(len(bl)-suf+ctx, len(bl))
	var w strings.Builder
	fmt.Fprintf(&w, "--- a%s\n+++ b%s\n@@ -%d,%d +%d,%d @@\n", path, path, s+1, ea-s, s+1, eb-s)
	line := func(prefix, l string) {
		w.WriteString(prefix + l)
		if !strings.HasSuffix(l, "\n") {
			w.WriteString("\n\\ No newline at end of file\n")
		}
	}
	for _, l := range al[s:pre] {
		line(" ", l)
	}
	for _, l := range al[pre : len(al)-suf] {
		line("-", l)
	}
	for _, l := range bl[pre : len(bl)-suf] {
		line("+", l)
	}
	for _, l := range al[len(al)-suf : ea] {
		line(" ", l)
	}
	return w.String()
}

// Watch reports changes under path, recursively, until ctx is done
// (inotify on Linux; ErrNotImplemented elsewhere for now).
func (f *localFS) Watch(ctx context.Context, path string, fn func(FileEvent)) error {
	path, err := f.check(path, false, true)
	if err != nil {
		return err
	}
	return watchNative(ctx, path, fn)
}

// PushTree unpacks a tar at dir and records the manifest Changes compares
// against. Entries may not escape dir, by path or through a symlink an
// earlier entry made. A push that fails (a tree over the link's limit, a
// sender gone, a bad entry) removes every path it created, so a stopped
// push leaves nothing; a path that was there before it is left as it is,
// even one it had already overwritten: it cannot be put back, and deleting
// someone's file is worse than leaving the newer one.
func (f *localFS) PushTree(ctx context.Context, dir string, r io.Reader) (err error) {
	dir, err = f.check(dir, true, true)
	if err != nil {
		return err
	}
	if err := unpack(ctx, dir, r, nil); err != nil {
		return err
	}
	m, _, err := stampTree(dir)
	if err != nil {
		return err
	}
	f.mu.Lock()
	if f.manifests == nil {
		f.manifests = map[string]map[string]fileStamp{}
	}
	f.manifests[dir] = m
	f.mu.Unlock()
	return nil
}

// unpack is PushTree's unpacking. refuse, when set (ApplyChanges), is
// asked about each entry first: a reason skips it, and a path that leaves
// dir is a refusal too (refuse is told, with a nil header), not the whole
// unpack's error.
func unpack(ctx context.Context, dir string, r io.Reader, refuse func(h *tar.Header, rel, why string) string) (err error) {
	var made []string // in creation order: parents before children
	defer func() {
		if err != nil {
			for i := len(made) - 1; i >= 0; i-- {
				_ = os.Remove(made[i])
			}
		}
	}()
	mkdirs := func(path string, perm fs.FileMode) error {
		var missing []string
		for p := path; ; p = filepath.Dir(p) {
			if _, serr := os.Stat(p); serr == nil {
				break
			} else if !errors.Is(serr, fs.ErrNotExist) {
				return serr
			}
			missing = append(missing, p)
			if filepath.Dir(p) == p {
				break
			}
		}
		for i := len(missing) - 1; i >= 0; i-- {
			mode := fs.FileMode(0o755)
			if i == 0 {
				mode = perm
			}
			merr := os.Mkdir(missing[i], mode)
			if errors.Is(merr, fs.ErrExist) {
				continue // made meanwhile, by someone else: not ours to remove
			}
			if merr != nil {
				return merr
			}
			made = append(made, missing[i])
		}
		return nil
	}
	if err := mkdirs(dir, 0o755); err != nil {
		return err
	}
	tr := tar.NewReader(ctxReader{ctx, r})
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		rel := filepath.Clean(h.Name)
		if rel == "." {
			continue
		}
		var perr error
		if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, "../") {
			perr = fmt.Errorf("isolation: tar entry %q leaves the tree: %w", h.Name, ErrDenied)
		} else {
			perr = noSymlinkParents(dir, rel)
		}
		if refuse != nil {
			why := ""
			if perr != nil {
				why = perr.Error()
			}
			if refuse(h, rel, why) != "" {
				continue
			}
		} else if perr != nil {
			return perr
		}
		target := filepath.Join(dir, rel)
		mode := fs.FileMode(h.Mode).Perm()
		switch h.Typeflag {
		case tar.TypeDir:
			if err := mkdirs(target, mode|0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := mkdirs(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			existed := exists(target)
			_ = os.Remove(target)
			out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
			if err != nil {
				return err
			}
			if !existed {
				made = append(made, target)
			}
			_, err = io.Copy(out, tr)
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
			_ = os.Chtimes(target, h.ModTime, h.ModTime)
		case tar.TypeSymlink:
			if err := mkdirs(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			existed := exists(target)
			_ = os.Remove(target)
			if err := os.Symlink(h.Linkname, target); err != nil {
				return err
			}
			if !existed {
				made = append(made, target)
			}
		default:
			// devices, fifos, hard links: not carried.
		}
	}
	return nil
}

// maxLinkHops is how many symlinks linkLeaves follows in one walk: the
// kernel's own bound (MAXSYMLINKS, 40), past which it is ELOOP.
const maxLinkHops = 40

// linkLeaves is why the symlink at rel under dir resolves out of dir or
// into a .git (unless git), "" when it does not: the path walked one
// component at a time with Lstat, each in-tree symlink followed (its
// target read from the tree, not a tar), as the kernel would resolve it.
// An absolute link on the way is refused (it leaves, or is not the box's
// to point through); a ".." after a name that does not exist is refused
// too (the kernel fails it now, and a later change that makes the name a
// link would make the climb real).
func linkLeaves(dir, rel string, git bool) string {
	return linkWalk{git: git}.leaves(dir, rel)
}

// linkWalk is one way of walking a link (linkLeaves is the strict one).
type linkWalk struct {
	git bool
	// lenient takes a ".." after a missing name as what the kernel makes
	// of it today, ENOENT: the walk of a link an earlier Apply wrote
	// (applylinks.go), which every later Apply that changes a name on its
	// path walks again, so the strict rule's "a later change" is covered.
	lenient bool
	// visit, when set, is told every path the walk Lstats (tree-relative)
	// and whether it was a symlink there.
	visit func(rel string, link bool)
	// index, when set, answers for the directories and links it holds
	// (one listing of the tree, applylinks.go), so the walks of many
	// links do not each Lstat the same prefixes; anything else is Lstat'd.
	index *treeIndex
}

// lstat is the type of dir/rel, as os.Lstat has it.
func (w linkWalk) lstat(dir, rel string) (fs.FileMode, error) {
	if w.index != nil {
		if m, ok := w.index.lstat(rel); ok {
			return m, nil
		}
	}
	fi, err := os.Lstat(filepath.Join(dir, rel))
	if err != nil {
		return 0, err
	}
	return fi.Mode(), nil
}

// readlink is the target of the symlink dir/rel.
func (w linkWalk) readlink(dir, rel string) (string, error) {
	if w.index != nil {
		return w.index.readlink(rel)
	}
	return os.Readlink(filepath.Join(dir, rel))
}

func (w linkWalk) leaves(dir, rel string) string {
	var cur []string
	queue := strings.Split(filepath.ToSlash(rel), "/")
	hops, missing := 0, false
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		switch {
		case c == "" || c == ".":
			continue
		case c == "..":
			if missing {
				if w.lenient {
					return "" // ENOENT: the kernel stops here
				}
				return "a symlink whose path climbs past a name that does not exist"
			}
			if len(cur) == 0 {
				return "a symlink that resolves out of the tree, through the links it names"
			}
			cur = cur[:len(cur)-1]
			continue
		case !w.git && strings.EqualFold(c, ".git"):
			return "a symlink that resolves into a .git"
		}
		if missing {
			cur = append(cur, c)
			continue
		}
		r := filepath.Join(append(cur, c)...)
		mode, err := w.lstat(dir, r)
		if w.visit != nil {
			w.visit(r, err == nil && mode&fs.ModeSymlink != 0)
		}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			missing = true
			cur = append(cur, c)
			continue
		case err != nil:
			return "" // ENOTDIR and the like: the kernel stops here too
		case mode&fs.ModeSymlink != 0:
			if hops++; hops > maxLinkHops {
				return fmt.Sprintf("a symlink chain longer than %d links", maxLinkHops)
			}
			t, err := w.readlink(dir, r)
			if err != nil {
				return "a symlink on the path cannot be read: " + err.Error()
			}
			if filepath.IsAbs(t) {
				return "a symlink that resolves through an absolute link (" + r + " -> " + t + ")"
			}
			queue = append(strings.Split(filepath.ToSlash(t), "/"), queue...)
		case mode.IsDir():
			cur = append(cur, c)
		default:
			if slices.ContainsFunc(queue, func(q string) bool { return q != "" && q != "." }) {
				return "" // a file in the middle: ENOTDIR
			}
			cur = append(cur, c)
		}
	}
	return ""
}

// exists is true when path is there (a dangling symlink included).
func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// noSymlinkParents refuses a path whose parent directories under dir
// include a symlink (an earlier entry could have pointed one outside).
func noSymlinkParents(dir, rel string) error {
	parts := strings.Split(filepath.Dir(rel), string(filepath.Separator))
	cur := dir
	for _, p := range parts {
		if p == "." || p == "" {
			continue
		}
		cur = filepath.Join(cur, p)
		fi, err := os.Lstat(cur)
		if err != nil {
			return nil // not there yet: MkdirAll makes a real directory
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("isolation: tar entry %q goes through the symlink %s: %w", rel, cur, ErrDenied)
		}
	}
	return nil
}

// stampTree is every non-directory under dir, as lstat sees it. A box
// process writes the tree while it is read, and anything it can make the
// reader block on is a Release that never returns (the review's FIFO swap):
// each directory is opened O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK, so one
// swapped for a FIFO or a link is an error, not an open that waits for a
// writer. A directory that cannot be read (a box's chmod 000) is listed in
// unreadable and skipped, never the whole walk's failure: what is under it
// is neither changed nor deleted (Changes). Names are read whole and the
// directory closed before its children are walked, so the walk holds one
// fd whatever the depth (a chain thousands deep).
func stampTree(dir string) (map[string]fileStamp, []string, error) {
	m := map[string]fileStamp{}
	var unreadable []string
	var walk func(rel string) error
	walk = func(rel string) error {
		names, err := readDirNoFollow(filepath.Join(dir, rel))
		if err != nil {
			if rel == "." {
				return err
			}
			unreadable = append(unreadable, rel)
			return nil
		}
		for _, n := range names {
			r := filepath.Join(rel, n)
			fi, err := os.Lstat(filepath.Join(dir, r))
			if err != nil {
				continue // gone meanwhile
			}
			if fi.IsDir() {
				if err := walk(r); err != nil {
					return err
				}
				continue
			}
			m[r] = fileStamp{size: fi.Size(), mtime: fi.ModTime().UnixNano(), mode: fi.Mode()}
		}
		return nil
	}
	if err := walk("."); err != nil {
		return nil, nil, err
	}
	return m, unreadable, nil
}

// readDirNoFollow is path's entry names, read through an fd that never
// waits (O_NONBLOCK) and is never a link's target (O_NOFOLLOW).
func readDirNoFollow(path string) ([]string, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	names, err := f.Readdirnames(-1)
	sort.Strings(names)
	return names, err
}

// underRel is whether rel (relative) is one of dirs or inside one.
func underRel(rel string, dirs []string) bool {
	for _, d := range dirs {
		if rel == d || strings.HasPrefix(rel, d+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// Changes writes a tar of what differs from the last PushTree to dir,
// leaving out what the agent itself rendered there (addRendered: a
// workspace's lease files). Everything in
// the tar is box-written and read while the box may still be writing: a
// changed file is opened O_NOFOLLOW|O_NONBLOCK and carried only when the
// fd is still the regular file lstat saw (same dev and inode), at the size
// fstat gives when opened, cut or zero-padded to it (a file that grows or
// shrinks during the copy cannot break the tar); anything else (a FIFO, a
// link, a device swapped in) is left out, as a non-regular file always
// was. Nothing the box does to a file fails the whole call.
func (f *localFS) Changes(ctx context.Context, dir string, w io.Writer) ([]string, error) {
	dir, err := f.check(dir, false, true)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	base := f.manifests[dir]
	skip := map[string]bool{}
	for p := range f.rendered {
		if rel, err := filepath.Rel(dir, p); err == nil && !strings.HasPrefix(rel, "..") {
			skip[rel] = true
		}
	}
	f.mu.Unlock()
	now, unreadable, err := stampTree(dir)
	if err != nil {
		return nil, notFound(err)
	}
	var changed, deleted []string
	for rel, st := range now {
		if old, ok := base[rel]; (!ok || old != st) && !skip[rel] {
			changed = append(changed, rel)
		}
	}
	for rel := range base {
		if _, ok := now[rel]; !ok && !skip[rel] && !underRel(rel, unreadable) {
			deleted = append(deleted, rel)
		}
	}
	sort.Strings(changed)
	sort.Strings(deleted)
	tw := tar.NewWriter(w)
	for _, rel := range changed {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := addChanged(tw, dir, rel); err != nil {
			return nil, err
		}
	}
	return deleted, tw.Close()
}

// addChanged writes rel's entry to tw, or nothing when it is no longer a
// regular file or a link. Its error is the tar's (the writer's) only.
func addChanged(tw *tar.Writer, dir, rel string) error {
	fi, err := os.Lstat(filepath.Join(dir, rel))
	if err != nil {
		return nil
	}
	return addChangedStat(tw, dir, rel, fi)
}

// addChangedStat is addChanged with rel's lstat taken: whatever is at rel
// by the time it is opened is checked against fi.
func addChangedStat(tw *tar.Writer, dir, rel string, fi fs.FileInfo) error {
	full := filepath.Join(dir, rel)
	if fi.Mode()&fs.ModeSymlink != 0 {
		link, err := os.Readlink(full)
		if err != nil {
			return nil
		}
		h, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return nil
		}
		h.Name = filepath.ToSlash(rel)
		return tw.WriteHeader(h)
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	fd, err := syscall.Open(full, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	fh := os.NewFile(uintptr(fd), full)
	defer fh.Close()
	ofi, err := fh.Stat()
	if err != nil || !ofi.Mode().IsRegular() || !os.SameFile(fi, ofi) {
		return nil // swapped between the lstat and the open
	}
	h, err := tar.FileInfoHeader(ofi, "")
	if err != nil {
		return nil
	}
	h.Name = filepath.ToSlash(rel)
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	// A read error mid-file, or a file that shrank: the header is
	// written, so the entry is finished with zeros. A tar write error
	// fails the padding too, and is returned.
	n, _ := io.CopyN(tw, fh, h.Size)
	if n < h.Size {
		_, err = io.CopyN(tw, zeroReader{}, h.Size-n)
		return err
	}
	return nil
}

// zeroReader reads zeros: the rest of an entry whose file shrank.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// ApplyOptions are ApplyChangesWith's.
type ApplyOptions struct {
	// Git lets entries in a .git (any path with a component named .git,
	// any case: the tree's repository, a nested one, a submodule's gitfile)
	// land, and be deleted. Off, they are refused: a box that writes
	// .git/hooks/pre-commit or .git/config, or a nested repository's
	// config, names code the host's git runs next (gitro.go). An engine
	// that pushed a whole repository, .git included, and wants the box's
	// commits back sets it, and takes on what it lets in.
	Git bool
	// OnRefused, when set, is told each refused entry (its path, why) and
	// the apply goes on with no error for it. Unset, the refusals are
	// returned as one *RefusedChangesError once everything else landed.
	OnRefused func(path, why string)
	// MaxTreeLinks bounds the symlinks already in the tree that an apply
	// walks again (applylinks.go); 0 = 50000. Over it, every symlink the
	// apply wrote is refused (removed) instead: the walk that would show
	// it composes with none of them was not made.
	MaxTreeLinks int
}

// RefusedChange is one entry ApplyChangesWith did not write.
type RefusedChange struct {
	Path string `json:"path"`
	Why  string `json:"why"`
	// Where is the pushed tree it was in, set in CleanupReport.Refused
	// (a box can hold several); nil in an apply's own refusals, which are
	// one tree's.
	Where *TreeRef `json:"where,omitempty"`
}

// refusedTar is a changes tar that comes with entries already refused
// upstream: a profiled box's never-negotiable drops (profileApply), or the
// same carried over a link (host.apply's Refused).
type refusedTar struct {
	io.Reader
	refused []RefusedChange
}

// withRefused is r carrying refused, r itself when there are none.
func withRefused(r io.Reader, refused []RefusedChange) io.Reader {
	if len(refused) == 0 {
		return r
	}
	return &refusedTar{Reader: r, refused: refused}
}

// RefusedOf is the entries refused before the changes tar r reached an
// Apply (ReleaseOptions.Apply's reader, unwrapped): under a profile the
// host drops .git entries, links out of the tree or into a .git, and .git
// deletions whatever the engine's ApplyOptions say, so they are not in the
// tar. ApplyChangesWith reports them itself; an Apply that writes the tar
// some other way reads them here. Nil for any other reader.
func RefusedOf(r io.Reader) []RefusedChange {
	if rt, ok := r.(*refusedTar); ok {
		return slices.Clone(rt.refused)
	}
	return nil
}

// RefusedChangesError is every entry an apply refused; the rest landed.
// errors.Is(err, ErrDenied) holds.
type RefusedChangesError struct{ Refused []RefusedChange }

func (e *RefusedChangesError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "isolation: %d change(s) refused", len(e.Refused))
	for i, r := range e.Refused {
		if i == 8 {
			fmt.Fprintf(&b, "; and %d more", len(e.Refused)-i)
			break
		}
		fmt.Fprintf(&b, "; %s: %s", r.Path, r.Why)
	}
	return b.String()
}

func (e *RefusedChangesError) Unwrap() error { return ErrDenied }

// gitComponent is whether rel has a path component named .git (any case:
// macOS's file system folds it, and git refuses .GIT for that reason).
func gitComponent(rel string) bool {
	for _, c := range strings.Split(filepath.ToSlash(rel), "/") {
		if strings.EqualFold(c, ".git") {
			return true
		}
	}
	return false
}

// ApplyChanges is ApplyChangesWith with no options: .git entries refused,
// refusals returned as an error after the rest landed.
func ApplyChanges(dir string, tarStream io.Reader, deleted []string) error {
	return ApplyChangesWith(dir, tarStream, deleted, ApplyOptions{})
}

// ApplyChangesWith writes a Changes tar and its deletions into a local dir:
// the usual ReleaseOptions.Apply for a session's worktree. Everything in
// them is BOX-AUTHORED: what a process in the box chose to leave in its
// tree, landing on the host as the owner. So, beyond PushTree's confinement
// (no entry outside dir, none through a symlink), it refuses: a symlink
// whose target is absolute or leaves dir (bin/app -> ~/.bashrc made the
// next write to bin/app the owner's shell rc) or points into a .git; any
// entry or deletion in a .git unless opts.Git; and a deletion of dir
// itself ("."). Links are judged as resolved on the tree, too: one of
// this apply's that leaves through other links is removed, and so is one
// that a link ALREADY in the tree goes through to leave (an earlier
// apply's, perhaps another box's: applylinks.go), or that older link when
// a directory this apply made is what turned it. A refusal skips that
// entry only; the rest land. Entries
// the host already refused (a profiled box's, RefusedOf(tarStream)) are
// reported the same way, to OnRefused or in the *RefusedChangesError.
func ApplyChangesWith(dir string, tarStream io.Reader, deleted []string, opts ApplyOptions) error {
	var refused []RefusedChange
	refuse := func(path, why string) {
		if opts.OnRefused != nil {
			opts.OnRefused(path, why)
			return
		}
		refused = append(refused, RefusedChange{Path: path, Why: why})
	}
	// What the host refused before the tar got here (RefusedOf) is this
	// apply's to report, the same as its own: the engine asked to be told.
	for _, r := range RefusedOf(tarStream) {
		refuse(r.Path, r.Why)
	}
	ch := newApplyLinks(dir) // the symlinks written, the names made: walked once all are
	check := func(h *tar.Header, rel, why string) string {
		defer func() {
			if why == "" {
				ch.note(h, rel)
			}
		}()
		switch {
		case why != "":
		case !opts.Git && gitComponent(rel):
			why = "an entry in a .git (ApplyOptions.Git lets it in)"
		case h.Typeflag == tar.TypeSymlink:
			t := h.Linkname
			if filepath.IsAbs(t) {
				why = "a symlink to an absolute path (" + t + ")"
				break
			}
			to := filepath.Join(filepath.Dir(rel), t)
			if to == ".." || strings.HasPrefix(to, "../") {
				why = "a symlink out of the tree (" + t + ")"
			} else if !opts.Git && gitComponent(to) {
				why = "a symlink into a .git (" + t + ")"
			}
		}
		if why != "" {
			refuse(h.Name, why)
		}
		return why
	}
	if err := unpack(context.Background(), dir, tarStream, check); err != nil {
		return err
	}
	// Each link's text was judged alone; a chain of them is judged now, on
	// the tree as written (s -> "." and bin/app -> "../s/../x" are each in
	// the tree as text, and bin/app resolves past it), and with them every
	// link already in the tree whose path this apply changed (applylinks.go).
	if err := ch.recheck(opts.Git, opts.MaxTreeLinks, refuse); err != nil {
		return err
	}
	for _, rel := range deleted {
		rel = filepath.Clean(rel)
		switch {
		case rel == "." || rel == "" || rel == string(filepath.Separator):
			refuse(rel, "a deletion of the tree itself")
			continue
		case filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, "../"):
			refuse(rel, "a deleted path that leaves the tree")
			continue
		case !opts.Git && gitComponent(rel):
			refuse(rel, "a deletion in a .git (ApplyOptions.Git lets it in)")
			continue
		}
		if err := noSymlinkParents(dir, rel); err != nil {
			refuse(rel, err.Error())
			continue
		}
		if err := os.Remove(filepath.Join(dir, rel)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if len(refused) > 0 {
		return &RefusedChangesError{Refused: refused}
	}
	return nil
}
