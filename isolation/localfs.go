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
		if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, "../") {
			return fmt.Errorf("isolation: tar entry %q leaves the tree: %w", h.Name, ErrDenied)
		}
		target := filepath.Join(dir, rel)
		if err := noSymlinkParents(dir, rel); err != nil {
			return err
		}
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
	m, err := stampTree(dir)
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

func stampTree(dir string) (map[string]fileStamp, error) {
	m := map[string]fileStamp{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		m[rel] = fileStamp{size: fi.Size(), mtime: fi.ModTime().UnixNano(), mode: fi.Mode()}
		return nil
	})
	return m, err
}

// Changes writes a tar of what differs from the last PushTree to dir.
func (f *localFS) Changes(ctx context.Context, dir string, w io.Writer) ([]string, error) {
	dir, err := f.check(dir, false, true)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	base := f.manifests[dir]
	f.mu.Unlock()
	now, err := stampTree(dir)
	if err != nil {
		return nil, notFound(err)
	}
	var changed, deleted []string
	for rel, st := range now {
		if old, ok := base[rel]; !ok || old != st {
			changed = append(changed, rel)
		}
	}
	for rel := range base {
		if _, ok := now[rel]; !ok {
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
		full := filepath.Join(dir, rel)
		fi, err := os.Lstat(full)
		if err != nil {
			continue
		}
		link := ""
		if fi.Mode()&fs.ModeSymlink != 0 {
			link, _ = os.Readlink(full)
		} else if !fi.Mode().IsRegular() {
			continue
		}
		h, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return nil, err
		}
		h.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if fi.Mode().IsRegular() {
			fh, err := os.Open(full)
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(tw, fh)
			fh.Close()
			if err != nil {
				return nil, err
			}
		}
	}
	return deleted, tw.Close()
}

// ApplyChanges writes a Changes tar and its deletions into a local dir: the
// usual ReleaseOptions.Apply for a session's worktree. Entries are confined
// to dir as PushTree's are.
func ApplyChanges(dir string, tarStream io.Reader, deleted []string) error {
	f := &localFS{}
	if err := f.PushTree(context.Background(), dir, tarStream); err != nil {
		return err
	}
	for _, rel := range deleted {
		rel = filepath.Clean(rel)
		if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, "../") {
			return fmt.Errorf("isolation: deleted path %q leaves the tree: %w", rel, ErrDenied)
		}
		if err := noSymlinkParents(dir, rel); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(dir, rel)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
