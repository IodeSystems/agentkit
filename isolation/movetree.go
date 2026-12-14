package isolation

// The box agent's half of a workspace move (move.go): reading a tree out
// of the old box whole, and writing it into the new one with the old
// one's manifest carried, so the new box's Changes still reports what
// changed since the ORIGINAL PushTree.
//
// Two calls, both the host agent's only (ownerOnly: a box agent's one link
// is its host agent; a box handle served by ServeHost has no treeMover, so
// a client never reaches them):
//
//   - tree.export {dir, files, stream}: what differs from the last PushTree
//     to dir (changed, deleted; pushed false when there was none) and, with
//     files, a tar of every regular file and link under dir on the stream,
//     then every empty directory (a tree's structure matters to builds;
//     the agent's rendered files, a lease's .env.local, never are). The lists come back in the answer, so
//     a caller that must judge entries by them while it reads the tar asks
//     once without files first.
//   - tree.import {dir, pushed, changed, deleted, stream}: the tar unpacked
//     at dir (stream 0: none, the dir is the same host directory in both
//     boxes), then, when pushed, the manifest Changes compares against
//     rebuilt from what is on disk now: each changed path left out of it
//     (so it is reported changed) and each deleted one put in as a stamp no
//     file has (so it is reported deleted). The answer is a digest of what
//     landed, read back from the disk, which the host compares with the one
//     it computed from what it sent.
//
// Everything in the tar is box-authored (the old box wrote it). The host
// filters it before it gets here (move.go: Apply's refusals), and the
// unpack here is PushTree's: no entry out of dir, none through a symlink.

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// treeExportParams are tree.export's.
type treeExportParams struct {
	Dir      string `json:"dir"`
	Files    bool   `json:"files,omitempty"`
	Stream   uint64 `json:"stream,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

// treeState is a tree's state against its last PushTree.
type treeState struct {
	// Pushed is whether dir has a manifest (a PushTree to it).
	Pushed bool `json:"pushed,omitempty"`
	// Changed is every path added or changed since; Deleted every one gone.
	Changed []string `json:"changed,omitempty"`
	Deleted []string `json:"deleted,omitempty"`
}

// treeImportParams are tree.import's.
type treeImportParams struct {
	Dir      string   `json:"dir"`
	Pushed   bool     `json:"pushed,omitempty"`
	Changed  []string `json:"changed,omitempty"`
	Deleted  []string `json:"deleted,omitempty"`
	Stream   uint64   `json:"stream,omitempty"`
	Encoding string   `json:"encoding,omitempty"`
}

// treeImportResult is what landed: the files and links unpacked, and the
// digest of them as read back (treeDigest).
type treeImportResult struct {
	Entries int    `json:"entries"`
	Bytes   int64  `json:"bytes"`
	Digest  string `json:"digest"`
}

// treeMover is a served Tree that can export and import whole trees: a
// box agent's LocalScope (its localFS).
type treeMover interface {
	exportTree(ctx context.Context, dir string, files bool, w io.Writer) (treeState, error)
	importTree(ctx context.Context, in treeImportParams, r io.Reader) (treeImportResult, error)
}

// goneStamp is a manifest entry no file has: a path deleted in the old box
// stays deleted in the new one's Changes.
var goneStamp = fileStamp{size: -1}

// exportTree is tree.export at the box agent.
func (f *localFS) exportTree(ctx context.Context, dir string, files bool, w io.Writer) (treeState, error) {
	dir, err := f.check(dir, false, true)
	if err != nil {
		return treeState{}, err
	}
	f.mu.Lock()
	base, pushed := f.manifests[dir]
	skip := map[string]bool{}
	for p := range f.rendered {
		if rel, err := filepath.Rel(dir, p); err == nil && !strings.HasPrefix(rel, "..") {
			skip[rel] = true
		}
	}
	f.mu.Unlock()
	now, unreadable, err := stampTree(dir)
	if err != nil {
		return treeState{}, notFound(err)
	}
	st := treeState{Pushed: pushed}
	all := make([]string, 0, len(now))
	for rel, s := range now {
		if skip[rel] {
			continue
		}
		all = append(all, rel)
		if old, ok := base[rel]; pushed && (!ok || old != s) {
			st.Changed = append(st.Changed, rel)
		}
	}
	for rel := range base {
		if _, ok := now[rel]; !ok && !skip[rel] && !underRel(rel, unreadable) {
			st.Deleted = append(st.Deleted, rel)
		}
	}
	sort.Strings(all)
	sort.Strings(st.Changed)
	sort.Strings(st.Deleted)
	if !files {
		return st, nil
	}
	tw := tar.NewWriter(w)
	for _, rel := range all {
		if err := ctx.Err(); err != nil {
			return treeState{}, err
		}
		if err := addChanged(tw, dir, rel); err != nil {
			return treeState{}, err
		}
	}
	// Empty directories, after the files: a tree's structure is part of
	// it (a build's output dir, a package's placeholder), and a directory
	// with anything in it is made by its entries' unpack anyway.
	for _, rel := range emptyDirs(dir) {
		if err := ctx.Err(); err != nil {
			return treeState{}, err
		}
		fi, err := os.Lstat(filepath.Join(dir, rel))
		if err != nil || !fi.IsDir() {
			continue // gone or swapped meanwhile
		}
		if err := tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(rel) + "/", Typeflag: tar.TypeDir, Mode: int64(fi.Mode().Perm()), ModTime: fi.ModTime()}); err != nil {
			return treeState{}, err
		}
	}
	return st, tw.Close()
}

// emptyDirs is every directory under dir (not dir) with no entry at all,
// sorted, read as stampTree reads (never through a link, never waiting:
// readDirNoFollow). A directory that cannot be read is not listed.
func emptyDirs(dir string) []string {
	var out []string
	var walk func(rel string)
	walk = func(rel string) {
		names, err := readDirNoFollow(filepath.Join(dir, rel))
		if err != nil {
			return
		}
		if len(names) == 0 && rel != "." {
			out = append(out, rel)
			return
		}
		for _, n := range names {
			r := filepath.Join(rel, n)
			if fi, err := os.Lstat(filepath.Join(dir, r)); err == nil && fi.IsDir() {
				walk(r)
			}
		}
	}
	walk(".")
	sort.Strings(out)
	return out
}

// importTree is tree.import at the box agent.
func (f *localFS) importTree(ctx context.Context, in treeImportParams, r io.Reader) (treeImportResult, error) {
	dir, err := f.check(in.Dir, true, true)
	if err != nil {
		return treeImportResult{}, err
	}
	var got []string
	if r != nil {
		err := unpack(ctx, dir, r, func(h *tar.Header, rel, why string) string {
			if why == "" && (h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeDir) {
				got = append(got, rel)
			}
			return why
		})
		if err != nil {
			return treeImportResult{}, err
		}
	} else if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		// A tree moved by reference must be there, the same directory.
		return treeImportResult{}, fmt.Errorf("isolation: move: %s is not a directory in the new box: %w", in.Dir, ErrNotFound)
	}
	var d treeDigest
	for _, rel := range got {
		if err := d.addFile(dir, rel); err != nil {
			return treeImportResult{}, err
		}
	}
	if in.Pushed {
		m, _, err := stampTree(dir)
		if err != nil {
			return treeImportResult{}, err
		}
		for _, c := range in.Changed {
			delete(m, filepath.Clean(c))
		}
		for _, del := range in.Deleted {
			if _, there := m[filepath.Clean(del)]; !there {
				m[filepath.Clean(del)] = goneStamp
			}
		}
		f.mu.Lock()
		if f.manifests == nil {
			f.manifests = map[string]map[string]fileStamp{}
		}
		f.manifests[dir] = m
		f.mu.Unlock()
	}
	return d.result(), nil
}

// treeDigest is a tree's files, links and empty directories as one value:
// per entry (sorted by path) its path, its type and the sha256 of its
// content (a link: its target; a directory: nothing). The host sums what it sends, the new box what it unpacked, read
// back from the disk; equal, the tree landed whole.
type treeDigest struct {
	lines []string
	bytes int64
}

func (d *treeDigest) add(rel string, typ byte, sum string, size int64) {
	d.lines = append(d.lines, filepath.ToSlash(filepath.Clean(rel))+"\x00"+string(typ)+"\x00"+sum)
	d.bytes += size
}

// addEntry sums one tar entry as it is read (the host's side).
func (d *treeDigest) addEntry(h *tar.Header, body io.Reader) error {
	switch h.Typeflag {
	case tar.TypeReg:
		s := sha256.New()
		n, err := io.Copy(s, body)
		if err != nil {
			return err
		}
		d.add(h.Name, tar.TypeReg, hex.EncodeToString(s.Sum(nil)), n)
	case tar.TypeSymlink:
		d.add(h.Name, tar.TypeSymlink, h.Linkname, 0)
	case tar.TypeDir:
		d.add(h.Name, tar.TypeDir, "", 0)
	}
	return nil
}

// addFile sums rel under dir as it is on disk (the new box's side), never
// through a link.
func (d *treeDigest) addFile(dir, rel string) error {
	p := filepath.Join(dir, rel)
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		d.add(rel, tar.TypeDir, "", 0)
		return nil
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		t, err := os.Readlink(p)
		if err != nil {
			return err
		}
		d.add(rel, tar.TypeSymlink, t, 0)
		return nil
	}
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: p, Err: err}
	}
	fh := os.NewFile(uintptr(fd), p)
	defer fh.Close()
	s := sha256.New()
	n, err := io.Copy(s, fh)
	if err != nil {
		return err
	}
	d.add(rel, tar.TypeReg, hex.EncodeToString(s.Sum(nil)), n)
	return nil
}

func (d *treeDigest) result() treeImportResult {
	sort.Strings(d.lines)
	s := sha256.New()
	for _, l := range d.lines {
		s.Write([]byte(l))
		s.Write([]byte{'\n'})
	}
	return treeImportResult{Entries: len(d.lines), Bytes: d.bytes, Digest: hex.EncodeToString(s.Sum(nil))}
}

// treeMove serves tree.export and tree.import (serve.go).
func (s *server) treeMove(ctx context.Context, p *Peer, method string, raw json.RawMessage) (any, error) {
	tm, ok := s.cfg.Tree.(treeMover)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
	}
	if method == "tree.export" {
		var in treeExportParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if err := checkEncoding(in.Encoding); err != nil {
			return nil, err
		}
		if err := s.gate(ctx, p, method, in.Dir, nil); err != nil {
			return nil, err
		}
		if !in.Files {
			return tm.exportTree(ctx, in.Dir, false, io.Discard)
		}
		st := p.AcceptStream(in.Stream, false)
		w := treeWriter(st, in.Encoding)
		out, err := tm.exportTree(ctx, in.Dir, true, w)
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		_ = st.CloseWithError(err)
		return out, err
	}
	var in treeImportParams
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	if err := checkEncoding(in.Encoding); err != nil {
		return nil, err
	}
	if err := s.gate(ctx, p, method, in.Dir, nil); err != nil {
		return nil, err
	}
	if in.Stream == 0 {
		return tm.importTree(ctx, in, nil)
	}
	st := p.AcceptStream(in.Stream, false)
	defer st.Close()
	tr, err := treeReader(st, in.Encoding, p.cfg.link)
	if err != nil {
		return nil, err
	}
	out, err := tm.importTree(ctx, in, tr)
	if lerr := tr.limitErr(); lerr != nil {
		return nil, lerr
	}
	return out, err
}

// treeExport is tree.export from the host agent's side: the state, and
// with files the tar written to w (bounded by this end's link limits).
func (r *RemoteScope) treeExport(ctx context.Context, dir string, files bool, w io.Writer) (treeState, error) {
	c := r.c()
	if c.err != nil {
		return treeState{}, c.err
	}
	var out treeState
	if !files {
		return out, r.call(ctx, "tree.export", treeExportParams{Dir: dir}, &out)
	}
	enc := treeEncoding(c.p)
	st := c.p.OpenStream(false)
	defer st.Close()
	copied := make(chan error, 1)
	go func() {
		tr, err := treeReader(st, enc, c.p.cfg.link)
		if err == nil {
			_, err = io.Copy(w, tr)
		}
		if err != nil {
			st.Close()
		}
		copied <- err
	}()
	err := r.call(ctx, "tree.export", treeExportParams{Dir: dir, Files: true, Stream: st.ID(), Encoding: enc}, &out)
	if err != nil {
		st.Close()
		if cerr := <-copied; errors.Is(cerr, ErrTreeLimit) {
			return treeState{}, cerr
		}
		return treeState{}, err
	}
	if cerr := <-copied; cerr != nil {
		return treeState{}, cerr
	}
	return out, nil
}

// treeImport is tree.import from the host agent's side; tar nil sends no
// stream (a tree moved by reference: only its manifest).
func (r *RemoteScope) treeImport(ctx context.Context, in treeImportParams, tarStream io.Reader) (treeImportResult, error) {
	c := r.c()
	if c.err != nil {
		return treeImportResult{}, c.err
	}
	var out treeImportResult
	if tarStream == nil {
		in.Stream, in.Encoding = 0, ""
		return out, r.call(ctx, "tree.import", in, &out)
	}
	in.Encoding = treeEncoding(c.p)
	st := c.p.OpenStream(false)
	defer st.Close()
	go func() {
		w := treeWriter(st, in.Encoding)
		_, err := io.Copy(w, ctxReader{ctx, tarStream})
		if err == nil {
			err = w.Close()
		}
		if err != nil {
			_ = st.CloseWithError(err)
			return
		}
		_ = st.CloseWrite()
	}()
	in.Stream = st.ID()
	return out, r.call(ctx, "tree.import", in, &out)
}
