package isolation

// What a move may carry of a box's tree that the never-allowed rules
// refuse (move.go: an entry in a .git, a link that is absolute, leaves the
// tree or points into a .git): only what the HOST pushed, unchanged. The
// host keeps its own record of each such entry as it pushed it (its type,
// the sha256 of its content or its link target, its exec bit), per box,
// and a move compares every copied entry the rules refuse with it.
//
// Before (security review 4, M2), the move asked A's box agent which
// entries had changed since the push and judged only those: an agent the
// box had replaced or confused (it runs in the box) could list a
// box-written .git/hooks/pre-commit or an escaping link as unchanged, and
// it went to B as pristine. Now nothing the agent says about an entry
// decides whether it is carried: the rules run on every entry of the tar,
// and the exception is the host's record, compared with the bytes the
// box sends.
//
// The record is kept in memory, at most pristineMax entries per box: an
// entry past it is not recorded, and a move refuses it (it is not carried;
// A's release still reports it). It is not carried by a handover: a moved
// box's successor has no record, so its next move carries none of a
// pushed tree's .git (refused, reported: never laundered).

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
)

// pristineMax bounds the record per box.
const pristineMax = 1 << 20

// pristineEntry is one pushed entry the never-allowed rules would refuse.
type pristineEntry struct {
	typ  byte
	sum  string // sha256 hex of a file's content; a link's target
	exec bool
}

// pristineKey is an entry's record key: its path in the box.
func pristineKey(dir, name string) string {
	return filepath.Join(filepath.Clean(dir), filepath.Clean(name))
}

// recordsPristine reports whether an entry is one the record keeps: one
// the never-allowed rules could refuse whatever tree it is read under
// (in a .git by its whole path, or any link).
func recordsPristine(key string, h *tar.Header) bool {
	return gitComponent(key) || h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink
}

// pushRecorder reads a copy of a push's tar as the box agent reads it and
// keeps the entries recordsPristine names. wrap is the reader to send
// (the tar, teed); done, after the push, is the record (nil when the push
// failed or the tar did not parse: nothing is recorded).
type pushRecorder struct {
	pw  *io.PipeWriter
	out chan map[string]pristineEntry
}

func newPushRecorder(dir string, in io.Reader) (*pushRecorder, io.Reader) {
	pr, pw := io.Pipe()
	r := &pushRecorder{pw: pw, out: make(chan map[string]pristineEntry, 1)}
	go func() {
		m := map[string]pristineEntry{}
		ok := func() bool {
			tr := tar.NewReader(pr)
			for {
				h, err := tr.Next()
				if err == io.EOF {
					return true
				}
				if err != nil {
					return false
				}
				key := pristineKey(dir, h.Name)
				if !recordsPristine(key, h) || len(m) >= pristineMax {
					continue
				}
				e, err := pristineOf(h, tr)
				if err != nil {
					return false
				}
				m[key] = e
			}
		}()
		_, _ = io.Copy(io.Discard, pr) // never block the push
		if !ok {
			m = nil
		}
		r.out <- m
	}()
	return r, io.TeeReader(in, pw)
}

// done ends the copy and is the record; failed: the push did not land.
func (r *pushRecorder) done(failed bool) map[string]pristineEntry {
	_ = r.pw.Close()
	m := <-r.out
	if failed {
		return nil
	}
	return m
}

// pristineOf is h's record entry, its body read from body.
func pristineOf(h *tar.Header, body io.Reader) (pristineEntry, error) {
	e := pristineEntry{typ: h.Typeflag, exec: h.Mode&0o100 != 0}
	switch h.Typeflag {
	case tar.TypeSymlink, tar.TypeLink:
		e.sum = h.Linkname
		e.exec = false
	case tar.TypeReg:
		s := sha256.New()
		if _, err := io.Copy(s, body); err != nil {
			return pristineEntry{}, err
		}
		e.sum = hex.EncodeToString(s.Sum(nil))
	case tar.TypeDir:
		e.exec = false
	}
	return e, nil
}

// recordPushed adds a push's record to b's.
func (b *localBox) recordPushed(m map[string]pristineEntry) {
	if len(m) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pristine == nil {
		b.pristine = map[string]pristineEntry{}
	}
	for k, e := range m {
		if _, there := b.pristine[k]; there || len(b.pristine) < pristineMax {
			b.pristine[k] = e
		}
	}
}

// pristineFor is b's record of key.
func (b *localBox) pristineFor(key string) (pristineEntry, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.pristine[key]
	return e, ok
}

// spooledBody is a tar entry's body, held until it is judged: in memory
// up to spoolMem, else in a temp file under dir (removed by close).
type spooledBody struct {
	mem  []byte
	f    *os.File
	size int64
	sum  string
}

const spoolMem = 1 << 20

// spoolBody reads body whole, summing it.
func spoolBody(dir string, body io.Reader) (*spooledBody, error) {
	s := sha256.New()
	var buf bytes.Buffer
	n, err := io.CopyN(io.MultiWriter(&buf, s), body, spoolMem+1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	sp := &spooledBody{size: n}
	if n <= spoolMem {
		sp.mem = buf.Bytes()
		sp.sum = hex.EncodeToString(s.Sum(nil))
		return sp, nil
	}
	f, err := os.CreateTemp(dir, "move-spool-")
	if err != nil {
		return nil, err
	}
	_ = os.Remove(f.Name()) // gone with the fd
	sp.f = f
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		return nil, err
	}
	m, err := io.Copy(io.MultiWriter(f, s), body)
	if err != nil {
		f.Close()
		return nil, err
	}
	sp.size += m
	sp.sum = hex.EncodeToString(s.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	return sp, nil
}

// reader is the body again.
func (sp *spooledBody) reader() io.Reader {
	if sp.f != nil {
		return sp.f
	}
	return bytes.NewReader(sp.mem)
}

func (sp *spooledBody) close() {
	if sp != nil && sp.f != nil {
		_ = sp.f.Close()
	}
}

// pristineMatches: the entry h (its body sp, for a file) is exactly what
// the host pushed at key.
func pristineMatches(e pristineEntry, h *tar.Header, sp *spooledBody) bool {
	if e.typ != h.Typeflag {
		return false
	}
	switch h.Typeflag {
	case tar.TypeSymlink, tar.TypeLink:
		return e.sum == h.Linkname
	case tar.TypeReg:
		return sp != nil && e.sum == sp.sum && e.exec == (h.Mode&0o100 != 0)
	case tar.TypeDir:
		return true
	}
	return false
}
