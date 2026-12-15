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
// The record is hashes only: an entry's key is the sha256 of its path in
// the box, its value the sha256 of its type, exec bit and content sum (a
// file's sha256, a link's target), so 64 bytes an entry whatever the path
// and whatever the file. It is kept in memory, at most pristineMax entries
// per box: an entry past it is not recorded, and a move refuses it (it is
// not carried; A's release still reports it).
//
// A keep-boxes handover carries it (BoxHandover.Pristine: the pairs
// concatenated, sorted by key, at most pristineCarryMax of them), so the
// successor's next move carries a pushed tree's .git as this process's
// would have. Past the cap the rest is dropped, and a move in the
// successor refuses what was dropped (reported, never laundered): the
// same fail-closed answer as an entry past pristineMax. A carry that does
// not parse is dropped whole.

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// pristineMax bounds the record per box (64 MiB of pairs at most).
const pristineMax = 1 << 20

// pristineCarryMax bounds the record a handover carries per box: 8 MiB of
// pairs (about 11 MiB in the handover's JSON), the size of a pushed
// repository's .git with 131072 loose entries.
const pristineCarryMax = 1 << 17

// pristineEntry is one pushed entry the never-allowed rules would refuse:
// the sha256 of its type, exec bit and content sum (pristineDigest).
type pristineEntry [sha256.Size]byte

// pristineKey is an entry's record key: the sha256 of its path in the box.
type pristineKey [sha256.Size]byte

// pristinePath is an entry's path in the box: dir and its tar name.
func pristinePath(dir, name string) string {
	return filepath.Join(filepath.Clean(dir), filepath.Clean(name))
}

// pristineKeyOf is the record key of the entry name in dir.
func pristineKeyOf(dir, name string) pristineKey {
	return sha256.Sum256([]byte(pristinePath(dir, name)))
}

// pristineDigest is the record value of an entry: its type, exec bit and
// content sum (a file's sha256 hex, a link's target, "" otherwise).
func pristineDigest(typ byte, exec bool, sum string) pristineEntry {
	x := byte(0)
	if exec {
		x = 1
	}
	return sha256.Sum256(append([]byte{typ, x}, sum...))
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
	out chan map[pristineKey]pristineEntry
}

func newPushRecorder(dir string, in io.Reader) (*pushRecorder, io.Reader) {
	pr, pw := io.Pipe()
	r := &pushRecorder{pw: pw, out: make(chan map[pristineKey]pristineEntry, 1)}
	go func() {
		m := map[pristineKey]pristineEntry{}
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
				if !recordsPristine(pristinePath(dir, h.Name), h) || len(m) >= pristineMax {
					continue
				}
				e, err := pristineOf(h, tr)
				if err != nil {
					return false
				}
				m[pristineKeyOf(dir, h.Name)] = e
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
func (r *pushRecorder) done(failed bool) map[pristineKey]pristineEntry {
	_ = r.pw.Close()
	m := <-r.out
	if failed {
		return nil
	}
	return m
}

// pristineOf is h's record entry, its body read from body.
func pristineOf(h *tar.Header, body io.Reader) (pristineEntry, error) {
	exec, sum := h.Mode&0o100 != 0, ""
	switch h.Typeflag {
	case tar.TypeSymlink, tar.TypeLink:
		exec, sum = false, h.Linkname
	case tar.TypeReg:
		s := sha256.New()
		if _, err := io.Copy(s, body); err != nil {
			return pristineEntry{}, err
		}
		sum = hex.EncodeToString(s.Sum(nil))
	case tar.TypeDir:
		exec = false
	}
	return pristineDigest(h.Typeflag, exec, sum), nil
}

// recordPushed adds a push's record to b's.
func (b *localBox) recordPushed(m map[pristineKey]pristineEntry) {
	if len(m) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pristine == nil {
		b.pristine = map[pristineKey]pristineEntry{}
	}
	for k, e := range m {
		if _, there := b.pristine[k]; there || len(b.pristine) < pristineMax {
			b.pristine[k] = e
		}
	}
}

// pristineFor is b's record of key.
func (b *localBox) pristineFor(key pristineKey) (pristineEntry, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.pristine[key]
	return e, ok
}

// pristinePair is one carried entry: its key, then its value.
const pristinePair = 2 * sha256.Size

// carryPristineLocked is b's record for its BoxHandover (b.mu held): the
// pairs sorted by key, at most pristineCarryMax.
func (b *localBox) carryPristineLocked() []byte {
	if len(b.pristine) == 0 {
		return nil
	}
	keys := make([]pristineKey, 0, len(b.pristine))
	for k := range b.pristine {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y pristineKey) int { return bytes.Compare(x[:], y[:]) })
	keys = keys[:min(len(keys), pristineCarryMax)]
	out := make([]byte, 0, len(keys)*pristinePair)
	for _, k := range keys {
		e := b.pristine[k]
		out = append(append(out, k[:]...), e[:]...)
	}
	return out
}

// adoptPristine is a carried record (BoxHandover.Pristine) as a box's:
// nil when there is none, or it is not whole pairs or over the cap (a
// handover this build did not write: dropped, so a move refuses rather
// than trust part of it).
func adoptPristine(carry []byte) map[pristineKey]pristineEntry {
	if len(carry) == 0 || len(carry)%pristinePair != 0 || len(carry)/pristinePair > pristineCarryMax {
		return nil
	}
	m := make(map[pristineKey]pristineEntry, len(carry)/pristinePair)
	for i := 0; i < len(carry); i += pristinePair {
		var k pristineKey
		var e pristineEntry
		copy(k[:], carry[i:])
		copy(e[:], carry[i+sha256.Size:])
		m[k] = e
	}
	return m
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
	switch h.Typeflag {
	case tar.TypeSymlink, tar.TypeLink:
		return e == pristineDigest(h.Typeflag, false, h.Linkname)
	case tar.TypeReg:
		return sp != nil && e == pristineDigest(h.Typeflag, h.Mode&0o100 != 0, sp.sum)
	case tar.TypeDir:
		return e == pristineDigest(h.Typeflag, false, "")
	}
	return false
}
