package isolation

// A tree on the wire (design §1): tree.push and tree.changes carry a tar on
// a stream, gzipped when both ends offer "tree.gzip", and bounded at the
// receiver by its own LinkOptions.
//
// Why gzip at BestSpeed: a source tree deflates 4-8x and BestSpeed keeps
// up with any link this runs over (hundreds of MB/s), where a higher level
// would make the CPU the bottleneck on a fast one. Incompressible bytes
// (a tree of media, or already-compressed archives) cost deflate's stored
// blocks, 5 bytes per 64 KiB, so there is no knob: it is never less safe,
// and almost never larger. The client decides from the far Hello, so an
// older agent gets the plain tar it understands.
//
// Why the limiter re-encodes rather than counts bytes: the file limit has
// to see the entries the unpacker will see. A byte scanner of its own would
// disagree with archive/tar on some header (a PAX size record, a GNU long
// name) and a hostile tar could be built on the gap. So the receiver reads
// the tar with archive/tar, checks each header against its limits BEFORE
// the entry's first byte is passed on, and writes it again with
// archive/tar: what goes downstream is exactly what was checked. Entries
// nothing here unpacks (devices, fifos, hard links, global headers) are
// counted and dropped.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"slices"
)

// encodingGzip is tree.push's and tree.changes' "encoding" for a gzipped
// tar; "" is a plain one.
const encodingGzip = "gzip"

// treeParams are tree.push's and tree.changes' params.
type treeParams struct {
	Dir    string `json:"dir"`
	Stream uint64 `json:"stream"`
	// Encoding is "gzip" or "" (plain). Sent only to an end that offers
	// tree.gzip, so a 1.0 end, which ignores the field, never sees gzip.
	Encoding string `json:"encoding,omitempty"`
}

// treeEncoding is what this end asks a tree to go as on p: gzip when BOTH
// ends offer tree.gzip (an end that does not offer it may not decode it).
func treeEncoding(p *Peer) string {
	if p.offers("tree.gzip") && slices.Contains(p.cfg.features, "tree.gzip") {
		return encodingGzip
	}
	return ""
}

// checkEncoding refuses an encoding this end does not decode.
func checkEncoding(enc string) error {
	if enc != "" && enc != encodingGzip {
		return fmt.Errorf("%w: tree encoding %q", ErrNotImplemented, enc)
	}
	return nil
}

// treeWriter wraps w for enc. Close flushes it (it does not close w).
// gzip's writer emits a few hundred bytes per Write, and each Write on a
// stream is a frame, so it writes through a buffer of one full frame.
func treeWriter(w io.Writer, enc string) io.WriteCloser {
	if enc != encodingGzip {
		return nopWriteCloser{w}
	}
	bw := bufio.NewWriterSize(w, maxChunk)
	gz, _ := gzip.NewWriterLevel(bw, gzip.BestSpeed) // a valid level: no error
	return &gzipTreeWriter{gz: gz, bw: bw}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

type gzipTreeWriter struct {
	gz *gzip.Writer
	bw *bufio.Writer
}

func (g *gzipTreeWriter) Write(b []byte) (int, error) { return g.gz.Write(b) }
func (g *gzipTreeWriter) Close() error {
	if err := g.gz.Close(); err != nil {
		return err
	}
	return g.bw.Flush()
}

// treeReader decodes r as enc and bounds it by link: the tar a receiver
// unpacks or hands on.
func treeReader(r io.Reader, enc string, link LinkOptions) (*treeLimiter, error) {
	if enc == encodingGzip {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("isolation: a gzipped tree: %w", err)
		}
		r = gz
	}
	return newTreeLimiter(r, link), nil
}

// treeLimiter is the tar read from r, re-encoded, stopped with ErrTreeLimit
// before the first entry over a limit (see the file comment).
type treeLimiter struct {
	tr       *tar.Reader
	tw       *tar.Writer
	buf      bytes.Buffer
	maxBytes int64
	maxFiles int
	bytes    int64
	files    int
	inFile   bool
	done     bool
	err      error
}

func newTreeLimiter(r io.Reader, link LinkOptions) *treeLimiter {
	link = link.resolved()
	l := &treeLimiter{tr: tar.NewReader(r), maxBytes: link.TreeMaxBytes, maxFiles: link.TreeMaxFiles}
	l.tw = tar.NewWriter(&l.buf)
	return l
}

func (l *treeLimiter) Read(b []byte) (int, error) {
	for l.buf.Len() == 0 {
		if l.err != nil {
			return 0, l.err
		}
		l.err = l.fill()
	}
	return l.buf.Read(b)
}

// limitErr is the limit l stopped at, or nil.
func (l *treeLimiter) limitErr() error {
	if errors.Is(l.err, ErrTreeLimit) {
		return l.err
	}
	return nil
}

// fill puts the next piece of the re-encoded tar in l.buf.
func (l *treeLimiter) fill() error {
	if l.inFile {
		_, err := io.CopyN(l.tw, l.tr, maxChunk)
		if err == io.EOF {
			l.inFile = false
			return nil
		}
		return err
	}
	if l.done {
		return io.EOF
	}
	h, err := l.tr.Next()
	if err == io.EOF {
		l.done = true
		return l.tw.Close() // the end-of-archive blocks
	}
	if err != nil {
		return err
	}
	l.files++
	if l.files > l.maxFiles {
		return fmt.Errorf("%w: over %d entries (TreeMaxFiles)", ErrTreeLimit, l.maxFiles)
	}
	switch h.Typeflag {
	case tar.TypeReg, tar.TypeDir, tar.TypeSymlink:
	default:
		return nil // counted, not carried
	}
	if h.Size > l.maxBytes-l.bytes {
		return fmt.Errorf("%w: %q takes it over %d bytes (TreeMaxBytes)", ErrTreeLimit, h.Name, l.maxBytes)
	}
	l.bytes += h.Size
	if err := l.tw.WriteHeader(h); err != nil {
		return err
	}
	l.inFile = h.Typeflag == tar.TypeReg && h.Size > 0
	return nil
}
