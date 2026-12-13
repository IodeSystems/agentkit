package isolation

// Link options (design §1, aw4 gap 4). A pushed tree was a plain tar over a
// fixed 64 KiB stream window: 42 MB took a minute to the Mac against 2-3 s
// for ssh's gzipped tar. Two causes, two fixes. A stream's throughput is at
// most its window per round trip, so 64 KiB over a 30 ms link is ~2 MB/s
// whatever the bandwidth: each end now states its receive window in its
// Hello and a stream uses the SMALLER (an end never buffers more than it
// said it would, and an older end, which states none, keeps its fixed
// 64 KiB). And a tree is gzipped when both ends offer "tree.gzip"
// (treewire.go).
//
// Decompression is bounded at the RECEIVER, by its own limits: a gzip bomb
// is a few KiB on the wire, so the limit has to be on what it unpacks to,
// and a far end that could raise it would make it decorative.

import (
	"errors"
	"fmt"
)

const (
	// streamWindow is the window an end that states none is held to: the
	// fixed credit every 1.0 end used, and what a link uses before its
	// handshake.
	streamWindow = 64 << 10
	// gzipWindow is the default with tree.gzip, which this build always
	// offers. 1 MiB is 16 round trips fewer per MiB than 64 KiB, and still
	// a bounded buffer per stream.
	gzipWindow = 1 << 20
	// maxWindow is the most an end may state: one stream's buffer.
	maxWindow = 16 << 20
	// defaultTreeMaxBytes and defaultTreeMaxFiles bound one tree transfer
	// when LinkOptions leaves them 0.
	defaultTreeMaxBytes = 8 << 30
	defaultTreeMaxFiles = 1_000_000

	// helloFrame is the most one frame may be before the handshake: a
	// Hello is a version, a role, a feature list and a window, well under
	// 1 KiB. A link's far end is not anyone yet at that point (a fleet
	// Manager's member links take any key in a non-Paired pool), so what
	// it may make this end buffer is this, not MaxFrame.
	helloFrame = 64 << 10
	// minFrame is the largest frame this package sends for a payload it
	// bounds: an fs.read answer of MaxRead, or an fs.write of MaxWrite,
	// in base64 (4 bytes per 3), with 64 KiB of envelope (the path, the
	// JSON-RPC fields). A stream.data is a 32 KiB chunk, ~43 KiB in
	// base64, well under it. A MaxFrame below this would fail a link on
	// a call this package itself makes.
	minFrame = (MaxRead+2)/3*4 + 64<<10
	// defaultMaxFrame is MaxFrame when LinkOptions leaves it 0: minFrame
	// (~22.4 MiB) with room for the answers that are not bounded by a
	// constant but by what they list: an fs.readdir of a directory with
	// a few hundred thousand entries, a host.list, an fs.edit's text.
	defaultMaxFrame = 64 << 20
)

// ErrFrameLimit is a frame over the receiving end's limit (LinkOptions.
// MaxFrame; before the handshake, 64 KiB). The link fails with it: a
// frame is read whole before it can be decoded, so a far end that sends
// bytes with no newline would otherwise grow this end's heap without
// bound, and the only answer that does not buffer it is to stop reading.
var ErrFrameLimit = errors.New("isolation: a frame is over the receiver's limit")

// MaxWrite is the most RemoteScope.WriteFile sends in one fs.write; more is
// streamed with fs.put (what the local FS's WriteFile is anyway), so a
// large write never makes a frame near the far end's MaxFrame.
const MaxWrite = MaxRead

// ErrTreeLimit is a tree transfer stopped at the receiver's TreeMaxBytes or
// TreeMaxFiles. A push leaves nothing it created (the unpacker removes it);
// Changes returns it with the caller's writer holding a partial tar.
var ErrTreeLimit = errors.New("isolation: a tree transfer is over the receiver's limit")

// LinkOptions are one end's link limits. The zero value is the defaults.
type LinkOptions struct {
	// Window is this end's maximum receive credit per stream; a stream uses
	// the smaller end's. 0 = 1 MiB (the tree.gzip default; an end without
	// tree.gzip states none and is held to 64 KiB). At least 32 KiB (one
	// stream.data: a smaller window would drop every full-size datagram),
	// at most 16 MiB.
	Window int `json:"window,omitempty"`
	// TreeMaxBytes is the file bytes (decompressed) one tree transfer may
	// unpack; 0 = 8 GiB. Over it the unpack stops, what it wrote is
	// removed, and the call errors (ErrTreeLimit).
	TreeMaxBytes int64 `json:"tree_max_bytes,omitempty"`
	// TreeMaxFiles is the entries one tree transfer may unpack; 0 =
	// 1,000,000.
	TreeMaxFiles int `json:"tree_max_files,omitempty"`
	// MaxFrame is the largest frame (one JSON-RPC message) this end reads;
	// over it the link fails with ErrFrameLimit. 0 = 64 MiB. At least
	// ~22.4 MiB (an fs.read of MaxRead in base64, the largest frame this
	// package makes for a payload it bounds). Before the handshake it is
	// 64 KiB whatever this says.
	MaxFrame int `json:"max_frame,omitempty"`
}

// IsZero is true when no option is set.
func (o LinkOptions) IsZero() bool { return o == LinkOptions{} }

// check refuses a value that is not a limit: a negative one, or a window
// outside [maxChunk, maxWindow]. A value is never clamped quietly: a host
// that asked for 64 MiB of window and got 16 would be tuning a number it
// cannot see.
func (o LinkOptions) check() error {
	switch {
	case o.Window < 0 || (o.Window > 0 && o.Window < maxChunk) || o.Window > maxWindow:
		return fmt.Errorf("isolation: LinkOptions.Window %d: 0, or %d to %d", o.Window, maxChunk, maxWindow)
	case o.TreeMaxBytes < 0:
		return fmt.Errorf("isolation: LinkOptions.TreeMaxBytes %d is negative", o.TreeMaxBytes)
	case o.TreeMaxFiles < 0:
		return fmt.Errorf("isolation: LinkOptions.TreeMaxFiles %d is negative", o.TreeMaxFiles)
	case o.MaxFrame < 0 || (o.MaxFrame > 0 && o.MaxFrame < minFrame):
		return fmt.Errorf("isolation: LinkOptions.MaxFrame %d: 0, or at least %d", o.MaxFrame, minFrame)
	}
	return nil
}

// resolved is o with every 0 replaced by its default.
func (o LinkOptions) resolved() LinkOptions {
	if o.Window == 0 {
		o.Window = gzipWindow
	}
	if o.TreeMaxBytes == 0 {
		o.TreeMaxBytes = defaultTreeMaxBytes
	}
	if o.TreeMaxFiles == 0 {
		o.TreeMaxFiles = defaultTreeMaxFiles
	}
	if o.MaxFrame == 0 {
		o.MaxFrame = defaultMaxFrame
	}
	return o
}

// streamWindowOf is the window a stream uses: the smaller of this end's and
// the far end's stated one. A far end that states none (or nonsense) is a
// 1.0 end, held to the fixed 64 KiB it enforces.
func streamWindowOf(own, far int) int {
	if far <= 0 {
		far = streamWindow
	}
	return min(own, far)
}
