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
)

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
