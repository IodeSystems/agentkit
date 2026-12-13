package isolation

// Link options (design §1, aw4 gap 4). A pushed tree was a plain tar over a
// fixed 64 KiB stream window: 42 MB took a minute to the Mac against 2-3 s
// for ssh's gzipped tar. Both ends will offer "tree.gzip" and a receive
// window in their Hello, a stream using the SMALLER end's; decompression is
// bounded at the receiver, by its own limits, never raised by the far end.
//
// Wave 1 is types only: a non-zero LinkOptions is ErrNotImplemented (a
// TreeMaxBytes above today's would be a loosening accepted and ignored).

// LinkOptions are one end's link limits.
type LinkOptions struct {
	// Window is this end's maximum receive credit per stream; a stream uses
	// the smaller end's. 0 = 64 KiB, or 1 MiB with tree.gzip; max 16 MiB.
	Window int `json:"window,omitempty"`
	// TreeMaxBytes is the decompressed bytes one tree transfer may unpack;
	// 0 = 8 GiB. Over it the unpack stops, what it wrote is removed, and
	// the call errors.
	TreeMaxBytes int64 `json:"tree_max_bytes,omitempty"`
	// TreeMaxFiles is the entries one tree transfer may unpack; 0 =
	// 1,000,000.
	TreeMaxFiles int `json:"tree_max_files,omitempty"`
}

// IsZero is true when no option is set.
func (o LinkOptions) IsZero() bool { return o == LinkOptions{} }
