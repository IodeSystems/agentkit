package isolation

import (
	"context"
	"io"
	"io/fs"
	"time"
)

// FS is a scope's files. Paths are absolute inside the box and checked
// against the scope's fs policy: a path the scope may not reach is
// ErrDenied, whether or not it exists.
type FS interface {
	// ReadFile reads up to limit bytes from off (limit <= 0: to the end,
	// capped at MaxRead; page with off for more, or use Get).
	ReadFile(ctx context.Context, path string, off, limit int64) ([]byte, error)
	// WriteFile creates or truncates path with data, its parent created.
	WriteFile(ctx context.Context, path string, data []byte, perm fs.FileMode) error
	Stat(ctx context.Context, path string) (FileInfo, error)
	ReadDir(ctx context.Context, path string) ([]FileInfo, error)
	// Remove removes path; recursive for a directory with entries. A path
	// that is gone is not an error.
	Remove(ctx context.Context, path string, recursive bool) error

	// Put streams r into path (a temp file beside it, then rename: a reader
	// never sees half a file), never buffering it whole: datasets, build
	// artefacts, screenshots. It returns the sha256 (hex) and size of what
	// landed, which the agent computed as it wrote.
	Put(ctx context.Context, path string, r io.Reader, perm fs.FileMode) (Sum, error)
	// Get streams path to w and returns the sha256 and size of what was
	// sent, computed by the agent as it read.
	Get(ctx context.Context, path string, w io.Writer) (Sum, error)

	// Edit applies edits to path atomically (temp file, then rename; mode
	// and owner kept). expectSHA, when set, must be the file's current
	// sha256, else *ConflictError with the current one: two agents, or an
	// agent and a person in the desk, cannot silently clobber each other.
	Edit(ctx context.Context, path string, edits []Edit, expectSHA string) (EditResult, error)

	// Watch calls fn for each change under path until ctx is done. Expected
	// wherever an editor attaches (the desk's editor tab, an LSP reload);
	// ErrNotImplemented where the provider has no notification.
	Watch(ctx context.Context, path string, fn func(FileEvent)) error
}

// FileInfo is a file's stat. Name is the base name; Link a symlink's target.
type FileInfo struct {
	Name    string      `json:"name"`
	Size    int64       `json:"size"`
	Mode    fs.FileMode `json:"mode"`
	ModTime time.Time   `json:"mtime"`
	Link    string      `json:"link,omitempty"`
}

// FileEvent is one change Watch saw.
type FileEvent struct {
	Path string `json:"path"`
	Op   string `json:"op"` // create, write, remove, rename
}

// Sum is a transferred file's sha256 (hex) and size.
type Sum struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Edit is one replacement. Exactly one of Old or Lines says what: Old must
// occur exactly once in the file as it stands when this edit applies (edits
// apply in order); Lines is a 1-based inclusive line range. New replaces it.
type Edit struct {
	Old   string     `json:"old,omitempty"`
	Lines *LineRange `json:"lines,omitempty"`
	New   string     `json:"new"`
}

// LineRange is lines Start..End, 1-based, inclusive. End < Start inserts
// before Start.
type LineRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// EditResult is the file after an Edit.
type EditResult struct {
	SHA256 string `json:"sha256"`
	// Diff is the unified diff of the change.
	Diff string `json:"diff"`
}

// ConflictError is Edit's refusal when the file is not the one the caller
// read.
type ConflictError struct {
	Path       string
	CurrentSHA string
}

func (e *ConflictError) Error() string {
	return "isolation: " + e.Path + " changed since it was read (now sha256 " + e.CurrentSHA + ")"
}
