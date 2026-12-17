package keypart

// MemStore: every store in memory, for tests and demos. A restart loses
// every wrap, so every sealed device copy, and every host part: never for
// a real host (NewFileStore, or the host's own database).

// MemStore is a Store (KeyStore, PasskeySource, PasskeyRegistry,
// WrapStore and EnrollStore) in memory. Safe for concurrent use.
type MemStore struct{ *state }

// NewMemStore is an empty MemStore.
func NewMemStore() *MemStore { return &MemStore{newState()} }

var (
	_ Store = (*MemStore)(nil)
	_ Store = (*FileStore)(nil)
)
