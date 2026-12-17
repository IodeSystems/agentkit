package keypart

// MemStore: all four stores in memory (tests, demos). A restart loses
// every wrap, so every sealed device copy: never for a real host.

// MemStore is KeyStore, PasskeyStore, WrapStore and EnrollStore in memory.
type MemStore struct{ st *state }

// NewMemStore is an empty MemStore.
func NewMemStore() *MemStore { return &MemStore{st: newState()} }
