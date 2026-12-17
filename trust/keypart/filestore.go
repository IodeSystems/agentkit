package keypart

// FileStore: all four stores in one 0600 JSON file, flocked (C3).

// FileStore is KeyStore, PasskeyStore, WrapStore and EnrollStore on one file.
type FileStore struct{ st *state }

// NewFileStore opens (or creates) the store at path.
func NewFileStore(path string) (*FileStore, error) { return nil, errUnimplemented }

// Close releases the file's lock.
func (f *FileStore) Close() error { return nil }
