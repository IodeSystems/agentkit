package keypart

// FileStore: all four stores in ONE JSON file, the shape of trust's own
// NewFileStore (trust/filestore.go), for a host app with no database:
//
//   - The file is 0600 and holds part 1 of every split key and every
//     wrap secret: the host's whole half. Put it where the host's own
//     secrets live, and back it up: losing it loses every sealed device
//     copy (refill from the password manager) and every host part (the
//     key is then the person's two parts only: split again).
//   - Each change is the whole state written with writeAtomic (a 0600
//     temp file beside it, fsync, rename, fsync the directory) before the
//     call returns; a failed save changes nothing in memory either.
//   - ONE process owns the file: Open takes an exclusive flock on
//     path+".lock" and holds it until Close; a second opener is refused
//     at once (ErrStoreBusy). A crashed owner's lock dies with it. Unix
//     only (flock); elsewhere NewFileStore is an error.
//   - A damaged file (not JSON, an unknown version or field, a host part
//     that does not match its package, a wrap of the wrong size) is
//     refused naming the file, never overwritten. A missing file is an
//     empty store, written at once (an unwritable directory fails at
//     open, not at the first tap).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ErrStoreBusy is NewFileStore's refusal of a file another opener holds.
var ErrStoreBusy = errors.New("keypart: this store file is open elsewhere (its lock file is held): one process owns it")

// FileStore is KeyStore, PasskeyStore, WrapStore and EnrollStore on one
// file. Safe for concurrent use.
type FileStore struct {
	st   *state
	path string
	lock *os.File
}

// NewFileStore opens (or creates) the store at path.
func NewFileStore(path string) (*FileStore, error) {
	if path == "" {
		return nil, invalid("NewFileStore: no path")
	}
	lf, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("keypart: store %s: %w", path, err)
	}
	if err := lockExclusive(lf); err != nil {
		lf.Close()
		if errors.Is(err, errWouldBlock) {
			return nil, fmt.Errorf("%w: %s", ErrStoreBusy, path)
		}
		return nil, fmt.Errorf("keypart: store %s: locking: %w", path, err)
	}
	f := &FileStore{st: newState(), path: path, lock: lf}
	f.st.save = func(b []byte) error { return writeAtomic(path, b, 0o600) }
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		enc, _ := f.st.encode()
		if err := f.st.save(enc); err != nil {
			f.Close()
			return nil, fmt.Errorf("keypart: store %s: %w", path, err)
		}
	case err != nil:
		f.Close()
		return nil, fmt.Errorf("keypart: store %s: %w", path, err)
	default:
		d, err := decodeState(b)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("keypart: store %s is damaged, refused (not overwritten): %v", path, err)
		}
		f.st.d = d
	}
	return f, nil
}

// Close releases the file's lock. The store must not be used after.
func (f *FileStore) Close() error {
	if f.lock == nil {
		return nil
	}
	err := f.lock.Close()
	f.lock = nil
	return err
}

func (f *FileStore) Keys(ctx context.Context) ([]HostKey, error) { return f.st.Keys(ctx) }
func (f *FileStore) PutKey(ctx context.Context, k HostKey) error { return f.st.PutKey(ctx, k) }
func (f *FileStore) DeleteKey(ctx context.Context, keyID string) error {
	return f.st.DeleteKey(ctx, keyID)
}
func (f *FileStore) Passkeys(ctx context.Context, sub string) ([]Passkey, error) {
	return f.st.Passkeys(ctx, sub)
}
func (f *FileStore) PutPasskey(ctx context.Context, sub string, p Passkey) error {
	return f.st.PutPasskey(ctx, sub, p)
}
func (f *FileStore) RemovePasskey(ctx context.Context, sub, name string) error {
	return f.st.RemovePasskey(ctx, sub, name)
}
func (f *FileStore) Wrap(ctx context.Context, sub, id string, create bool) ([]byte, bool, error) {
	return f.st.Wrap(ctx, sub, id, create)
}
func (f *FileStore) Wraps(ctx context.Context, sub string) ([]WrapInfo, error) {
	return f.st.Wraps(ctx, sub)
}
func (f *FileStore) ForgetWrap(ctx context.Context, sub, id string) error {
	return f.st.ForgetWrap(ctx, sub, id)
}
func (f *FileStore) PutEnrollCode(ctx context.Context, sub string, h [32]byte, exp time.Time) error {
	return f.st.PutEnrollCode(ctx, sub, h, exp)
}
func (f *FileStore) TakeEnrollCode(ctx context.Context, sub string, h [32]byte, now time.Time) (bool, error) {
	return f.st.TakeEnrollCode(ctx, sub, h, now)
}

// writeAtomic is trust's (vault.go): a temp file in the same directory,
// fsync, rename, fsync the directory. A crash leaves the old file or the
// new one, never half.
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
