package keypart

// MemStore: all four stores in memory, for tests and demos. A restart
// loses every wrap, so every sealed device copy, and every host part:
// never for a real host (NewFileStore, or the host's own database).

import (
	"context"
	"time"
)

// MemStore is KeyStore, PasskeyStore, WrapStore and EnrollStore in
// memory. Safe for concurrent use.
type MemStore struct{ st *state }

// NewMemStore is an empty MemStore.
func NewMemStore() *MemStore { return &MemStore{st: newState()} }

var (
	_ KeyStore     = (*MemStore)(nil)
	_ PasskeyStore = (*MemStore)(nil)
	_ WrapStore    = (*MemStore)(nil)
	_ EnrollStore  = (*MemStore)(nil)
	_ KeyStore     = (*FileStore)(nil)
	_ PasskeyStore = (*FileStore)(nil)
	_ WrapStore    = (*FileStore)(nil)
	_ EnrollStore  = (*FileStore)(nil)
)

func (m *MemStore) Keys(ctx context.Context) ([]HostKey, error) { return m.st.Keys(ctx) }
func (m *MemStore) PutKey(ctx context.Context, k HostKey) error { return m.st.PutKey(ctx, k) }
func (m *MemStore) DeleteKey(ctx context.Context, keyID string) error {
	return m.st.DeleteKey(ctx, keyID)
}
func (m *MemStore) Passkeys(ctx context.Context, sub string) ([]Passkey, error) {
	return m.st.Passkeys(ctx, sub)
}
func (m *MemStore) PutPasskey(ctx context.Context, sub string, p Passkey) error {
	return m.st.PutPasskey(ctx, sub, p)
}
func (m *MemStore) RemovePasskey(ctx context.Context, sub, name string) error {
	return m.st.RemovePasskey(ctx, sub, name)
}
func (m *MemStore) Wrap(ctx context.Context, sub, id string, create bool) ([]byte, bool, error) {
	return m.st.Wrap(ctx, sub, id, create)
}
func (m *MemStore) Wraps(ctx context.Context, sub string) ([]WrapInfo, error) {
	return m.st.Wraps(ctx, sub)
}
func (m *MemStore) ForgetWrap(ctx context.Context, sub, id string) error {
	return m.st.ForgetWrap(ctx, sub, id)
}
func (m *MemStore) PutEnrollCode(ctx context.Context, sub string, h [32]byte, exp time.Time) error {
	return m.st.PutEnrollCode(ctx, sub, h, exp)
}
func (m *MemStore) TakeEnrollCode(ctx context.Context, sub string, h [32]byte, now time.Time) (bool, error) {
	return m.st.TakeEnrollCode(ctx, sub, h, now)
}
