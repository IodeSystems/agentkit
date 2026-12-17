package keypart

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A part sealed by trust's page (device.mjs, both modes) opens here with
// the same secrets, and is trust's part 2: the HKDF info, salt and the
// AES-GCM additional data are device.mjs's byte for byte. PRFSalt is
// trust's prfSalt().
func TestDeviceRecordsOpenTrustsJS(t *testing.T) {
	fx, pub := loadTrustJS(t)
	if !bytes.Equal(PRFSalt(), fx.PRFSalt) {
		t.Fatal("PRFSalt is not device.mjs's prfSalt")
	}
	d := fx.Device
	for _, c := range []struct {
		r    DeviceRecord
		keys SealKeys
	}{
		{d.PRFRecord, SealKeys{PRF: d.PRF, Wrap: d.Wrap}},
		{d.DevRecord, SealKeys{Wrap: d.Wrap, DeviceKey: d.DeviceKey}},
	} {
		p, err := Open(c.r, c.keys)
		if err != nil {
			t.Fatalf("mode %s: %v", c.r.Mode, err)
		}
		if err := p.Check(pub); err != nil || p.Number() != 2 || !bytes.Equal(p.share[:], d.Share2) {
			t.Fatalf("mode %s: opened something else: %v", c.r.Mode, err)
		}
		// The wrap forgotten (another wrap): does not open, one message.
		bad := c.keys
		bad.Wrap = bytes.Repeat([]byte{9}, 32)
		if _, err := Open(c.r, bad); err == nil || !strings.Contains(err.Error(), "does not open") {
			t.Fatalf("mode %s, another wrap: %v", c.r.Mode, err)
		}
		// Moved to another passkey or labelled another part: the bound
		// fields fail the seal.
		moved := c.r
		moved.Cred = "b3RoZXI"
		if _, err := Open(moved, c.keys); err == nil {
			t.Fatalf("mode %s: opened for another credential", c.r.Mode)
		}
		moved = c.r
		moved.Part = 3
		if _, err := Open(moved, c.keys); err == nil {
			t.Fatalf("mode %s: opened as another part", c.r.Mode)
		}
	}
}

// A record sealed here reopens here, in both modes; the fallback needs
// both the device key and the wrap.
func TestSealOpenRoundTrip(t *testing.T) {
	_, _, parts := dealT(t)
	k := SealKeys{PRF: bytes.Repeat([]byte{1}, 32), Wrap: bytes.Repeat([]byte{2}, 32), DeviceKey: bytes.Repeat([]byte{3}, 32)}
	for _, mode := range []string{ModePRF, ModeDevice} {
		r, err := Seal(mode, parts[0], "Y3JlZA", "", k, time.Unix(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		p, err := Open(r, k)
		if err != nil || p.share != parts[0].share {
			t.Fatalf("%s: %v", mode, err)
		}
	}
	r, _ := Seal(ModeDevice, parts[0], "Y3JlZA", "", k, time.Unix(0, 0))
	if _, err := Open(r, SealKeys{Wrap: k.Wrap, DeviceKey: bytes.Repeat([]byte{4}, 32)}); err == nil {
		t.Fatal("the fallback opened with another device key")
	}
	if _, err := Seal(ModePRF, parts[0], "Y3JlZA", "", SealKeys{Wrap: k.Wrap}, time.Unix(0, 0)); err == nil {
		t.Fatal("mode prf sealed without a PRF output")
	}
}

func testStore(t *testing.T) (string, *FileStore) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keypart.json")
	f, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return path, f
}

// What a FileStore holds survives a reopen; the file is 0600; a second
// opener is refused at once; a damaged file is refused, not overwritten.
func TestFileStoreSurvivesReopenAndOwnsItsFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("flock")
	}
	ctx := context.Background()
	path, f := testStore(t)
	pub, host, _ := dealT(t)
	if err := f.PutKey(ctx, HostKey{Public: pub, Part: host, Mode: ModeDeal, Active: true}); err != nil {
		t.Fatal(err)
	}
	w, made, err := f.Wrap(ctx, "alice", pub.MinisignIDString(), true)
	if err != nil || !made || len(w) != 32 {
		t.Fatalf("wrap: %v", err)
	}
	if err := f.AddPasskey(ctx, "alice", Passkey{Name: "phone", CredentialID: []byte{1}, PublicKey: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileStore(path); !errors.Is(err, ErrStoreBusy) {
		t.Fatalf("a second opener: %v", err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	f.Close()
	g, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	keys, _ := g.Keys(ctx)
	if len(keys) != 1 || keys[0].KeyID() != pub.KeyID() || !keys[0].Active || keys[0].Part.share != host.share {
		t.Fatalf("keys after reopen: %+v", keys)
	}
	w2, made, _ := g.Wrap(ctx, "alice", pub.MinisignIDString(), true)
	if made || !bytes.Equal(w, w2) {
		t.Fatal("the wrap changed across a reopen: every sealed copy would die")
	}
	if ps, _ := g.Passkeys(ctx, "alice"); len(ps) != 1 {
		t.Fatalf("passkeys after reopen: %v", ps)
	}
	g.Close()
	// A file made looser meanwhile is 0600 again at open.
	os.Chmod(path, 0o644)
	if g, err = NewFileStore(path); err != nil {
		t.Fatal(err)
	}
	g.Close()
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("an existing file left %v at open", st.Mode().Perm())
	}
	if err := os.WriteFile(path, []byte(`{"v":1,"keys":{},"passkeys":{},"wraps":{"a":{"0000000000000001":{"secret":"AAAA"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileStore(path); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("a damaged file: %v", err)
	}
	if b, _ := os.ReadFile(path); !bytes.Contains(b, []byte("AAAA")) {
		t.Fatal("the damaged file was overwritten")
	}
}

// A save that fails changes nothing in memory: a wrap that was never on
// disk is never released.
func TestFailedSaveChangesNothing(t *testing.T) {
	ctx := context.Background()
	m := NewMemStore()
	m.state.save = func([]byte) error { return errors.New("disk full") }
	if _, _, err := m.Wrap(ctx, "alice", "0000000000000001", true); err == nil {
		t.Fatal("a wrap was made though its save failed")
	}
	m.state.save = nil
	if _, _, err := m.Wrap(ctx, "alice", "0000000000000001", false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the failed wrap is in memory: %v", err)
	}
}

// Forgetting a wrap kills it; a new one is new; a person's wraps are
// bounded; another person's are separate.
func TestWrapsForgetAndBounds(t *testing.T) {
	ctx := context.Background()
	m := NewMemStore()
	a, _, _ := m.Wrap(ctx, "alice", "0000000000000001", true)
	b, _, _ := m.Wrap(ctx, "bob", "0000000000000001", true)
	if bytes.Equal(a, b) {
		t.Fatal("two people share a wrap")
	}
	m.ForgetWrap(ctx, "alice", "0000000000000001")
	a2, made, _ := m.Wrap(ctx, "alice", "0000000000000001", true)
	if !made || bytes.Equal(a, a2) {
		t.Fatal("a forgotten wrap came back")
	}
	for i := 2; i <= MaxWraps; i++ {
		if _, _, err := m.Wrap(ctx, "alice", minisignIDString([8]byte{byte(i)}), true); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := m.Wrap(ctx, "alice", minisignIDString([8]byte{0xff}), true); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrap %d: %v", MaxWraps+1, err)
	}
	if ws, _ := m.Wraps(ctx, "alice"); len(ws) != MaxWraps {
		t.Fatalf("%d wraps", len(ws))
	}
}

// An enrollment code works once, until it expires.
func TestEnrollCodeOnceUntilExpiry(t *testing.T) {
	ctx := context.Background()
	m := NewMemStore()
	now := time.Unix(1000, 0)
	h := [32]byte{1}
	m.PutEnrollCode(ctx, "alice", h, now.Add(time.Minute))
	if ok, _ := m.TakeEnrollCode(ctx, "alice", [32]byte{2}, now); ok {
		t.Fatal("another code")
	}
	if ok, _ := m.TakeEnrollCode(ctx, "bob", h, now); ok {
		t.Fatal("another person")
	}
	if ok, _ := m.TakeEnrollCode(ctx, "alice", h, now.Add(time.Minute)); ok {
		t.Fatal("expired")
	}
	m.PutEnrollCode(ctx, "alice", h, now.Add(time.Minute))
	if ok, _ := m.TakeEnrollCode(ctx, "alice", h, now); !ok {
		t.Fatal("the code")
	}
	if ok, _ := m.TakeEnrollCode(ctx, "alice", h, now); ok {
		t.Fatal("twice")
	}
}

// Used is a compare-and-swap of the counter: a count not above a non-zero
// stored one is refused (a concurrent tap, a clone); 0 after 0 (synced
// passkeys) is normal; an unknown credential is not found.
func TestUsedIsACounterCompareAndSwap(t *testing.T) {
	ctx := context.Background()
	m := NewMemStore()
	at := time.Unix(1_800_000_000, 0)
	m.AddPasskey(ctx, "alice", Passkey{Name: "synced", CredentialID: []byte{1}, PublicKey: []byte{2}})
	m.AddPasskey(ctx, "alice", Passkey{Name: "key", CredentialID: []byte{3}, PublicKey: []byte{4}})
	for range 3 {
		if err := m.Used(ctx, "alice", []byte{1}, 0, at); err != nil {
			t.Fatalf("0 after 0: %v", err)
		}
	}
	if err := m.Used(ctx, "alice", []byte{3}, 5, at); err != nil {
		t.Fatal(err)
	}
	for _, n := range []uint32{5, 4, 0} {
		if err := m.Used(ctx, "alice", []byte{3}, n, at); !errors.Is(err, ErrConflict) {
			t.Fatalf("count %d after 5: %v", n, err)
		}
	}
	if err := m.Used(ctx, "alice", []byte{9}, 1, at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown credential: %v", err)
	}
	ps, _ := m.Passkeys(ctx, "alice")
	if ps[1].SignCount != 5 || !ps[1].LastUsed.Equal(at) {
		t.Fatalf("recorded: %+v", ps[1])
	}
}
