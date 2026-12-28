package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/iodesystems/agentkit/securelink"
)

// A host key written by `trust exec --init` (hostKeyHeader, then the hex) must
// be usable as `trust enroll --client-key`: --init's own message says to enroll
// with that key. clientKey once hex-decoded the whole file, header included,
// and refused it as "not a client key".
func TestClientKeyReadsAHostKeyFileWithItsHeader(t *testing.T) {
	k, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "host.key")
	if err := os.WriteFile(p, []byte(hostKeyHeader+hex.EncodeToString(k.Private)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := clientKey(p)
	if err != nil {
		t.Fatalf("clientKey on an exec --init host key: %v", err)
	}
	if !bytes.Equal(got.Public, k.Public) {
		t.Fatal("clientKey read a different key than the file holds")
	}
}

// The bare-hex file clientKey creates for a missing path still reads back as
// the same key (the direction that already worked: link-setup.sh relies on it).
func TestClientKeyCreatesAndRereadsABareHexKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "trust", "client.key")
	made, err := clientKey(p)
	if err != nil {
		t.Fatal(err)
	}
	again, err := clientKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(made.Public, again.Public) {
		t.Fatal("a created client key did not read back as itself")
	}
}
