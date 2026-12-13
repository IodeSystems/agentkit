package main

import (
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/securelink"
)

// A member with no pinned manager key would trust any manager: connect
// refuses to start without one, and without a pool.
func TestConnectRefusesToStartUnpinned(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--manager", "h:1", "--key", "k", "--pool", "p"}, "--manager-key is required"},
		{[]string{"--manager", "h:1", "--manager-key", "AAAA", "--key", "k", "--pool", "p"}, "not a base64 32-byte key"},
		{[]string{"--manager", "h:1", "--manager-key", key, "--key", "k"}, "--pool is required"},
		{[]string{"--manager-key", key, "--key", "k", "--pool", "p"}, "--manager is required"},
	} {
		_, err := parseConnect(c.args, io.Discard)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	dir := t.TempDir()
	decl := filepath.Join(dir, "d.json")
	os.WriteFile(decl, []byte(`{"guarantees":["proc.pid-ns"],"by":"k8s/x"}`), 0o600)
	o, err := parseConnect([]string{"--manager", "h:1", "--manager-key", key, "--key", "k", "--pool", "p", "--slots", "3",
		"--declare", decl, "--evidence-cmd", "aws-evidence --doc"}, io.Discard)
	if err != nil || o.Slots != 3 || o.Declared == nil || o.Declared.By != "k8s/x" || len(o.Evidence) != 2 {
		t.Fatalf("%+v %v", o, err)
	}
	// A lone manager is the host admin unless told otherwise; with two,
	// only the named key is.
	if len(o.Managers) != 1 || !o.Managers[0].HostAdmin {
		t.Errorf("a lone manager: %+v", o.Managers)
	}
	if o, _ := parseConnect([]string{"--manager", "h:1", "--manager-key", key, "--no-host-admin", "--key", "k", "--pool", "p"}, io.Discard); o.Managers[0].HostAdmin {
		t.Error("--no-host-admin left the lone manager admin")
	}
	key2 := base64.StdEncoding.EncodeToString(append(make([]byte, 31), 1))
	o, err = parseConnect([]string{"--manager", "h:1", "--manager-key", key, "--manager", "h:2", "--manager-key", key2,
		"--admin-key", key2, "--key", "k", "--pool", "p"}, io.Discard)
	if err != nil || len(o.Managers) != 2 || o.Managers[0].HostAdmin || !o.Managers[1].HostAdmin || o.Managers[1].Addr != "h:2" {
		t.Fatalf("two managers: %+v %v", o.Managers, err)
	}
	if _, err := parseConnect([]string{"--manager", "h:1", "--manager", "h:2", "--manager-key", key, "--key", "k", "--pool", "p"}, io.Discard); err == nil {
		t.Error("two managers with one key were taken")
	}
	os.WriteFile(decl, []byte(`{"guarantees":[],"by":"x","extra":1}`), 0o600)
	if _, err := parseConnect([]string{"--manager", "h:1", "--manager-key", key, "--key", "k", "--pool", "p", "--declare", decl}, io.Discard); err == nil {
		t.Error("a declaration with an unknown field was taken")
	}
}

// A missing key file is made 0600 and its public key said; the same file
// loads the same key after.
func TestAMissingKeyIsMadePrivateAndReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "member.key")
	var out strings.Builder
	kp, err := loadKey(path, &out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), base64.StdEncoding.EncodeToString(kp.Public)) {
		t.Errorf("the public key was not said: %q", out.String())
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v", st.Mode().Perm())
	}
	again, err := loadKey(path, io.Discard)
	if err != nil || string(again.Public) != string(kp.Public) {
		t.Fatalf("reload: %v", err)
	}
	var _ securelink.Keypair = again
}
