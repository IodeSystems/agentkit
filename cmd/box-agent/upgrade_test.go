package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// mainEnv makes the test binary run main (TestMain): box-agent itself.
const mainEnv = "BOXAGENT_TEST_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(mainEnv) != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// An upgrade's self-test of a staged box-agent: `box-agent upgrade-check`
// answers one JSON line with its version, platform and hash, before any
// other mode is looked at.
func TestBoxAgentAnswersUpgradeCheck(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c, err := isolation.RunUpgradeCheck(t.Context(), self, append(os.Environ(), mainEnv+"=1"))
	if err != nil {
		t.Fatal(err)
	}
	if c.OS != runtime.GOOS || c.Arch != runtime.GOARCH || len(c.SHA256) != 64 || c.Version != isolation.AgentVersion() {
		t.Fatalf("upgrade-check: %+v", c)
	}
}

// --upgrade-binary turns upgrades on (both modes: connect adopts a
// handover); --release-key makes them signed and is refused without it.
func TestConnectUpgradeFlags(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	base := []string{"--manager", "h:1", "--manager-key", key, "--key", "k", "--pool", "p"}
	o, err := parseConnect(base, io.Discard)
	if err != nil || o.Upgrade != nil {
		t.Fatalf("no flag: %+v %v", o.Upgrade, err)
	}
	rk := base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	o, err = parseConnect(append(base, "--upgrade-binary", "/opt/box-agent", "--release-key", rk, "--release-key", rk), io.Discard)
	if err != nil || o.Upgrade == nil || o.Upgrade.BinaryPath != "/opt/box-agent" || len(o.Upgrade.ReleaseKeys) != 2 || !o.Upgrade.KeepBoxes {
		t.Fatalf("flags: %+v %v", o.Upgrade, err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--release-key", rk}, "without --upgrade-binary"},
		{[]string{"--upgrade-binary", "box-agent"}, "must be absolute"},
		{[]string{"--upgrade-binary", "/opt/box-agent", "--release-key", "AAAA"}, "not a base64 32-byte ed25519 key"},
	} {
		if _, err := parseConnect(append(base, c.args...), io.Discard); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
}
