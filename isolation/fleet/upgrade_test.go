package fleet

// The upgrade's tests. Two kinds:
//
//   - In process: a member in the test process, upgrades it must refuse.
//     Every one of these sends bytes that are not a binary, so the
//     furthest any can get is the staged binary's upgrade-check, which
//     fails: a check that is mutated away shows as ANOTHER refusal (the
//     next check's), never as an exec of the test process. Each test
//     asserts the reason.
//   - Across processes: the test binary as a member process
//     (FLEETTEST_MEMBER), its "binary" a copy of the test binary with a
//     trailer naming its version and behavior (no build). The test is
//     its supervisor. The member re-execs in place: the same child
//     process, never exited, says hello as the new version.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	ossignal "os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// memberEnv names a member process's config file (TestMain).
const memberEnv = "FLEETTEST_MEMBER"

// trailerMark starts a test binary's version trailer.
const trailerMark = "\nFLEETTEST:"

// trailer is this executable's version and behavior, from its trailer
// ("" when it has none: the test binary itself).
func trailer() (version, behavior string) {
	exe := "/proc/self/exe" // the inode that runs, whatever was renamed since
	if runtime.GOOS != "linux" {
		exe, _ = os.Executable()
	}
	f, err := os.Open(exe)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() < 256 {
		return "", ""
	}
	buf := make([]byte, 256)
	if _, err := f.ReadAt(buf, fi.Size()-256); err != nil {
		return "", ""
	}
	i := bytes.LastIndex(buf, []byte(trailerMark))
	if i < 0 {
		return "", ""
	}
	fs := strings.Split(strings.TrimSpace(string(buf[i+len(trailerMark):])), ":")
	if len(fs) < 2 {
		return "", ""
	}
	return fs[0], fs[1]
}

// withTrailer writes the test binary with a trailer to path (0755) and
// returns its bytes.
func withTrailer(t *testing.T, path, version, behavior string) []byte {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, []byte(trailerMark+version+":"+behavior+":"+newUpgradeID()+"\n")...)
	if err := os.WriteFile(path, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return b
}

// memberProcConfig is a member process's config.
type memberProcConfig struct {
	Addr        string   `json:"addr"`
	ManagerKey  []byte   `json:"manager_key"`
	Key         []byte   `json:"key"`
	Pool        string   `json:"pool"`
	Binary      string   `json:"binary"`
	ReleaseKeys [][]byte `json:"release_keys,omitempty"`
	Scratch     string   `json:"scratch"`
	ExecFails   bool     `json:"exec_fails,omitempty"`
	// HoldTold is a FIFO the told upgrade's cleanup opens, and reads to
	// its end, before it runs: the test holds the cleanup there.
	HoldTold string `json:"hold_told,omitempty"`
}

// memberMain is the member process: what box-agent connect does, with
// the test's fake kind so a box on this static member can wipe.
func memberMain(path string) int {
	res, err := Resumed()
	if err != nil {
		fmt.Fprintln(os.Stderr, "member:", err)
		return 1
	}
	version, behavior := trailer()
	isolation.BuildVersion = version
	if behavior == "dead" {
		// A new binary that passes its upgrade-check and then never does
		// anything: hung. Only the watchdog gets the member back.
		select {}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "member:", err)
		return 1
	}
	var c memberProcConfig
	if err := json.Unmarshal(b, &c); err != nil {
		fmt.Fprintln(os.Stderr, "member:", err)
		return 1
	}
	if c.HoldTold != "" {
		toldHook = func() {
			if f, err := os.Open(c.HoldTold); err == nil {
				_, _ = io.Copy(io.Discard, f)
				f.Close()
			}
		}
	}
	if c.ExecFails {
		execInPlace = func(*isolation.Handover, string, []string, []string, func(func(*os.File) (int, error)) ([]string, error)) error {
			return errors.New("test: the exec failed")
		}
	}
	kp, err := securelink.KeypairFromPrivate(c.Key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "member:", err)
		return 1
	}
	pol := &UpgradePolicy{BinaryPath: c.Binary, KeepBoxes: true}
	for _, k := range c.ReleaseKeys {
		pol.ReleaseKeys = append(pol.ReleaseKeys, ed25519.PublicKey(k))
	}
	var dial func(ctx context.Context, addr string) (net.Conn, error)
	if behavior == "nodial" {
		// A new binary that adopts its boxes and then never reaches its
		// manager: its own ComeBack rolls it back.
		dial = func(context.Context, string) (net.Conn, error) {
			return nil, errors.New("test: this binary never dials")
		}
	}
	mem, err := NewMember(MemberConfig{Managers: []ManagerLink{{Addr: c.Addr, Key: c.ManagerKey, HostAdmin: true}}, Dial: dial,
		Key: kp, Pool: c.Pool, Slots: 2, Upgrade: pol, Resume: res,
		Logf: func(f string, a ...any) {
			fmt.Fprintf(os.Stderr, "member %d %s: "+f+"\n", append([]any{os.Getpid(), version}, a...)...)
		}})
	if err != nil {
		fmt.Fprintln(os.Stderr, "member:", err)
		return 1
	}
	self, _ := os.Executable()
	o := memberOpt{fake: isolation.KindLandlock}
	onEvent := func(ev isolation.Event) {
		if ev.Cleanup != nil { // the fake kind's report, as testHost.Release gives it
			rep := o.report(*ev.Cleanup)
			ev.Cleanup = &rep
		}
		mem.HostEvent(ev)
	}
	h, err := res.LocalHost(isolation.LocalHostConfig{AgentPath: self, Authorizer: ManagerDecides, OnEvent: onEvent, ScratchDir: c.Scratch})
	if err != nil {
		fmt.Fprintln(os.Stderr, "member:", err)
		return 1
	}
	ctx, stop := ossignal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	err = mem.Run(ctx, testHost{LocalHost: h, o: o})
	h.Close()
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "member:", err)
		return 1
	}
	return 0
}

// releaseKeys is a release key pair.
func releaseKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// release is b as a Release for this platform, signed by priv (nil:
// unsigned).
func release(t *testing.T, version string, b []byte, priv ed25519.PrivateKey) Release {
	t.Helper()
	rel := Release{Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH, Binary: bytes.NewReader(b), Size: int64(len(b)), SHA256: sha256.Sum256(b)}
	if priv != nil {
		msg, err := ReleaseStatement(rel.Version, rel.OS, rel.Arch, rel.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		rel.Sig = ed25519.Sign(priv, msg)
	}
	return rel
}

// certify is a manager certificate for key, signed by priv.
func certify(t *testing.T, priv ed25519.PrivateKey, key []byte, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	c, err := CertJSON(ManagerCert{LinkKey: key, Name: "test-manager", NotAfter: notAfter.Truncate(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	return c, ed25519.Sign(priv, c)
}

// notABinary is what the in-process tests send: it never passes
// upgrade-check, so no check's absence can exec the test process.
func notABinary() []byte { return []byte("#!not-a-binary\n" + strings.Repeat("x", 4096)) }

// upgradeDir is a member's binary directory (0700) with a binary in it.
func upgradeDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "member")
	if err := os.WriteFile(bin, []byte("the old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// upgradeFixture is a Manager (optionally certified) and one in-process
// member of pool "s" as machine "s-1", with policy pol.
func upgradeFixture(t *testing.T, cert, certSig []byte, o memberOpt) (*fixture, *testMember) {
	t.Helper()
	f, att := staticFixture(t, func(c *Config) { c.Cert, c.CertSig = cert, certSig })
	o.pool = "s"
	if o.version == "" {
		o.version = "v1.0.0"
	}
	tm := f.enroll(att, "s-1", o)
	return f, tm
}

// send is member.upgrade straight to the member, past every check the
// Manager makes first: what the MEMBER refuses is what is tested.
func send(t *testing.T, f *fixture, rel Release, o UpgradeOptions) error {
	t.Helper()
	_, err := f.m.sendUpgrade(t.Context(), f.m.memberFor(t, "s-1"), rel, o, newUpgradeID(), "tester")
	return err
}

func wantRefused(t *testing.T, err error, why string) {
	t.Helper()
	if err == nil {
		t.Fatalf("the upgrade was taken; want it refused for %q", why)
	}
	// The temp paths in a self-test's error hold the test's name: a
	// reason is matched only when the refusal came before the self-test.
	if !strings.Contains(err.Error(), why) || (why != "self-test" && strings.Contains(err.Error(), "self-test")) {
		t.Fatalf("refused for %v; want %q", err, why)
	}
}

func TestAMemberWithNoUpgradePolicyRefusesEveryUpgrade(t *testing.T) {
	f, _ := upgradeFixture(t, nil, nil, memberOpt{})
	wantRefused(t, send(t, f, release(t, "v1.1.0", notABinary(), nil), UpgradeOptions{}), "takes no upgrade")
}

// Signed mode: a binary no release key proved is refused, from a
// certified manager too.
func TestASignedMemberRefusesAnUnsignedBinary(t *testing.T) {
	pub, priv := releaseKey(t)
	kp, _ := securelink.GenerateKeypair()
	_ = kp
	f, att := staticFixture(t, nil)
	cert, sig := certify(t, priv, f.key.Public, time.Now().Add(time.Hour))
	f.m.cfg.Cert, f.m.cfg.CertSig = cert, sig
	f.enroll(att, "s-1", memberOpt{pool: "s", version: "v1.0.0", upgrade: &UpgradePolicy{BinaryPath: upgradeDir(t), ReleaseKeys: []ed25519.PublicKey{pub}}})
	wantRefused(t, send(t, f, release(t, "v1.1.0", notABinary(), nil), UpgradeOptions{}), "unsigned")
	// Signed by another key: refused the same.
	_, other := releaseKey(t)
	wantRefused(t, send(t, f, release(t, "v1.1.0", notABinary(), other), UpgradeOptions{}), "no release key's signature")
	// Signed by the key: every check passes, and the staged bytes' own
	// self-test is what refuses them.
	wantRefused(t, send(t, f, release(t, "v1.1.0", notABinary(), priv), UpgradeOptions{}), "self-test")
}

// Signed mode needs the manager certified too: no certificate, one for
// another link key, one that expired, or one no release key signed, and
// a properly signed release is refused.
func TestASignedMemberRefusesAnUncertifiedOrExpiredManager(t *testing.T) {
	pub, priv := releaseKey(t)
	_, other := releaseKey(t)
	otherKey, _ := securelink.GenerateKeypair()
	cases := []struct {
		name string
		cert func(f *fixture) ([]byte, []byte)
		why  string
	}{
		{"none", func(*fixture) ([]byte, []byte) { return nil, nil }, "no certificate"},
		{"expired", func(f *fixture) ([]byte, []byte) { return certify(t, priv, f.key.Public, time.Now().Add(-time.Minute)) }, "certificate expired at"},
		{"another key", func(*fixture) ([]byte, []byte) { return certify(t, priv, otherKey.Public, time.Now().Add(time.Hour)) }, "another link key"},
		{"unsigned", func(f *fixture) ([]byte, []byte) { return certify(t, other, f.key.Public, time.Now().Add(time.Hour)) }, "not signed by a release key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, att := staticFixture(t, nil)
			f.m.cfg.Cert, f.m.cfg.CertSig = c.cert(f)
			f.enroll(att, "s-1", memberOpt{pool: "s", version: "v1.0.0", upgrade: &UpgradePolicy{BinaryPath: upgradeDir(t), ReleaseKeys: []ed25519.PublicKey{pub}}})
			wantRefused(t, send(t, f, release(t, "v1.1.0", notABinary(), priv), UpgradeOptions{}), c.why)
		})
	}
}

// A signed manifest is the other proof: it must name this version and,
// for THIS platform, this binary's hash.
func TestASignedManifestProvesOnlyItsOwnPlatformsBinary(t *testing.T) {
	pub, priv := releaseKey(t)
	f, att := staticFixture(t, nil)
	f.m.cfg.Cert, f.m.cfg.CertSig = certify(t, priv, f.key.Public, time.Now().Add(time.Hour))
	f.enroll(att, "s-1", memberOpt{pool: "s", version: "v1.0.0", upgrade: &UpgradePolicy{BinaryPath: upgradeDir(t), ReleaseKeys: []ed25519.PublicKey{pub}}})
	bin := notABinary()
	sum := sha256.Sum256(bin)
	other := "linux"
	if runtime.GOOS == "linux" {
		other = "darwin"
	}
	man := func(version string, bs ...ManifestBinary) ([]byte, []byte) {
		b, err := ManifestJSON(Manifest{Version: version, Binaries: bs})
		if err != nil {
			t.Fatal(err)
		}
		return b, ed25519.Sign(priv, b)
	}
	rel := release(t, "v1.1.0", bin, nil)
	rel.Manifest, rel.ManifestSig = man("v1.1.0", ManifestBinary{OS: other, Arch: runtime.GOARCH, SHA256: sum})
	wantRefused(t, send(t, f, rel, UpgradeOptions{}), "has no "+runtime.GOOS+"/"+runtime.GOARCH)
	rel.Manifest, rel.ManifestSig = man("v1.2.0", ManifestBinary{OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: sum})
	wantRefused(t, send(t, f, rel, UpgradeOptions{}), "the manifest is version v1.2.0")
	// Not canonical (a space): what was signed is not what is read.
	b, _ := man("v1.1.0", ManifestBinary{OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: sum})
	b = bytes.Replace(b, []byte(`,"binaries"`), []byte(`, "binaries"`), 1)
	rel.Manifest, rel.ManifestSig = b, ed25519.Sign(priv, b)
	wantRefused(t, send(t, f, rel, UpgradeOptions{}), "canonical")
	rel.Manifest, rel.ManifestSig = man("v1.1.0", ManifestBinary{OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: sum},
		ManifestBinary{OS: other, Arch: runtime.GOARCH, SHA256: [32]byte{1}})
	wantRefused(t, send(t, f, rel, UpgradeOptions{}), "self-test") // proven
}

// The member checks the binary is for its own platform, whatever the
// manager says.
func TestAMemberRefusesABinaryForAnotherPlatform(t *testing.T) {
	f, _ := upgradeFixture(t, nil, nil, memberOpt{upgrade: &UpgradePolicy{BinaryPath: upgradeDir(t)}})
	rel := release(t, "v1.1.0", notABinary(), nil)
	rel.OS = "plan9"
	wantRefused(t, send(t, f, rel, UpgradeOptions{}), "this member runs")
	rel = release(t, "v1.1.0", notABinary(), nil)
	rel.Arch = "mips"
	wantRefused(t, send(t, f, rel, UpgradeOptions{}), "this member runs")
}

// An older version is refused unless AllowDowngrade, which is recorded;
// in signed mode a version that is not semver is refused.
func TestADowngradeNeedsAllowDowngradeAndIsRecorded(t *testing.T) {
	f, _ := upgradeFixture(t, nil, nil, memberOpt{version: "v1.2.0", upgrade: &UpgradePolicy{BinaryPath: upgradeDir(t)}})
	wantRefused(t, send(t, f, release(t, "v1.1.9", notABinary(), nil), UpgradeOptions{}), "older than this member's v1.2.0")
	wantRefused(t, send(t, f, release(t, "v1.2.0-rc.1", notABinary(), nil), UpgradeOptions{}), "older")
	// Allowed, it passes the guard (the self-test refuses these bytes).
	wantRefused(t, send(t, f, release(t, "v1.1.9", notABinary(), nil), UpgradeOptions{AllowDowngrade: true}), "self-test")
	_, from := f.ev.last()
	_, err := f.m.Upgrade(ownerCtx(t), "s-1", release(t, "v1.1.9", notABinary(), nil), UpgradeOptions{AllowDowngrade: true})
	wantRefused(t, err, "self-test")
	ev, _ := f.ev.waitFor(t, from, "member.upgrade", "s-1")
	if ev.Upgrade == nil || !ev.Upgrade.AllowDowngrade || ev.Upgrade.From != "v1.2.0" || ev.Upgrade.To != "v1.1.9" || ev.Upgrade.Who != "person" {
		t.Fatalf("the upgrade's record: %+v", ev.Upgrade)
	}
	ev, _ = f.ev.waitFor(t, from, "member.upgraded", "s-1")
	if ev.Upgrade == nil || ev.Upgrade.Outcome != UpgradeRefused || !ev.Upgrade.AllowDowngrade {
		t.Fatalf("the outcome's record: %+v", ev.Upgrade)
	}

	pub, priv := releaseKey(t)
	g, att := staticFixture(t, nil)
	g.m.cfg.Cert, g.m.cfg.CertSig = certify(t, priv, g.key.Public, time.Now().Add(time.Hour))
	g.enroll(att, "s-1", memberOpt{pool: "s", version: "v1.0.0", upgrade: &UpgradePolicy{BinaryPath: upgradeDir(t), ReleaseKeys: []ed25519.PublicKey{pub}}})
	wantRefused(t, send(t, g, release(t, "nightly", notABinary(), priv), UpgradeOptions{}), "not semver")
}

// Upgrade is the host admin's only, at the member; and at the Manager,
// a caller who is not the fleet's owner needs its Authorizer.
func TestANonAdminLinkCannotUpgradeAndNeitherCanANonOwner(t *testing.T) {
	f, att := staticFixture(t, nil)
	kp, _ := securelink.GenerateKeypair()
	att.add(kp.Public, "s-1")
	_, from := f.ev.last()
	f.startMember(memberOpt{pool: "s", key: &kp, version: "v1.0.0", upgrade: &UpgradePolicy{BinaryPath: upgradeDir(t)},
		links: []ManagerLink{{Addr: "pipe", Key: f.key.Public}}})
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	wantRefused(t, send(t, f, release(t, "v1.1.0", notABinary(), nil), UpgradeOptions{}), "host admin")
	_, err := f.m.Upgrade(ownerCtx(t), "s-1", release(t, "v1.1.0", notABinary(), nil), UpgradeOptions{})
	wantRefused(t, err, "host admin")

	g, _ := upgradeFixture(t, nil, nil, memberOpt{upgrade: &UpgradePolicy{BinaryPath: upgradeDir(t)}})
	_, err = g.m.Upgrade(as(t.Context(), "someone"), "s-1", release(t, "v1.1.0", notABinary(), nil), UpgradeOptions{})
	if !errors.Is(err, isolation.ErrDenied) {
		t.Fatalf("a non-owner with no Authorizer: %v", err)
	}
}

// The member's Ceiling is asked about every upgrade (OpUpgrade, with the
// versions and mode), and its no is final.
func TestTheCeilingIsAskedForAnUpgradeAndCanRefuseIt(t *testing.T) {
	var mu sync.Mutex
	var asked []isolation.Access
	deny := true
	ceiling := func(_ context.Context, a isolation.Access) error {
		if a.Op != isolation.OpUpgrade {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, a)
		if deny {
			return errors.New("no upgrades on this machine")
		}
		return nil
	}
	f, _ := upgradeFixture(t, nil, nil, memberOpt{ceiling: ceiling, upgrade: &UpgradePolicy{BinaryPath: upgradeDir(t)}})
	wantRefused(t, send(t, f, release(t, "v1.1.0", notABinary(), nil), UpgradeOptions{Mode: UpgradeDrain}), "no upgrades on this machine")
	mu.Lock()
	if len(asked) != 1 || asked[0].Target != "v1.1.0" || asked[0].TargetLabels["from"] != "v1.0.0" || asked[0].TargetLabels["mode"] != "drain" ||
		asked[0].Via == (isolation.Identity{}) || asked[0].Who != (isolation.Identity{}) {
		t.Fatalf("the Ceiling was asked %+v", asked)
	}
	deny = false
	mu.Unlock()
	wantRefused(t, send(t, f, release(t, "v1.1.0", notABinary(), nil), UpgradeOptions{}), "self-test")
}

// The swap is a rename in BinaryPath's directory: one anyone else can
// write is refused (they could swap their own), and so is a BinaryPath
// that is a link.
func TestAGroupOrWorldWritableBinaryDirectoryIsRefused(t *testing.T) {
	bin := upgradeDir(t)
	f, _ := upgradeFixture(t, nil, nil, memberOpt{upgrade: &UpgradePolicy{BinaryPath: bin}})
	for _, mode := range []os.FileMode{0o777, 0o770, 0o702} {
		if err := os.Chmod(filepath.Dir(bin), mode); err != nil {
			t.Fatal(err)
		}
		wantRefused(t, send(t, f, release(t, "v1.1.0", notABinary(), nil), UpgradeOptions{}), "group- or world-writable")
	}
	if err := os.Chmod(filepath.Dir(bin), 0o700); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, send(t, f, release(t, "v1.1.0", notABinary(), nil), UpgradeOptions{}), "self-test")
	// Nothing was left beside the binary by any refusal.
	es, _ := os.ReadDir(filepath.Dir(bin))
	if len(es) != 1 {
		t.Fatalf("left beside the binary: %v", es)
	}
}

// A binary whose bytes are not the release's (size or hash) is refused
// before anything runs it.
func TestABinaryThatIsNotTheReleasesBytesIsRefused(t *testing.T) {
	f, _ := upgradeFixture(t, nil, nil, memberOpt{upgrade: &UpgradePolicy{BinaryPath: upgradeDir(t)}})
	rel := release(t, "v1.1.0", notABinary(), nil)
	rel.SHA256[0] ^= 1
	wantRefused(t, send(t, f, rel, UpgradeOptions{}), "sha256")
	rel = release(t, "v1.1.0", notABinary(), nil)
	rel.Size--
	wantRefused(t, send(t, f, rel, UpgradeOptions{}), "sha256")
}

// keep-boxes needs the binary's promise that it adopts a handover.
func TestKeepBoxesIsRefusedWithoutTheBinarysPromiseToAdopt(t *testing.T) {
	f, _ := upgradeFixture(t, nil, nil, memberOpt{upgrade: &UpgradePolicy{BinaryPath: upgradeDir(t)}})
	wantRefused(t, send(t, f, release(t, "v1.1.0", notABinary(), nil), UpgradeOptions{Mode: UpgradeKeepBoxes}), "KeepBoxes")
}

// The canonical documents are exactly the bytes the package doc gives
// (a browser signer writes them with JSON.stringify).
func TestTheSignedDocumentsAreTheirDocumentedBytes(t *testing.T) {
	var sum [32]byte
	sum[0] = 0xab
	b, err := ReleaseStatement("v1.2.3", "linux", "amd64", sum)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"kind":"agentkit-release/1","version":"v1.2.3","os":"linux","arch":"amd64","sha256":"ab` + strings.Repeat("0", 62) + `"}`
	if string(b) != want {
		t.Fatalf("release statement:\n%s\nwant\n%s", b, want)
	}
	key := bytes.Repeat([]byte{7}, 32)
	c, err := CertJSON(ManagerCert{LinkKey: key, Name: "prod", NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	want = `{"kind":"agentkit-manager-cert/1","link_key":"` + base64.StdEncoding.EncodeToString(key) + `","name":"prod","not_after":"2027-01-01T00:00:00Z"}`
	if string(c) != want {
		t.Fatalf("certificate:\n%s\nwant\n%s", c, want)
	}
	m, err := ManifestJSON(Manifest{Version: "v1.2.3", KeyNext: ed25519.PublicKey(key), Binaries: []ManifestBinary{
		{OS: "linux", Arch: "amd64", SHA256: sum}, {OS: "darwin", Arch: "arm64", SHA256: sum}}})
	if err != nil {
		t.Fatal(err)
	}
	h := "ab" + strings.Repeat("0", 62)
	want = `{"kind":"agentkit-release-manifest/1","version":"v1.2.3","binaries":[{"os":"darwin","arch":"arm64","sha256":"` + h +
		`"},{"os":"linux","arch":"amd64","sha256":"` + h + `"}],"key_next":"` + base64.StdEncoding.EncodeToString(key) + `"}`
	if string(m) != want {
		t.Fatalf("manifest:\n%s\nwant\n%s", m, want)
	}
	if _, err := parseCert([]byte(strings.Replace(string(c), `"name":"prod",`, `"name":"prod","name":"dev",`, 1))); err == nil {
		t.Fatal("a certificate with a duplicate key parsed")
	}
	if _, err := ManifestJSON(Manifest{Version: "v1<script>"}); err == nil {
		t.Fatal("a version that needs escaping was encoded")
	}
}

func TestSemverOrdersAsSemverDoes(t *testing.T) {
	order := []string{"v1.0.0-alpha", "1.0.0-alpha.1", "v1.0.0-alpha.beta", "v1.0.0-beta", "v1.0.0-beta.2", "v1.0.0-beta.11", "v1.0.0-rc.1", "v1.0.0", "v1.0.1", "v1.10.0", "v2.0.0+build"}
	for i := 1; i < len(order); i++ {
		a, aok := parseSemver(order[i-1])
		b, bok := parseSemver(order[i])
		if !aok || !bok || compareSemver(a, b) >= 0 || compareSemver(b, a) <= 0 {
			t.Fatalf("%s < %s: %v %v %d", order[i-1], order[i], aok, bok, compareSemver(a, b))
		}
	}
	for _, bad := range []string{"1.0", "v01.0.0", "1.0.0-", "nightly", "1.0.0-a..b", ""} {
		if _, ok := parseSemver(bad); ok {
			t.Fatalf("%q parsed as semver", bad)
		}
	}
}

// proc is a member process the test supervises.
type proc struct {
	t     *testing.T
	bin   string
	env   []string
	mu    sync.Mutex
	cmd   *exec.Cmd
	exits chan error
	log   *lockedBuf
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func (p *proc) start() {
	p.t.Helper()
	cmd := exec.Command(p.bin)
	cmd.Env = p.env
	cmd.Stdout, cmd.Stderr = p.log, p.log
	if err := cmd.Start(); err != nil {
		p.t.Fatal(err)
	}
	exits := make(chan error, 1)
	go func() { exits <- cmd.Wait() }()
	p.mu.Lock()
	p.cmd, p.exits = cmd, exits
	p.mu.Unlock()
}

// running reports whether the process the test started is still the
// member (it never exited: an exec in place keeps it).
func (p *proc) running() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case err := <-p.exits:
		p.exits <- err
		return false
	default:
		return true
	}
}

func (p *proc) stop() {
	p.mu.Lock()
	cmd, exits := p.cmd, p.exits
	p.mu.Unlock()
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-exits:
	case <-time.After(wait):
		_ = cmd.Process.Kill()
		<-exits
	}
}

// procFixture is a Manager on loopback TCP (certified by priv when
// set), and a member PROCESS of pool "s" as machine "s-1", its binary a
// trailered copy at version, in a 0700 directory.
type procFixture struct {
	m       *Manager
	ev      *events
	p       *proc
	bin     string
	priv    ed25519.PrivateKey
	release []byte
}

func newProcFixture(t *testing.T, version string, signed bool, mod func(*memberProcConfig)) *procFixture {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	kp, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	mkp, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	att := &keyed{}
	att.add(mkp.Public, "s-1")
	pf := &procFixture{ev: newEvents()}
	cfg := Config{Listen: ln, Key: kp, Pools: []Pool{{Name: "s", Provider: Static(nil), Attestor: att}}, Store: newMemStore(),
		Events: pf.ev.add, Instance: "daemon-1"}
	pc := memberProcConfig{Addr: ln.Addr().String(), ManagerKey: kp.Public, Key: mkp.Private, Pool: "s", Scratch: t.TempDir()}
	if signed {
		pub, priv := releaseKey(t)
		pf.priv = priv
		cfg.Cert, cfg.CertSig = certify(t, priv, kp.Public, time.Now().Add(time.Hour))
		pc.ReleaseKeys = [][]byte{pub}
	}
	m, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	pf.m = m
	dir := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pf.bin = filepath.Join(dir, "member")
	pc.Binary = pf.bin
	if mod != nil {
		mod(&pc)
	}
	withTrailer(t, pf.bin, version, "normal")
	cb, _ := json.Marshal(pc)
	cfgPath := filepath.Join(t.TempDir(), "member.json")
	if err := os.WriteFile(cfgPath, cb, 0o600); err != nil {
		t.Fatal(err)
	}
	pf.p = &proc{t: t, bin: pf.bin, env: append(os.Environ(), memberEnv+"="+cfgPath), log: &lockedBuf{}}
	pf.p.start()
	t.Cleanup(func() {
		pf.p.stop()
		if t.Failed() {
			t.Logf("member log:\n%s", pf.p.log.String())
		}
	})
	pf.ev.waitFor(t, 0, "member.enroll", "s-1")
	return pf
}

// newRelease writes a trailered binary at version with behavior beside
// nothing the member sees, and returns it as a Release (signed when the
// fixture is).
func (pf *procFixture) newRelease(t *testing.T, version, behavior string) Release {
	t.Helper()
	b := withTrailer(t, filepath.Join(t.TempDir(), "release"), version, behavior)
	pf.release = b
	return release(t, version, b, pf.priv)
}

// binaryIs checks the member's binary on disk is b, and nothing the
// upgrade made is left beside it.
func (pf *procFixture) binaryIs(t *testing.T, b []byte) {
	t.Helper()
	got, err := os.ReadFile(pf.bin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, b) {
		t.Fatalf("the binary on disk is not the one expected (%d bytes, want %d)", len(got), len(b))
	}
	es, _ := os.ReadDir(filepath.Dir(pf.bin))
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	if len(names) != 1 {
		t.Fatalf("left beside the binary: %v", names)
	}
}

func (pf *procFixture) version(t *testing.T) string {
	t.Helper()
	ms, err := pf.m.Members(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, mi := range ms {
		if mi.ID == "s-1" {
			return mi.Version
		}
	}
	return ""
}

// A drain upgrade, signed: the box still running at the drain's deadline
// is released with its normal report (no taint), the member re-execs in
// place (the same process, never exited) and comes back on the new
// version, and the old binary and the record are gone.
func TestADrainUpgradeReexecsInPlaceAndComesBackOnTheNewVersion(t *testing.T) {
	pf := newProcFixture(t, "v1.0.0", true, nil)
	old, _ := os.ReadFile(pf.bin)
	b, _, err := pf.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	_ = b
	rel := pf.newRelease(t, "v1.1.0", "normal")
	_, from := pf.ev.last()
	rep, err := pf.m.Upgrade(ownerCtx(t), "s-1", rel, UpgradeOptions{Mode: UpgradeDrain, Deadline: 100 * time.Millisecond, ComeBack: 30 * time.Second})
	if err != nil {
		t.Fatalf("upgrade: %v (%+v)", err, rep)
	}
	if rep.Outcome != UpgradeUpgraded || rep.From != "v1.0.0" || rep.To != "v1.1.0" || rep.Mode != UpgradeDrain {
		t.Fatalf("report: %+v", rep)
	}
	if !pf.p.running() {
		t.Fatal("the member process exited: the upgrade was not an exec in place")
	}
	if v := pf.version(t); v != "v1.1.0" {
		t.Fatalf("the member says version %q", v)
	}
	pf.binaryIs(t, pf.release)
	if bytes.Equal(old, pf.release) {
		t.Fatal("the test's two binaries are the same bytes")
	}
	pf.ev.waitFor(t, from, "box.release", "s-1")
	if pf.ev.count("member.taint") != 0 {
		for _, ev := range pf.ev.list {
			t.Logf("%s %s %s %s", ev.Kind, ev.Member, ev.Box, ev.Reason)
		}
		t.Fatal("a box released at the drain's deadline tainted the member")
	}
	if _, _, err := pf.m.Acquire(t.Context(), wipeSpec("")); err != nil {
		t.Fatalf("an Acquire on the upgraded member: %v", err)
	}
}

// keepSetup is a keep-boxes fixture with a box running counter.
func keepSetup(t *testing.T, mod func(*memberProcConfig)) (*procFixture, isolation.Box, isolation.Process, *lineBuf) {
	t.Helper()
	pf := newProcFixture(t, "v1.0.0", false, mod)
	b, _, err := pf.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	var out lineBuf
	p, err := b.Exec(t.Context(), isolation.ExecSpec{Argv: counter, Background: true, Name: "counter", Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	out.waitLine(5)
	return pf, b, p, &out
}

// afterKeep checks the box came through with its job: the same job, the
// same process (one pid), every line from 1 with none lost or doubled
// across the exec, still writing; then a replay from an offset is
// exactly the rest of the ring.
func afterKeep(t *testing.T, pf *procFixture, b isolation.Box, p isolation.Process, out *lineBuf) {
	t.Helper()
	pid, seen := counted(t, out.String())
	nb, err := pf.m.Open(t.Context(), b.ID())
	if err != nil {
		t.Fatalf("the box after the upgrade: %v", err)
	}
	defer nb.Close()
	js, err := nb.Jobs(t.Context())
	if err != nil || len(js) != 1 || js[0].ID != p.ID() || js[0].Exit != nil {
		t.Fatalf("the job after the upgrade: %+v %v", js, err)
	}
	var again lineBuf
	jp, err := nb.Job(t.Context(), p.ID(), 0, &again)
	if err != nil {
		t.Fatal(err)
	}
	waitLineBy(t, &again, seen+30)
	jp.Detach()
	gotPid, n := counted(t, again.String())
	if gotPid != pid || n < seen+30 {
		t.Fatalf("across the exec: pid %s (was %s), %d lines (had %d)", gotPid, pid, n, seen)
	}
	// The ring replays from an offset: exactly the bytes after it.
	all := again.String()
	cut := strings.Index(all, " 10\n") + len(" 10\n")
	var tail lineBuf
	tp, err := nb.Job(t.Context(), p.ID(), int64(cut), &tail)
	if err != nil {
		t.Fatal(err)
	}
	waitLineBy(t, &tail, seen+31)
	tp.Detach()
	if got := tail.String(); !strings.HasPrefix(got, all[cut:cut+len(all)-cut-20]) || !strings.HasPrefix(got, pid+" 11\n") {
		t.Fatalf("a replay from offset %d starts %q", cut, got[:min(len(got), 40)])
	}
}

// waitLineBy is lineBuf.waitLine bounded by wait: a job that stopped
// writing fails the test instead of hanging it.
func waitLineBy(t *testing.T, b *lineBuf, n int) {
	t.Helper()
	done := make(chan struct{})
	go func() { b.waitLine(n); close(done) }()
	select {
	case <-done:
	case <-time.After(wait):
		t.Fatalf("line %d never came; the job's output ends %q", n, tailOf(b.String()))
	}
}

func tailOf(s string) string { return s[max(0, len(s)-80):] }

// keep-boxes: the member re-execs in place WITH its box; the job runs on
// in it across the exec and its output is whole, the manager's session
// comes back and finds the box, and the report names it.
func TestAKeepBoxesUpgradeKeepsAJobsOutputWholeAcrossTheReexec(t *testing.T) {
	pf, b, p, out := keepSetup(t, nil)
	rel := pf.newRelease(t, "v1.1.0", "normal")
	rep, err := pf.m.Upgrade(ownerCtx(t), "s-1", rel, UpgradeOptions{Mode: UpgradeKeepBoxes, ComeBack: 30 * time.Second})
	if err != nil {
		t.Fatalf("upgrade: %v (%+v)", err, rep)
	}
	if rep.Outcome != UpgradeUpgraded || !slices.Contains(rep.Boxes, inner(t, b.ID())) || !pf.p.running() {
		t.Fatalf("report %+v (the process running: %v)", rep, pf.p.running())
	}
	if v := pf.version(t); v != "v1.1.0" {
		t.Fatalf("the member says version %q", v)
	}
	pf.binaryIs(t, pf.release)
	afterKeep(t, pf, b, p, out)
}

// A new binary that adopts the boxes and never says hello is rolled back
// by its own ComeBack: the old binary restored and re-exec'd in place,
// again with the boxes, whose job runs on with its output whole.
func TestANewBinaryThatNeverSaysHelloIsRolledBackWithTheBoxesIntact(t *testing.T) {
	pf, b, p, out := keepSetup(t, nil)
	old, _ := os.ReadFile(pf.bin)
	rel := pf.newRelease(t, "v1.1.0", "nodial")
	rep, err := pf.m.Upgrade(ownerCtx(t), "s-1", rel, UpgradeOptions{Mode: UpgradeKeepBoxes, ComeBack: 2 * time.Second})
	if err == nil || rep.Outcome != UpgradeRolledBack || !strings.Contains(rep.Reason, "ComeBack") {
		t.Fatalf("upgrade: %v (%+v)", err, rep)
	}
	if !pf.p.running() {
		t.Fatal("the member process exited: the rollback was not an exec in place")
	}
	if v := pf.version(t); v != "v1.0.0" {
		t.Fatalf("the member says version %q after the rollback", v)
	}
	pf.binaryIs(t, old)
	afterKeep(t, pf, b, p, out)
}

// An exec that fails rolls back in place: the old binary restored, the
// boxes thawed in the same process, the job whole.
func TestAFailedReexecRollsBackInPlaceWithTheBoxesIntact(t *testing.T) {
	pf, b, p, out := keepSetup(t, func(c *memberProcConfig) { c.ExecFails = true })
	old, _ := os.ReadFile(pf.bin)
	rel := pf.newRelease(t, "v1.1.0", "normal")
	rep, err := pf.m.Upgrade(ownerCtx(t), "s-1", rel, UpgradeOptions{Mode: UpgradeKeepBoxes, ComeBack: 30 * time.Second})
	if err == nil || rep.Outcome != UpgradeRolledBack || !strings.Contains(rep.Reason, "the exec failed") {
		t.Fatalf("upgrade: %v (%+v)", err, rep)
	}
	if v := pf.version(t); v != "v1.0.0" || !pf.p.running() {
		t.Fatalf("after: version %q, running %v", v, pf.p.running())
	}
	pf.binaryIs(t, old)
	afterKeep(t, pf, b, p, out)
}

// A new binary that hangs (it passes upgrade-check, then never runs the
// member) is the watchdog's: at its deadline the old binary is put back
// and the hung image killed, and the supervisor's restart reports the
// rollback.
func TestAHungNewBinaryIsRestoredByTheWatchdogAndTheSupervisor(t *testing.T) {
	pf := newProcFixture(t, "v1.0.0", false, nil)
	old, _ := os.ReadFile(pf.bin)
	rel := pf.newRelease(t, "v1.1.0", "dead")
	done := make(chan struct{})
	go func() {
		// The supervisor: when the member process ends, start it again.
		defer close(done)
		pf.p.mu.Lock()
		exits := pf.p.exits
		pf.p.mu.Unlock()
		err := <-exits
		exits <- err
		pf.p.start()
	}()
	rep, err := pf.m.Upgrade(ownerCtx(t), "s-1", rel, UpgradeOptions{Mode: UpgradeDrain, Deadline: -1, ComeBack: time.Second})
	<-done
	if err == nil || rep.Outcome != UpgradeRolledBack || !strings.Contains(rep.Reason, "watchdog") {
		t.Fatalf("upgrade: %v (%+v)", err, rep)
	}
	if v := pf.version(t); v != "v1.0.0" {
		t.Fatalf("the member says version %q", v)
	}
	pf.binaryIs(t, old)
}

// An Upgrade returns only once the member's cleanup of it ran: with that
// cleanup held (the told hook, on a FIFO), the Upgrade has not returned;
// let go, it returns, nothing of the upgrade is beside the binary, and the
// member takes the next upgrade at once (not busy telling this one).
func TestAnUpgradeReturnsOnlyOnceTheMemberCleanedItUp(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "told")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	pf := newProcFixture(t, "v1.0.0", false, func(c *memberProcConfig) { c.HoldTold = fifo })
	rel := pf.newRelease(t, "v1.1.0", "normal")
	type res struct {
		rep UpgradeReport
		err error
	}
	done := make(chan res, 1)
	go func() {
		rep, err := pf.m.Upgrade(ownerCtx(t), "s-1", rel, UpgradeOptions{Mode: UpgradeDrain, Deadline: 100 * time.Millisecond, ComeBack: 30 * time.Second})
		done <- res{rep, err}
	}()
	opened := make(chan *os.File, 1)
	go func() {
		f, err := os.OpenFile(fifo, os.O_WRONLY, 0) // returns once the cleanup is held in the hook
		if err == nil {
			opened <- f
		}
	}()
	var hold *os.File
	select {
	case hold = <-opened:
	case r := <-done:
		t.Fatalf("the upgrade ended before the member's cleanup began: %v %+v", r.err, r.rep)
	case <-time.After(wait):
		t.Fatal("the member's cleanup never began")
	}
	select {
	case r := <-done:
		t.Fatalf("the Upgrade returned while the member's cleanup was held: %v %+v", r.err, r.rep)
	default:
	}
	hold.Close()
	var r res
	select {
	case r = <-done:
	case <-time.After(wait):
		t.Fatal("the Upgrade did not return after the cleanup")
	}
	if r.err != nil || r.rep.Outcome != UpgradeUpgraded {
		t.Fatalf("upgrade: %v %+v", r.err, r.rep)
	}
	pf.binaryIs(t, pf.release)
	_ = os.Remove(fifo) // the next upgrade's cleanup is not held
	rel2 := pf.newRelease(t, "v1.2.0", "normal")
	if rep, err := pf.m.Upgrade(ownerCtx(t), "s-1", rel2, UpgradeOptions{Mode: UpgradeDrain, Deadline: 100 * time.Millisecond, ComeBack: 30 * time.Second}); err != nil {
		t.Fatalf("the next upgrade at once: %v %+v", err, rep)
	}
}
