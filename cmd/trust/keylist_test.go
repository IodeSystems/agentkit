package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

func newEd(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func edPub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

var runAndKeys = trust.KindScope(trust.ScopeRun, trust.ScopeKeys)

// restart replaces tg's trust with one of signing keys, over rot (the
// guard's memory, shared by every restart). The hosts and requests start
// afresh: what the guard knows lives in rot.
func (tg *target) restart(rot trust.RotationStore, override string, signing ...trust.SigningKey) error {
	a, err := trust.NewAuthority(trust.Hooks{Keys: trust.StaticKeys(tg.x, signing...), Hosts: trust.NewMemHosts(tg.h),
		Store: trust.NewMemStore(), Policy: standing{}, Approver: standing{}, Secrets: secretMap{}, Runner: standing{},
		Audit: standing{}, Rotation: rot, RotationOverride: override})
	if err != nil {
		return err
	}
	tg.a = a
	return nil
}

// pinOnly makes exec.json's keys p.
func (tg *target) pinOnly(p trust.Pins) { tg.cfg.Keys = &p }

// publishBy drafts keys on tg's trust and has signer sign the draft.
func (tg *target) publishBy(t *testing.T, signer ed25519.PrivateKey, keys trust.Pins) error {
	t.Helper()
	d, err := tg.a.KeyListDraft(t.Context(), keys, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = tg.a.PublishKeyList(t.Context(), d.Canon, ed25519.Sign(signer, append([]byte(d.Domain), d.Canon...)), trust.Override{})
	return err
}

func (tg *target) runOnce(t *testing.T) execOutcome {
	t.Helper()
	return execGrant(tg.cfg, tg.approved(t), tg.deps())
}

func captureExecStderr(t *testing.T) *bytes.Buffer {
	var b bytes.Buffer
	old := execStderr
	execStderr = &b
	t.Cleanup(func() { execStderr = old })
	return &b
}

func TestAGrantByAKeyTheClaimsListAddsRunsInThatSameClaim(t *testing.T) {
	stderr := captureExecStderr(t)
	tg := newTarget(t)
	old, nw := newEd(t), newEd(t)
	rot := trust.NewMemRotation()
	// trust signs runs with the new key; the old one may only re-pin.
	if err := tg.restart(rot, "", trust.SigningKey{Signer: nw, Scope: trust.KindScope(trust.ScopeRun)},
		trust.SigningKey{Signer: old, Scope: trust.KindScope(trust.ScopeKeys)}); err != nil {
		t.Fatal(err)
	}
	tg.pinOnly(trust.Pins{{Pub: edPub(old), Scope: runAndKeys}})
	if err := tg.publishBy(t, old, trust.Pins{{Pub: edPub(old), Scope: trust.KindScope(trust.ScopeKeys)}, {Pub: edPub(nw), Scope: trust.KindScope(trust.ScopeRun)}}); err != nil {
		t.Fatal(err)
	}
	// Without the list in the claim, the new key is not pinned here.
	tg.claim = func(c trust.RunClaim) trust.RunClaim { c.KeyLists = nil; return c }
	if o := tg.runOnce(t); o.State != "error" || !strings.Contains(o.Error, "not pinned") {
		t.Fatalf("no list: %+v", o)
	}
	// With it: accepted, stored, and the grant runs in the same claim.
	tg.claim = nil
	if o := tg.runOnce(t); o.State != "ok" {
		t.Fatalf("%+v (%s)", o, stderr)
	}
	if !strings.Contains(stderr.String(), "accepted trust's key list version 1") {
		t.Fatalf("%q", stderr)
	}
	if _, err := os.Stat(tg.cfg.keyListPath()); err != nil {
		t.Fatal(err)
	}
	// The report after the claim tells trust the host is on version 1.
	st, _ := tg.a.KeyStatus(t.Context())
	if len(st.Hosts) != 1 || !st.Hosts[0].Current || st.Hosts[0].Report.Version != 1 {
		t.Fatalf("%+v", st.Hosts)
	}
	// The next exec starts from the stored list, with no list in its claim.
	tg.claim = func(c trust.RunClaim) trust.RunClaim { c.KeyLists = nil; return c }
	if o := tg.runOnce(t); o.State != "ok" {
		t.Fatalf("from the stored list: %+v", o)
	}
}

func TestExecStoresTheKeyListAtomicallyAndRefusesAnUnsafeDirectory(t *testing.T) {
	stderr := captureExecStderr(t)
	setup := func(t *testing.T) (*target, ed25519.PrivateKey, ed25519.PrivateKey) {
		tg := newTarget(t)
		old, nw := newEd(t), newEd(t)
		if err := tg.restart(trust.NewMemRotation(), "", trust.SigningKey{Signer: nw, Scope: trust.KindScope(trust.ScopeRun)},
			trust.SigningKey{Signer: old, Scope: trust.KindScope(trust.ScopeKeys)}); err != nil {
			t.Fatal(err)
		}
		tg.pinOnly(trust.Pins{{Pub: edPub(old), Scope: runAndKeys}})
		tg.cfg.KeyList = filepath.Join(filepath.Dir(tg.cfg.HostKey), "etc", "keylist.json")
		if err := tg.publishBy(t, old, trust.Pins{{Pub: edPub(old), Scope: runAndKeys}, {Pub: edPub(nw), Scope: trust.KindScope(trust.ScopeRun)}}); err != nil {
			t.Fatal(err)
		}
		return tg, old, nw
	}

	t.Run("atomic", func(t *testing.T) {
		tg, old, nw := setup(t)
		if o := tg.runOnce(t); o.State != "ok" {
			t.Fatal(o)
		}
		path := tg.cfg.keyListPath()
		first, _ := os.ReadFile(path)
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
		if _, l, err := trust.ParseSignedKeyList(first); err != nil || l.Version != 1 {
			t.Fatal(err)
		}
		// Version 2: at the rename, the temporary file is whole and synced
		// and the old list still in place; a failure there leaves the old
		// list, and the new one is not honoured.
		if err := tg.publishBy(t, old, trust.Pins{{Pub: edPub(old), Scope: runAndKeys}, {Pub: edPub(nw), Scope: runAndKeys}}); err != nil {
			t.Fatal(err)
		}
		var sawTmp bool
		beforeKeyListRename = func(tmp string) error {
			sawTmp = true
			b, _ := os.ReadFile(tmp)
			if _, l, err := trust.ParseSignedKeyList(b); err != nil || l.Version != 2 {
				t.Errorf("the temporary file before the rename: %v", err)
			}
			if cur, _ := os.ReadFile(path); !bytes.Equal(cur, first) {
				t.Error("the list was changed before the rename")
			}
			return errors.New("disk full")
		}
		defer func() { beforeKeyListRename = func(string) error { return nil } }()
		if o := tg.runOnce(t); o.State != "ok" || !sawTmp { // the grant is by nw, which v1 pins already
			t.Fatal(o)
		}
		if cur, _ := os.ReadFile(path); !bytes.Equal(cur, first) || !strings.Contains(stderr.String(), "could not be kept") {
			t.Fatalf("a failed store: %q", stderr)
		}
		ents, _ := os.ReadDir(filepath.Dir(path))
		if len(ents) != 1 {
			t.Fatalf("left behind: %v", ents)
		}
		beforeKeyListRename = func(string) error { return nil }
		if o := tg.runOnce(t); o.State != "ok" {
			t.Fatal(o)
		}
		if b, _ := os.ReadFile(path); !strings.Contains(string(b), "list") {
			t.Fatal("not stored")
		} else if _, l, _ := trust.ParseSignedKeyList(b); l.Version != 2 {
			t.Fatalf("version %d", l.Version)
		}
	})

	t.Run("unsafe directory", func(t *testing.T) {
		tg, _, _ := setup(t)
		dir := filepath.Dir(tg.cfg.keyListPath())
		os.MkdirAll(dir, 0o755)
		os.Chmod(dir, 0o777)
		stderr.Reset()
		// The list's directory cannot be locked (nor the list kept): the
		// claim is refused before any list is taken.
		if o := tg.runOnce(t); o.State != "error" || !strings.Contains(o.Error, "the key list's lock") ||
			!strings.Contains(o.Error, "writable by others") {
			t.Fatalf("%+v %q", o, stderr)
		}
		// A list planted in such a directory is not read as "no list".
		os.Chmod(dir, 0o755)
		if o := tg.runOnce(t); o.State != "ok" {
			t.Fatal(o)
		}
		os.Chmod(dir, 0o777)
		if o := tg.runOnce(t); o.State != "error" || !strings.Contains(o.Error, "the accepted key list") {
			t.Fatalf("a list in a directory others can write: %+v", o)
		}
		os.Chmod(dir, 0o755)
		os.Chmod(tg.cfg.keyListPath(), 0o666)
		if o := tg.runOnce(t); o.State != "error" || !strings.Contains(o.Error, "writable by others") {
			t.Fatalf("a list others can write: %+v", o)
		}
	})
}

// The lockout of 2026-12-14, reproduced and then prevented. hz pins only
// the old key. trust restarts with a new run key and the old one denied
// the runs that matter ("root": here, this user): the first grant by the
// new key is "not pinned" on hz. With the guard the restart is refused
// until hz reports a list that holds the new key; the two-phase procedure
// then works with no break-glass.
func TestTheHzLockoutIsReproducedAndThenPrevented(t *testing.T) {
	captureExecStderr(t)
	tg := newTarget(t)
	tg.h.Name = "hz"
	tg.cfg.Names = []string{"hz"}
	approved := func(t *testing.T) string {
		t.Helper()
		r, err := tg.a.RequestRun(t.Context(), trust.HostRequester(trust.HostRecord{Name: "laptop", Pub: [32]byte{9}}),
			trust.LiftAsk{Host: "hz", RunAs: tg.me.Username, Script: "echo hi\n", Args: []string{}})
		if err != nil || r.State != trust.StateApproved {
			t.Fatal(r.State, err)
		}
		return r.ID
	}
	run := func(t *testing.T) execOutcome { t.Helper(); return execGrant(tg.cfg, approved(t), tg.deps()) }
	old, dev := newEd(t), newEd(t)
	root := tg.me.Username
	oldNoRoot := trust.Scope{Allow: []trust.Rule{{Kind: trust.ScopeRun}, {Kind: trust.ScopeKeys}},
		Deny: []trust.Rule{{Kind: trust.ScopeRun, RunAs: []string{root}}}}
	rot := trust.NewMemRotation()
	before := []trust.SigningKey{{Signer: old, Scope: runAndKeys}}
	after := []trust.SigningKey{{Signer: dev, Scope: runAndKeys}, {Signer: old, Scope: oldNoRoot}}

	// Before: hz pins the old key and runs root under it.
	tg.pinOnly(trust.Pins{{Pub: edPub(old), Scope: runAndKeys}})
	if err := tg.restart(rot, "", before...); err != nil {
		t.Fatal(err)
	}
	if o := run(t); o.State != "ok" {
		t.Fatal(o)
	}

	// The one-phase restart is refused, naming hz.
	err := tg.restart(rot, "", after...)
	if !errors.Is(err, trust.ErrRotation) || !strings.Contains(err.Error(), "hz (on key list version 0") ||
		!strings.Contains(err.Error(), trust.KeyID(edPub(dev))) {
		t.Fatalf("the one-phase restart: %v", err)
	}
	// Forced through (break-glass), it is exactly the lockout: the new key
	// signs the root run, and hz has never heard of it.
	if err := tg.restart(rot, "reproducing 2026-12-14", after...); err != nil {
		t.Fatal(err)
	}
	if o := run(t); o.State != "error" || !strings.Contains(o.Error, "not pinned") {
		t.Fatalf("the lockout: %+v", o)
	}

	// The procedure. Back on the old keys; (a) publish a list adding the
	// device key, signed by the old key while hz's pins accept it.
	if err := tg.restart(rot, "", before...); err != nil {
		t.Fatal(err)
	}
	if err := tg.publishBy(t, old, trust.Pins{{Pub: edPub(old), Scope: runAndKeys}, {Pub: edPub(dev), Scope: runAndKeys}}); err != nil {
		t.Fatal(err)
	}
	// (b) hz's next claim picks it up and reports it.
	if o := run(t); o.State != "ok" {
		t.Fatal(o)
	}
	// (c) the same restart is allowed now, with no override, and the
	// device key's root run reaches hz.
	if err := tg.restart(rot, "", after...); err != nil {
		t.Fatalf("the restart once hz pins the device key: %v", err)
	}
	if o := run(t); o.State != "ok" {
		t.Fatalf("a root run by the device key: %+v", o)
	}
	// And the old key leaves the list: allowed, hz pins the device key for
	// runs and keys; hz takes it at its next claim.
	// The device key may sign keys now, in the list hz holds: it is the
	// one the draft names.
	if err := tg.publishBy(t, dev, trust.Pins{{Pub: edPub(dev), Scope: runAndKeys}}); err != nil {
		t.Fatal(err)
	}
	if o := run(t); o.State != "ok" {
		t.Fatal(o)
	}
	ring, err := loadRing(tg.cfg, *tg.cfg.Keys)
	if err != nil || ring.Version() != 2 || len(ring.Pins(time.Now())) != 1 {
		t.Fatalf("hz's pins after: %v", err)
	}
}

func TestKeysShowPrintsTheEffectivePinsAndTheAcceptedVersion(t *testing.T) {
	captureExecStderr(t)
	tg := newTarget(t)
	old, nw := newEd(t), newEd(t)
	if err := tg.restart(trust.NewMemRotation(), "", trust.SigningKey{Signer: nw, Scope: trust.KindScope(trust.ScopeRun)},
		trust.SigningKey{Signer: old, Scope: trust.KindScope(trust.ScopeKeys)}); err != nil {
		t.Fatal(err)
	}
	tg.pinOnly(trust.Pins{{Pub: edPub(old), Scope: runAndKeys}})
	cfgPath := filepath.Join(filepath.Dir(tg.cfg.HostKey), "exec.json")
	b, _ := json.Marshal(tg.cfg)
	os.WriteFile(cfgPath, b, 0o644)
	show := func() (int, string) {
		var out, errb bytes.Buffer
		a := &app{name: "trust", stdin: strings.NewReader(""), stdout: &out, stderr: &errb, ctx: t.Context()}
		code := a.run([]string{"keys", "show", "--config", cfgPath})
		return code, out.String() + errb.String()
	}
	if code, out := show(); code != 0 || !strings.Contains(out, "no key list: the bootstrap pins") || !strings.Contains(out, trust.KeyID(edPub(old))) {
		t.Fatalf("%d %s", code, out)
	}
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if err := tg.publishBy(t, old, trust.Pins{{Pub: edPub(old), Scope: runAndKeys}, {Pub: edPub(nw), Scope: trust.KindScope(trust.ScopeRun), NotAfter: exp}}); err != nil {
		t.Fatal(err)
	}
	if o := tg.runOnce(t); o.State != "ok" {
		t.Fatal(o)
	}
	code, out := show()
	if code != 0 || !strings.Contains(out, "key list version 1 (accepted") || !strings.Contains(out, trust.KeyID(edPub(nw))) ||
		!strings.Contains(out, "until "+exp.Format(time.RFC3339)) {
		t.Fatalf("%d %s", code, out)
	}
}

// A claim carries the chain after the version the host reports: a host on
// its bootstrap pins (k1), three lists behind, whose pins hold neither the
// newest list's signer (k3) nor trust's run key (every list pins it: a
// list without a key trust holds for runs is refused, rotation.go
// heldCover), takes all three in order and runs a grant by that run key in
// the same claim.
func TestAClaimCarriesTheChainAndAHostThreeVersionsBehindRunsAGrantByTheNewestKey(t *testing.T) {
	stderr := captureExecStderr(t)
	tg := newTarget(t)
	k1, k2, k3, nw := newEd(t), newEd(t), newEd(t), newEd(t)
	keysOnly := trust.KindScope(trust.ScopeKeys)
	if err := tg.restart(trust.NewMemRotation(), "", trust.SigningKey{Signer: nw, Scope: trust.KindScope(trust.ScopeRun)},
		trust.SigningKey{Signer: k1, Scope: keysOnly}, trust.SigningKey{Signer: k2, Scope: keysOnly}, trust.SigningKey{Signer: k3, Scope: keysOnly}); err != nil {
		t.Fatal(err)
	}
	tg.pinOnly(trust.Pins{{Pub: edPub(k1), Scope: runAndKeys}})
	for i, step := range []struct {
		by   ed25519.PrivateKey
		keys trust.Pins
	}{
		{k1, trust.Pins{{Pub: edPub(k2), Scope: keysOnly}, {Pub: edPub(nw), Scope: trust.KindScope(trust.ScopeRun)}}},
		{k2, trust.Pins{{Pub: edPub(k3), Scope: keysOnly}, {Pub: edPub(nw), Scope: trust.KindScope(trust.ScopeRun)}}},
		{k3, trust.Pins{{Pub: edPub(k3), Scope: keysOnly}, {Pub: edPub(nw), Scope: trust.KindScope(trust.ScopeRun)}}},
	} {
		if err := tg.publishBy(t, step.by, step.keys); err != nil {
			t.Fatalf("v%d: %v", i+1, err)
		}
	}
	if o := tg.runOnce(t); o.State != "ok" {
		t.Fatalf("%+v (%s)", o, stderr)
	}
	if !strings.Contains(stderr.String(), "accepted trust's key list version 3 (from version 0, 3 list(s))") {
		t.Fatalf("%q", stderr)
	}
	ring, err := loadRing(tg.cfg, *tg.cfg.Keys)
	if err != nil || ring.Version() != 3 {
		t.Fatalf("stored: %v", err)
	}
}

// Two execs at once, on one stored list, through claimPins (the path
// execGrant takes after its claim): one claim brings version 1 only, the
// other versions 1 and 2. Each loaded its ring before the claim (to dial),
// at version 0. Whatever the interleaving, the stored list ends at
// version 2 (the older chain never renames over the newer list), and a
// third exec whose ring is stale is bound by the stored list, not by the
// ring it loaded.
func TestConcurrentExecsNeverRollTheStoredKeyListBack(t *testing.T) {
	old := execStderr
	execStderr = io.Discard
	t.Cleanup(func() { execStderr = old })
	tg := newTarget(t)
	k, nw := newEd(t), newEd(t)
	if err := tg.restart(trust.NewMemRotation(), "", trust.SigningKey{Signer: nw, Scope: trust.KindScope(trust.ScopeRun)},
		trust.SigningKey{Signer: k, Scope: trust.KindScope(trust.ScopeKeys)}); err != nil {
		t.Fatal(err)
	}
	boot := trust.Pins{{Pub: edPub(k), Scope: runAndKeys}}
	tg.pinOnly(boot)
	run := trust.KindScope(trust.ScopeRun)
	if err := tg.publishBy(t, k, trust.Pins{{Pub: edPub(k), Scope: runAndKeys}, {Pub: edPub(nw), Scope: run}}); err != nil {
		t.Fatal(err)
	}
	// Version 2 drops k's run scope: a host bound by it honours no run by k.
	if err := tg.publishBy(t, k, trust.Pins{{Pub: edPub(k), Scope: trust.KindScope(trust.ScopeKeys)}, {Pub: edPub(nw), Scope: run}}); err != nil {
		t.Fatal(err)
	}
	ch, err := tg.a.KeyLists(t.Context(), 0)
	if err != nil || len(ch.Lists) != 2 {
		t.Fatal(len(ch.Lists), err)
	}
	v1Only := trust.RunClaim{KeyLists: &trust.KeyChain{Lists: ch.Lists[:1]}}
	both := trust.RunClaim{KeyLists: &ch}
	now := time.Now()
	base := filepath.Dir(tg.cfg.HostKey)
	// At every rename the lock is held: another open of the directory
	// cannot take it (flock is per open file description). An interleaving
	// the scheduler rarely produces is ruled out by construction, here.
	var unlocked atomic.Int32
	beforeKeyListRename = func(tmp string) error {
		d, err := os.Open(filepath.Dir(tmp))
		if err != nil {
			return err
		}
		defer d.Close()
		if syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
			unlocked.Add(1)
			syscall.Flock(int(d.Fd()), syscall.LOCK_UN)
		}
		return nil
	}
	t.Cleanup(func() { beforeKeyListRename = func(string) error { return nil } })
	for i := range 32 {
		cfg := tg.cfg
		cfg.KeyList = filepath.Join(base, fmt.Sprintf("kl%d", i), "keylist.json")
		var wg sync.WaitGroup
		start := make(chan struct{})
		var rings []*trust.KeyRing
		for _, c := range []trust.RunClaim{v1Only, both} {
			ring, err := loadRing(cfg, boot)
			if err != nil {
				t.Fatal(err)
			}
			rings = append(rings, ring)
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if _, err := claimPins(cfg, ring, c, now); err != nil {
					t.Error(err)
				}
			}()
		}
		close(start)
		wg.Wait()
		// Each claim's grant is checked by at least the list it brought
		// (never by the bootstrap pins because the other exec stored a
		// newer list first), and the one bringing version 2 by version 2.
		if rings[0].Version() < 1 || rings[1].Version() != 2 {
			t.Fatalf("round %d: the rings hold versions %d and %d", i, rings[0].Version(), rings[1].Version())
		}
		s, err := readKeyList(cfg.KeyList)
		if err != nil || s == nil {
			t.Fatal(err)
		}
		if _, l, _ := trust.ParseSignedKeyList(s.JSON()); l.Version != 2 {
			t.Fatalf("round %d: the stored list is version %d: rolled back", i, l.Version)
		}
	}
	if n := unlocked.Load(); n > 0 {
		t.Fatalf("%d rename(s) of the key list without its lock held", n)
	}
	// A ring loaded before another exec stored version 2 is bound by it.
	cfg := tg.cfg
	cfg.KeyList = filepath.Join(base, "stale", "keylist.json")
	stale, err := loadRing(cfg, boot)
	if err != nil {
		t.Fatal(err)
	}
	fresh, _ := loadRing(cfg, boot)
	if _, err := claimPins(cfg, fresh, both, now); err != nil {
		t.Fatal(err)
	}
	pins, err := claimPins(cfg, stale, v1Only, now)
	if err != nil || stale.Version() != 2 || len(pins) != 2 {
		t.Fatalf("the stale ring: version %d, %v", stale.Version(), err)
	}
	if p, _ := findPin(pins, edPub(k)); p.Scope.MaySign(trust.ScopeRun) {
		t.Fatal("the stale ring still lets k sign runs: not bound by version 2")
	}
	// And writeKeyList itself never replaces a newer or an equal version.
	if err := writeKeyList(cfg.KeyList, ch.Lists[0]); !errors.Is(err, trust.ErrRollback) {
		t.Fatalf("version 1 over version 2: %v", err)
	}
	if err := writeKeyList(cfg.KeyList, ch.Lists[1]); !errors.Is(err, trust.ErrRollback) {
		t.Fatalf("version 2 over itself: %v", err)
	}
}

func findPin(p trust.Pins, pub ed25519.PublicKey) (trust.Pin, bool) {
	for _, k := range p {
		if k.Pub.Equal(pub) {
			return k, true
		}
	}
	return trust.Pin{}, false
}
