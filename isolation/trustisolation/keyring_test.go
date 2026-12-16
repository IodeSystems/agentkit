package trustisolation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/trust"
)

// With Options.Keys, the grant check uses the ring's pins at each use: a
// key list the host accepts applies to the live Integration at once.
func TestAKeyListTheRingAcceptsAppliesToTheNextGrantCheck(t *testing.T) {
	w := newWorld(t)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	devPub := dev.Public().(ed25519.PublicKey)
	ring, err := trust.NewKeyRing(trust.Pins{{Pub: devPub, Scope: trust.KindScope(trust.ScopeKeys)}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(w.t, Options{Pins: w.pins(), Keys: ring}); err == nil {
		t.Fatal("both Pins and Keys")
	}
	// The grant is asked under the static pins, then judged by the ring's.
	in, cfg := applied(t, w, Options{})
	l := approvedLayer(t, w, in, cfg, "box-1")
	in2, err := New(w.t, Options{Keys: ring})
	if err != nil {
		t.Fatal(err)
	}
	cfg2 := &isolation.LocalHostConfig{}
	if err := in2.Apply(cfg2); err != nil {
		t.Fatal(err)
	}
	if ok, _ := honoured(t, in2, testInstance+"/box-1", l); ok {
		t.Fatal("honoured by a key the ring does not pin")
	}
	canon, sig, err := trust.SignKeyList(dev, trust.NewKeyList(1, trust.Pins{{Pub: devPub, Scope: trust.KindScope(trust.ScopeKeys)},
		{Pub: w.key, Scope: trust.VaultSigningScope}}, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ring.Accept(trust.SignedKeyList{List: canon, Signature: sig}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, why := honoured(t, in2, testInstance+"/box-1", l); !ok {
		t.Fatalf("not honoured once the ring pins the key: %s", why)
	}
}

// source is a KeySource over a fixed history, counting the refreshes.
type source struct {
	mu    sync.Mutex
	lists []trust.SignedKeyList
	calls int
	err   error
}

func (s *source) KeyLists(_ context.Context, after uint64) (trust.KeyChain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.err != nil {
		return trust.KeyChain{}, s.err
	}
	ch := trust.KeyChain{Lists: []trust.SignedKeyList{}}
	for _, l := range s.lists {
		if pl, _ := trust.ParseKeyList(l.List); pl.Version > after {
			ch.Lists = append(ch.Lists, l)
		}
	}
	return ch, nil
}

func (s *source) count() int { s.mu.Lock(); defer s.mu.Unlock(); return s.calls }

func (s *source) add(l trust.SignedKeyList) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lists = append(s.lists, l)
}

// keyed is a ring whose bootstrap pins only dev (for keys), an
// Integration on it over src, and a layer trust's own key granted (asked
// under the static pins, judged by the ring).
type keyed struct {
	w    *world
	dev  ed25519.PrivateKey
	ring *trust.KeyRing
	src  *source
	in   *Integration
	l    isolation.ProfileLayer
	now  time.Time
}

func newKeyed(t *testing.T, boot func(devPub ed25519.PublicKey, w *world) trust.Pins) *keyed {
	t.Helper()
	k := &keyed{w: newWorld(t), src: &source{}, now: time.Now()}
	_, k.dev, _ = ed25519.GenerateKey(rand.Reader)
	devPub := k.dev.Public().(ed25519.PublicKey)
	var err error
	if k.ring, err = trust.NewKeyRing(boot(devPub, k.w), nil, nil); err != nil {
		t.Fatal(err)
	}
	asker, cfg := applied(t, k.w, Options{})
	k.l = approvedLayer(t, k.w, asker, cfg, "box-1")
	if k.in, err = New(k.w.t, Options{Keys: k.ring, KeySource: k.src, Now: func() time.Time { return k.now }}); err != nil {
		t.Fatal(err)
	}
	return k
}

func onlyDev(devPub ed25519.PublicKey, _ *world) trust.Pins {
	return trust.Pins{{Pub: devPub, Scope: trust.KindScope(trust.ScopeKeys)}}
}

// list is version v, signed by dev, pinning dev for keys and trust's key
// for profiles.
func (k *keyed) list(t *testing.T, v uint64) trust.SignedKeyList {
	t.Helper()
	canon, sig, err := trust.SignKeyList(k.dev, trust.NewKeyList(v, trust.Pins{{Pub: k.dev.Public().(ed25519.PublicKey), Scope: trust.KindScope(trust.ScopeKeys)},
		{Pub: k.w.key, Scope: trust.VaultSigningScope}}, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	return trust.SignedKeyList{List: canon, Signature: sig}
}

// A grant by a key the ring does not pin makes the Integration refresh
// once, and the grant is honoured with no call by the host.
func TestAGrantByAnUnpinnedKeyRefreshesTheRingOnceAndThenVerifies(t *testing.T) {
	k := newKeyed(t, onlyDev)
	if k.src.count() != 1 {
		t.Fatalf("New refreshed %d times, not once", k.src.count())
	}
	k.src.add(k.list(t, 1)) // published after the host started
	if err := k.in.VerifyGrant(*k.l.Grant, k.l); err != nil {
		t.Fatalf("not honoured after the refresh: %v", err)
	}
	if k.src.count() != 2 || k.ring.Version() != 1 {
		t.Fatalf("refreshes %d, version %d", k.src.count(), k.ring.Version())
	}
	// Pinned now: no more refreshes.
	if err := k.in.VerifyGrant(*k.l.Grant, k.l); err != nil || k.src.count() != 2 {
		t.Fatal(err, k.src.count())
	}
}

// The refresh at New is the ring's first: a list published before the
// host started applies with no miss.
func TestNewRefreshesTheRingAndAFailureKeepsTheOldRingAndIsReported(t *testing.T) {
	w := newWorld(t)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	k := &keyed{w: w, dev: dev}
	ring, _ := trust.NewKeyRing(onlyDev(dev.Public().(ed25519.PublicKey), w), nil, nil)
	src := &source{lists: []trust.SignedKeyList{k.list(t, 1)}}
	var got []KeyRefresh
	var mu sync.Mutex
	on := func(r KeyRefresh) { mu.Lock(); got = append(got, r); mu.Unlock() }
	if _, err := New(w.t, Options{Keys: ring, KeySource: src, OnKeyRefresh: on}); err != nil || ring.Version() != 1 {
		t.Fatal(err, ring.Version())
	}
	ring2, _ := trust.NewKeyRing(onlyDev(dev.Public().(ed25519.PublicKey), w), nil, nil)
	bad := &source{err: errors.New("trust is down")}
	in, err := New(w.t, Options{Keys: ring2, KeySource: bad, OnKeyRefresh: on})
	if err != nil || ring2.Version() != 0 {
		t.Fatal(err)
	}
	mu.Lock()
	if len(got) != 2 || !got[0].Took || got[1].Err == nil {
		t.Fatalf("%+v", got)
	}
	mu.Unlock()
	// A failed refresh on a miss is in the verify error; the ring stays.
	asker, cfg := applied(t, w, Options{})
	l := approvedLayer(t, w, asker, cfg, "box-1")
	if err := in.VerifyGrant(*l.Grant, l); !errors.Is(err, trust.ErrNotPinned) || !strings.Contains(err.Error(), "trust is down") || ring2.Version() != 0 {
		t.Fatalf("%v", err)
	}
}

// forged is a proof naming key id, signed by nobody: what a box can make
// up. The key is looked up before the signature, so it is a miss.
func forged(id string) isolation.ProfileGrant {
	canon := []byte(`{"key":"` + id + `"}`)
	return isolation.ProfileGrant{Proof: base64.RawURLEncoding.EncodeToString(canon) + "." + base64.RawURLEncoding.EncodeToString([]byte("x"))}
}

// A box that floods VerifyGrant with proofs naming made-up keys costs
// trust one refresh, then one per KeyRefreshEvery/6, and a key already
// looked for is not looked for again within KeyRefreshEvery.
func TestAStormOfUnknownKeyIDsIsRateLimited(t *testing.T) {
	k := newKeyed(t, onlyDev)
	base := k.src.count()
	id := func(i int) string { return fmt.Sprintf("ed25519:%016x", i) }
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := k.in.VerifyGrant(forged(id(i)), k.l); !errors.Is(err, trust.ErrNotPinned) {
				t.Errorf("%v", err)
			}
		}()
	}
	wg.Wait()
	if n := k.src.count() - base; n != 1 {
		t.Fatalf("50 unknown keys at once: %d refreshes, not 1", n)
	}
	err := k.in.VerifyGrant(forged(id(99)), k.l)
	if k.src.count()-base != 1 || !strings.Contains(err.Error(), "not refreshed") {
		t.Fatalf("a new key within the spacing: %d, %v", k.src.count()-base, err)
	}
	k.now = k.now.Add(DefaultKeyRefreshEvery/6 + time.Second)
	k.in.VerifyGrant(forged(id(100)), k.l)
	if k.src.count()-base != 2 {
		t.Fatalf("a new key past the spacing: %d", k.src.count()-base)
	}
	// A key looked for 10s ago: not again within the minute.
	k.now = k.now.Add(DefaultKeyRefreshEvery/6 + time.Second)
	if err := k.in.VerifyGrant(forged(id(100)), k.l); k.src.count()-base != 2 || !strings.Contains(err.Error(), "per key") {
		t.Fatalf("the same key again: %d %v", k.src.count()-base, err)
	}
	k.now = k.now.Add(DefaultKeyRefreshEvery)
	k.in.VerifyGrant(forged(id(100)), k.l)
	if k.src.count()-base != 3 {
		t.Fatalf("the same key a minute on: %d", k.src.count()-base)
	}
}

// A key the ring pins with a narrower scope is not refreshed for, even
// when the list a refresh would bring widens it: out of scope is the
// operator's to change, not a box's to make the host go and look.
func TestAGrantOutOfTheRingsScopeNeverRefreshes(t *testing.T) {
	noSyscalls := trust.MustParseScope(`{"allow":[{"kind":"profile"}],"deny":[{"kind":"profile","dimensions":["*.*.secrets.*","*.*.syscalls.*","mode"]}]}`)
	k := newKeyed(t, func(devPub ed25519.PublicKey, w *world) trust.Pins {
		return trust.Pins{{Pub: devPub, Scope: trust.KindScope(trust.ScopeKeys)}, {Pub: w.key, Scope: noSyscalls}}
	})
	base := k.src.count()
	k.src.add(k.list(t, 1)) // would widen it
	if err := k.in.VerifyGrant(*k.l.Grant, k.l); !errors.Is(err, trust.ErrOutOfScope) {
		t.Fatalf("%v", err)
	}
	if k.src.count() != base || k.ring.Version() != 0 {
		t.Fatalf("refreshed on out of scope: %d", k.src.count()-base)
	}
}
