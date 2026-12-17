package keypart

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"testing"

	"github.com/bytemare/frost"
)

// testdata/frost_noble.json is iodesystems/trust's, copied unchanged
// (sha256 21b5419e..., from trust commit 696cce1, "feat: split signing
// keys 2-of-3"): made by noble-curves 2.5.0's ed25519_FROST, the library
// trust's page (and so a device client) signs with. A deal, its three
// parts, and for each pair {1,2} {1,3} {2,3} fixed nonces, the
// commitments, each share and the signature.
type nobleFixture struct {
	Commitments []string          `json:"commitments"`
	Verifying   map[string]string `json:"verifying"`
	Parts       map[string]string `json:"parts"`
	Cases       []struct {
		IDs         []int               `json:"ids"`
		Msg         string              `json:"msg"`
		Nonces      map[string][]string `json:"nonces"`
		Commitments map[string][]string `json:"commitments"`
		Shares      map[string]string   `json:"shares"`
		Sig         string              `json:"sig"`
	} `json:"cases"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q", s)
	}
	return b
}

func loadNoble(t *testing.T) (nobleFixture, Public, map[int][]byte) {
	t.Helper()
	b, err := os.ReadFile("testdata/frost_noble.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx nobleFixture
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	pub := Public{Group: unhex(t, fx.Commitments[0])}
	copy(pub.Coef[:], unhex(t, fx.Commitments[1]))
	for k, v := range fx.Verifying {
		i, _ := strconv.Atoi(k)
		copy(pub.Verifying[i-1][:], unhex(t, v))
	}
	if err := pub.Check(); err != nil {
		t.Fatal(err)
	}
	parts := map[int][]byte{}
	for k, v := range fx.Parts {
		i, _ := strconv.Atoi(k)
		parts[i] = unhex(t, v)
		if pub.whichPart(parts[i]) != i {
			t.Fatalf("noble's part %d does not match its verifying share here", i)
		}
	}
	return fx, pub, parts
}

// bytemare/frost and noble agree byte for byte: from noble's fixed nonces
// (injected as bytemare's recorded nonces: its Commit derives them from
// fresh randomness, so the fixture's nonce scalars are put where Commit
// would have put its own), every share and every signature is noble's,
// each share verifies, and each signature is a plain Ed25519 signature
// crypto/ed25519 accepts. A drift in either library's hashing (the
// binding factor, the challenge, the Lagrange coefficient) or encoding
// fails here.
func TestFROSTMatchesNoble(t *testing.T) {
	fx, pub, parts := loadNoble(t)
	cfg, err := pub.config()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range fx.Cases {
		msg := unhex(t, c.Msg)
		signers := map[int]*frost.Signer{}
		var list frost.CommitmentList
		for n, id := range c.IDs {
			k := strconv.Itoa(id)
			_, s, err := signer(pub, id, parts[id])
			if err != nil {
				t.Fatal(err)
			}
			com, err := frostOf(Commitment{ID: id, Hiding: unhex(t, c.Commitments[k][0]), Binding: unhex(t, c.Commitments[k][1])}, uint64(n+1))
			if err != nil {
				t.Fatal(err)
			}
			hn, bn := group.NewScalar(), group.NewScalar()
			if err := hn.Decode(unhex(t, c.Nonces[k][0])); err != nil {
				t.Fatal(err)
			}
			if err := bn.Decode(unhex(t, c.Nonces[k][1])); err != nil {
				t.Fatal(err)
			}
			// The nonces must be the commitments' openings: noble's
			// commitments are d·G and e·G for its nonces.
			if !group.Base().Multiply(hn).Equal(com.HidingNonceCommitment) || !group.Base().Multiply(bn).Equal(com.BindingNonceCommitment) {
				t.Fatalf("parts %v: part %d's nonces do not open its commitments", c.IDs, id)
			}
			s.NonceCommitments[com.CommitmentID] = &frost.Nonce{HidingNonce: hn, BindingNonce: bn, Commitment: com.Copy()}
			signers[id] = s
			list = append(list, com)
		}
		list.Sort()
		var shares []*frost.SignatureShare
		for _, id := range c.IDs {
			z, err := signers[id].Sign(msg, list)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(z.SignatureShare.Encode()); got != c.Shares[strconv.Itoa(id)] {
				t.Fatalf("parts %v: part %d's share %s differs from noble's %s", c.IDs, id, got, c.Shares[strconv.Itoa(id)])
			}
			if err := cfg.VerifySignatureShare(z, msg, list); err != nil {
				t.Fatalf("parts %v: part %d's share: %v", c.IDs, id, err)
			}
			if _, err := signers[id].Sign(msg, list); err == nil {
				t.Fatalf("parts %v: part %d signed twice with one commitment", c.IDs, id)
			}
			shares = append(shares, z)
		}
		sig, err := cfg.AggregateSignatures(msg, shares, list, true)
		if err != nil {
			t.Fatal(err)
		}
		out := append(sig.R.Encode(), sig.Z.Encode()...)
		if hex.EncodeToString(out) != c.Sig {
			t.Fatalf("parts %v: signature differs from noble's", c.IDs)
		}
		if !ed25519.Verify(pub.Group, msg, out) {
			t.Fatalf("parts %v: not a valid Ed25519 signature", c.IDs)
		}
	}
}

// The round as keypart runs it (hostRound + Part.SignRound, fresh
// nonces): for each person's part, the signature verifies under
// crypto/ed25519; a share made with the wrong part (part 3's share sent
// as part 2) is refused before part 1 signs anything; and a spent round
// cannot sign again.
func TestRoundSignsAndRefusesTheWrongPart(t *testing.T) {
	pub, host, parts := dealT(t)
	msg := []byte("trust grant v1\n{...}")
	for _, p := range parts {
		r, err := newHostRound(pub, host)
		if err != nil {
			t.Fatal(err)
		}
		mine, share, err := p.SignRound(pub, r.commitment(), msg)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := r.finish(mine, share, msg)
		if err != nil {
			t.Fatalf("part %d: %v", p.n, err)
		}
		if !ed25519.Verify(pub.Group, msg, sig) {
			t.Fatalf("part %d: not a valid Ed25519 signature", p.n)
		}
		if _, err := r.finish(mine, share, msg); err == nil {
			t.Fatalf("part %d: a round finished twice", p.n)
		}
	}
	// Part 3's share, claimed as part 2's.
	r, _ := newHostRound(pub, host)
	mine, share, err := parts[1].SignRound(pub, r.commitment(), msg)
	if err != nil {
		t.Fatal(err)
	}
	mine.ID = 2
	if _, err := r.finish(mine, share, msg); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a wrong part's share: %v", err)
	}
	// Another message than the host's.
	r, _ = newHostRound(pub, host)
	mine, share, _ = parts[0].SignRound(pub, r.commitment(), []byte("something else"))
	if _, err := r.finish(mine, share, msg); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a share of another message: %v", err)
	}
}

// A commitment of small order (or the identity) from the device is
// refused before any share is computed: bytemare checks only the identity
// and the generator.
func TestRoundRefusesSmallOrderCommitments(t *testing.T) {
	pub, host, _ := dealT(t)
	r, _ := newHostRound(pub, host)
	// A point of order 8 (from RFC 8032's test of small-order keys).
	small := unhex(t, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	good := r.commitment()
	if _, err := r.finish(Commitment{ID: 2, Hiding: small, Binding: good.Binding}, make([]byte, 32), []byte("m")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("small-order hiding commitment: %v", err)
	}
}

// Deal from a seed keeps the seed's Ed25519 public key ("convert"), and
// the parts' signatures verify under it.
func TestDealConvertKeepsThePublicKey(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	pub, host, parts, err := Deal(seed, [8]byte{1, 2, 3, 4, 5, 6, 7, 8})
	if err != nil {
		t.Fatal(err)
	}
	want := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if !want.Equal(pub.Group) {
		t.Fatal("the split's group key is not the seed's public key")
	}
	r, _ := newHostRound(pub, host)
	mine, share, _ := parts[0].SignRound(pub, r.commitment(), []byte("m"))
	sig, err := r.finish(mine, share, []byte("m"))
	if err != nil || !ed25519.Verify(want, []byte("m"), sig) {
		t.Fatalf("converted key: %v", err)
	}
}

// A public package whose verifying shares do not lie on one line, or
// with a small-order point, is refused.
func TestPublicCheckRefusesABrokenPackage(t *testing.T) {
	pub, _, _ := dealT(t)
	bad := pub
	bad.Verifying[2] = pub.Verifying[1]
	if err := bad.Check(); err == nil {
		t.Fatal("a package with two equal shares passed")
	}
	bad = pub
	copy(bad.Coef[:], unhex(t, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
	if err := bad.Check(); err == nil {
		t.Fatal("a small-order coefficient passed")
	}
}

func dealT(t *testing.T) (Public, *HostPart, [2]*Part) {
	t.Helper()
	pub, host, parts, err := Deal(nil, [8]byte{})
	if err != nil {
		t.Fatal(err)
	}
	return pub, host, parts
}
