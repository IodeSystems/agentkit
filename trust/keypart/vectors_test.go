package keypart

// testdata/client_vectors.json: what a client implementer (the JS page
// that talks to the routes) checks its code against, made here from
// fixed scalars and nonces and checked on every run. With
// KEYPART_WRITE_VECTORS=1 the test writes the file instead (after a
// deliberate format change); otherwise any drift fails.
//
// No JavaScript ships with agentkit: the vectors are the contract.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/bytemare/ecc"
	"github.com/bytemare/frost"
	"github.com/iodesystems/agentkit/trust"
)

type vecCommit struct {
	ID           int    `json:"id"`
	HidingNonce  string `json:"hiding_nonce"`
	BindingNonce string `json:"binding_nonce"`
	Hiding       string `json:"hiding"`
	Binding      string `json:"binding"`
}

type vecChallenge struct {
	Ceremony       string `json:"ceremony"`
	Kind           string `json:"kind"`
	Message        string `json:"message_hex"`
	Comment        string `json:"comment"`
	CommentSHA256  string `json:"comment_sha256"`
	Ref            string `json:"ref"`
	RefSHA256      string `json:"ref_sha256"`
	HostHiding     string `json:"host_hiding"`
	HostBinding    string `json:"host_binding"`
	ChallengeNonce string `json:"challenge_nonce"`
	Preimage       string `json:"preimage_hex"`
	Challenge      string `json:"challenge_hex"`
	ChallengeB64U  string `json:"challenge_base64url"`
}

type clientVectors struct {
	Note          string            `json:"note"`
	Suite         string            `json:"suite"`
	ContextString string            `json:"context_string"`
	Identifiers   map[string]string `json:"identifiers"`
	Secret        string            `json:"secret"`
	Coefficient   string            `json:"coefficient"`
	Shares        map[string]string `json:"shares"`
	Public        json.RawMessage   `json:"public"`
	PartTexts     map[string]string `json:"part_texts"`
	Round         struct {
		Message         string            `json:"message_hex"`
		CommitmentOrder []int             `json:"commitment_order"`
		Commitments     []vecCommit       `json:"commitments"`
		SigShares       map[string]string `json:"signature_shares"`
		Signature       string            `json:"signature"`
	} `json:"round"`
	Challenges []vecChallenge  `json:"challenges"`
	Seal       json.RawMessage `json:"seal"`
}

// vecScalar is a fixed scalar: SHA-512("agentkit keypart vector " +
// label), reduced mod L.
func vecScalar(t *testing.T, label string) *ecc.Scalar {
	h := sha512.Sum512([]byte("agentkit keypart vector " + label))
	s := group.NewScalar()
	if err := s.DecodeWithReduction(h[:]); err != nil {
		t.Fatal(err)
	}
	return s
}

func makeVectors(t *testing.T) clientVectors {
	var v clientVectors
	v.Note = "agentkit trust/keypart client test vectors: hex unless named otherwise; scalars are 32-byte little-endian, points compressed Edwards (RFC 8032). Made by vectors_test.go."
	v.Suite, v.ContextString = "FROST(Ed25519, SHA-512)", "FROST-ED25519-SHA512-v1"
	v.Identifiers = map[string]string{}
	for i := 1; i <= 3; i++ {
		v.Identifiers[itoa(i)] = hex.EncodeToString(idScalar(i).Bytes())
	}
	s, a := vecScalar(t, "secret"), vecScalar(t, "coefficient")
	v.Secret, v.Coefficient = hex.EncodeToString(s.Encode()), hex.EncodeToString(a.Encode())
	var pub Public
	pub.Group = group.Base().Multiply(s).Encode()
	copy(pub.Coef[:], group.Base().Multiply(a).Encode())
	pub.MinisignID = [8]byte{0x4b, 0x50, 0x56, 0x45, 0x43, 0x54, 0x31, 0x00}
	shares := map[int][]byte{}
	v.Shares = map[string]string{}
	for i := 1; i <= 3; i++ {
		f := s.Copy().Add(a.Copy().Multiply(group.NewScalar().SetUInt64(uint64(i))))
		shares[i] = f.Encode()
		copy(pub.Verifying[i-1][:], group.Base().Multiply(f).Encode())
		v.Shares[itoa(i)] = hex.EncodeToString(shares[i])
	}
	if err := pub.Check(); err != nil {
		t.Fatal(err)
	}
	pj, _ := json.Marshal(pub)
	v.Public = pj
	v.PartTexts = map[string]string{}
	for i := 2; i <= 3; i++ {
		p := &Part{key: pub.MinisignID, n: i}
		copy(p.share[:], shares[i])
		var b bytes.Buffer
		WritePart(&b, p)
		v.PartTexts[itoa(i)] = b.String()
	}

	// One round, parts 1 (host) and 2 (device), over a run grant's bytes.
	msg := append([]byte(trust.DomainGrant), `{"v":2,"kind":"run","key":"`+pub.KeyID()+`","id":"0123"}`...)
	v.Round.Message = hex.EncodeToString(msg)
	cfg, err := pub.config()
	if err != nil {
		t.Fatal(err)
	}
	signers := map[int]*frost.Signer{}
	var list frost.CommitmentList
	for n, id := range []int{1, 2} {
		_, sg, err := signer(pub, id, shares[id])
		if err != nil {
			t.Fatal(err)
		}
		hn, bn := vecScalar(t, "hiding nonce "+itoa(id)), vecScalar(t, "binding nonce "+itoa(id))
		c := Commitment{ID: id, Hiding: group.Base().Multiply(hn).Encode(), Binding: group.Base().Multiply(bn).Encode()}
		com, err := frostOf(c, uint64(n+1))
		if err != nil {
			t.Fatal(err)
		}
		sg.NonceCommitments[com.CommitmentID] = &frost.Nonce{HidingNonce: hn, BindingNonce: bn, Commitment: com.Copy()}
		signers[id] = sg
		list = append(list, com)
		v.Round.Commitments = append(v.Round.Commitments, vecCommit{ID: id, HidingNonce: hex.EncodeToString(hn.Encode()), BindingNonce: hex.EncodeToString(bn.Encode()),
			Hiding: hex.EncodeToString(c.Hiding), Binding: hex.EncodeToString(c.Binding)})
	}
	list.Sort()
	for _, c := range list {
		v.Round.CommitmentOrder = append(v.Round.CommitmentOrder, int(c.SignerID))
	}
	v.Round.SigShares = map[string]string{}
	var zs []*frost.SignatureShare
	for _, id := range []int{1, 2} {
		z, err := signers[id].Sign(msg, list)
		if err != nil {
			t.Fatal(err)
		}
		v.Round.SigShares[itoa(id)] = hex.EncodeToString(z.SignatureShare.Encode())
		zs = append(zs, z)
	}
	sig, err := cfg.AggregateSignatures(msg, zs, list, true)
	if err != nil {
		t.Fatal(err)
	}
	out := append(sig.R.Encode(), sig.Z.Encode()...)
	if !ed25519.Verify(pub.Group, msg, out) {
		t.Fatal("the vector's signature does not verify")
	}
	v.Round.Signature = hex.EncodeToString(out)

	// Challenges: a run (no comment, no ref: SHA-256 of "" for each), a
	// run with a ref, and a sign.
	host := Commitment{ID: 1, Hiding: mustHex(t, v.Round.Commitments[0].Hiding), Binding: mustHex(t, v.Round.Commitments[0].Binding)}
	nonce := sha256.Sum256([]byte("agentkit keypart vector challenge nonce"))
	pre := sha512.Sum512([]byte("agentkit keypart vector prehash"))
	for _, b := range []BeginOut{
		{Ceremony: "cer-run-0001", Kind: KindRun, Message: msg, Commitment: host, ChallengeNonce: nonce[:]},
		{Ceremony: "cer-run-0002", Kind: KindRun, Message: msg, Ref: "proposal:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", Commitment: host, ChallengeNonce: nonce[:]},
		{Ceremony: "cer-sign-0001", Kind: KindSign, Message: pre[:], Comment: "app v1.2.3 linux/amd64", Commitment: host, ChallengeNonce: nonce[:]},
	} {
		cm, rf := sha256.Sum256([]byte(b.Comment)), sha256.Sum256([]byte(b.Ref))
		ch := Challenge(b)
		v.Challenges = append(v.Challenges, vecChallenge{Ceremony: b.Ceremony, Kind: b.Kind, Message: hex.EncodeToString(b.Message), Comment: b.Comment,
			CommentSHA256: hex.EncodeToString(cm[:]), Ref: b.Ref, RefSHA256: hex.EncodeToString(rf[:]), HostHiding: hex.EncodeToString(host.Hiding), HostBinding: hex.EncodeToString(host.Binding),
			ChallengeNonce: hex.EncodeToString(b.ChallengeNonce), Preimage: hex.EncodeToString(ChallengePreimage(b)),
			Challenge: hex.EncodeToString(ch), ChallengeB64U: base64.RawURLEncoding.EncodeToString(ch)})
	}

	// The seal: iodesystems/trust's device.mjs records (testdata/trust_js.json),
	// both modes, with their inputs; Open checks them below.
	fx, _ := loadTrustJS(t)
	seal, _ := json.Marshal(map[string]any{
		"prf_salt_hex": hex.EncodeToString(PRFSalt()), "label": sealLabel,
		"cred": fx.Device.Cred, "prf_hex": hex.EncodeToString(fx.Device.PRF), "wrap_hex": hex.EncodeToString(fx.Device.Wrap),
		"device_key_hex": hex.EncodeToString(fx.Device.DeviceKey), "share_hex": hex.EncodeToString(fx.Device.Share2),
		"prf_record": fx.Device.PRFRecord, "device_record": fx.Device.DevRecord,
	})
	v.Seal = seal
	return v
}

func itoa(i int) string { return string(rune('0' + i)) }

func mustHex(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The client vectors are reproduced exactly from their fixed inputs, the
// commitment list is in ascending identifier order, the seal records
// open with the listed keys, and the committed file is what this code
// makes.
func TestClientVectors(t *testing.T) {
	v := makeVectors(t)
	if v.Round.CommitmentOrder[0] != 1 || v.Round.CommitmentOrder[1] != 2 {
		t.Fatalf("commitment order %v", v.Round.CommitmentOrder)
	}
	const empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if v.Challenges[0].CommentSHA256 != empty || v.Challenges[0].RefSHA256 != empty {
		t.Fatal("an empty comment or ref is not SHA-256(\"\")")
	}
	if v.Challenges[1].Ref == "" || v.Challenges[1].Challenge == v.Challenges[0].Challenge {
		t.Fatal("the ref vector does not change the challenge")
	}
	fx, _ := loadTrustJS(t)
	for _, c := range []struct {
		r    DeviceRecord
		keys SealKeys
	}{{fx.Device.PRFRecord, SealKeys{PRF: fx.Device.PRF, Wrap: fx.Device.Wrap}}, {fx.Device.DevRecord, SealKeys{Wrap: fx.Device.Wrap, DeviceKey: fx.Device.DeviceKey}}} {
		p, err := Open(c.r, c.keys)
		if err != nil || !bytes.Equal(p.share[:], fx.Device.Share2) {
			t.Fatalf("seal %s: %v", c.r.Mode, err)
		}
	}
	got, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	const path = "testdata/client_vectors.json"
	if os.Getenv("KEYPART_WRITE_VECTORS") == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (KEYPART_WRITE_VECTORS=1 makes it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("testdata/client_vectors.json differs from what this code makes: a wire change? (KEYPART_WRITE_VECTORS=1 rewrites it, deliberately)")
	}
}
