package minisign

// The fixtures in testdata were made ONCE, on 2026-12-13, with the
// reference tool (minisign 0.12, jedisct1/minisign) and are committed; no
// test runs it:
//
//	plain.pub, plain.key     minisign -G -W                (unencrypted)
//	prehashed.minisig        minisign -S -W -c "fixture untrusted" -t "agentkit fixture prehashed<TAB>tab"
//	legacy.minisig           minisign -S -l -t "agentkit fixture legacy"
//	enc.pub, enc.key         minisign -G, password "correct horse" (scrypt at the default cost, 1 GiB)
//	enc.minisig              minisign -S -t "agentkit fixture encrypted"
//
// and the other way, files this package made that the reference tool
// accepted (minisign -V, -V -H, and -S with the key):
//
//	go.pub, go.key           GenerateKey + Encrypt("go password", ops 2^20, mem 2^24)
//	go.minisig               Sign (prehashed), trusted "agentkit go-made prehashed"
//	go-legacy.minisig        SignLegacy, trusted "agentkit go-made legacy"
//	by-minisign-with-go-key.minisig  minisign -S -s go.key (it decrypted our scrypt and checksum)
//
// message.txt is the signed file for all of them.

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// cheap is a scrypt cost for tests (N = 2^14, r = 8, p = 2: 16 MiB).
var cheap = KDF{OpsLimit: 1 << 20, MemLimit: 1 << 24}

func TestTheReferenceToolsUnencryptedKeyPairReadsAndReEncodesByteForByte(t *testing.T) {
	pubFile, keyFile := read(t, "plain.pub"), read(t, "plain.key")
	pub, err := ParsePublicKeyFile(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	if pub.ID.String() != "10D1260DBEDF34F1" {
		t.Errorf("key ID %s, the tool printed 10D1260DBEDF34F1", pub.ID)
	}
	if !bytes.Equal(pub.File(), pubFile) {
		t.Errorf("the public key file re-encodes as\n%s\nnot\n%s", pub.File(), pubFile)
	}
	if enc, err := SecretKeyEncrypted(keyFile); err != nil || enc {
		t.Fatalf("encrypted %v, %v", enc, err)
	}
	sk, err := ParseSecretKeyFile(keyFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sk.ID != pub.ID || !sk.Public().Key.Equal(pub.Key) {
		t.Fatal("the secret key is not the public key's")
	}
	if !bytes.Equal(sk.EncodeUnencrypted(), keyFile) {
		t.Errorf("the unencrypted secret key re-encodes as\n%s\nnot\n%s", sk.EncodeUnencrypted(), keyFile)
	}
}

func TestTheReferenceToolsSignaturesVerifyAndOursOfTheSameFileAreIdentical(t *testing.T) {
	msg := read(t, "message.txt")
	pub, _ := ParsePublicKeyFile(read(t, "plain.pub"))
	sk, err := ParseSecretKeyFile(read(t, "plain.key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		file, untrusted, trusted string
		alg                      Algorithm
		sign                     func([]byte, string, string) ([]byte, error)
	}{
		{"prehashed.minisig", "fixture untrusted", "agentkit fixture prehashed\ttab", Prehashed, sk.Sign},
		{"legacy.minisig", DefaultUntrustedComment, "agentkit fixture legacy", Legacy, sk.SignLegacy},
	} {
		ref := read(t, c.file)
		s, err := Verify(pub, msg, ref)
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		if s.Algorithm != c.alg || s.TrustedComment != c.trusted || s.UntrustedComment != c.untrusted {
			t.Errorf("%s: %q %q %q", c.file, s.Algorithm, s.UntrustedComment, s.TrustedComment)
		}
		if !bytes.Equal(s.Encode(), ref) {
			t.Errorf("%s re-encodes differently", c.file)
		}
		// Ed25519 is deterministic: the same key, file and comments make
		// the tool's bytes exactly.
		ours, err := c.sign(msg, c.untrusted, c.trusted)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ours, ref) {
			t.Errorf("%s: ours is\n%s\nthe tool's\n%s", c.file, ours, ref)
		}
	}
	// A prehashed fixture verifies from its prehash alone; a legacy one
	// cannot.
	p := Prehash(msg)
	if _, err := VerifyPrehashed(pub, p[:], read(t, "prehashed.minisig")); err != nil {
		t.Error(err)
	}
	if _, err := VerifyPrehashed(pub, p[:], read(t, "legacy.minisig")); !errors.Is(err, ErrVerify) {
		t.Errorf("a legacy signature verified from a prehash: %v", err)
	}
}

// A legacy signature of a 64-byte FILE is a valid Ed25519 signature of
// those 64 bytes: VerifyPrehashed must not take it as a prehashed
// signature of every file whose BLAKE2b-512 they are.
func TestALegacySignatureOfA64ByteFileIsNotAPrehashedSignature(t *testing.T) {
	sk, _ := GenerateKey(nil)
	p := Prehash([]byte("the release"))
	leg, err := sk.SignLegacy(p[:], "", "dun v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(sk.Public(), p[:], leg); err != nil {
		t.Fatal(err) // it is a good legacy signature of the 64-byte file
	}
	if _, err := VerifyPrehashed(sk.Public(), p[:], leg); !errors.Is(err, ErrVerify) {
		t.Fatalf("a legacy signature of the hash bytes passed for a prehashed signature of the release: %v", err)
	}
}

func TestOurFilesTheReferenceToolAcceptedStillVerifyAndOurEncryptedKeyOpens(t *testing.T) {
	msg := read(t, "message.txt")
	pub, err := ParsePublicKeyFile(read(t, "go.pub"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"go.minisig", "go-legacy.minisig", "by-minisign-with-go-key.minisig"} {
		if _, err := Verify(pub, msg, read(t, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	sk, err := ParseSecretKeyFile(read(t, "go.key"), []byte("go password"))
	if err != nil {
		t.Fatal(err)
	}
	if !sk.Public().Key.Equal(pub.Key) || sk.ID != pub.ID {
		t.Fatal("go.key is not go.pub's")
	}
	if _, err := ParseSecretKeyFile(read(t, "go.key"), []byte("go passwore")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("a wrong password: %v", err)
	}
}

// The reference tool's encrypted key is at its default cost: scrypt with
// 1 GiB. Under the race detector that is more memory than a test should
// take, so it runs without it (and not with -short).
func TestTheReferenceToolsEncryptedKeyOpensWithItsPassword(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("scrypt at the reference tool's default cost takes 1 GiB")
	}
	pub, err := ParsePublicKeyFile(read(t, "enc.pub"))
	if err != nil {
		t.Fatal(err)
	}
	keyFile := read(t, "enc.key")
	if enc, err := SecretKeyEncrypted(keyFile); err != nil || !enc {
		t.Fatalf("encrypted %v, %v", enc, err)
	}
	// (A wrong password at this cost is go.key's test, at a cheap one:
	// one more 1 GiB derivation buys nothing.)
	sk, err := ParseSecretKeyFile(keyFile, []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	if sk.ID != pub.ID || !sk.Public().Key.Equal(pub.Key) {
		t.Fatal("enc.key is not enc.pub's")
	}
	if _, err := Verify(pub, read(t, "message.txt"), read(t, "enc.minisig")); err != nil {
		t.Fatal(err)
	}
}

func TestTheScryptCostIsLibsodiumsPick(t *testing.T) {
	for _, c := range []struct {
		k       KDF
		logN    uint
		r, p    int
		comment string
	}{
		{DefaultKDF, 20, 8, 1, "the tool's default: 1 GiB"},
		{cheap, 14, 8, 2, "memory-bound"},
		{KDF{OpsLimit: 1 << 15, MemLimit: 1 << 30}, 10, 8, 1, "ops-bound: N from ops (32768 / 32 = 2^10)"},
	} {
		logN, r, p, err := c.k.params()
		if err != nil || logN != c.logN || r != c.r || p != c.p {
			t.Errorf("%s: N=2^%d r=%d p=%d %v, want 2^%d %d %d", c.comment, logN, r, p, err, c.logN, c.r, c.p)
		}
	}
	if _, _, _, err := (KDF{OpsLimit: 1 << 40, MemLimit: 1 << 20}).params(); err == nil {
		t.Error("a key file asking for 2^40 ops was not refused")
	}
	if _, _, _, err := (KDF{OpsLimit: 1 << 25, MemLimit: 1 << 40}).params(); err == nil {
		t.Error("a key file asking for 1 TiB was not refused")
	}
}

func TestAKeyRoundTripsEncryptedAndNotAndAWrongPasswordIsRefused(t *testing.T) {
	sk, err := GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := sk.Encrypt([]byte("pw"), cheap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := SecretKeyEncrypted(enc); !e {
		t.Fatal("not marked encrypted")
	}
	got, err := ParseSecretKeyFile(enc, []byte("pw"))
	if err != nil || got.ID != sk.ID || !got.Key.Equal(sk.Key) {
		t.Fatal(got, err)
	}
	for _, pw := range []string{"pW", "pw ", "p"} {
		if _, err := ParseSecretKeyFile(enc, []byte(pw)); !errors.Is(err, ErrWrongPassword) {
			t.Errorf("password %q: %v", pw, err)
		}
	}
	if _, err := ParseSecretKeyFile(enc, nil); err == nil {
		t.Error("an encrypted key opened with no password")
	}
	if _, err := sk.Encrypt(nil, cheap, nil); err == nil {
		t.Error("an encrypted key with no password")
	}
	plain := sk.EncodeUnencrypted()
	got, err = ParseSecretKeyFile(plain, nil)
	if err != nil || !got.Key.Equal(sk.Key) {
		t.Fatal(err)
	}
	pub, err := ParsePublicKeyFile(sk.Public().File())
	if err != nil || pub.ID != sk.ID || !pub.Key.Equal(sk.Public().Key) {
		t.Fatal(err)
	}
	if p2, err := ParsePublicKey(pub.String()); err != nil || p2.ID != pub.ID {
		t.Fatal(err)
	}
}

// A secret key whose stored public half is not its seed's, or an
// unencrypted one with a wrong (non-zero) checksum, is refused.
func TestACorruptSecretKeyIsRefused(t *testing.T) {
	sk, _ := GenerateKey(nil)
	raw := func(f []byte) []byte {
		b, _ := base64.StdEncoding.DecodeString(strings.Split(string(f), "\n")[1])
		return b
	}
	enc := func(b []byte) []byte { return secretFile("x", b) }
	b := raw(sk.EncodeUnencrypted())
	b[secLen-keynumLen+8+40] ^= 1 // inside the public half
	if _, err := ParseSecretKeyFile(enc(b), nil); !errors.Is(err, ErrFormat) {
		t.Errorf("a public half not the seed's: %v", err)
	}
	b = raw(sk.EncodeUnencrypted())
	b[len(b)-1] = 7 // a checksum that is neither zero nor right
	if _, err := ParseSecretKeyFile(enc(b), nil); !errors.Is(err, ErrFormat) {
		t.Errorf("a wrong checksum: %v", err)
	}
	for i, tag := range []struct {
		at  int
		val string
	}{{0, "Ex"}, {2, "Sx"}, {4, "B3"}} {
		b = raw(sk.EncodeUnencrypted())
		copy(b[tag.at:], tag.val)
		if _, err := ParseSecretKeyFile(enc(b), nil); !errors.Is(err, ErrFormat) {
			t.Errorf("tag %d %q: %v", i, tag.val, err)
		}
	}
}

func TestSignAndVerifyRoundTripBothForms(t *testing.T) {
	sk, _ := GenerateKey(nil)
	pub := sk.Public()
	msg := []byte("release bytes\x00\xff")
	sig, err := sk.Sign(msg, "", "dun v1\tlinux")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Verify(pub, msg, sig)
	if err != nil || s.Algorithm != Prehashed || s.TrustedComment != "dun v1\tlinux" || s.UntrustedComment != DefaultUntrustedComment {
		t.Fatal(s, err)
	}
	p := Prehash(msg)
	if pr, _ := PrehashReader(bytes.NewReader(msg)); pr != p {
		t.Fatal("PrehashReader is not Prehash")
	}
	if sig2, _ := sk.SignPrehashed(p[:], "", "dun v1\tlinux"); !bytes.Equal(sig2, sig) {
		t.Error("signing the prehash is not signing the file")
	}
	leg, err := sk.SignLegacy(msg, "u", "t")
	if err != nil {
		t.Fatal(err)
	}
	if s, err := Verify(pub, msg, leg); err != nil || s.Algorithm != Legacy {
		t.Fatal(s, err)
	}
	if _, err := sk.SignPrehashed(p[:63], "", "x"); err == nil {
		t.Error("a 63-byte prehash was signed")
	}
	for _, bad := range []string{"two\nlines", "nul\x00", strings.Repeat("x", MaxTrustedComment+1)} {
		if _, err := sk.Sign(msg, "", bad); err == nil {
			t.Errorf("trusted comment %.20q was signed", bad)
		}
	}
	if _, err := sk.Sign(msg, strings.Repeat("x", MaxUntrustedComment+1), "ok"); err == nil {
		t.Error("an overlong untrusted comment was signed")
	}
}

// lines is a signature file's four lines, for tampering.
func lines(b []byte) []string { return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") }

func join(l []string) []byte { return []byte(strings.Join(l, "\n") + "\n") }

func TestTamperingWithAnyPartOfASignatureIsRefused(t *testing.T) {
	sk, _ := GenerateKey(nil)
	other, _ := GenerateKey(nil)
	pub := sk.Public()
	msg := []byte("artifact")
	good, _ := sk.Sign(msg, "", "dun v0.50.0")
	if _, err := Verify(pub, msg, good); err != nil {
		t.Fatal(err)
	}
	sigLine := func(f func([]byte)) []byte {
		l := lines(good)
		b, _ := base64.StdEncoding.DecodeString(l[1])
		f(b)
		l[1] = base64.StdEncoding.EncodeToString(b)
		return join(l)
	}
	globalLine := func(f func([]byte)) []byte {
		l := lines(good)
		b, _ := base64.StdEncoding.DecodeString(l[3])
		f(b)
		l[3] = base64.StdEncoding.EncodeToString(b)
		return join(l)
	}
	withLine := func(i int, s string) []byte {
		l := lines(good)
		l[i] = s
		return join(l)
	}
	cases := map[string]struct {
		pub  PublicKey
		msg  []byte
		file []byte
		want error
	}{
		"the trusted comment":             {pub, msg, withLine(2, "trusted comment: dun v9.9.9"), ErrVerify},
		"the trusted comment's prefix":    {pub, msg, withLine(2, "trusted comment:dun v0.50.0"), ErrFormat},
		"a bit of the signature":          {pub, msg, sigLine(func(b []byte) { b[20] ^= 1 }), ErrVerify},
		"a bit of the global signature":   {pub, msg, globalLine(func(b []byte) { b[5] ^= 1 }), ErrVerify},
		"the key ID":                      {pub, msg, sigLine(func(b []byte) { b[2] ^= 1 }), ErrVerify},
		"the algorithm to legacy":         {pub, msg, sigLine(func(b []byte) { copy(b, "Ed") }), ErrVerify},
		"the algorithm to an unknown one": {pub, msg, sigLine(func(b []byte) { copy(b, "EE") }), ErrFormat},
		"the file":                        {pub, []byte("artifacT"), good, ErrVerify},
		"another key with the same ID":    {PublicKey{ID: pub.ID, Key: other.Public().Key}, msg, good, ErrVerify},
		"another key":                     {other.Public(), msg, good, ErrVerify},
		"trailing garbage":                {pub, msg, append(bytes.Clone(good), "x"...), ErrFormat},
		"a fifth line":                    {pub, msg, append(bytes.Clone(good), "\n"...), ErrFormat},
		"carriage returns":                {pub, msg, bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n")), ErrFormat},
		"a short signature line":          {pub, msg, withLine(1, lines(good)[1][:40]), ErrFormat},
		"no untrusted comment line":       {pub, msg, withLine(0, "comment: x"), ErrFormat},
		"a control character":             {pub, msg, withLine(0, "untrusted comment: a\x1b[2Jb"), ErrFormat},
		"an overlong trusted comment":     {pub, msg, withLine(2, "trusted comment: "+strings.Repeat("x", MaxTrustedComment+1)), ErrFormat},
	}
	// Non-canonical base64: the same bytes with padding bits set.
	l := lines(good)
	g := []byte(l[3])
	g[len(g)-3] = 'B' // the last data char before "==" carries 4 zero bits
	cases["non-canonical base64"] = struct {
		pub  PublicKey
		msg  []byte
		file []byte
		want error
	}{pub, msg, withLine(3, string(g)), ErrFormat}
	cases["a global signature of 63 bytes"] = struct {
		pub  PublicKey
		msg  []byte
		file []byte
		want error
	}{pub, msg, withLine(3, base64.StdEncoding.EncodeToString(make([]byte, 63))), ErrFormat}
	for name, c := range cases {
		if _, err := Verify(c.pub, c.msg, c.file); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if s, err := Verify(pub, msg, withLine(0, "untrusted comment: anything at all")); err != nil || s.UntrustedComment != "anything at all" {
		t.Errorf("the untrusted comment is not signed, and changing it must not break verification: %v", err)
	}
	if _, err := Verify(pub, msg, bytes.TrimSuffix(good, []byte("\n"))); err != nil {
		t.Errorf("no final newline: %v", err)
	}
}

func TestAMalformedPublicKeyIsRefused(t *testing.T) {
	sk, _ := GenerateKey(nil)
	pf := sk.Public().File()
	for name, f := range map[string][]byte{
		"a third line":    append(bytes.Clone(pf), "x\n"...),
		"no comment line": []byte(sk.Public().String() + "\n"),
		"a signature tag": []byte("untrusted comment: x\n" + base64.StdEncoding.EncodeToString(append([]byte("ED"), make([]byte, 40)...)) + "\n"),
		"41 bytes":        []byte("untrusted comment: x\n" + base64.StdEncoding.EncodeToString(append([]byte("Ed"), make([]byte, 39)...)) + "\n"),
	} {
		if _, err := ParsePublicKeyFile(f); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A key ID is printed fixed-width: minisign writes "%016" PRIX64, so a key
// whose ID has a zero high byte is "00E711E9FA149B8C" in its key file, its
// signatures and every user's pin. Printing it without the leading zeros
// ("E711E9FA149B8C") made Check/Public answer a string nothing else shows,
// and Signed refused the product's own key as rotated. The fixture is a
// key the reference tool generated (minisign 0.12, -W) and a file it
// signed.
func TestAKeyIDWithAZeroHighByteKeepsItsLeadingZerosAsTheReferenceToolPrintsIt(t *testing.T) {
	pubFile := read(t, "zeroid.pub")
	pub, err := ParsePublicKeyFile(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	const want = "00E711E9FA149B8C"
	if got := pub.ID.String(); got != want {
		t.Fatalf("key ID printed %q, want %q (the reference tool's)", got, want)
	}
	if !strings.HasSuffix(strings.SplitN(string(pubFile), "\n", 2)[0], " "+want) {
		t.Fatalf("the fixture's own comment does not name %s: %q", want, pubFile)
	}
	sig, err := Verify(pub, read(t, "zeroid.txt"), read(t, "zeroid.minisig"))
	if err != nil {
		t.Fatalf("the reference tool's signature by that key: %v", err)
	}
	if sig.KeyID.String() != want {
		t.Fatalf("the signature's key ID printed %q, want %q", sig.KeyID.String(), want)
	}
	for _, id := range []KeyID{{}, {1}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}} {
		if s := id.String(); len(s) != 16 {
			t.Errorf("key ID %x printed %q: not 16 digits", id[:], s)
		}
	}
}
