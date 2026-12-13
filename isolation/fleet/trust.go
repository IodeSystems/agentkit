package fleet

// The proofs an upgrade is checked against (design §17). Three documents,
// each one small JSON object whose bytes ARE the canonical form: keys in
// the order below, no whitespace, nothing escaped (every value is held to
// a character set that json.Marshal and a browser's JSON.stringify write
// the same way, with no escape: so a person signs in a browser, websign,
// exactly the bytes a member checks). The "kind" field is the domain
// separation: a signature over one kind of document is never a proof of
// another (a manager certificate is not a release, and no document of
// one kind parses as another).
//
//	release statement (Release.Sig signs it):
//	  {"kind":"agentkit-release/1","version":"v1.2.3","os":"linux","arch":"amd64","sha256":"<64 lowercase hex>"}
//	release manifest (Release.Manifest, ManifestSig signs its bytes):
//	  {"kind":"agentkit-release-manifest/1","version":"v1.2.3",
//	   "binaries":[{"os":"darwin","arch":"arm64","sha256":"<hex>"},...],"key_next":"<base64>"}
//	  (one line; binaries sorted by os then arch, one per platform;
//	  key_next optional, a 32-byte ed25519 key in standard base64)
//	manager certificate (Config.Cert, Config.CertSig signs its bytes):
//	  {"kind":"agentkit-manager-cert/1","link_key":"<base64 of the manager's 32-byte securelink static key>",
//	   "name":"prod","not_after":"2027-01-01T00:00:00Z"}
//	  (one line; name optional, omitted when empty; not_after RFC 3339 in
//	  UTC with a Z and whole seconds)
//
// Signatures are ed25519 (crypto/ed25519, pure: the message is the bytes
// above, no prehash) by one of the member's UpgradePolicy.ReleaseKeys.
// A document a member receives must equal the canonical encoding of what
// it parses to, byte for byte: a duplicate key, an unknown field, a space
// or another order is refused, so what was signed is exactly what was
// read.
//
// key_next is signed and carried, never trusted by itself: a member's
// keys are its own config (ReleaseKeys lists the current AND the next key
// during a rotation). A manifest is how a release announces the next key
// to the people who configure members.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// Release is one binary a Manager offers a member (Manager.Upgrade).
type Release struct {
	// Version is the release's (a semver in signed mode; v optional).
	Version string
	// OS and Arch are runtime.GOOS/GOARCH of the binary: the member
	// refuses one that is not its own.
	OS, Arch string
	// Binary is the executable, Size bytes; SHA256 its hash.
	Binary io.ReaderAt
	Size   int64
	SHA256 [32]byte
	// Sig is an ed25519 signature over ReleaseStatement(Version, OS, Arch,
	// SHA256): a per-binary proof.
	Sig []byte
	// Manifest and ManifestSig are the other proof: a signed release
	// manifest (canonical JSON, ManifestJSON) naming this version and this
	// binary's hash for OS/Arch. Either proof is enough.
	Manifest, ManifestSig []byte
}

// The documents' kinds.
const (
	releaseKind  = "agentkit-release/1"
	manifestKind = "agentkit-release-manifest/1"
	certKind     = "agentkit-manager-cert/1"
)

var (
	versionRE  = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,64}$`)
	platformRE = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
	hexRE      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	nameRE     = regexp.MustCompile(`^[A-Za-z0-9._:@/ -]{0,128}$`)
)

func checkVersion(v string) error {
	if !versionRE.MatchString(v) {
		return fmt.Errorf("version %q: 1-64 of [0-9A-Za-z.+-]", v)
	}
	return nil
}

func checkPlatform(goos, arch string) error {
	if !platformRE.MatchString(goos) || !platformRE.MatchString(arch) {
		return fmt.Errorf("os/arch %q/%q: lowercase letters and digits", goos, arch)
	}
	return nil
}

// releaseStatement is the per-binary document Release.Sig signs.
type releaseStatement struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
}

// ReleaseStatement is the exact bytes Release.Sig is a signature over.
func ReleaseStatement(version, goos, arch string, sum [32]byte) ([]byte, error) {
	if err := checkVersion(version); err != nil {
		return nil, err
	}
	if err := checkPlatform(goos, arch); err != nil {
		return nil, err
	}
	return json.Marshal(releaseStatement{Kind: releaseKind, Version: version, OS: goos, Arch: arch, SHA256: hex.EncodeToString(sum[:])})
}

// Manifest is a release manifest (ManifestJSON is its canonical bytes).
type Manifest struct {
	Version  string           `json:"version"`
	Binaries []ManifestBinary `json:"binaries"`
	// KeyNext is the next release key, carried for the people who
	// configure members; a member never trusts it by itself.
	KeyNext ed25519.PublicKey `json:"-"`
}

// ManifestBinary is one platform's binary in a Manifest.
type ManifestBinary struct {
	OS     string   `json:"os"`
	Arch   string   `json:"arch"`
	SHA256 [32]byte `json:"-"`
}

type manifestWire struct {
	Kind     string         `json:"kind"`
	Version  string         `json:"version"`
	Binaries []manifestBinW `json:"binaries"`
	KeyNext  string         `json:"key_next,omitempty"`
}

type manifestBinW struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	SHA256 string `json:"sha256"`
}

// ManifestJSON is m's canonical bytes: what ManifestSig signs.
func ManifestJSON(m Manifest) ([]byte, error) {
	if err := checkVersion(m.Version); err != nil {
		return nil, err
	}
	if len(m.Binaries) == 0 {
		return nil, errors.New("a manifest with no binary")
	}
	w := manifestWire{Kind: manifestKind, Version: m.Version}
	for _, b := range m.Binaries {
		if err := checkPlatform(b.OS, b.Arch); err != nil {
			return nil, err
		}
		w.Binaries = append(w.Binaries, manifestBinW{OS: b.OS, Arch: b.Arch, SHA256: hex.EncodeToString(b.SHA256[:])})
	}
	slices.SortFunc(w.Binaries, func(a, b manifestBinW) int {
		if c := strings.Compare(a.OS, b.OS); c != 0 {
			return c
		}
		return strings.Compare(a.Arch, b.Arch)
	})
	for i := 1; i < len(w.Binaries); i++ {
		if w.Binaries[i].OS == w.Binaries[i-1].OS && w.Binaries[i].Arch == w.Binaries[i-1].Arch {
			return nil, fmt.Errorf("a manifest with two %s/%s binaries", w.Binaries[i].OS, w.Binaries[i].Arch)
		}
	}
	if m.KeyNext != nil {
		if len(m.KeyNext) != ed25519.PublicKeySize {
			return nil, errors.New("key_next is not a 32-byte ed25519 key")
		}
		w.KeyNext = base64.StdEncoding.EncodeToString(m.KeyNext)
	}
	return json.Marshal(w)
}

// parseManifest reads b, which must be canonical.
func parseManifest(b []byte) (Manifest, error) {
	var w manifestWire
	if err := strictJSON(b, &w); err != nil {
		return Manifest{}, err
	}
	if w.Kind != manifestKind {
		return Manifest{}, fmt.Errorf("kind %q, not %s", w.Kind, manifestKind)
	}
	m := Manifest{Version: w.Version}
	for _, x := range w.Binaries {
		if !hexRE.MatchString(x.SHA256) {
			return Manifest{}, fmt.Errorf("sha256 %q is not 64 lowercase hex", x.SHA256)
		}
		var sum [32]byte
		_, _ = hex.Decode(sum[:], []byte(x.SHA256))
		m.Binaries = append(m.Binaries, ManifestBinary{OS: x.OS, Arch: x.Arch, SHA256: sum})
	}
	if w.KeyNext != "" {
		k, err := base64.StdEncoding.DecodeString(w.KeyNext)
		if err != nil || len(k) != ed25519.PublicKeySize {
			return Manifest{}, errors.New("key_next is not a base64 32-byte key")
		}
		m.KeyNext = k
	}
	if err := canonical(b, func() ([]byte, error) { return ManifestJSON(m) }); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// ManagerCert is a manager certificate: a release key's word that a
// Manager's link key may upgrade signed members, until NotAfter.
type ManagerCert struct {
	// LinkKey is the Manager's securelink static public key (Config.Key).
	LinkKey []byte
	Name    string
	// NotAfter ends it; whole seconds, UTC.
	NotAfter time.Time
}

type certWire struct {
	Kind     string `json:"kind"`
	LinkKey  string `json:"link_key"`
	Name     string `json:"name,omitempty"`
	NotAfter string `json:"not_after"`
}

// CertJSON is c's canonical bytes: what Config.CertSig signs.
func CertJSON(c ManagerCert) ([]byte, error) {
	if len(c.LinkKey) != 32 {
		return nil, errors.New("link_key is not a 32-byte key")
	}
	if !nameRE.MatchString(c.Name) {
		return nil, fmt.Errorf("name %q: up to 128 of [A-Za-z0-9._:@/ -]", c.Name)
	}
	if c.NotAfter.IsZero() || !c.NotAfter.Equal(c.NotAfter.Truncate(time.Second)) {
		return nil, errors.New("not_after must be set, in whole seconds")
	}
	return json.Marshal(certWire{Kind: certKind, LinkKey: base64.StdEncoding.EncodeToString(c.LinkKey), Name: c.Name,
		NotAfter: c.NotAfter.UTC().Format(time.RFC3339)})
}

func parseCert(b []byte) (ManagerCert, error) {
	var w certWire
	if err := strictJSON(b, &w); err != nil {
		return ManagerCert{}, err
	}
	if w.Kind != certKind {
		return ManagerCert{}, fmt.Errorf("kind %q, not %s", w.Kind, certKind)
	}
	k, err := base64.StdEncoding.DecodeString(w.LinkKey)
	if err != nil {
		return ManagerCert{}, errors.New("link_key is not base64")
	}
	na, err := time.Parse(time.RFC3339, w.NotAfter)
	if err != nil {
		return ManagerCert{}, fmt.Errorf("not_after: %v", err)
	}
	c := ManagerCert{LinkKey: k, Name: w.Name, NotAfter: na}
	if err := canonical(b, func() ([]byte, error) { return CertJSON(c) }); err != nil {
		return ManagerCert{}, err
	}
	return c, nil
}

// strictJSON decodes exactly one object with no unknown field.
func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("more than one JSON value")
	}
	return nil
}

// canonical refuses b unless it is exactly the encoding enc gives.
func canonical(b []byte, enc func() ([]byte, error)) error {
	want, err := enc()
	if err != nil {
		return err
	}
	if !bytes.Equal(b, want) {
		return errors.New("not the canonical encoding (key order, whitespace, escapes, duplicate keys): what was signed must be what is read")
	}
	return nil
}

// verifyBy reports the first of keys whose signature sig is over msg.
func verifyBy(keys []ed25519.PublicKey, msg, sig []byte) (ed25519.PublicKey, bool) {
	if len(sig) != ed25519.SignatureSize {
		return nil, false
	}
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, sig) {
			return k, true
		}
	}
	return nil, false
}

// releaseProof is what proves the binary a member received, as it got
// them on the wire.
type releaseProof struct {
	Version, OS, Arch string
	SHA256            [32]byte
	Sig               []byte
	Manifest, ManSig  []byte
}

// verifyRelease checks the binary is proven by a release key: Sig over
// its statement, or a signed manifest naming its version and, for the
// MEMBER's own platform (goos/arch), its hash. It says which proof held.
func verifyRelease(keys []ed25519.PublicKey, p releaseProof, goos, arch string) (string, error) {
	var why []string
	if len(p.Sig) > 0 {
		msg, err := ReleaseStatement(p.Version, p.OS, p.Arch, p.SHA256)
		switch {
		case err != nil:
			why = append(why, "the statement: "+err.Error())
		default:
			if k, ok := verifyBy(keys, msg, p.Sig); ok {
				return "release signature by key " + securelink.KeyID(k), nil
			}
			why = append(why, "Sig is no release key's signature over the release statement")
		}
	}
	if len(p.Manifest) > 0 {
		if k, ok := verifyBy(keys, p.Manifest, p.ManSig); !ok {
			why = append(why, "ManifestSig is no release key's signature over the manifest")
		} else if m, err := parseManifest(p.Manifest); err != nil {
			why = append(why, "the manifest: "+err.Error())
		} else if m.Version != p.Version {
			why = append(why, fmt.Sprintf("the manifest is version %s, the release %s", m.Version, p.Version))
		} else {
			i := slices.IndexFunc(m.Binaries, func(b ManifestBinary) bool { return b.OS == goos && b.Arch == arch })
			switch {
			case i < 0:
				why = append(why, fmt.Sprintf("the manifest has no %s/%s binary", goos, arch))
			case m.Binaries[i].SHA256 != p.SHA256:
				why = append(why, fmt.Sprintf("the manifest's %s/%s hash is not the binary's", goos, arch))
			default:
				return "release manifest signed by key " + securelink.KeyID(k), nil
			}
		}
	}
	if len(why) == 0 {
		return "", errors.New("the release is unsigned (no Sig, no Manifest) and this member takes only signed releases")
	}
	return "", errors.New(strings.Join(why, "; "))
}

// verifyCert checks a manager certificate: signed by a release key, for
// exactly linkKey (the link's pinned key), not expired at now.
func verifyCert(keys []ed25519.PublicKey, cert, sig, linkKey []byte, now time.Time) (ManagerCert, error) {
	if len(cert) == 0 {
		return ManagerCert{}, errors.New("the manager presented no certificate (Config.Cert): a signed member is upgraded only by a certified manager")
	}
	if _, ok := verifyBy(keys, cert, sig); !ok {
		return ManagerCert{}, errors.New("the manager's certificate is not signed by a release key")
	}
	c, err := parseCert(cert)
	if err != nil {
		return ManagerCert{}, fmt.Errorf("the manager's certificate: %w", err)
	}
	if !bytes.Equal(c.LinkKey, linkKey) {
		return ManagerCert{}, errors.New("the manager's certificate is for another link key")
	}
	if !now.Before(c.NotAfter) {
		return ManagerCert{}, fmt.Errorf("the manager's certificate expired at %s", c.NotAfter.UTC().Format(time.RFC3339))
	}
	return c, nil
}

// semver is a parsed semantic version (semver.org 2.0; a leading v
// allowed, build metadata ignored for order).
type semver struct {
	major, minor, patch uint64
	pre                 []string
}

func parseSemver(v string) (semver, bool) {
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	core, pre, hasPre := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	var n [3]uint64
	for i, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') {
			return semver{}, false
		}
		x, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return semver{}, false
		}
		n[i] = x
	}
	s := semver{major: n[0], minor: n[1], patch: n[2]}
	if hasPre {
		if pre == "" {
			return semver{}, false
		}
		s.pre = strings.Split(pre, ".")
		for _, id := range s.pre {
			if id == "" {
				return semver{}, false
			}
		}
	}
	return s, true
}

// compareSemver is -1, 0 or 1 by semver precedence.
func compareSemver(a, b semver) int {
	for _, c := range [][2]uint64{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if c[0] != c[1] {
			if c[0] < c[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1 // a release is above its pre-releases
	case len(b.pre) == 0:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		x, y := a.pre[i], b.pre[i]
		xn, xe := strconv.ParseUint(x, 10, 64)
		yn, ye := strconv.ParseUint(y, 10, 64)
		switch {
		case xe == nil && ye == nil:
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
		case xe == nil:
			return -1 // numeric below alphanumeric
		case ye == nil:
			return 1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(a.pre) < len(b.pre):
		return -1
	case len(a.pre) > len(b.pre):
		return 1
	}
	return 0
}
