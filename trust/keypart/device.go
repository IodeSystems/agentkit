package keypart

// Device records: a person's part sealed on their device, v1,
// byte-compatible with iodesystems/trust's web/device.mjs (a record
// sealed by trust's page opens here, and one sealed here opens there:
// testdata/trust_js.json is trust's own output).
//
// Remembering part 2 on the device turns approving into one passkey tap
// instead of a fill from the password manager. The record's key needs
// two secrets that meet only on the device, for the moment of one tap:
//
//   - the passkey's PRF output (WebAuthn's prf extension, CTAP
//     hmac-secret), evaluated on PRFSalt: only that passkey computes it,
//     on a verified tap, and it never leaves the device (the client
//     strips it from what it sends: UnlockIn);
//   - the host's WRAP secret (WrapStore): 32 bytes per person per key,
//     released only in the answer to that same tap (UnlockOut.Wrap).
//
// Mode "prf": key = HKDF-SHA256(PRF ‖ wrap), AES-256-GCM. The stored copy
// alone, the passkey alone or the host alone opens nothing; nor does any
// pair but the passkey and the host together, and that pair still needs
// the device's copy.
//
// Mode "device", the FALLBACK when the authenticator gives no PRF output
// (Carl, 2026-12-16: kept). A device's own AES-256 key (in a browser, a
// non-extractable Web Crypto key in IndexedDB) stands in for the PRF
// output, and the part is sealed twice, each layer under one key:
//
//	inner = AES-GCM(device key,         part)
//	outer = AES-GCM(HKDF-SHA256(wrap),  inner)  ← stored
//
// WHY IT IS WEAKER. With PRF, a copy of the device's storage (a backup,
// malware, a stolen unlocked laptop) still needs the passkey itself, a
// separate authenticator with user verification, to open anything. In
// mode device the device key lives in the same profile as the record, so
// that copy carries both, and the host's wrap is then all that stands
// between the copy and the part: whoever can make the host release the
// wrap (a tap of the person's passkey, which a stolen unlocked laptop
// with a platform passkey may offer) opens it. It is still better than
// a part in plain storage, and it still needs a verified tap and the
// host's cooperation; a client should tell the person which mode it
// used, and prefer an authenticator with PRF.
//
// Both modes bind the version, mode, key ID, part number and credential
// ID in HKDF's info and in AES-GCM's additional data, so a record moved
// to another key, part or passkey fails to open. Never log the PRF
// output, the wrap or the part.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// The record modes.
const (
	ModePRF    = "prf"    // HKDF-SHA256(PRF output ‖ wrap): the passkey and the host together
	ModeDevice = "device" // the fallback with no PRF: the device's key inside, the wrap outside (WEAKER, above)
)

// sealLabel is device.mjs's LABEL: HKDF's salt, and the PRF salt's input.
const sealLabel = "trust part 2 v1"

// DeviceRecord is a sealed part as a device stores it: device.mjs's
// record, field for field (in a browser, localStorage
// "trust.part2.<KEY>").
type DeviceRecord struct {
	V       int    `json:"v"`    // 1
	Mode    string `json:"mode"` // ModePRF or ModeDevice
	Key     string `json:"key"`  // the minisign key ID
	Part    int    `json:"part"` // 2 or 3
	Cred    string `json:"cred"` // the passkey's credential ID, base64url
	// Product is a label for the device's own list ("which key is this"),
	// NOT sealed: it is in neither the AAD nor the HKDF info (device.mjs
	// v1's layout, kept byte-compatible), so a changed Product opens the
	// same and must never decide anything. What the seal binds is v, mode,
	// key, part and cred.
	Product string `json:"product"`
	Created string `json:"created"`       // as the device wrote it (an ISO time); not bound by the seal
	IV      string `json:"iv"`            // standard base64, 12 bytes
	IV2     string `json:"iv2,omitempty"` // mode device: the inner layer's
	CT      string `json:"ct"`            // standard base64
}

// SealKeys are the secrets a record is sealed and opened with.
type SealKeys struct {
	PRF       []byte // mode prf: the passkey's PRF output (32 bytes)
	Wrap      []byte // the host's wrap secret (32 bytes): both modes
	DeviceKey []byte // mode device: the device's own AES-256 key (32 bytes)
}

// PRFSalt is what a device evaluates the passkey's PRF on
// (extensions.prf.eval.first): SHA-256("trust part 2 v1").
func PRFSalt() []byte {
	h := sha256.Sum256([]byte(sealLabel))
	return h[:]
}

// bound is what a record binds (device.mjs bound()), in its key order.
type bound struct {
	V    int    `json:"v"`
	Mode string `json:"mode"`
	Key  string `json:"key"`
	Part int    `json:"part"`
	Cred string `json:"cred"`
}

// aad is JSON.stringify(["trust part 2", bound(r)]).
func (r DeviceRecord) aad() []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode([]any{"trust part 2", bound{V: r.V, Mode: r.Mode, Key: r.Key, Part: r.Part, Cred: r.Cred}})
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

func (r DeviceRecord) info() string {
	return fmt.Sprintf("%s %s key=%s part=%d cred=%s", sealLabel, r.Mode, r.Key, r.Part, r.Cred)
}

// derive is device.mjs's derive: HKDF-SHA256 over ikm, salt the label, to
// an AES-256-GCM key.
func (r DeviceRecord) derive(ikm []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, ikm, []byte(sealLabel), r.info(), 32)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	return gcm(k)
}

func gcm(k []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func need(b []byte, what string) error {
	if len(b) != 32 {
		return invalid("%s is missing (32 bytes)", what)
	}
	return nil
}

func (r DeviceRecord) checkShape() error {
	if r.V != 1 || (r.Mode != ModePRF && r.Mode != ModeDevice) {
		return invalid("this device's copy of the part is in a format keypart does not know (v %d, mode %q): forget it, and seal it again", r.V, r.Mode)
	}
	if r.Part != 2 && r.Part != 3 {
		return invalid("a sealed part is part 2 or 3, not %d", r.Part)
	}
	if _, err := ParseMinisignID(r.Key); err != nil {
		return err
	}
	if r.Cred == "" || strings.ContainsFunc(r.Cred, func(c rune) bool { return !(isAlnum(c) || c == '-' || c == '_') }) {
		return invalid("the passkey's credential ID: base64url")
	}
	return nil
}

// Seal seals part p for the passkey whose credential ID is cred
// (base64url), as device.mjs's seal does: mode ModePRF with keys.PRF and
// keys.Wrap, or ModeDevice with keys.DeviceKey and keys.Wrap. now is the
// record's created time.
func Seal(mode string, p *Part, cred, product string, keys SealKeys, now time.Time) (DeviceRecord, error) {
	if p == nil {
		return DeviceRecord{}, invalid("no part")
	}
	r := DeviceRecord{V: 1, Mode: mode, Key: minisignIDString(p.key), Part: p.n, Cred: cred, Product: product,
		Created: now.UTC().Format("2006-01-02T15:04:05.000Z07:00")}
	if err := r.checkShape(); err != nil {
		return DeviceRecord{}, err
	}
	if err := need(keys.Wrap, "the host's wrap secret"); err != nil {
		return DeviceRecord{}, err
	}
	iv := make([]byte, 12)
	rand.Read(iv)
	var ct []byte
	switch mode {
	case ModePRF:
		if err := need(keys.PRF, "the passkey's PRF output"); err != nil {
			return DeviceRecord{}, err
		}
		ikm := append(append([]byte{}, keys.PRF...), keys.Wrap...)
		a, err := r.derive(ikm)
		clear(ikm)
		if err != nil {
			return DeviceRecord{}, err
		}
		ct = a.Seal(nil, iv, p.share[:], r.aad())
	case ModeDevice:
		if err := need(keys.DeviceKey, "the device's key"); err != nil {
			return DeviceRecord{}, err
		}
		iv2 := make([]byte, 12)
		rand.Read(iv2)
		in, err := gcm(keys.DeviceKey)
		if err != nil {
			return DeviceRecord{}, err
		}
		inner := in.Seal(nil, iv2, p.share[:], r.aad())
		out, err := r.derive(keys.Wrap)
		if err != nil {
			return DeviceRecord{}, err
		}
		ct = out.Seal(nil, iv, inner, r.aad())
		clear(inner)
		r.IV2 = base64.StdEncoding.EncodeToString(iv2)
	}
	r.IV = base64.StdEncoding.EncodeToString(iv)
	r.CT = base64.StdEncoding.EncodeToString(ct)
	return r, nil
}

// Open opens a record sealed by Seal or by device.mjs. It does not know
// the key: Part.Check the result against the Public before using it. A
// record that does not open (the wrap forgotten on the host, another
// passkey, a changed record) is one error that says what to do.
func Open(r DeviceRecord, keys SealKeys) (*Part, error) {
	if err := r.checkShape(); err != nil {
		return nil, err
	}
	if err := need(keys.Wrap, "the host's wrap secret"); err != nil {
		return nil, err
	}
	fail := fmt.Errorf("%w: this device's copy of part %d (key %s) does not open: its wrap was forgotten on the host, it was sealed for another passkey, or it changed. Forget it here, fill the part from your password manager, and seal it again", ErrInvalid, r.Part, r.Key)
	iv, err1 := base64.StdEncoding.DecodeString(r.IV)
	ct, err2 := base64.StdEncoding.DecodeString(r.CT)
	if err1 != nil || err2 != nil || len(iv) != 12 {
		return nil, fail
	}
	var share []byte
	switch r.Mode {
	case ModePRF:
		if err := need(keys.PRF, "the passkey's PRF output"); err != nil {
			return nil, err
		}
		ikm := append(append([]byte{}, keys.PRF...), keys.Wrap...)
		a, err := r.derive(ikm)
		clear(ikm)
		if err != nil {
			return nil, err
		}
		if share, err = a.Open(nil, iv, ct, r.aad()); err != nil {
			return nil, fail
		}
	case ModeDevice:
		if err := need(keys.DeviceKey, "the device's key"); err != nil {
			return nil, err
		}
		iv2, err := base64.StdEncoding.DecodeString(r.IV2)
		if err != nil || len(iv2) != 12 {
			return nil, fail
		}
		out, err := r.derive(keys.Wrap)
		if err != nil {
			return nil, err
		}
		inner, err := out.Open(nil, iv, ct, r.aad())
		if err != nil {
			return nil, fail
		}
		in, err := gcm(keys.DeviceKey)
		if err != nil {
			return nil, err
		}
		share, err = in.Open(nil, iv2, inner, r.aad())
		clear(inner)
		if err != nil {
			return nil, fail
		}
	}
	defer clear(share)
	if len(share) != 32 || !canonicalScalar(share) {
		return nil, fail
	}
	id, _ := ParseMinisignID(r.Key)
	p := &Part{key: id, n: r.Part}
	copy(p.share[:], share)
	return p, nil
}
