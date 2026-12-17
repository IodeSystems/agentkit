package keypart

// Device records: a part sealed on a device, v1, byte-compatible with
// iodesystems/trust's web/device.mjs (C3).

import "time"

// The record modes.
const (
	ModePRF    = "prf"    // key = HKDF-SHA256(PRF output ‖ wrap): the passkey and the host's wrap together
	ModeDevice = "device" // the fallback with no PRF: a device key inside, the wrap outside (WEAKER: device.go)
)

// DeviceRecord is a sealed part, as a device stores it (JSON).
type DeviceRecord struct {
	V       int    `json:"v"`
	Mode    string `json:"mode"`
	Key     string `json:"key"`  // minisign key ID
	Part    int    `json:"part"` // 2 or 3
	Cred    string `json:"cred"` // the passkey's credential ID, base64url
	Product string `json:"product"`
	Created string `json:"created"` // as the device wrote it (an ISO time); not bound by the seal
	IV      string `json:"iv"`
	IV2     string `json:"iv2,omitempty"` // mode device: the inner layer's
	CT      string `json:"ct"`
}

// SealKeys are the secrets a record is sealed and opened with.
type SealKeys struct {
	PRF       []byte // mode prf: the passkey's PRF output (32 bytes)
	Wrap      []byte // the host's wrap secret (32 bytes)
	DeviceKey []byte // mode device: the device's own AES-256 key (32 bytes)
}

// PRFSalt is what the passkey's PRF is evaluated on: SHA-256("trust part 2 v1").
func PRFSalt() []byte { return prfSalt() }

// Seal seals part p for credential cred (base64url) under keys.
func Seal(mode string, p *Part, cred, product string, keys SealKeys, now time.Time) (DeviceRecord, error) {
	return seal(mode, p, cred, product, keys, now)
}

// Open opens a record.
func Open(r DeviceRecord, keys SealKeys) (*Part, error) { return open(r, keys) }
