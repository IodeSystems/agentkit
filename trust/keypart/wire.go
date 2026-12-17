package keypart

// The wire: every request and answer of the ceremony, as JSON. These
// structs ARE the protocol. Keypart.Handler serves them (routes in
// http.go), and each has a Go method taking and returning it, for a host
// that serves them its own way. They are stable: a field is added, never
// renamed or re-typed, and a client must ignore fields it does not know.
//
// Encodings: []byte fields are standard base64, padded (Go's encoding of
// []byte); points and scalars are 32 bytes; times are RFC 3339 (UTC).
// A request body is one JSON object with no unknown field (refused, so a
// typo is an error, not a silently dropped option), at most MaxBody
// bytes.
//
// A part's text has no field here. The one field that takes a secret
// scalar is SplitIn.Part1, the HOST part, and it refuses part 2 or 3 by
// name (AcceptHostPart).

import (
	"encoding/json"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

// MaxBody bounds a request body (a WebAuthn response with its
// attestation is the largest: 64 KiB).
const MaxBody = 64 << 10

// The ceremony kinds (BeginOut.Kind).
const (
	KindRun      = "run"      // a run grant: one round over DomainGrant‖canon; ApproveSigned
	KindProposal = "proposal" // a proposal's admission: one round over DomainProposal‖canon; ApproveSigned
	KindSign     = "sign"     // a product signature: two rounds (prehash, then signature‖comment); Signed
	KindKeys     = "keys"     // a key list: one round over DomainKeys‖canon; PublishKeyList
	KindProof    = "proof"    // a new split's test: one round over ProofPrefix‖ceremony‖nonce; activates the key
	KindDraft    = "draft"    // bytes another Authority drafted: one round over Domain‖canon; the signature is returned, nothing recorded here
)

// The round states (RoundOut.State).
const (
	StateNext      = "next"      // sign, after round 1: send round 2 (RoundOut.Commitment is the host's)
	StateApproved  = "approved"  // run or proposal: trust recorded the approval
	StateSigned    = "signed"    // sign: trust recorded the approval and the signature file
	StatePublished = "published" // keys: the key list is published
	StateTested    = "tested"    // proof: the split signs; the key is active
	StateDrafted   = "drafted"   // draft: RoundOut.Signature is the signature, for the host to deliver
)

// Commitment is one signer's FROST round-one commitment (RFC 9591 5.1):
// its participant number and two points. The JSON is iodesystems/trust's
// frostCommitJSON.
type Commitment struct {
	ID      int    `json:"id"`      // 1 (the host), 2 (the device part) or 3 (the backup)
	Hiding  []byte `json:"hiding"`  // D = d·G, 32 bytes
	Binding []byte `json:"binding"` // E = e·G, 32 bytes
}

// BeginIn starts an approval of a pending trust request (POST /begin).
type BeginIn struct {
	// Request is the trust request's id: a run, a proposal or a sign
	// request whose covering key is a split key held here.
	Request string `json:"request"`
	// Reason is the approval's optional note: free text that goes to the
	// requester word for word. One that looks like a key part (or names
	// itself one) is refused before anything starts: ErrPartMisplaced.
	Reason string `json:"reason,omitempty"`
	// Narrowed is the approval's narrowing (a run's "ttl"), as
	// trust.Decision.Narrowed; nil: as asked. Checked like Reason.
	Narrowed []trust.Change `json:"narrowed,omitempty"`
	// Key is trust.Decision.Key: the trust key ID of the split key to sign
	// with, when two cover the request (two devices, each its own key).
	// Empty: trust's pick.
	Key string `json:"key,omitempty"`
	// Wrap asks for this person's wrap secret in Unlock's answer (the
	// device holds a sealed copy of its part, or wants to seal one).
	Wrap bool `json:"wrap,omitempty"`
	// Ref is the caller's opaque reference to its own record (ref.go):
	// at most MaxRef bytes, no control characters, bound into the
	// challenge and passed to Config.Approve as Approval.Ref. Public:
	// not checked as a secret, never put one in it.
	Ref string `json:"ref,omitempty"`
}

// DraftBeginIn starts signing bytes that a trust.Authority this Keypart
// is not attached to drafted (POST /draft/begin): another host's run or
// proposal, or key list. The host app got them from that Authority's
// Draft (or KeyListDraft) and delivers the signature back to it
// (ApproveSigned, PublishKeyList); keypart records nothing. The device
// shows and checks Canon exactly as for a run here.
type DraftBeginIn struct {
	// Domain is the draft's domain: trust.DomainGrant, DomainProposal or
	// DomainKeys (the domains a split key signs under), else ErrInvalid.
	Domain string `json:"domain"`
	// Canon is the draft's bytes as the Authority drafted them (a compact
	// JSON object), whose "key" must be KeyID.
	Canon []byte `json:"canon"`
	// KeyID is the trust key ID of the split key held here that signs.
	KeyID string `json:"key_id"`
	// Request, Reason: shown and passed to Config.Approve (Request is the
	// other Authority's id, for the host's log). Reason is checked as
	// BeginIn's is.
	Request string `json:"request,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Wrap    bool   `json:"wrap,omitempty"`
	// Ref is the caller's opaque reference to its own record (ref.go):
	// at most MaxRef bytes, no control characters, bound into the
	// challenge and passed to Config.Approve as Approval.Ref. Public:
	// not checked as a secret, never put one in it.
	Ref string `json:"ref,omitempty"`
}

// KeysBeginIn starts the signing of a key list (POST /keys/begin): the
// owner's call (Person.Owner).
type KeysBeginIn struct {
	// Keys is the list's pins, as trust.Authority.KeyListDraft takes them.
	Keys trust.Pins `json:"keys"`
	// Signer is the trust key ID of the split key to sign with (empty:
	// trust's first covering key).
	Signer string `json:"signer,omitempty"`
	// OverrideReason, set, publishes though hosts lag (trust.Override):
	// audited. Checked like a reason.
	OverrideReason string `json:"override_reason,omitempty"`
	Wrap           bool   `json:"wrap,omitempty"`
	// Ref is the caller's opaque reference to its own record (ref.go):
	// at most MaxRef bytes, no control characters, bound into the
	// challenge and passed to Config.Approve as Approval.Ref. Public:
	// not checked as a secret, never put one in it.
	Ref string `json:"ref,omitempty"`
}

// SplitIn registers a new split, dealt on the device (POST /split): the
// owner's call. The key is PENDING until a proof ceremony, which this
// call begins, signs with part 1 and the device's part: then it is active
// (KeyStore), and the host builds its trust.Authority with it.
type SplitIn struct {
	// Mode is "generate" (a new key) or "convert" (an existing key, dealt
	// from its seed on the device). Recorded; the proof is the same.
	Mode string `json:"mode"`
	// Product, set, makes this key product Product's release key too
	// (Keypart.Products); empty: it signs trust objects only.
	Product string `json:"product,omitempty"`
	// Public is the split's public package; its minisign_id is required.
	Public Public `json:"public"`
	// Part1 is the HOST part, f(1): 32 bytes. Part 2 or 3 here is refused
	// by name (ErrPartMisplaced): they belong on the device and in the
	// backup.
	Part1 []byte `json:"part1"`
	// Wrap: as BeginIn's (the device seals its part in this same tap).
	Wrap bool `json:"wrap,omitempty"`
	// Ref: as BeginIn's.
	Ref string `json:"ref,omitempty"`
}

// BeginOut is a ceremony begun: what the device shows, checks and signs.
type BeginOut struct {
	Ceremony string `json:"ceremony"` // the id every later call names
	Kind     string `json:"kind"`     // KindRun, KindProposal, KindSign, KindKeys, KindDraft or KindProof
	Request  string `json:"request,omitempty"`
	// KeyID is the trust key ID of the split key that signs; MinisignID
	// its minisign key ID (the device's sealed record is keyed by it).
	KeyID      string `json:"key_id"`
	MinisignID string `json:"minisign_id"`
	Public     Public `json:"public"`
	// Domain and Canon (run, proposal, keys): trust's draft. The device
	// parses Canon and checks it against what it showed the person.
	Domain string `json:"domain,omitempty"`
	Canon  []byte `json:"canon,omitempty"`
	// Message is exactly what round 1 signs: Domain‖Canon (run, proposal,
	// keys), the artifact's 64-byte BLAKE2b-512 prehash (sign), or
	// ProofPrefix‖ceremony‖ChallengeNonce (proof). Round 2 of a sign
	// signs round 1's signature ‖ Comment.
	Message []byte `json:"message"`
	// Comment is the trusted comment (sign).
	Comment string `json:"comment,omitempty"`
	// Ref is the Begin's Ref, as given (bound into the challenge).
	Ref    string `json:"ref,omitempty"`
	Rounds int    `json:"rounds"` // 1, or 2 for a sign
	// Commitment is the host's (participant 1) for round 1.
	Commitment Commitment `json:"commitment"`
	// Assertion is the WebAuthn request options, go-webauthn's
	// protocol.CredentialAssertion: {"publicKey": {challenge,
	// allowCredentials (this person's passkeys), userVerification:
	// "required", rpId, timeout}}. Binary values are base64url, as the
	// WebAuthn JSON forms are. Challenge is Challenge(...) over this
	// answer: the device recomputes it and refuses a mismatch. A device
	// with a sealed part adds extensions.prf.eval.first = PRFSalt.
	Assertion json.RawMessage `json:"assertion"`
	// ChallengeNonce is the 32 random bytes the challenge also covers.
	ChallengeNonce []byte    `json:"challenge_nonce"`
	Expires        time.Time `json:"expires"`
}

// UnlockIn is the tap (POST /unlock): the passkey's assertion for the
// ceremony's challenge.
type UnlockIn struct {
	Ceremony string `json:"ceremony"`
	// Assertion is the PublicKeyCredential as JSON (WebAuthn's
	// toJSON()/the base64url form go-webauthn parses), with the prf
	// extension's results REMOVED: the PRF output never leaves the device.
	Assertion json.RawMessage `json:"assertion"`
}

// UnlockOut answers a verified tap.
type UnlockOut struct {
	Ceremony string `json:"ceremony"`
	Passkey  string `json:"passkey"` // the passkey's name
	// Wrap (asked with Wrap): this person's wrap secret for the key
	// (32 bytes), WrapFor its minisign key ID, WrapNew whether it was made
	// just now (then no copy sealed before can open: seal a new one).
	Wrap    []byte `json:"wrap,omitempty"`
	WrapFor string `json:"wrap_for,omitempty"`
	WrapNew bool   `json:"wrap_new,omitempty"`
}

// RoundIn is the device's half of one round (POST /round).
type RoundIn struct {
	Ceremony   string     `json:"ceremony"`
	Commitment Commitment `json:"commitment"` // the device's: ID 2 or 3
	Share      []byte     `json:"share"`      // its signature share z (32 bytes)
}

// RoundOut answers a round.
type RoundOut struct {
	State string `json:"state"` // StateNext, StateApproved, StateSigned, StatePublished or StateTested
	// Signature (StateNext): round 1's signature, which the device
	// verifies itself before round 2; (other states) the final
	// signature: Ed25519 over Message (run, proposal, keys, proof, draft).
	Signature []byte `json:"signature,omitempty"`
	// Commitment (StateNext): the host's for round 2.
	Commitment *Commitment `json:"commitment,omitempty"`
	// File (StateSigned): the .minisig file trust recorded.
	File []byte `json:"file,omitempty"`
	// Key (StateTested): the key, now active.
	Key *KeyView `json:"key,omitempty"`
	// Notice, set, is something the person should know though the round
	// succeeded (StateTested: trust did not take the new key yet).
	Notice string `json:"notice,omitempty"`
}

// KeyView is a split key as anyone may see it (GET /keys).
type KeyView struct {
	KeyID string `json:"key_id"`
	// Host is Config.Host: which host holds part 1 (a client of several
	// hosts routes a ceremony to it). Empty when the host gave no name.
	Host       string    `json:"host,omitempty"`
	MinisignID string    `json:"minisign_id"`
	Product    string    `json:"product,omitempty"`
	Public     Public    `json:"public"`
	Active     bool      `json:"active"`
	Mode       string    `json:"mode"`
	Created    time.Time `json:"created"`
	By         string    `json:"by,omitempty"`
}

// KeysOut lists the split keys.
type KeysOut struct {
	Keys []KeyView `json:"keys"`
}

// RegisterBeginIn starts adding a passkey (POST /passkeys/register/begin).
// Allowed when Person.MayAddPasskey (the host's word), or with an
// enrollment Code (Keypart.NewEnrollCode: the first passkey of a person,
// or recovery).
type RegisterBeginIn struct {
	Name string `json:"name"` // where it lives: "phone", "1Password"; 1..60 bytes, unique per person
	Code string `json:"code,omitempty"`
}

// RegisterBeginOut is the WebAuthn creation options
// (protocol.CredentialCreation: {"publicKey": {...}}), user verification
// required, the person's passkeys excluded.
type RegisterBeginOut struct {
	Ceremony string          `json:"ceremony"`
	Options  json.RawMessage `json:"options"`
}

// RegisterFinishIn is the new credential (POST /passkeys/register/finish),
// as JSON (PublicKeyCredential.toJSON()).
type RegisterFinishIn struct {
	Ceremony   string          `json:"ceremony"`
	Credential json.RawMessage `json:"credential"`
}

// PasskeyView is a passkey as its person sees it (GET /passkeys).
type PasskeyView struct {
	Name         string    `json:"name"`
	CredentialID []byte    `json:"credential_id"`
	Created      time.Time `json:"created"`
	LastUsed     time.Time `json:"last_used,omitzero"`
}

// PasskeysOut lists the person's passkeys.
type PasskeysOut struct {
	Passkeys []PasskeyView `json:"passkeys"`
}

// PasskeyRemoveIn removes one (POST /passkeys/remove): needs
// Person.Recent.
type PasskeyRemoveIn struct {
	Name string `json:"name"`
}

// WrapInfo is one wrap secret's record, never the secret (GET /wraps).
type WrapInfo struct {
	MinisignID string    `json:"key_id"` // the minisign key ID (iodesystems/trust's name for it)
	Created    time.Time `json:"created"`
}

// WrapsOut lists the person's wraps.
type WrapsOut struct {
	Wraps []WrapInfo `json:"wraps"`
}

// WrapForgetIn forgets one (POST /wraps/forget): every device's sealed
// copy of that key's part stops opening. Needs Person.Recent.
type WrapForgetIn struct {
	MinisignID string `json:"key_id"`
}

// StateOut is a plain answer: {"state": "added" | "removed" | "forgotten"}.
type StateOut struct {
	State   string `json:"state"`
	Passkey string `json:"passkey,omitempty"`
}

// ErrorOut is every refusal's body, with an HTTP status (http.go).
type ErrorOut struct {
	Error string `json:"error"` // for a person
	Code  string `json:"code"`  // stable: invalid, part_misplaced, reason_secret, unauthorized, forbidden, not_found, conflict, draft_stale, no_ceremony, expired, busy, not_attached, internal
}
