// Package keypart holds a signing key split 2-of-3 (FROST, RFC 9591,
// Ed25519-SHA512) for agentkit/trust, and runs the ceremony that signs
// with it: ONE passkey tap, bound to the exact bytes being signed.
//
// Why a split key. trust's run grants are what `trust exec` runs as root,
// and its key lists re-pin every host. The server that files and shows
// requests must not be able to make either alone (Carl, 2026-12-13). A
// split key's public half is an ordinary Ed25519 key, pinned like any
// other; its secret exists only as three parts:
//
//   - part 1, the HOST part, held here (a KeyStore, 0600 on disk);
//   - part 2, the DEVICE part, on the approver's device, sealed under its
//     passkey's PRF output and a wrap secret this package releases only to
//     a verified tap of that passkey (WrapStore; the record format is
//     device.go's, byte-compatible with iodesystems/trust's web/device.mjs);
//   - part 3, the BACKUP, in the approver's password manager.
//
// Any two sign together, and the result is a plain Ed25519 signature
// (RFC 8032) under the unchanged public key: every verifier (trust's
// pins, `trust exec`, minisign) is unaware that the key is split.
//
// # What a host app writes
//
// Wiring, not logic (docs/trust.md "Integrating keypart in your app" is
// the long form, with every route's JSON):
//
//	kp, err := keypart.New(keypart.Config{
//		Store: store, // keypart.NewFileStore(path): every store; per-store fields override it
//		RP:    keypart.RP{ID: "approve.example.com", Origins: []string{"https://approve.example.com"}},
//		Auth:  func(r *http.Request) (keypart.Person, error) { ... your session ... },
//		Approve: yourGate, // optional: your approval log; without it only Person.MayApprove approves
//	})
//	a, err := trust.NewAuthority(trust.Hooks{
//		Keys:    kp.Keys(yourKeys, nil),       // your keys + every active split key
//		Signers: kp.Products(yourOtherProducts), // nil: split product keys only
//		...
//	})
//	kp.Attach(a)
//	mux.Handle("/keypart/", http.StripPrefix("/keypart", kp.Handler()))
//
// kp.Handler is stdlib net/http only, a thin wrapper over Serve(ctx, who,
// method, path, body), which a host whose requests arrive another way (a
// tunnel, its own RPC) calls with the person it authenticated. The host
// keeps its own routing, TLS and authentication in front. Everything is
// also a Go method (Begin, BeginDraft, Unlock, Round, ...) taking and
// returning the same JSON-tagged structs (wire.go): those structs ARE
// the wire, stable and documented field by field. A split proven while
// the Authority runs signs at once (keypart calls Authority.ReloadKeys).
// One Keypart can also sign drafts another Authority made (BeginDraft),
// for a host that runs one trust per machine and one split key.
//
// Holding a key part is not authority: approval is the host's word
// (Person.MayApprove, or Config.Approve, which sees the verified tap and
// the bytes before anything is signed).
//
// # The one move (an approval)
//
//  1. Begin (POST /begin {request, reason, narrowed?, key?, wrap?}): the
//     reason is refused before anything starts if it looks like a key
//     part (trust.LooksSecret, and keypart names WHICH part it is when it
//     can tell); trust drafts the exact bytes (trust.Authority.Draft);
//     the host commits part 1's nonces; the answer carries the bytes, the
//     host's commitment and WebAuthn assertion options whose challenge is
//     SHA-256 over the ceremony, the bytes and the commitment (Challenge).
//  2. The device shows the bytes, recomputes the challenge from them, and
//     asks the passkey for an assertion: THE tap. With PRF it also gets the
//     PRF output, which never leaves the device.
//  3. Unlock (POST /unlock {ceremony, assertion}): the host verifies the
//     assertion (user verification required, the challenge, the person's
//     own credential, the counter) and, if asked, releases the wrap.
//  4. The device opens part 2 (PRF ‖ wrap), checks it against the public
//     package, signs its FROST share, zeroes part 2, and sends Round
//     (POST /round {ceremony, commitment, share}).
//  5. The host verifies that share (RFC 9591 5.4) BEFORE making its own,
//     aggregates, verifies the Ed25519 signature, and records the
//     approval with trust.Authority.ApproveSigned (Decision.Fresh: true,
//     because keypart checked the tap itself, and Fingerprint: the
//     request's, the one the tap approves). A product signature takes
//     one more Round (the minisign global signature) and goes through
//     trust.Authority.Signed; a key list through PublishKeyList.
//
// Every failure ends the ceremony: one try per round, so a nonce is
// never used twice, and the next attempt starts from Begin.
//
// # Where a part may travel
//
// No route, struct field or Go value carries a part's text except the
// two made for it: Split's part1 (the host part, refused with a message
// naming it if it is part 2 or 3) and the part text a person exports
// (WritePart, to an io.Writer; ReadPart, from an io.Reader: never a
// string). Part and HostPart refuse to be marshalled and print redacted.
//
// # Module
//
// This is a NESTED module (its own go.mod), the second of agentkit's
// two exceptions to "no third-party dependencies" (CLAUDE.md invariant
// 0; Carl, 2026-12-16): FROST is github.com/bytemare/frost (RFC 9591),
// curve checks filippo.io/edwards25519, WebAuthn
// github.com/go-webauthn/webauthn. agentkit's root module never imports
// it; a host opts in by importing it. Test it from its own directory.
package keypart
