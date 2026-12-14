// Package minisign reads, writes, makes and checks minisign signatures
// (https://jedisct1.github.io/minisign/), compatibly with the reference
// tool (jedisct1/minisign), and holds product keys for agentkit/trust
// (Products, a trust.ProductSigners).
//
// It is a NESTED module, github.com/iodesystems/agentkit/trust/minisign,
// with its own go.mod, because minisign needs BLAKE2b (the prehash and
// the secret key's checksum) and scrypt (the secret key's encryption),
// neither of which is in the standard library. agentkit's root module
// takes no third-party dependency; this one takes golang.org/x/crypto
// (Carl, 2026-12-13: no hand-rolled crypto, and this exception lives
// here, never in the root). Ed25519 is the standard library's.
//
// The formats, all base64 (standard alphabet, padded) on the second line
// of a two- or four-line text file:
//
//	public key:  "untrusted comment: ..." / base64("Ed" | key ID (8) | Ed25519 public key (32))
//	secret key:  "untrusted comment: ..." / base64("Ed" | kdf ("Sc" or 0,0) | "B2" |
//	             salt (32) | opslimit (8, LE) | memlimit (8, LE) |
//	             [key ID (8) | Ed25519 secret key (64) | BLAKE2b-256 checksum (32)] XOR scrypt stream)
//	signature:   "untrusted comment: ..." / base64(alg (2) | key ID (8) | signature (64)) /
//	             "trusted comment: ..." / base64(global signature (64))
//
// alg "ED" (prehashed, what Sign makes) signs the file's BLAKE2b-512;
// alg "Ed" (legacy) signs the whole file. The global signature is over
// the signature's 64 bytes followed by the trusted comment, so the
// trusted comment cannot be changed without the key. The checksum is
// BLAKE2b-256 of "Ed" | key ID | secret key, before encryption; scrypt's
// N, r and p come from opslimit and memlimit as libsodium's
// crypto_pwhash_scryptsalsa208sha256 picks them.
//
// Verification is strict: the algorithm is one of the two, the key ID is
// the public key's, both signatures verify, the file is exactly its four
// lines (a final newline optional, no carriage returns), the base64 is
// canonical and of its exact length, and each comment is bounded and has
// no control character but a tab.
//
// testdata holds files the reference tool made (minisign 0.12): an
// unencrypted key pair (-W) with a prehashed and a legacy signature, and
// an encrypted key pair with its signature. They were generated once and
// are committed; no test runs the tool.
package minisign
