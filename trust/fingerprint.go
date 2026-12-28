package trust

// A request's fingerprint: six base32 characters (K7Q2AB) the Authority
// draws from crypto/rand when it files a request, shown wherever trust
// shows the request to a person, and carried by every approval that needs
// a fresh code (Decision.Fingerprint). It is what makes a code pasted into
// a chat safe to hand to an agent: "481902 K7Q2AB" approves the one
// pending request whose fingerprint is K7Q2AB, or nothing.
//
// Why a fingerprint and not the request ID: the ID is 32 hex characters
// nobody reads; a person compares six. Why random and not a hash of the
// request: a hash is the requester's to grind (vary a comment until the
// hash matches the fingerprint of a request the person means to approve);
// a draw is not the requester's at all.
//
// It is NOT a secret. A requester sees its own requests' fingerprints
// (View), and an agent holding the owner key sees every pending one. Its
// strength is that it names exactly ONE request a code can approve:
//
//   - Unique among pending requests: a draw that collides with one is
//     redrawn inside Store.CreateIf's check, under the store's lock, so
//     two pending requests never share one, whatever the concurrency
//     (and across Authorities sharing one Store).
//   - Never redrawn while a code could still be in someone's hands: every
//     fingerprint drawn in the last fingerprintQuarantine is refused too.
//     Without it, an agent holding "481902 K7Q2AB" for request M could
//     withdraw M (its own) and refile a different ask until a draw gave
//     K7Q2AB again: one in 2^30 per try, but tries are cheap. A code is
//     good for at most 90 seconds (TOTP: its step and one either side) and
//     is spent by the first approval that uses it, so a quarantine past
//     that leaves no window.
//   - Bounded: at most maxRecentFingerprints draws are held; past that, a
//     new request is ErrTooMany until old draws age out. That caps a
//     grinder at that many tries per quarantine (a chance of 2^16/2^30 =
//     1 in 16384 that ANY refiled request lands on a given fingerprint, in
//     a window where the code it targets has long expired), and keeps the
//     memory bounded (a few MiB) under a flood.
//
// The quarantine is the Authority's memory: a restart forgets it, which is
// safe because a restart outlasts no code (the local agent's restart also
// forgets every pending request).

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// FingerprintLen is a fingerprint's length in base32 characters (5 bits
// each: 30 bits).
const FingerprintLen = 6

// fingerprintAlphabet is RFC 4648 base32: no 0, 1, 8 or 9, so a
// fingerprint and a six-digit code never look alike side by side.
const fingerprintAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

const (
	// fingerprintQuarantine is how long a drawn fingerprint is not drawn
	// again: past a TOTP code's longest life (90s) with room for clock
	// drift between the person's authenticator and the agent.
	fingerprintQuarantine = 10 * time.Minute
	// maxRecentFingerprints caps the quarantine (ErrTooMany past it).
	maxRecentFingerprints = 1 << 16
)

// ErrFingerprint is an approval that needs a fresh code but does not name
// the request's fingerprint: the code was meant for another request, or
// came without the fingerprint the person read beside the request.
var ErrFingerprint = errors.New("trust: the fingerprint does not match this request: approve with the code AND the fingerprint trust shows beside the request (481902 K7Q2AB)")

// errFingerprintTaken is CreateIf's check saying "draw again".
var errFingerprintTaken = errors.New("trust: fingerprint taken")

// drawFingerprint is newFingerprint; tests swap it to force collisions.
var drawFingerprint = newFingerprint

// newFingerprint is FingerprintLen characters from crypto/rand.
func newFingerprint() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	out := make([]byte, FingerprintLen)
	for i := range out {
		out[i] = fingerprintAlphabet[v&31]
		v >>= 5
	}
	return string(out)
}

// NormalizeFingerprint is fp as compared: spaces and dashes dropped,
// upper case (a person types k7q2ab or K7Q-2AB).
func NormalizeFingerprint(fp string) string {
	return strings.ToUpper(strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, fp))
}

// ParseCodeAndFingerprint reads what a person pastes: a six-digit code,
// then (optionally) the fingerprint, whitespace (and dashes) anywhere:
// "481902 K7Q2AB", " 481 902  k7q2ab\n", "481902". The fingerprint is ""
// when only a code was given (code_only policies accept that; the rest
// refuse it with ErrFingerprint at the approval, never here).
func ParseCodeAndFingerprint(s string) (code, fp string, err error) {
	s = NormalizeFingerprint(strings.Join(strings.Fields(s), ""))
	if len(s) < 6 {
		return "", "", fmt.Errorf("%w: a six-digit code, then the fingerprint (481902 K7Q2AB)", ErrBadCode)
	}
	code, fp = s[:6], s[6:]
	for _, c := range code {
		if c < '0' || c > '9' {
			return "", "", fmt.Errorf("%w: a six-digit code first, then the fingerprint (481902 K7Q2AB)", ErrBadCode)
		}
	}
	if fp != "" && len(fp) != FingerprintLen {
		return "", "", fmt.Errorf("%w: a fingerprint is %d characters (481902 K7Q2AB)", ErrFingerprint, FingerprintLen)
	}
	return code, fp, nil
}

// fingerprints is the Authority's quarantine of recent draws.
type fingerprints struct {
	mu     sync.Mutex
	recent map[string]time.Time
}

// draw is a fingerprint not drawn within the quarantine before now, and
// not in taken (the pending ones CreateIf's check sees). It records the
// draw at once: a draw whose CreateIf then fails stays quarantined, which
// costs nothing but a slot.
func (f *fingerprints) draw(now time.Time, taken func(string) bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.recent == nil {
		f.recent = map[string]time.Time{}
	}
	if len(f.recent) >= maxRecentFingerprints {
		for fp, at := range f.recent {
			if now.Sub(at) >= fingerprintQuarantine {
				delete(f.recent, fp)
			}
		}
		if len(f.recent) >= maxRecentFingerprints {
			return "", fmt.Errorf("%w: %d requests filed in the last %s", ErrTooMany, len(f.recent), fingerprintQuarantine)
		}
	}
	for range 64 {
		fp := drawFingerprint()
		if at, ok := f.recent[fp]; ok && now.Sub(at) < fingerprintQuarantine {
			continue
		}
		if taken != nil && taken(fp) {
			continue
		}
		f.recent[fp] = now
		return fp, nil
	}
	// 64 draws in a row taken: 2^30 values against at most 2^16 held.
	return "", fmt.Errorf("%w: no free fingerprint", ErrTooMany)
}

// freshNeed is what approving r needs by the Policy: fresh proof, and
// whether that proof must name r's fingerprint.
func (a *Authority) freshNeed(ctx context.Context, r Request) (fresh, bound bool) {
	if !a.h.Policy.NeedsFresh(ctx, r) {
		return false, false
	}
	if co, ok := a.h.Policy.(CodeOnlyPolicy); ok && co.CodeOnly(ctx, r) {
		return true, false
	}
	return true, true
}

// checkFresh is Decide's gate on a person's Approve of pending r: fresh
// proof when the Policy needs it, and then r's fingerprint (unless the
// Policy is code-only for r). The fingerprint is checked whenever it is
// needed, whether or not the decision claims to be fresh, so the error
// says what is missing first: the code, then the fingerprint.
func (a *Authority) checkFresh(ctx context.Context, r Request, d Decision) error {
	fresh, bound := a.freshNeed(ctx, r)
	if !fresh {
		return nil
	}
	if !d.Fresh {
		return fmt.Errorf("%w: %s", ErrNeedFresh, r.ID)
	}
	if bound && (r.Fingerprint == "" || NormalizeFingerprint(d.Fingerprint) != r.Fingerprint) {
		return fmt.Errorf("%w (request %s)", ErrFingerprint, r.ID)
	}
	return nil
}
