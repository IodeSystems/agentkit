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
//   - Never redrawn while a code could still be in someone's hands: the
//     fingerprint of every request filed for a person in the last
//     fingerprintQuarantine is refused too. Without it, an agent holding
//     "481902 K7Q2AB" for request M could withdraw M (its own) and refile
//     a different ask until a draw gave K7Q2AB again: one in 2^30 per
//     try, but tries are cheap. A code is good for at most 90 seconds
//     (TOTP: its step and one either side) and is spent by the first
//     approval that uses it, so a quarantine past that leaves no window.
//     Only a request FILED for a person is recorded (keep): a refused
//     ask, a merge into a waiting request and a standing answer showed
//     nobody a fingerprint, so no code is bound to theirs.
//   - Bounded: at most maxRecentFingerprints filings are held, at most
//     maxFingerprintsPerRequester of them one requester's; past either, a
//     new request is ErrTooMany until old ones age out (for everyone, or
//     for that requester). That caps a grinder at 4096 tries per
//     quarantine (4096/2^30: one in 262144 that any refiled request lands
//     on a given fingerprint, in a window where the code it targets has
//     long expired), and keeps memory bounded under a flood. A flood by
//     many requesters (fresh keys asking to enroll) can still fill it:
//     denial of service only, like the Limiter's lockout.
//
// The quarantine is ONE Authority's memory. Two Authorities over one
// Store each keep their own (the pending check is the store's and holds
// across them; the quarantine does not), and a restart, or the local
// agent's lock, forgets it: safe for the agent, whose lock also forgets
// every pending request and whose unlock spends the current code, and for
// a restart, which outlasts no code; an embedder that runs Authorities
// side by side over one Store gives up the quarantine across them.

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
	// maxFingerprintsPerRequester caps one requester's share of it.
	maxFingerprintsPerRequester = 1 << 12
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

// fingerprints is the Authority's quarantine: the fingerprints of the
// requests it filed for a person in the last fingerprintQuarantine, in
// filing order (a FIFO, so aging out is O(1) per entry), with a count per
// requester.
type fingerprints struct {
	mu     sync.Mutex
	recent map[string]time.Time
	order  []fpEntry
	per    map[string]int // Requester.ID -> entries in order
}

type fpEntry struct {
	fp, who string
	at      time.Time
}

// prune drops entries older than the quarantine (under f.mu).
func (f *fingerprints) prune(now time.Time) {
	i := 0
	for ; i < len(f.order) && now.Sub(f.order[i].at) >= fingerprintQuarantine; i++ {
		e := f.order[i]
		if at, ok := f.recent[e.fp]; ok && at.Equal(e.at) {
			delete(f.recent, e.fp)
		}
		if f.per[e.who]--; f.per[e.who] <= 0 {
			delete(f.per, e.who)
		}
	}
	f.order = f.order[i:]
}

// pick is a fingerprint for a request who files at now: not one the
// quarantine holds, and not in taken (the pending ones CreateIf's check
// sees). It records nothing: keep does, once the request is filed for a
// person. A refused ask, a merge or a standing answer shows no person a
// fingerprint, so no code can be bound to it, and it takes no slot.
// Refused (ErrTooMany) when the quarantine is full, or when who alone
// holds maxFingerprintsPerRequester of it: one requester's withdraw-and-
// refile loop cannot fill it for everyone.
func (f *fingerprints) pick(now time.Time, who string, taken func(string) bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prune(now)
	if len(f.order) >= maxRecentFingerprints {
		return "", fmt.Errorf("%w: %d requests filed in the last %s", ErrTooMany, len(f.order), fingerprintQuarantine)
	}
	if f.per[who] >= maxFingerprintsPerRequester {
		return "", fmt.Errorf("%w: %d requests filed by this requester in the last %s", ErrTooMany, f.per[who], fingerprintQuarantine)
	}
	for range 64 {
		fp := drawFingerprint()
		if _, ok := f.recent[fp]; ok {
			continue
		}
		if taken != nil && taken(fp) {
			continue
		}
		return fp, nil
	}
	// 64 draws in a row taken: 2^30 values against at most 2^16 held.
	return "", fmt.Errorf("%w: no free fingerprint", ErrTooMany)
}

// keep records fp, filed for a person by who at now.
func (f *fingerprints) keep(fp, who string, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.recent == nil {
		f.recent, f.per = map[string]time.Time{}, map[string]int{}
	}
	f.recent[fp] = now
	f.order = append(f.order, fpEntry{fp: fp, who: who, at: now})
	f.per[who]++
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
