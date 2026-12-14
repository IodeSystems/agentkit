package trust

// TOTP (RFC 6238 over RFC 4226): HMAC-SHA1, 30-second steps, 6 digits, the
// stdlib only. What it is for is in vault.go's doc: it gates the running
// agent, not the file.
//
// A code is accepted for the current step or one either side (clock
// drift), and only for a step AFTER the last one accepted: a code seen
// once (shoulder-surfed, replayed from a log) is refused for the rest of
// its window, and an older code is refused outright. Failed attempts, of
// a code or of the passphrase, are counted by a Limiter on the agent's
// injected clock and lock out further tries for a while.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// TOTPStep is the code period.
const TOTPStep = 30 * time.Second

// ErrBadCode and ErrCodeReplayed are the two refusals of a code.
var (
	ErrBadCode      = errors.New("trust: wrong TOTP code")
	ErrCodeReplayed = errors.New("trust: that TOTP code was used already: wait for the next one")
)

// HOTP is RFC 4226's value for counter, as digits digits.
func HOTP(seed []byte, counter uint64, digits int) string {
	m := hmac.New(sha1.New, seed)
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], counter)
	m.Write(c[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, v%mod)
}

// TOTPCode is the 6-digit code for t.
func TOTPCode(seed []byte, t time.Time) string {
	return HOTP(seed, uint64(t.Unix()/int64(TOTPStep/time.Second)), 6)
}

// NewTOTPSeed is a fresh 20-byte seed (RFC 4226's recommended length).
func NewTOTPSeed() []byte {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// OTPAuthURI is the enrollment URI an authenticator app reads.
func OTPAuthURI(seed []byte, account string) string {
	secret := strings.TrimRight(base32.StdEncoding.EncodeToString(seed), "=")
	q := url.Values{"secret": {secret}, "issuer": {"trust"}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + url.PathEscape("trust:"+account) + "?" + q.Encode()
}

// VerifyTOTP checks code against st at now and, when it is good, moves
// st.LastStep to its step (the caller persists st). A code for a step at
// or before LastStep is ErrCodeReplayed.
func VerifyTOTP(st *TOTPState, code string, now time.Time) error {
	if len(code) != 6 {
		return ErrBadCode
	}
	step := now.Unix() / int64(TOTPStep/time.Second)
	for _, s := range []int64{step - 1, step, step + 1} {
		want := HOTP(st.Seed, uint64(s), 6)
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			if s <= st.LastStep {
				return ErrCodeReplayed
			}
			st.LastStep = s
			return nil
		}
	}
	return ErrBadCode
}

// Limiter counts failures in a window and locks out further attempts.
//
// An attempt RESERVES its slot before the check it guards (the KDF, the
// code comparison) and counts as a failure until it is settled: Allow
// refuses while failures plus attempts in flight reach Max. Checking the
// lockout in Allow and counting the failure in Fail, with nothing in
// between, let N concurrent guesses all pass Allow before the first Fail
// landed: 200 concurrent unlocks were 200 passphrase guesses against a
// limit of 5. A reservation closes that: at most Max attempts are ever in
// the check at once or failed in the window, so at most Max guesses reach
// it per lockout.
type Limiter struct {
	Max     int           // failures allowed in Window (0: 5)
	Window  time.Duration // 0: 5m
	Lockout time.Duration // 0: 15m
	Now     func() time.Time

	mu       sync.Mutex
	fails    []time.Time
	until    time.Time
	inflight int
}

// ErrLockedOut is too many failed attempts.
var ErrLockedOut = errors.New("trust: too many failed attempts: locked out for a while")

func (l *Limiter) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Limiter) params() (max int, win, lock time.Duration) {
	max, win, lock = l.Max, l.Window, l.Lockout
	if max <= 0 {
		max = 5
	}
	if win <= 0 {
		win = 5 * time.Minute
	}
	if lock <= 0 {
		lock = 15 * time.Minute
	}
	return max, win, lock
}

// prune drops failures out of the window (l.mu held).
func (l *Limiter) prune(now time.Time, win time.Duration) {
	keep := l.fails[:0]
	for _, t := range l.fails {
		if now.Sub(t) < win {
			keep = append(keep, t)
		}
	}
	l.fails = keep
}

// Attempt is one reserved try: settle it exactly once, with Fail (a
// wrong guess), Success (a right one: the failures are cleared) or
// Release (no guess was checked, or a right guess that should not clear
// the count). The first settle wins and the rest do nothing, so a caller
// defers Release right after Allow and settles on the paths that checked
// a guess. An attempt never settled stays in flight: fail closed.
type Attempt struct {
	l    *Limiter
	once sync.Once
}

// Allow reserves an attempt, or refuses while locked out or while the
// failures in the window plus the attempts in flight reach Max.
func (l *Limiter) Allow() (*Attempt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Before(l.until) {
		return nil, fmt.Errorf("%w (until %s)", ErrLockedOut, l.until.UTC().Format(time.RFC3339))
	}
	max, win, _ := l.params()
	l.prune(now, win)
	if len(l.fails)+l.inflight >= max {
		return nil, fmt.Errorf("%w (%d attempts in flight or failed: try again shortly)", ErrLockedOut, len(l.fails)+l.inflight)
	}
	l.inflight++
	return &Attempt{l: l}, nil
}

// Fail settles the attempt as a failure; enough of them in the window
// lock out.
func (a *Attempt) Fail() {
	a.once.Do(func() {
		l := a.l
		l.mu.Lock()
		defer l.mu.Unlock()
		l.inflight--
		max, win, lock := l.params()
		now := l.now()
		l.prune(now, win)
		l.fails = append(l.fails, now)
		if len(l.fails) >= max {
			l.until, l.fails = now.Add(lock), nil
		}
	})
}

// Success settles the attempt as a success and clears the failures.
func (a *Attempt) Success() {
	a.once.Do(func() {
		a.l.mu.Lock()
		a.l.inflight--
		a.l.fails = nil
		a.l.mu.Unlock()
	})
}

// Release settles the attempt as neither: its slot is freed and nothing
// is counted.
func (a *Attempt) Release() {
	a.once.Do(func() {
		a.l.mu.Lock()
		a.l.inflight--
		a.l.mu.Unlock()
	})
}
