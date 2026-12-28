package trust

// How long a request waits for a person, per kind, and how an approver
// gives a waiting one longer (iodesystems/trust asked for both, Carl
// approved: docs/consolidation.md there, "Long-lived requests: sign now,
// review later").
//
// One PendingTTL for every kind fit nothing well. A release job files a
// sign request and the person reviews it when they get to it: the
// signature is bound to the file's hash and its trusted comment, so WHEN
// it is approved does not matter, and 30 minutes made every release a
// thing someone had to be awake for. A run is the opposite: its approval
// runs code as root shortly after, and a run that waited a week asks
// about a host as it was a week ago. So the wait is per kind, with a
// default and a cap, and the REQUESTER may ask for any wait up to the
// cap (less, too: a run in a short CI job asks for five minutes).
//
//   - No ask (0) is the kind's default. An ask over the cap is refused
//     (ErrExpiryTooLong), never cut to the cap: a requester that asked
//     for 60 days and silently got 30 plans around a deadline that is
//     not there. A negative ask is ErrInvalid; on the wire an explicit
//     `expires_in` of 0 is too (Seconds), since leaving it out is how a
//     requester says "the default".
//   - Not indefinite. A waiting request holds one of its requester's
//     slots (WaitingLimiter and the rest still apply, and a long-lived
//     request is meant to hold one), and an old one asks about a build or
//     a key that may be gone. A long cap gives near-indefinite to an
//     embedder that wants it (Hooks.PendingTTLFor).
//   - Extend is the APPROVER's: a waiting request's deadline moved later,
//     up to the kind's cap measured from its creation (so extending again
//     and again never outlives the cap), in one Store.Update, audited
//     "extend". A requester cannot extend its own request: a merge keeps
//     the waiting request's deadline, whatever the joining ask asked.
//   - Enrollments (enroll, replace) default to 24 hours, capped at 7 days
//     (Carl, 2026-12-27): an enrollment is a key fingerprint and runs
//     nothing on approval, and one that expires costs a second root run
//     on the host (`trust exec --init` again). Proposals stay at runs'
//     30 minutes until upstream decides otherwise.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// ErrExpiryTooLong is an asked wait (an ask's ExpiresIn, an Extend) past
// its kind's cap. It is ErrInvalid too; wire kind "expiry_too_long", 400.
var ErrExpiryTooLong = fmt.Errorf("%w: the asked expiry is past its kind's cap", ErrInvalid)

// requestKinds is every kind that is a request (KindKeys never is).
var requestKinds = []Kind{KindSecret, KindPermit, KindRun, KindGrant, KindEnroll, KindReplace, KindSign, KindProposal}

// DefaultPendingTTL is the package's table: how long a request of kind k
// waits for a person when it asks for nothing (def), and the longest it
// may ask for (ceiling).
//
//	sign               7 days    30 days
//	enroll, replace    24 hours  7 days
//	every other kind   30 min    30 min
func DefaultPendingTTL(k Kind) (def, ceiling time.Duration) {
	switch k {
	case KindSign:
		return SignPendingTTL, SignPendingCap
	case KindEnroll, KindReplace:
		return EnrollPendingTTL, EnrollPendingCap
	}
	return PendingTTL, PendingTTL
}

// pendingLimits is kind k's default and cap under hook (nil: the
// package's table). A zero from the hook is the package's value for that
// one; a negative, or a default past the cap, is ErrInvalid (an
// embedder's mistake, refused rather than read as some other lifetime).
func pendingLimits(hook func(Kind) (time.Duration, time.Duration), k Kind) (def, ceiling time.Duration, err error) {
	pd, pc := DefaultPendingTTL(k)
	def, ceiling = pd, pc
	if hook != nil {
		hd, hc := hook(k)
		if hd < 0 || hc < 0 {
			return 0, 0, fmt.Errorf("%w: Hooks.PendingTTLFor(%s) is %v, %v: 0 is the package's, a negative is no lifetime", ErrInvalid, k, hd, hc)
		}
		if hd > 0 {
			def = hd
		}
		if hc > 0 {
			ceiling = hc
		}
	}
	if def > ceiling {
		return 0, 0, fmt.Errorf("%w: Hooks.PendingTTLFor(%s): the default %v is past the cap %v", ErrInvalid, k, def, ceiling)
	}
	return def, ceiling, nil
}

// pendingTTL is how long a new request of kind k waits, asked for ask
// (0: the default).
func (a *Authority) pendingTTL(k Kind, ask time.Duration) (time.Duration, error) {
	def, ceiling, err := pendingLimits(a.h.PendingTTLFor, k)
	if err != nil {
		return 0, err
	}
	switch {
	case ask == 0:
		return def, nil
	case ask < 0:
		return 0, fmt.Errorf("%w: expires_in %v: a wait is positive (leave it out for the default, %v)", ErrInvalid, ask, def)
	case ask > ceiling:
		return 0, fmt.Errorf("%w: a %s request waits at most %v, not %v", ErrExpiryTooLong, k, ceiling, ask)
	}
	return ask, nil
}

// Seconds is an ask's wait (ExpiresIn): a time.Duration in Go, whole
// seconds on the wire (`expires_in`, as OAuth's), since a client in any
// language writes "259200" more readily than nanoseconds. 0 is no ask
// (omitted on the wire). A positive fraction of a second is sent rounded
// up. Reading, a value that is not a positive whole number of seconds
// (0 included: leave the field out for the default) is refused, which
// the link answers ErrInvalid.
type Seconds time.Duration

// MarshalJSON is the whole seconds, rounded up.
func (s Seconds) MarshalJSON() ([]byte, error) {
	d := time.Duration(s)
	n := int64(d / time.Second)
	if d%time.Second > 0 {
		n++
	}
	return strconv.AppendInt(nil, n, 10), nil
}

// UnmarshalJSON reads a positive whole number of seconds.
func (s *Seconds) UnmarshalJSON(b []byte) error {
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return fmt.Errorf("expires_in: whole seconds: %v", err)
	}
	if n <= 0 || n > math.MaxInt64/int64(time.Second) {
		return fmt.Errorf("expires_in %d: a positive number of seconds (leave it out for the default)", n)
	}
	*s = Seconds(time.Duration(n) * time.Second)
	return nil
}

// Extend gives waiting request id until now+d to be decided: the
// approver's call (the embedder authenticates the person, as for Decide;
// by is recorded as Decision.By is). The new deadline must be later than
// the current one (to end a request sooner, deny it) and within the
// kind's cap measured from the request's creation (else
// ErrExpiryTooLong), so no chain of extensions outlives the cap. One
// Store.Update, which settles the deadline first: a request already past
// it is expired, not revived (ErrExpired). Only a pending request
// extends: a decided one is ErrConflict, a final one ErrGone. Audited
// "extend" (Event.Expires: the new deadline); waiters are woken, so a
// Wait's timer follows the new deadline.
func (a *Authority) Extend(ctx context.Context, id string, d time.Duration, by string) (Request, error) {
	by, err := checkLine("extended by", by, MaxDecidedBy)
	if err != nil {
		return Request{}, err
	}
	if d <= 0 {
		return Request{}, fmt.Errorf("%w: extend %s by %v: a wait is positive", ErrInvalid, id, d)
	}
	var out Request
	settled := false
	now := a.now()
	err = a.h.Store.Update(ctx, id, func(r *Request) error {
		if settle(r, now) {
			settled, out = true, *r
			return nil
		}
		switch {
		case r.State == StatePending:
		case r.State.Final():
			return fmt.Errorf("%w: %s is %s: nothing waits", ErrGone, id, r.State)
		default:
			return fmt.Errorf("%w: %s is %s: it was decided; only a waiting request is extended", ErrConflict, id, r.State)
		}
		_, ceiling, err := pendingLimits(a.h.PendingTTLFor, r.Kind)
		if err != nil {
			return err
		}
		until := now.Add(d)
		if limit := r.Created.Add(ceiling); until.After(limit) {
			return fmt.Errorf("%w: a %s request waits at most %v from its filing, until %s; %v from now is %s", ErrExpiryTooLong, r.Kind, ceiling, limit.UTC().Format(time.RFC3339), d, until.UTC().Format(time.RFC3339))
		}
		if !until.After(r.Expires) {
			return fmt.Errorf("%w: %s waits until %s already; %v from now is not later (to end it sooner, deny it)", ErrInvalid, id, r.Expires.UTC().Format(time.RFC3339), d)
		}
		r.Expires = until
		out = *r
		return nil
	})
	if err != nil {
		return Request{}, err
	}
	a.signal(id)
	if settled {
		a.audit(ctx, out, "expired", nil)
		return out, fmt.Errorf("%w: %s was not decided in time", ErrExpired, id)
	}
	a.audit(ctx, out, "extend", &Decision{By: by})
	return out, nil
}

// ParseExpiresIn reads a requester's asked wait as the CLIs take it
// (`--expires-in`): a Go duration ("90m", "36h"), or whole days ("7d",
// the unit a sign request's wait is thought of in, which
// time.ParseDuration has not). It must be positive: no flag is how a
// requester asks for the kind's default. The cap is the server's to
// check (ErrExpiryTooLong), as it may differ per embedder.
func ParseExpiresIn(s string) (time.Duration, error) {
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok && n != "" && strings.Trim(n, "0123456789") == "" {
		days, err := strconv.ParseInt(n, 10, 64)
		if err != nil || days > math.MaxInt64/int64(24*time.Hour) {
			return 0, fmt.Errorf("%w: expires in %q: too many days", ErrInvalid, s)
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("%w: expires in %q: a duration (90m, 36h) or whole days (7d)", ErrInvalid, s)
		}
	}
	if d <= 0 {
		return 0, fmt.Errorf("%w: expires in %q: a wait is positive (leave the flag out for the default)", ErrInvalid, s)
	}
	return d, nil
}
