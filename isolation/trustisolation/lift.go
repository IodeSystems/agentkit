package trustisolation

// Host lifts (Carl's (b)): a host that lacks something installable asks a
// person, through trust, to run the install as root, then re-probes and
// retries once (isolation's HostPolicy.Remedy). Opt-in: Options.Lift.
//
// What travels, and what does not:
//
//   - The STEPS travel as table keys (isolation.InstallStep.Key:
//     "bwrap/debian/bin:nft"), looked up in the Lifter's own static table
//     (LiftOptions.Steps, default isolation.InstallSteps). An unknown key is
//     refused. The script is the table's literal text: "set -e" and then
//     each row's Install lines, verbatim, in key order. Nothing from a
//     probe, a box, a caller or an error message is ever put into it: a
//     Missing token only selects rows (isolation.InstallStepsFor).
//   - Only ROOT rows: every Install line begins "sudo " (the script runs as
//     root under `trust exec`, where sudo is a no-op). A row that runs as
//     the user (rootless docker's setup tool, systemctl --user) or has only
//     Notes is never lifted; the hint stays the host's to show.
//   - The run is a normal trust run request (trust.LiftAsk): Host is
//     LiftOptions.Host (the name this machine's `trust exec` answers to),
//     RunAs root, Script the table text, Args the keys (so the person and
//     the audit see which rows), no secrets. `sudo trust exec ID` on this
//     host claims, checks and runs it once.
//
// Concurrency: asks for the same step set share one request (a singleflight
// keyed by the sorted keys): ten boxes failing for the same missing
// package make one request, and every one of them waits for its answer.
// The request runs on a ctx detached from the asker that filed it (its
// values kept, its cancel not): a first asker that gives up does not end
// the request every joined asker waits on. Each asker waits bounded by its
// own ctx.
// Rate: at most LiftOptions.Rate requests per LiftOptions.Per per host
// (default 3 per hour, DefaultLiftRate/DefaultLiftPer), and at most
// LiftOptions.CallerRate per Per per caller that is not the host's owner
// (Identity.ID, default 1, DefaultLiftCallerRate), counted when a request is filed (a joined ask is
// free). Past either, ErrLiftRateLimited, at once: a lift is a person's
// attention, and a loop that fails, lifts, and fails again must not page
// them all night, nor one caller spend the host's whole budget.
// isolation asks the Remedy only after OpHostLift is allowed (owner-only
// by default). A failed run's stderr tail is the host owner's to read: a
// caller that is not the owner gets the exit code alone.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/trust"
)

// The default lift rate: 3 requests per hour per host, 1 per caller.
const (
	DefaultLiftRate       = 3
	DefaultLiftCallerRate = 1
	DefaultLiftPer        = time.Hour
)

// ErrLiftRateLimited: the host filed its lift budget already.
var ErrLiftRateLimited = errors.New("trustisolation: the host's lift rate is spent")

// ErrNotLiftable: a key that names no root row of the table.
var ErrNotLiftable = errors.New("trustisolation: not a liftable install step")

// LiftOptions turns host lifts on.
type LiftOptions struct {
	// Host is the name this machine's `trust exec` answers to (its
	// enrolled name, or one of its exec.json names). Required.
	Host string
	// Steps is the static table (nil: isolation.InstallSteps). It is
	// copied at NewLifter: rows are data the host chose, never runtime
	// input.
	Steps []isolation.InstallStep
	// Distro is this host's (zero: isolation.HostDistro()).
	Distro isolation.Distro
	// Rate requests per Per (0: DefaultLiftRate per DefaultLiftPer), for
	// the host; CallerRate per Per for one caller (0:
	// DefaultLiftCallerRate) for one caller that is not the host's owner,
	// so one caller cannot spend the host's.
	Rate       int
	CallerRate int
	Per        time.Duration
}

// Lifter files lifts for one host.
type Lifter struct {
	t      trust.Trust
	o      LiftOptions
	ctx    trust.Context
	now    func() time.Time
	byKey  map[string]isolation.InstallStep
	mu     sync.Mutex
	flight map[string]*liftCall
	filed  []time.Time
	byWho  map[string][]time.Time // filed, per caller (Identity.ID)
	// joined, in tests, is told each ask that joined a request in flight.
	joined func()
}

type liftCall struct {
	done chan struct{}
	err  error
}

// NewLifter is a Lifter over t.
func NewLifter(t trust.Trust, o LiftOptions, c trust.Context, now func() time.Time) (*Lifter, error) {
	if !trust.HostNameRE.MatchString(o.Host) {
		return nil, fmt.Errorf("trustisolation: LiftOptions.Host %q: the host name trust exec answers to", o.Host)
	}
	if o.Steps == nil {
		o.Steps = isolation.InstallSteps
	}
	o.Steps = slices.Clone(o.Steps)
	for i := range o.Steps {
		o.Steps[i].Install = slices.Clone(o.Steps[i].Install)
	}
	if o.Distro.ID == "" {
		o.Distro = isolation.HostDistro()
	}
	if o.Rate == 0 {
		o.Rate = DefaultLiftRate
	}
	if o.CallerRate == 0 {
		o.CallerRate = DefaultLiftCallerRate
	}
	if o.Per == 0 {
		o.Per = DefaultLiftPer
	}
	if o.Rate < 0 || o.CallerRate < 0 || o.Per < 0 {
		return nil, errors.New("trustisolation: LiftOptions.Rate, CallerRate and Per are 0 (the default) or positive")
	}
	if now == nil {
		now = time.Now
	}
	l := &Lifter{t: t, o: o, ctx: c, now: now, byKey: map[string]isolation.InstallStep{}, flight: map[string]*liftCall{}, byWho: map[string][]time.Time{}}
	for _, s := range o.Steps {
		if _, dup := l.byKey[s.Key()]; dup {
			return nil, fmt.Errorf("trustisolation: LiftOptions.Steps has two rows keyed %s", s.Key())
		}
		l.byKey[s.Key()] = s
	}
	return l, nil
}

// liftable reports whether s is a root row: install lines, each "sudo ".
func liftable(s isolation.InstallStep) bool {
	if len(s.Install) == 0 {
		return false
	}
	for _, line := range s.Install {
		if !strings.HasPrefix(line, "sudo ") {
			return false
		}
	}
	return true
}

// Keys is the keys of the liftable rows of the table that fix needs on
// this host's distro, sorted.
func (l *Lifter) Keys(needs []isolation.KindMissing) []string {
	var keys []string
	for _, n := range needs {
		for _, s := range isolation.InstallStepsFor(l.o.Steps, l.o.Distro, n) {
			if liftable(s) && !slices.Contains(keys, s.Key()) {
				keys = append(keys, s.Key())
			}
		}
	}
	slices.Sort(keys)
	return keys
}

// Script is the run's script for keys: the table's text, nothing else.
// An unknown key, or one of a row that is not a root row, is refused.
func (l *Lifter) Script(keys []string) (string, []string, error) {
	ks := slices.Clone(keys)
	slices.Sort(ks)
	ks = slices.Compact(ks)
	if len(ks) == 0 {
		return "", nil, fmt.Errorf("%w: no steps", ErrNotLiftable)
	}
	var b strings.Builder
	b.WriteString("set -e\n")
	for _, k := range ks {
		s, ok := l.byKey[k]
		if !ok {
			return "", nil, fmt.Errorf("%w: %q is no key of the host's install table", ErrNotLiftable, k)
		}
		if !liftable(s) {
			return "", nil, fmt.Errorf("%w: %s is not a root step (its install lines are not all sudo)", ErrNotLiftable, k)
		}
		for _, line := range s.Install {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String(), ks, nil
}

// LiftFailedError is a lift that ran and failed, or that trust exec
// refused to run.
type LiftFailedError struct {
	Keys   []string
	Result trust.LiftResult
}

func (e *LiftFailedError) Error() string {
	if e.Result.Error != "" {
		return fmt.Sprintf("trustisolation: lift %s: %s", strings.Join(e.Keys, " "), e.Result.Error)
	}
	return fmt.Sprintf("trustisolation: lift %s exited %d: %s", strings.Join(e.Keys, " "), e.Result.ExitCode, tail(e.Result.Stderr, 400))
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

// Lift asks trust to run keys' rows as root on this host, for who, and
// waits for the run's end (or ctx's). Concurrent asks for the same step
// set share one request, run on a ctx detached from any one asker's.
func (l *Lifter) Lift(ctx context.Context, who isolation.Identity, keys []string, reason string) error {
	script, ks, err := l.Script(keys)
	if err != nil {
		return err
	}
	flightKey := strings.Join(ks, "\n")
	l.mu.Lock()
	c := l.flight[flightKey]
	if c != nil {
		l.mu.Unlock()
		if l.joined != nil {
			l.joined()
		}
	} else {
		now := l.now()
		l.filed = within(l.filed, now, l.o.Per)
		mine := within(l.byWho[who.ID], now, l.o.Per)
		if len(mine) == 0 {
			delete(l.byWho, who.ID)
		} else {
			l.byWho[who.ID] = mine
		}
		if !who.Owner && len(mine) >= l.o.CallerRate {
			next := mine[0].Add(l.o.Per)
			l.mu.Unlock()
			return fmt.Errorf("%w: %s filed %d lift(s) in %s; the next may be filed at %s", ErrLiftRateLimited, who.ID, l.o.CallerRate, l.o.Per, next.UTC().Format(time.RFC3339))
		}
		if len(l.filed) >= l.o.Rate {
			next := l.filed[0].Add(l.o.Per)
			l.mu.Unlock()
			return fmt.Errorf("%w: %d lifts in %s; the next may be filed at %s", ErrLiftRateLimited, l.o.Rate, l.o.Per, next.UTC().Format(time.RFC3339))
		}
		l.filed = append(l.filed, now)
		l.byWho[who.ID] = append(mine, now)
		c = &liftCall{done: make(chan struct{})}
		l.flight[flightKey] = c
		l.mu.Unlock()
		// The request is every joined asker's: the filer's cancel does
		// not end it (trust's own request expiry bounds it).
		rctx := context.WithoutCancel(ctx)
		go func() {
			c.err = l.run(rctx, who, ks, script, reason)
			l.mu.Lock()
			delete(l.flight, flightKey)
			l.mu.Unlock()
			close(c.done)
		}()
	}
	select {
	case <-c.done:
		return forCaller(c.err, who)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// within is ts less the times at least per before now.
func within(ts []time.Time, now time.Time, per time.Duration) []time.Time {
	keep := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < per {
			keep = append(keep, t)
		}
	}
	return keep
}

// forCaller is a lift's error as who may read it: a failed run's output
// is the host's (what the install printed, as root), so a caller that is
// not the host's owner gets the exit code and trust's refusal, no stderr.
func forCaller(err error, who isolation.Identity) error {
	var lf *LiftFailedError
	if who.Owner || !errors.As(err, &lf) {
		return err
	}
	cp := *lf
	cp.Result.Stderr, cp.Result.Stdout = "", ""
	return &cp
}

func (l *Lifter) run(ctx context.Context, who isolation.Identity, keys []string, script, reason string) error {
	c := l.ctx
	c.Box, c.For = "", who.ID
	if reason == "" {
		reason = "install what this host's isolation lacks: " + strings.Join(keys, ", ")
	}
	res, err := l.t.Lift(ctx, trust.LiftAsk{Host: l.o.Host, RunAs: "root", Script: script, Args: keys, Secrets: []string{},
		Reason: reason, Ctx: c})
	if err != nil {
		return fmt.Errorf("trustisolation: lift %s: %w", strings.Join(keys, " "), err)
	}
	if res.Error != "" || res.ExitCode != 0 {
		return &LiftFailedError{Keys: keys, Result: res}
	}
	return nil
}

// Remedy is HostPolicy.Remedy: the rows that fix ask's needs, lifted. No
// liftable row: an error naming the tokens, and no request.
func (l *Lifter) Remedy(ctx context.Context, ask isolation.RemedyAsk) error {
	keys := l.Keys(ask.Needs)
	if len(keys) == 0 {
		var toks []string
		for _, n := range ask.Needs {
			toks = append(toks, n.Missing...)
		}
		return fmt.Errorf("%w: no root install row of this host's table fixes %s", ErrNotLiftable, strings.Join(toks, ", "))
	}
	return l.Lift(ctx, ask.Who, keys, fmt.Sprintf("%s here needs %s", ask.Op, strings.Join(keys, ", ")))
}
