package trustisolation

// The ring refreshes itself (Options.Keys with a KeySource). Before it, a
// host with a KeyRing had to call trust.Client.RefreshKeys at start and on
// every ErrNotPinned, and a host that forgot honoured an old list until it
// restarted. Now the Integration does both:
//
//   - at New, once (a failure leaves the ring as it was and goes to
//     OnKeyRefresh: trust being down must not stop a host from starting on
//     the pins it has);
//   - when a grant is signed by a key the ring does not pin (a
//     *trust.NotPinnedError): one refresh, then the check once more.
//
// Never on ErrOutOfScope: the key IS pinned, with a narrower scope, and a
// newer list widening it is a rotation the operator publishes, not one a
// box can make the host go looking for.
//
// A box decides which proofs reach VerifyGrant, so the refreshes on a miss
// are bounded: one per key id per KeyRefreshEvery (default a minute), at
// most one per KeyRefreshEvery/6 for all ids together, and one at a time
// (a caller arriving while one runs waits for it and checks again; it does
// not start another). A storm of made-up key ids costs trust one
// trust.keylist call per ten seconds.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

// DefaultKeyRefreshEvery is Options.KeyRefreshEvery's default.
const DefaultKeyRefreshEvery = time.Minute

// refreshTimeout bounds one refresh (VerifyGrant has no ctx of its own,
// and a refresh several callers wait on is not one caller's to cancel).
const refreshTimeout = 30 * time.Second

// maxTriedKeys bounds the key ids remembered for the per-id limit; the
// overall spacing bounds what forgetting one costs.
const maxTriedKeys = 1024

type refresher struct {
	src   trust.KeySource
	ring  *trust.KeyRing
	every time.Duration
	now   func() time.Time
	on    func(KeyRefresh)

	mu     sync.Mutex
	tried  map[string]time.Time
	order  []string
	last   time.Time
	flight *flight
}

type flight struct {
	done chan struct{}
	took bool
	err  error
}

// KeyRefresh is one refresh of the ring, as OnKeyRefresh is told it.
type KeyRefresh struct {
	// Key is the key id a grant named that the ring did not pin ("": the
	// refresh at New).
	Key string
	// Took: the ring accepted a newer list; Version is the ring's after.
	Took    bool
	Version uint64
	// Err is why the refresh failed (the ring keeps what it had).
	Err error
}

// run is one refresh, singleflighted: a caller arriving while one runs
// waits for that one.
func (r *refresher) run(ctx context.Context, key string) (bool, error) {
	r.mu.Lock()
	if f := r.flight; f != nil {
		r.mu.Unlock()
		return r.wait(ctx, f)
	}
	f := r.start(key)
	r.mu.Unlock()
	return r.wait(ctx, f)
}

// start begins a refresh (r.mu held).
func (r *refresher) start(key string) *flight {
	f := &flight{done: make(chan struct{})}
	r.flight = f
	if key != "" {
		// Only a miss counts against the spacing: the refresh at New is
		// not a box's doing.
		r.last = r.now()
	}
	go func() {
		rctx, cancel := context.WithTimeout(context.Background(), refreshTimeout)
		defer cancel()
		f.took, f.err = trust.RefreshRing(rctx, r.src, r.ring, r.now())
		r.mu.Lock()
		r.flight = nil
		r.mu.Unlock()
		close(f.done)
		if r.on != nil {
			r.on(KeyRefresh{Key: key, Took: f.took, Version: r.ring.Version(), Err: f.err})
		}
	}()
	return f
}

func (r *refresher) wait(ctx context.Context, f *flight) (bool, error) {
	select {
	case <-f.done:
		return f.took, f.err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// forKey is the refresh for a grant signed by key, which the ring does not
// pin: joined if one is running, else started unless key was looked for
// within every or any refresh started within every/6 (limited: why not).
func (r *refresher) forKey(ctx context.Context, key string) (ran bool, took bool, err error, limited string) {
	r.mu.Lock()
	now := r.now()
	if f := r.flight; f != nil {
		r.remember(key, now) // the running refresh answers it
		r.mu.Unlock()
		took, err := r.wait(ctx, f)
		return true, took, err, ""
	}
	if t, ok := r.tried[key]; ok && now.Sub(t) < r.every {
		r.mu.Unlock()
		return false, false, nil, fmt.Sprintf("the key list was refreshed for key %s at %s: at most once per %s per key", key, t.UTC().Format(time.RFC3339), r.every)
	}
	if !r.last.IsZero() && now.Sub(r.last) < r.every/6 {
		r.mu.Unlock()
		return false, false, nil, fmt.Sprintf("the key list was refreshed at %s: at most once per %s", r.last.UTC().Format(time.RFC3339), r.every/6)
	}
	r.remember(key, now)
	f := r.start(key)
	r.mu.Unlock()
	took, err = r.wait(ctx, f)
	return true, took, err, ""
}

// remember records key as looked for at now (r.mu held), forgetting the
// oldest past maxTriedKeys.
func (r *refresher) remember(key string, now time.Time) {
	if _, ok := r.tried[key]; !ok {
		r.order = append(r.order, key)
	}
	r.tried[key] = now
	for len(r.order) > maxTriedKeys {
		delete(r.tried, r.order[0])
		r.order = r.order[1:]
	}
}

// parseGrant is trust.ParseProfileGrant by the ring's pins, refreshing the
// ring once when the grant's key is not pinned (above), then checking it
// once more. A refresh that fails, or is limited, is said in the error.
func (in *Integration) parseGrant(ctx context.Context, signed string) (trust.ProfileGrantBody, time.Time, error) {
	body, exp, err := trust.ParseProfileGrant(in.pins(), signed)
	var np *trust.NotPinnedError
	if err == nil || in.ref == nil || in.ref.every < 0 || !errors.As(err, &np) || np.Key == "" {
		return body, exp, err
	}
	ran, took, rerr, limited := in.ref.forKey(ctx, np.Key)
	switch {
	case !ran:
		return body, exp, fmt.Errorf("%w (not refreshed: %s)", err, limited)
	case rerr != nil && !took:
		return body, exp, fmt.Errorf("%w (refreshing the key list failed, the pins stay key list version %d: %v)", err, in.o.Keys.Version(), rerr)
	}
	// Checked again even when this refresh took nothing: another caller's,
	// just before, may have taken the key. A chain refused part way keeps
	// the lists before the refusal, so a refresh that took some and then
	// failed is checked too, and its failure said if the key is still
	// missing.
	body, exp, err = trust.ParseProfileGrant(in.pins(), signed)
	if err != nil && errors.As(err, &np) {
		if rerr != nil {
			return body, exp, fmt.Errorf("%w (refreshing the key list stopped at version %d: %v)", err, in.o.Keys.Version(), rerr)
		}
		return body, exp, fmt.Errorf("%w (trust's key lists, refreshed to version %d, do not pin it either)", err, in.o.Keys.Version())
	}
	return body, exp, err
}
