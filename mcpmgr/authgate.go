package mcpmgr

// AuthGate: the one gate behind every refresh this package runs for a
// credential it does not own (the HTTP relay's OnChallenge, a host-routed
// server's MCPAuth.Reauth). It makes N requests that are refused together on
// one expired credential cost ONE refresh, which may be a person's passkey
// prompt or a browser login, not N.
//
// The local HTTP client (auth.go: authHooks) answers "did someone already
// refresh?" by re-reading its Authorization value. A gate's users have no
// such value: the relay's headers are a whole http.Header from a host hook,
// and a host-routed server's credential never reaches the engine at all. A
// generation counter says it instead. A request reads the generation before
// it is sent; when it is refused and the generation has moved, a refresh ran
// while it was in flight, and it takes that refresh's outcome instead of
// running another.
//
// Who shares a gate is the caller's decision, and it follows who owns the
// credential: the relay shares one per SERVER (isolation: every session on a
// host relaying to one server), the Manager one per owning HOST (Reauth is
// registered per host: one laptop answering for two servers refreshes once,
// and a server on another host is gated by that host's own gate).
//
// A refresh may call back in. A Reauth that obtains its token by calling
// home (another tool call through the Manager, anything that reaches a server
// behind the same gate) would wait on the slot its own episode holds, forever.
// So the ctx handed to the refresh carries the episode: a refresh asked for on
// a ctx that is inside an episode of THIS gate does not wait and does not run
// again, it fails at once (the caller's refusal comes back as it came). A ctx
// inside another gate's episode is an ordinary caller, gated by its own gate;
// the marker is a chain, so laptop → desk → laptop is still a re-entry of the
// laptop's.

import (
	"context"
	"errors"
	"sync"
)

// errReentered is a refresh asked for from inside an episode of the same
// gate: the caller's refusal stands, nothing is run a second time.
var errReentered = errors.New("mcp: a refresh asked for from inside the refresh in flight")

// AuthGate is one-refresh-at-a-time for one credential. Make it with
// NewAuthGate; the zero value is not usable. Share it (HTTPRelayConfig.Gate)
// between every connection that uses the same credential.
type AuthGate struct {
	// slot is a one-slot semaphore, not a mutex, so a caller waiting
	// behind an interactive refresh can give up on its own ctx.
	slot chan struct{}
	// mu guards gen and last together: a caller behind an episode needs
	// its outcome, not merely that one happened.
	mu   sync.Mutex
	gen  uint64
	last error // the last episode's outcome; nil = retry
}

// NewAuthGate is a gate no refresh has run through.
func NewAuthGate() *AuthGate { return &AuthGate{slot: make(chan struct{}, 1)} }

// generation is the episode count as of now, read before a request is sent
// and handed back to refresh when it is refused.
func (g *AuthGate) generation() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gen
}

// episode is the marker the ctx handed to a refresh carries: this gate, and
// the episode it is nested in, if any.
type episode struct {
	gate  *AuthGate
	outer *episode
}

type episodeKey struct{}

// inside reports whether ctx is inside an episode of g.
func (g *AuthGate) inside(ctx context.Context) bool {
	e, _ := ctx.Value(episodeKey{}).(*episode)
	for ; e != nil; e = e.outer {
		if e.gate == g {
			return true
		}
	}
	return false
}

// refresh runs fn as this gate's one episode for a request sent at
// generation sent, and returns its outcome (nil: retry the request):
//
//   - from inside an episode of this gate (ctx), errReentered at once;
//   - behind a running episode, it waits (or gives up on ctx);
//   - when an episode completed since sent, that episode's outcome, and fn
//     does not run: the request's credential is the one it obtained;
//   - else fn runs, on a ctx that carries the episode.
//
// The outcome is recorded whether fn succeeded or not, so the requests behind
// a refusal do not each run the hook that refused — unless the caller gave up
// (fn failed with ctx done): that is not an answer to hand the others, who
// run the refresh themselves.
func (g *AuthGate) refresh(ctx context.Context, sent uint64, fn func(context.Context) error) error {
	if g.inside(ctx) {
		return errReentered
	}
	select {
	case g.slot <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-g.slot }()

	g.mu.Lock()
	if g.gen != sent {
		last := g.last
		g.mu.Unlock()
		return last
	}
	g.mu.Unlock()

	outer, _ := ctx.Value(episodeKey{}).(*episode)
	err := fn(context.WithValue(ctx, episodeKey{}, &episode{gate: g, outer: outer}))
	if err != nil && ctx.Err() != nil {
		return err
	}
	g.mu.Lock()
	g.gen++
	g.last = err
	g.mu.Unlock()
	return err
}
