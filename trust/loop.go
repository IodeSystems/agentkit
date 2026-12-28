package trust

// The asker's loop, written once: ask; if a person is needed, say so
// (OnPending, once), wait, and ask again with the same ask and the
// request id. The in-process Trust (Authority.Host) and the delegated one
// (Dial) both run it, over the six calls below, so the two cannot drift.

import (
	"context"
	"fmt"
	"time"
)

// requester is what the loop needs from an authority, near or far.
type requester interface {
	askSecret(ctx context.Context, q SecretAsk, request string) (Secret, Pending, error)
	askPermit(ctx context.Context, q PermitAsk, request string) (Permit, Pending, error)
	askGrant(ctx context.Context, q GrantAsk, request string) (Grant, Pending, error)
	askSign(ctx context.Context, q SignAsk, request string) (ProductSignature, Pending, error)
	requestRun(ctx context.Context, q LiftAsk) (View, error)
	wait(ctx context.Context, id string, from State, within time.Duration) (View, error)
}

// loop is a Trust over a requester.
type loop struct{ r requester }

// waitWhile waits until request id leaves state from (or ctx ends).
func waitWhile(ctx context.Context, r requester, id string, from State) (View, error) {
	for {
		v, err := r.wait(ctx, id, from, MaxWait)
		if err != nil {
			return v, err
		}
		if v.State != from {
			return v, nil
		}
		if err := ctx.Err(); err != nil {
			return v, err
		}
	}
}

func once(f OnPending) OnPending {
	done := false
	return func(id, url string) {
		if f != nil && !done {
			done = true
			f(id, url)
		}
	}
}

// askLoop runs one ask to its answer.
func askLoop[T any](ctx context.Context, r requester, on OnPending, ask func(request string) (T, Pending, error)) (T, error) {
	on = once(on)
	v, p, err := ask("")
	for err == nil && p.ID != "" {
		on(p.ID, p.URL)
		if _, err = waitWhile(ctx, r, p.ID, StatePending); err != nil {
			break
		}
		v, p, err = ask(p.ID)
	}
	return v, err
}

func (l loop) Secret(ctx context.Context, q SecretAsk) (Secret, error) {
	return askLoop(ctx, l.r, q.OnPending, func(id string) (Secret, Pending, error) { return l.r.askSecret(ctx, q, id) })
}

func (l loop) Permit(ctx context.Context, q PermitAsk) (Permit, error) {
	return askLoop(ctx, l.r, q.OnPending, func(id string) (Permit, Pending, error) { return l.r.askPermit(ctx, q, id) })
}

func (l loop) Grant(ctx context.Context, q GrantAsk) (Grant, error) {
	return askLoop(ctx, l.r, q.OnPending, func(id string) (Grant, Pending, error) { return l.r.askGrant(ctx, q, id) })
}

func (l loop) Sign(ctx context.Context, q SignAsk) (ProductSignature, error) {
	return askLoop(ctx, l.r, q.OnPending, func(id string) (ProductSignature, Pending, error) { return l.r.askSign(ctx, q, id) })
}

// Lift files the run and follows it to its end: approved, claimed by the
// target, reported.
func (l loop) Lift(ctx context.Context, q LiftAsk) (LiftResult, error) {
	v, err := l.r.requestRun(ctx, q)
	if err != nil {
		return LiftResult{}, err
	}
	if v.State == StatePending && q.OnPending != nil {
		q.OnPending(v.ID, v.URL)
	}
	for !v.State.Final() {
		if v, err = waitWhile(ctx, l.r, v.ID, v.State); err != nil {
			return LiftResult{}, err
		}
	}
	return liftOutcome(v)
}

// liftOutcome is a final run view as Lift's answer.
func liftOutcome(v View) (LiftResult, error) {
	switch v.State {
	case StateOK, StateFailed, StateError:
		if v.Result == nil {
			return LiftResult{ExitCode: -1}, fmt.Errorf("trust: run %s is %s with no result", v.ID, v.State)
		}
		return *v.Result, nil
	case StateRejected, StateResubmit:
		return LiftResult{}, &Denied{Resubmit: v.State == StateResubmit, Reason: v.DecisionReason, Request: v.ID}
	case StateExpired:
		return LiftResult{}, fmt.Errorf("%w: run %s", ErrExpired, v.ID)
	case StateRevoked, StateWithdrawn:
		return LiftResult{}, fmt.Errorf("%w: run %s was %s", ErrGone, v.ID, v.State)
	}
	return LiftResult{}, fmt.Errorf("trust: run %s ended %s", v.ID, v.State)
}

// hostReq is an in-process requester.
type hostReq struct {
	a *Authority
	h Requester
}

func (r hostReq) askSecret(ctx context.Context, q SecretAsk, id string) (Secret, Pending, error) {
	return r.a.AskSecret(ctx, r.h, q, id)
}
func (r hostReq) askPermit(ctx context.Context, q PermitAsk, id string) (Permit, Pending, error) {
	return r.a.AskPermit(ctx, r.h, q, id)
}
func (r hostReq) askGrant(ctx context.Context, q GrantAsk, id string) (Grant, Pending, error) {
	return r.a.AskGrant(ctx, r.h, q, id)
}
func (r hostReq) askSign(ctx context.Context, q SignAsk, id string) (ProductSignature, Pending, error) {
	return r.a.AskSign(ctx, r.h, q, id)
}
func (r hostReq) requestRun(ctx context.Context, q LiftAsk) (View, error) {
	req, err := r.a.RequestRun(ctx, r.h, q)
	if err != nil {
		return View{}, err
	}
	return r.a.View(ctx, req), nil
}
func (r hostReq) wait(ctx context.Context, id string, from State, within time.Duration) (View, error) {
	req, err := r.a.Wait(ctx, r.h, id, from, within)
	if err != nil {
		return View{}, err
	}
	return r.a.View(ctx, req), nil
}

// Host is an in-process Trust whose asks are host h's: an embedded
// authority's own host agent.
func (a *Authority) Host(h HostRecord) Trust { return a.As(HostRequester(h)) }

// As is an in-process Trust whose asks are who's (a token requester the
// embedder authenticated, say).
func (a *Authority) As(who Requester) Trust { return loop{hostReq{a, who}} }
