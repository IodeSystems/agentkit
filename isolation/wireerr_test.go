package isolation

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// errHost is a Host whose Acquire and Resolve fail with err.
type errHost struct {
	Host
	err error
}

func (h errHost) Acquire(context.Context, Spec) (Box, Resolution, error) {
	return nil, Resolution{}, h.err
}

func (h errHost) Resolve(context.Context, Spec) (Resolution, error) { return Resolution{}, h.err }

// sentinels is every sentinel a test asks errors.Is about.
var sentinels = []error{ErrDenied, ErrUnavailable, ErrAtCapacity, ErrBusy, ErrBootstrap, ErrNotFound,
	ErrGone, ErrDraining, mcpmgr.ErrHostUnavailable, ErrDirty, ErrUnknownProfile, ErrUnknownProfileRevision}

// Each typed error a Host returns came over the link as its bare sentinel
// (a *ProfileRefusedError as ErrDenied, its records lost), or not at all
// (an *UnavailableError with an Err could not be decoded, and matched
// nothing). Remote, errors.Is and errors.As now answer as in-process, and
// the type comes back with every field.
func TestTypedHostErrorsKeepTheirTypeAndFieldsOverTheLink(t *testing.T) {
	stamp := ProfileStamp{Name: ProfileBalanced, Revision: "v0.50", Hash: "0123456789abcdef"}
	recs := []ProfileRecord{{Dimension: "network", Item: "full", Verdict: "refused", Layer: "profile", Source: "profile", Field: "Spec.Network", Reason: "r"}}
	capErr := &AtCapacityError{Name: "disk:/x", RetryAfter: 3 * time.Second, Position: 2, Reason: "full"}
	unmet := &UnmetError{Require: []Guarantee{"fs.git-ro"}, Closest: KindBwrap, Missing: []Guarantee{"fs.git-ro"},
		Narrowed: map[Guarantee]string{"fs.git-ro": "a mount"}, Unaccepted: map[Guarantee]Provenance{"fs.git-ro": "declared"},
		Hints: []Hint{{Kind: KindDocker, Adds: []Guarantee{"fs.git-ro"}, Missing: []string{"bin:docker"}}}}
	cases := map[string]error{
		"profile_unmet": &ProfileUnmetError{Profile: stamp, Dimension: "kinds", Item: "lima", Reason: "no VM",
			Missing: []string{"bin:limactl"}, Err: unmet},
		"profile_unmet_sentinel": &ProfileUnmetError{Profile: stamp, Dimension: "syscalls", Reason: "r", Err: fmt.Errorf("x: %w", ErrBusy)},
		"profile_refused":        &ProfileRefusedError{Profile: stamp, Records: recs},
		"profile_floor": &ProfileFloorError{Profile: ProfileStamp{Name: ProfileOpen, Revision: "v0.51", Hash: "fedcba9876543210"}, Where: "the Spec",
			Breaches: []ProfileFloorBreach{{Minimum: stamp, Dimensions: []ProfileDimensionChange{{Dimension: DimKinds, Direction: DirectionLoosen, Loosened: []string{"host"}}}},
				{Minimum: ProfileStamp{Name: ProfileSecure, Revision: "v0.51", Hash: "0011223344556677"}, Dimensions: []ProfileDimensionChange{{Dimension: DimNetwork, Direction: DirectionLoosen, Loosened: []string{"egress"}}}}}},
		"profile_ref":       &ProfileRefError{Ref: "balanced@v0.99", Name: ProfileBalanced, Revision: "v0.99", Err: ErrUnknownProfileRevision},
		"profile_ref_name":  &ProfileRefError{Ref: "lax", Name: "lax", Revision: ProfileRevision, Err: ErrUnknownProfile},
		"at_capacity":       capErr,
		"unavailable_err":   &UnavailableError{Kind: KindBwrap, Reason: "disk floor", Err: capErr},
		"unavailable_plain": &UnavailableError{Kind: KindBwrap, Reason: "r", Err: errors.New("plain cause")},
		"unmet":             unmet,
		"refused_changes":   &RefusedChangesError{Refused: []RefusedChange{{Path: ".git/config", Why: "w"}}},
		"conflict":          &ConflictError{Path: "/a", CurrentSHA: "abc"},
		"bootstrap":         &BootstrapError{Kind: KindBwrap, Exit: 2, Reason: "r"},
		"host_policy":       &HostPolicyError{Rule: "Filter", Reason: "no", Err: fmt.Errorf("f: %w", ErrBusy)},
		"gpu_busy":          &GPUBusyError{UUID: "GPU-1", Holders: []GPUHolder{{Box: "b", Exclusive: true}}, Pids: []int{7}},
		"host_unavailable":  &mcpmgr.HostUnavailableError{Host: "h", Err: ErrClosed},
		"wrapped":           fmt.Errorf("acquire: %w", &ProfileRefusedError{Profile: stamp, Records: recs}),
		"wrapped_plus":      fmt.Errorf("%w: %w", ErrDraining, &AtCapacityError{Name: "n"}),
		"sentinels":         fmt.Errorf("%w and %w", ErrDirty, ErrBusy),
		// The host's refusal of an Authorizer's refine-and-resubmit, its
		// cause an implementor's type that unwraps to the wire type (as
		// trustisolation's GrantDeniedError does).
		"approval_denied": fmt.Errorf("%w: box.profile on box-1: %w", ErrDenied, &implDenied{ApprovalDeniedError{Op: OpSyscallsLoosen,
			Box: "box-1", Request: "req-1", Resubmit: true, Reason: "acct only", Err: errors.New("trust: denied")}}),
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			rh := servedOver(t, errHost{err: want}, ownerLink, ServeHostConfig{})
			_, _, got := rh.Acquire(t.Context(), Spec{})
			if got == nil {
				t.Fatal("no error")
			}
			if got.Error() != want.Error() {
				t.Errorf("text: %q, want %q", got.Error(), want.Error())
			}
			for _, s := range sentinels {
				if errors.Is(got, s) != errors.Is(want, s) {
					t.Errorf("errors.Is(%v): remote %v, in-process %v", s, errors.Is(got, s), errors.Is(want, s))
				}
			}
			sameAs[ProfileUnmetError](t, want, got)
			sameAs[ProfileRefusedError](t, want, got)
			sameAs[ProfileFloorError](t, want, got)
			sameAs[ProfileRefError](t, want, got)
			sameAs[AtCapacityError](t, want, got)
			sameAs[UnavailableError](t, want, got)
			sameAs[UnmetError](t, want, got)
			sameAs[RefusedChangesError](t, want, got)
			sameAs[ConflictError](t, want, got)
			sameAs[BootstrapError](t, want, got)
			sameAs[HostPolicyError](t, want, got)
			sameAs[GPUBusyError](t, want, got)
			sameAs[mcpmgr.HostUnavailableError](t, want, got)
			sameAs[ApprovalDeniedError](t, want, got)
		})
	}
	// Resolve's path is the same codec; one check that it is used.
	rh := servedOver(t, errHost{err: cases["profile_refused"]}, ownerLink, ServeHostConfig{})
	var pe *ProfileRefusedError
	if _, err := rh.Resolve(t.Context(), Spec{}); !errors.As(err, &pe) || !reflect.DeepEqual(pe.Records, recs) {
		t.Errorf("Resolve: %v", err)
	}
}

// implDenied is an Authorizer implementor's own denial type, which this
// package cannot name: it embeds the wire type and unwraps to it.
type implDenied struct{ ApprovalDeniedError }

func (e *implDenied) Error() string { return "impl: " + e.ApprovalDeniedError.Error() }
func (e *implDenied) Unwrap() error { return &e.ApprovalDeniedError }

// A refine-and-resubmit denial over a RemoteHost: the caller gets the
// request id and Resubmit typed, and Resubmitting on its ctx reaches the
// served call's ctx, where the Authorizer reads it.
func TestAnApprovalDenialCrossesAHostLinkTypedAndItsResubmissionComesBack(t *testing.T) {
	var gotOf string
	h := profileErrHost{fn: func(ctx context.Context) error {
		gotOf = ResubmitOf(ctx)
		return fmt.Errorf("%w: on box-1: %w", ErrDenied, &implDenied{ApprovalDeniedError{Op: OpSyscallsLoosen, Box: "box-1",
			Request: "req-1", Resubmit: true, Reason: "acct only"}})
	}}
	rh := servedOver(t, h, otherLink, ServeHostConfig{})
	err := rh.UpdateProfile(t.Context(), "box-1", ProfileUpdate{})
	var ad *ApprovalDeniedError
	if !errors.As(err, &ad) || !ad.Resubmit || ad.Request != "req-1" || ad.Reason != "acct only" || ad.Box != "box-1" || !errors.Is(err, ErrDenied) {
		t.Fatalf("the denial over the link: %v (%+v)", err, ad)
	}
	if gotOf != "" {
		t.Fatalf("a call with no Resubmitting arrived refining %q", gotOf)
	}
	_ = rh.UpdateProfile(Resubmitting(t.Context(), ad.Request), "box-1", ProfileUpdate{})
	if gotOf != "req-1" {
		t.Fatalf("the resubmission arrived refining %q, want req-1", gotOf)
	}
}

// profileErrHost is a Host whose UpdateProfile is fn.
type profileErrHost struct {
	Host
	fn func(context.Context) error
}

func (h profileErrHost) UpdateProfile(ctx context.Context, _ string, _ ProfileUpdate) error {
	return h.fn(ctx)
}

// sameAs checks errors.As(*T) finds the same on both sides: found or not,
// and the same fields, a cause compared by its text and its sentinels.
func sameAs[T any, P interface {
	*T
	error
}](t *testing.T, want, got error) {
	t.Helper()
	var w, g P
	wok, gok := errors.As(want, &w), errors.As(got, &g)
	if wok != gok {
		t.Errorf("errors.As(%T): remote %v, in-process %v", w, gok, wok)
		return
	}
	if !wok {
		return
	}
	wv, gv := reflect.ValueOf(w).Elem(), reflect.ValueOf(g).Elem()
	for i := 0; i < wv.NumField(); i++ {
		wf, gf := wv.Field(i).Interface(), gv.Field(i).Interface()
		if we, ok := wf.(error); ok || wv.Type().Field(i).Type == reflect.TypeFor[error]() {
			ge, _ := gf.(error)
			if (we == nil) != (ge == nil) || (we != nil && we.Error() != ge.Error()) {
				t.Errorf("%T.%s: remote %v, in-process %v", w, wv.Type().Field(i).Name, ge, we)
			}
			for _, s := range sentinels {
				if we != nil && errors.Is(ge, s) != errors.Is(we, s) {
					t.Errorf("%T.%s matches %v: remote %v", w, wv.Type().Field(i).Name, s, errors.Is(ge, s))
				}
			}
			continue
		}
		if !reflect.DeepEqual(wf, gf) {
			t.Errorf("%T.%s: remote %+v, in-process %+v", w, wv.Type().Field(i).Name, gf, wf)
		}
	}
}
