//go:build linux

package isolation

// A profiled box on a real LocalHost (bwrap, seccomp): what the record and
// the events carry, the exec-time checks, and the live update's rules.

import (
	"errors"
	"strings"
	"testing"
)

func TestAProfiledBoxCarriesItsStampAndChecksEachExec(t *testing.T) {
	needSeccomp(t)
	host := layer(SourceHost, "", ProfileSet{}, ProfileSet{Secrets: ProfileItems{Deny: []string{itemSecretEnv}}})
	h, evs := newTestHost(t, LocalHostConfig{Policy: HostPolicy{Profiles: map[string][]ProfileLayer{ProfileOpen: {host}}}})
	b := acquire(t, h, Spec{Profile: &ProfileSpec{Name: ProfileOpen}})
	info, _ := b.Info(t.Context())
	want, _ := LookupProfile(ProfileOpen)
	if info.Profile == nil || info.Profile.ProfileStamp != want || info.Spec.Profile == nil || info.Spec.Syscalls == nil {
		t.Fatalf("BoxInfo: %+v", info.Profile)
	}
	if ev := evs.waitFor(t, "box.acquire", b.ID()); ev.Profile == nil || *ev.Profile != want {
		t.Errorf("box.acquire carries %+v, want %s", ev.Profile, want)
	}
	// The host's deny of env secrets binds every exec of the box.
	_, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"true"}, Secrets: []string{"TOKEN=abcdefgh"}})
	var pe *ProfileRefusedError
	if !errors.As(err, &pe) || !strings.Contains(err.Error(), "ExecSpec.Secrets") {
		t.Fatalf("an env secret under a host deny: %v", err)
	}
	// An exec's own layer tightens only.
	_, err = b.Exec(t.Context(), ExecSpec{Argv: []string{"true"}, Profile: []ProfileLayer{layer(SourceExec, "x", ProfileSet{}, ProfileSet{GPUs: ProfileItems{Deny: []string{itemGPU}}})}})
	if err == nil || !strings.Contains(err.Error(), "not an exec's") {
		t.Errorf("an exec layer on a box dimension: %v", err)
	}
	if out := runIn(t, b, "echo ok"); strings.TrimSpace(out) != "ok" {
		t.Fatalf("a plain exec: %q", out)
	}
}

func TestAProfileUpdateTightensLiveAndRefusesAFixedDimension(t *testing.T) {
	needSeccomp(t)
	h, evs := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Profile: &ProfileSpec{Name: ProfileOpen}})
	ctx := WithIdentity(t.Context(), me)
	err := h.UpdateProfile(ctx, b.ID(), ProfileUpdate{Layers: []ProfileLayer{layer(SourceUser, "", ProfileSet{}, ProfileSet{GPUs: ProfileItems{Deny: []string{itemGPU}}})}})
	if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), "gpus") {
		t.Errorf("a change to a fixed dimension: %v", err)
	}
	tight := layer(SourceUser, "", ProfileSet{}, ProfileSet{Syscalls: SyscallSet{Deny: []string{"ptrace"}}})
	if err := h.UpdateProfile(ctx, b.ID(), ProfileUpdate{Layers: []ProfileLayer{tight}}); err != nil {
		t.Fatalf("a tightening update: %v", err)
	}
	lb := h.box(b.ID())
	hs := lb.sys.Load()
	hs.mu.Lock()
	pol := hs.policy
	hs.mu.Unlock()
	r, _, err := pol.resolve()
	if err != nil {
		t.Fatal(err)
	}
	if v, _, _ := r.decisionOf("ptrace"); !v.denies() {
		t.Errorf("the box's filter still allows ptrace: %s", pol.Label())
	}
	if ev := evs.waitFor(t, "box.profile", b.ID()); ev.Profile == nil {
		t.Errorf("box.profile carries no stamp")
	}
	info, _ := b.Info(t.Context())
	if len(info.Spec.Profile.Layers) != 1 {
		t.Errorf("the record does not hold the update's layer: %+v", info.Spec.Profile)
	}
}
