//go:build linux

package isolation

// A live profile update on a real LocalHost (bwrap, seccomp): box.profile
// is asked once the direction is known, with it in TargetLabels, so a
// host Policy can let a session tighten its own box and nothing else; and
// the per-op re-asks still stand behind it.

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type profileAccessLog struct {
	mu  sync.Mutex
	all []Access
}

func (l *profileAccessLog) of(op string) []Access {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Access
	for _, a := range l.all {
		if a.Op == op {
			out = append(out, a)
		}
	}
	return out
}

// authz records every Access and answers decide's verdict.
func (l *profileAccessLog) authz(decide func(Access) bool) Authorizer {
	return func(_ context.Context, a Access) (Decision, error) {
		l.mu.Lock()
		l.all = append(l.all, a)
		l.mu.Unlock()
		if decide(a) {
			return Decision{Verdict: Allow}, nil
		}
		return Decision{Verdict: Deny, Reason: "test policy"}, nil
	}
}

// sessionMayTighten is the example Policy rule (docs/isolation-profiles.md):
// box.profile only when no direction label says loosen.
func sessionMayTighten(a Access) bool {
	if a.Op != "box.profile" {
		return true
	}
	for k, v := range a.TargetLabels {
		if strings.HasPrefix(k, profileLabelPrefix) && v == dirLoosen {
			return false
		}
	}
	return true
}

func TestASessionMayTightenItsOwnBoxAndIsRefusedALoosening(t *testing.T) {
	needSeccomp(t)
	var log profileAccessLog
	h, evs := newTestHost(t, LocalHostConfig{CgroupParent: cgroupParent(t), Authorizer: log.authz(sessionMayTighten)})
	// The acquirer's own label must not pre-answer the direction.
	b := acquire(t, h, Spec{Limits: capped, Labels: map[string]string{"profile.secrets.env": dirLoosen, "project": "p"},
		Profile: &ProfileSpec{Name: ProfileBalanced}})
	ctx := WithIdentity(t.Context(), me) // the box's owner, not the host owner

	tight := layer(SourceUser, "", ProfileSet{}, ProfileSet{Syscalls: SyscallSet{Deny: []string{"uname"}}})
	if err := h.UpdateProfile(ctx, b.ID(), ProfileUpdate{Layers: []ProfileLayer{tight}}); err != nil {
		t.Fatalf("a session tightening its own box: %v", err)
	}
	asked := log.of("box.profile")
	if len(asked) != 1 {
		t.Fatalf("box.profile asked %d times", len(asked))
	}
	for k, v := range map[string]string{"profile.syscalls": dirTighten, "profile.syscalls.uname": dirTighten, "profile.limits": dirSame,
		"profile.secrets": dirSame, "profile.kinds": dirSame, "project": "p"} {
		if asked[0].TargetLabels[k] != v {
			t.Errorf("box.profile's %s = %q, want %q (%v)", k, asked[0].TargetLabels[k], v, asked[0].TargetLabels)
		}
	}
	if ev := evs.waitFor(t, "box.profile", b.ID()); ev.Access == nil || ev.Access.TargetLabels["profile.syscalls"] != dirTighten {
		t.Errorf("the box.profile event carries no direction: %+v", ev.Access)
	}
	if got := canaryIn(t, b, "uname"); got != strconv.Itoa(linuxEPERM) {
		t.Errorf("uname after the tightening: errno %s", got)
	}

	// The loosening is refused at box.profile, by its label: the per-op
	// asks behind it would allow it here.
	loose := layer(SourceUser, "bpftrace", ProfileSet{Syscalls: SyscallSet{Allow: []string{"bpf"}}}, ProfileSet{})
	err := h.UpdateProfile(ctx, b.ID(), ProfileUpdate{Layers: []ProfileLayer{loose}})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("a session loosening its own box: %v", err)
	}
	asked = log.of("box.profile")
	if len(asked) != 2 || asked[1].TargetLabels["profile.syscalls"] != dirLoosen || asked[1].TargetLabels["profile.syscalls.bpf"] != dirLoosen {
		t.Fatalf("the loosening was not asked with its direction: %+v", asked)
	}
	if n := len(log.of(OpSyscallsLoosen)); n != 0 {
		t.Errorf("a loosening refused at box.profile went on to its op (%d asks)", n)
	}
	info, _ := b.Info(t.Context())
	if len(info.Spec.Profile.Layers) != 1 {
		t.Errorf("the refused loosening reached the record: %+v", info.Spec.Profile.Layers)
	}

	// An exec may pin what the box already denies (a pin is a tightening).
	pin := layer(SourceExec, "", ProfileSet{Syscalls: SyscallSet{Deny: []string{"bpf"}}}, ProfileSet{})
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"true"}, Profile: []ProfileLayer{pin}})
	if err != nil {
		t.Fatalf("an exec pinning bpf: %v", err)
	}
	p.Wait()
}

func TestAProfileUpdateAllowingADenyRuleIsAskedAsASyscallsLoosening(t *testing.T) {
	needSeccomp(t)
	var log profileAccessLog
	h, _ := newTestHost(t, LocalHostConfig{CgroupParent: cgroupParent(t), Authorizer: log.authz(func(a Access) bool { return a.Op != OpSyscallsLoosen })})
	b := acquire(t, h, Spec{Limits: capped, ScratchMax: 1 << 30, Profile: &ProfileSpec{Name: ProfileSecure}})
	podman := layer(SourceUser, "rootless podman", allowNewUser.asOverride(), ProfileSet{})

	err := h.UpdateProfile(WithIdentity(t.Context(), me), b.ID(), ProfileUpdate{Layers: []ProfileLayer{podman}})
	if !errors.Is(err, ErrDenied) || len(log.of(OpSyscallsLoosen)) != 1 {
		t.Fatalf("a session allowing CLONE_NEWUSER: %v (%d syscalls-loosen asks)", err, len(log.of(OpSyscallsLoosen)))
	}
	if a := log.of("box.profile"); len(a) != 1 || a[0].TargetLabels["profile.syscalls.clone"] != dirLoosen {
		t.Errorf("box.profile's labels: %+v", a)
	}
	info, _ := b.Info(t.Context())
	if len(info.Spec.Profile.Layers) != 0 {
		t.Errorf("the refused loosening reached the record: %+v", info.Spec.Profile.Layers)
	}

	// The host owner passes, and the box's filter carries the rule change.
	owner := WithIdentity(t.Context(), Identity{ID: "owner", Owner: true})
	if err := h.UpdateProfile(owner, b.ID(), ProfileUpdate{Layers: []ProfileLayer{podman}}); err != nil {
		t.Fatal(err)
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
	if v, ok := ruleOn(r, "clone", cloneNewUser); !ok || v.denies() {
		t.Errorf("the box's filter keeps the CLONE_NEWUSER deny the record allows: %s", pol.Label())
	}
}

// The record is what a successor and each later resolution start from: a
// profile loosening is asked even when the box's filter already allows
// the call (the host owner allowed it directly), so no filter change asks
// it on the way.
func TestAProfileLooseningIsAskedWhenTheFilterAlreadyAllowsIt(t *testing.T) {
	needSeccomp(t)
	var log profileAccessLog
	h, _ := newTestHost(t, LocalHostConfig{CgroupParent: cgroupParent(t), Authorizer: log.authz(func(a Access) bool { return a.Op != OpSyscallsLoosen })})
	b := acquire(t, h, Spec{Limits: capped, Profile: &ProfileSpec{Name: ProfileBalanced}})
	owner := WithIdentity(t.Context(), Identity{ID: "owner", Owner: true})
	if err := h.UpdateSyscalls(owner, b.ID(), SyscallUpdate{Layers: []SyscallLayer{{Reason: "bpftrace", Override: SyscallSet{Allow: []string{"bpf"}}}}}); err != nil {
		t.Fatal(err)
	}
	loose := layer(SourceUser, "bpftrace", ProfileSet{Syscalls: SyscallSet{Allow: []string{"bpf"}}}, ProfileSet{})
	err := h.UpdateProfile(WithIdentity(t.Context(), me), b.ID(), ProfileUpdate{Layers: []ProfileLayer{loose}})
	if !errors.Is(err, ErrDenied) || len(log.of(OpSyscallsLoosen)) != 1 {
		t.Fatalf("a session's profile allow of bpf, the filter already allowing it: %v (%d asks)", err, len(log.of(OpSyscallsLoosen)))
	}
	if info, _ := b.Info(t.Context()); len(info.Spec.Profile.Layers) != 0 {
		t.Errorf("the refused loosening reached the record: %+v", info.Spec.Profile.Layers)
	}
}

// Behind box.profile, a limits or secrets loosening is still its own op
// (defense in depth): a Policy that lets box.profile through on its labels
// alone does not also pass OpRaiseLimits or OpSecretsLoosen.
func TestALimitsOrSecretsLooseningIsStillItsOwnOpBehindBoxProfile(t *testing.T) {
	needSeccomp(t)
	var log profileAccessLog
	h, _ := newTestHost(t, LocalHostConfig{CgroupParent: cgroupParent(t), Authorizer: log.authz(func(a Access) bool {
		return a.Op != OpRaiseLimits && a.Op != OpSecretsLoosen
	})})
	b := acquire(t, h, Spec{Limits: capped, ScratchMax: 1 << 30, Profile: &ProfileSpec{Name: ProfileSecure}})
	ctx := WithIdentity(t.Context(), me)
	for _, c := range []struct {
		op string
		l  ProfileLayer
	}{
		{OpSecretsLoosen, layer(SourceUser, "the CLI reads its token from env", ProfileSet{Secrets: ProfileItems{Allow: []string{itemSecretEnv}}}, ProfileSet{})},
		{OpRaiseLimits, layer(SourceUser, "no memory_high", ProfileSet{Limits: ProfileItems{Allow: []string{itemLimMemoryHigh}}}, ProfileSet{})},
	} {
		err := h.UpdateProfile(ctx, b.ID(), ProfileUpdate{Layers: []ProfileLayer{c.l}})
		a := log.of(c.op)
		if !errors.Is(err, ErrDenied) || len(a) != 1 || !a[0].Sideways || a[0].Profile == nil {
			t.Fatalf("%s: %v (asks %+v)", c.op, err, a)
		}
		// The op is asked with the update's direction too.
		if dim := map[string]string{OpSecretsLoosen: DimSecrets, OpRaiseLimits: DimLimits}[c.op]; a[0].TargetLabels[profileLabelPrefix+dim] != dirLoosen {
			t.Errorf("%s asked without its direction: %v", c.op, a[0].TargetLabels)
		}
	}
	if info, _ := b.Info(t.Context()); len(info.Spec.Profile.Layers) != 0 {
		t.Errorf("a refused loosening reached the record: %+v", info.Spec.Profile.Layers)
	}
}
