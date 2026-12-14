package isolation

import (
	"errors"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// TestALooserBwrapMoveRefusedByPolicyNeverStartsABox: a session moving a
// bwrap box from none into egress, with no grant for OpMoveLoosen, is
// refused BEFORE B starts: no cgroup is ever made under the parent
// (inotify on it, from before the move), no box.acquire or box.release
// of another box, and A runs on. Before the precheck B was started,
// judged and released (a box that ran, if briefly, with the looser
// network).
func TestALooserBwrapMoveRefusedByPolicyNeverStartsABox(t *testing.T) {
	parent := cgroupParent(t)
	az := &recordingAuthorizer{allow: map[string]bool{}}
	h, evs := newTestHost(t, LocalHostConfig{CgroupParent: parent, Authorizer: az.authorize})
	ctx := WithIdentity(t.Context(), me)
	a, _, err := h.Acquire(ctx, Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}, Network: NetNone, Workspace: &WorkspaceSpec{Name: "w", Owner: "o"}})
	if err != nil {
		var ue *UnavailableError
		if errors.As(err, &ue) || errors.Is(err, ErrUnavailable) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	defer h.Release(ctx, a.ID(), ReleaseOptions{Discard: true})
	runIn(t, mustWS(t, a, "w"), "echo kept > k.txt")

	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		t.Skip(err)
	}
	defer syscall.Close(fd)
	if _, err := syscall.InotifyAddWatch(fd, parent, syscall.IN_CREATE); err != nil {
		t.Fatal(err)
	}

	_, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"},
		Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}, Network: NetEgress}, MoveOptions{Release: ReleaseOptions{Discard: true}})
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "network preset none -> egress") {
		t.Fatalf("a looser move with no grant: %v", err)
	}
	if rep.To != "" || len(rep.Loosened) == 0 {
		t.Errorf("report %+v: want no new box and the loosening named", rep)
	}
	buf := make([]byte, 4096)
	if n, err := syscall.Read(fd, buf); n > 0 {
		t.Errorf("a cgroup was made under the parent during a refused move (%d bytes of inotify events)", n)
	} else if !errors.Is(err, syscall.EAGAIN) {
		t.Errorf("inotify read: %v", err)
	}
	for _, kind := range []string{"box.acquire", "box.release"} {
		for _, ev := range evs.all(kind) {
			if ev.Access != nil && ev.Access.Box != a.ID() {
				t.Errorf("%s of %s: a box was started for a refused move", kind, ev.Access.Box)
			}
		}
	}
	if got := boxIDs(t, h); !slices.Equal(got, []string{a.ID()}) {
		t.Errorf("boxes: %v", got)
	}
	if out := runIn(t, mustWS(t, a, "w"), "cat k.txt"); out != "kept\n" {
		t.Errorf("A after the refusal: %q", out)
	}
}
