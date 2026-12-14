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

// Security review 4: the move's precheck judged B on the FIRST pick, and
// a prestart resource's mount then re-picked it narrower (a mount of /tmp
// drops fs.hide-host-data), so B started and was refused only after. The
// re-pick is judged again: refused before B starts (no box.acquire), its
// secrets never asked, the resource destroyed, A as it was.
func TestAMoveIsJudgedAgainAfterAPrestartRepick(t *testing.T) {
	p := newFakeRes("vol")
	p.facts = func(ResourceRequest) ResourceFacts {
		return ResourceFacts{Mounts: []Mount{{Src: "/tmp", Dst: "/mnt/shared"}}}
	}
	az := &recordingAuthorizer{allow: map[string]bool{}}
	h, evs := newTestHost(t, LocalHostConfig{StateDir: t.TempDir(), Authorizer: az.authorize, Policy: HostPolicy{Resources: reg(p)}})
	ctx := WithIdentity(t.Context(), me)
	a := acquire(t, h, Spec{Network: NetNone, Workspace: &WorkspaceSpec{Name: "w", Owner: "o"}})
	defer h.Release(ctx, a.ID(), ReleaseOptions{Discard: true})
	if ai, _ := a.Info(t.Context()); !slices.Contains(ai.Provided.Guarantees, GFSHideHostData) {
		t.Skipf("bwrap claims no %s here", GFSHideHostData)
	}
	runIn(t, mustWS(t, a, "w"), "echo kept > k.txt")
	before := len(evs.all("box.acquire"))
	_, _, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"},
		Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"}, Resources: []Resource{{Name: "vol", Phase: PhasePrestart}}},
		MoveOptions{Release: ReleaseOptions{Discard: true}})
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), string(GFSHideHostData)) {
		t.Fatalf("a move whose re-pick loses %s: %v", GFSHideHostData, err)
	}
	if n := len(evs.all("box.acquire")) - before; n != 0 {
		t.Errorf("%d box(es) started: the re-pick is judged before B starts", n)
	}
	if p.inUse() != 0 {
		t.Errorf("the refused box's prestart resource was not destroyed: %v", p.Calls())
	}
	if out := runIn(t, mustWS(t, a, "w"), "cat k.txt"); out != "kept\n" {
		t.Errorf("A after the refusal: %q", out)
	}
}
