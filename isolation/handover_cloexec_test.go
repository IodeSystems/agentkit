package isolation

// Every descriptor a handover carries is close-on-exec from the first step
// of AdoptLocalHost (cloexecCarried), not from the step that takes it: a
// box's slot fd was marked only at that box's adoptSlot, so every child
// the successor forked before then (its probes, an earlier box's resume)
// inherited the slot's flock.

import (
	"os"
	"syscall"
	"testing"
)

// inheritableFd is a dup of a pipe end with FD_CLOEXEC clear, as a
// predecessor's exec leaves a carried descriptor.
func inheritableFd(t *testing.T) int {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	fd, err := syscall.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if fdFlags(t, fd)&syscall.FD_CLOEXEC != 0 {
		t.Fatalf("dup(2) left fd %d close-on-exec", fd)
	}
	return fd
}

func fdFlags(t *testing.T, fd int) uintptr {
	t.Helper()
	fl, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if e != 0 {
		t.Fatalf("fcntl(%d, F_GETFD): %v", fd, e)
	}
	return fl
}

// The handover's version is refused, the step right after the early one:
// by then the host's, each box's and each slot's descriptor is
// close-on-exec, before any probe, resume or adoptSlot ran.
func TestAdoptMarksEveryCarriedFdCloseOnExecBeforeAnyOtherStep(t *testing.T) {
	host, link, slot := inheritableFd(t), inheritableFd(t), inheritableFd(t)
	fds := []int{host, link, slot}
	t.Cleanup(func() {
		for _, fd := range fds {
			_ = syscall.Close(fd)
		}
	})
	ho := &Handover{Version: handoverVersion + 1, Host: hostCarry{Fds: []int{-1, host}},
		Boxes: []BoxHandover{{ID: "b", Fds: []int{link}, Slot: &slotCarry{Fd: slot}}}}
	if _, err := AdoptLocalHost(LocalHostConfig{ScratchDir: t.TempDir()}, ho); err == nil {
		t.Fatal("a handover of another version was adopted")
	}
	for name, fd := range map[string]int{"host lock": host, "box link": link, "slot": slot} {
		if fdFlags(t, fd)&syscall.FD_CLOEXEC == 0 {
			t.Errorf("the carried %s fd %d is still inheritable after the first adoption step", name, fd)
		}
	}
}
