//go:build linux

package main

// The machine-wide slot budget is isolation's (isolation.Slots: flock
// files every process of the user agrees on; a dead holder's lock is
// dropped by the kernel). boxrun names its directory and prints -status.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

// defaultSlotDir is $XDG_RUNTIME_DIR/boxrun (per user, on a tmpfs, gone at
// logout), else a per-uid directory under the temp dir; isolation.Slots
// refuses either unless it is this user's own, 0700, and no symlink.
// (isolation.DefaultSlotsDir is the same rule; boxrun reads the caller's
// env through getenv so tests set their own.)
func defaultSlotDir(getenv func(string) string) string {
	if d := getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "boxrun")
	}
	return filepath.Join(os.TempDir(), "boxrun-"+strconv.Itoa(os.Getuid()))
}

// writeStatus prints holders as -status does: one line per held slot.
func writeStatus(w io.Writer, s isolation.Slots, hs []isolation.SlotHolder) {
	fmt.Fprintf(w, "%d of %d slots held (%s)\n", len(hs), s.N, s.Dir)
	for _, h := range hs {
		start := "?"
		if !h.Start.IsZero() {
			start = h.Start.Local().Format(time.DateTime) + " (" + time.Since(h.Start).Round(time.Second).String() + ")"
		}
		gone := ""
		if h.Gone {
			gone = "  (pid gone: an inherited fd holds the lock)"
		}
		fmt.Fprintf(w, "slot %d  pid %d  started %s  cwd %s  cmd %s%s\n", h.Slot, h.PID, start, h.Cwd, strings.Join(h.Argv, " "), gone)
	}
}
