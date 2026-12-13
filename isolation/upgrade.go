package isolation

// A binary's own answer to an upgrade (design §17). A fleet member that
// is upgraded by its manager (isolation/fleet: Manager.Upgrade) runs the
// staged binary as `<bin> upgrade-check` BEFORE it swaps it into place,
// and runs its OLD binary as `<old> upgrade-watch <record>` beside the
// restart. Both are answered here, in MaybeServeBoxAgent, for the same
// reason the box modes are: the member binary is not always cmd/box-agent
// (an embedder serves boxes from its own binary), and a mode only
// box-agent answered would make every embedder's upgrade fail its check.
//
// upgrade-check is a self-test as much as a report: the binary must start
// (its runtime, its init, its linker's view of the machine), read ITSELF
// (os.Executable) and hash it. The member compares the hash with the one
// it verified on the bytes it received, the version with the release's,
// and the os/arch with its own. A binary for another platform fails to
// start; one that starts but is not what was staged says another hash.
//
// upgrade-watch is the watchdog: the one piece of the rollback that runs
// in a process the new binary cannot break. It is the OLD binary (kept
// beside the new one until the member came back), started before the
// restart. It polls the upgrade's record file; when the record is gone or
// marked done, the member came back and it exits. At its deadline it
// restores the old binary (rename, same directory) and, when the restart
// was an exec in place (same pid), kills a member that is still alive and
// still not back: a hung image. The supervisor (systemd, launchd, a
// person) then starts the old binary again; a bare `box-agent connect`
// without one stays down, with the old binary in place.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

// BuildVersion is this binary's release version: set it with
// `-ldflags "-X github.com/iodesystems/agentkit/isolation.BuildVersion=v1.2.3"`,
// or from an embedder's init. "" falls back to the module version Go
// recorded (AgentVersion).
var BuildVersion string

// AgentVersion is the version this binary reports (upgrade-check, a fleet
// member's hello): BuildVersion, else the main module's version from the
// build info, else "" (a development build: "(devel)" is not a version).
func AgentVersion() string {
	if BuildVersion != "" {
		return BuildVersion
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return ""
}

// upgradeCheckArg and upgradeWatchArg are the two upgrade modes' argument.
const (
	upgradeCheckArg = "upgrade-check"
	upgradeWatchArg = "upgrade-watch"
)

// UpgradeCheck is `<bin> upgrade-check`'s one line of JSON on stdout.
type UpgradeCheck struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	// SHA256 is the binary's hash of ITSELF (os.Executable), lowercase hex.
	SHA256 string `json:"sha256"`
}

// serveUpgradeCheck answers upgrade-check: version, platform, and the
// hash of the file it runs from. A failure to read itself is a failed
// self-test (exit 1).
func serveUpgradeCheck(stdout io.Writer) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	f, err := os.Open(self)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(UpgradeCheck{Version: AgentVersion(), OS: runtime.GOOS, Arch: runtime.GOARCH,
		SHA256: hex.EncodeToString(h.Sum(nil))})
}

// RunUpgradeCheck runs `<path> upgrade-check` with env (nil: this
// process's) and returns what it said, bounded by ctx. A binary that
// exits non-zero, says nothing, or says more than one small JSON object
// failed it.
func RunUpgradeCheck(ctx context.Context, path string, env []string) (UpgradeCheck, error) {
	if !filepath.IsAbs(path) {
		return UpgradeCheck{}, fmt.Errorf("isolation: upgrade-check: %q is not absolute", path)
	}
	cmd := exec.CommandContext(ctx, path, upgradeCheckArg)
	cmd.Env = env
	cmd.Dir = "/"
	cmd.WaitDelay = 5 * time.Second
	var out, errb capBuf
	out.max, errb.max = 64<<10, 8<<10
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return UpgradeCheck{}, fmt.Errorf("isolation: %s upgrade-check: %w: %s", path, err, strings.TrimSpace(errb.String()))
	}
	if out.over {
		return UpgradeCheck{}, fmt.Errorf("isolation: %s upgrade-check: over %d bytes on stdout", path, out.max)
	}
	var c UpgradeCheck
	dec := json.NewDecoder(bytes.NewReader(out.b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return UpgradeCheck{}, fmt.Errorf("isolation: %s upgrade-check: not its JSON line: %w", path, err)
	}
	if dec.More() {
		return UpgradeCheck{}, fmt.Errorf("isolation: %s upgrade-check: more than one JSON object", path)
	}
	return c, nil
}

// capBuf keeps the first max bytes written and says whether there were more.
type capBuf struct {
	b    []byte
	max  int
	over bool
}

func (c *capBuf) Write(p []byte) (int, error) {
	if room := c.max - len(c.b); room < len(p) {
		c.over = true
		if room > 0 {
			c.b = append(c.b, p[:room]...)
		}
		return len(p), nil
	}
	c.b = append(c.b, p...)
	return len(p), nil
}

func (c *capBuf) String() string { return string(c.b) }

// UpgradeWatch is the part of an upgrade's record file the watchdog reads
// and writes (fleet keeps the rest of the record; unknown keys are kept as
// they are). The record is one JSON object.
type UpgradeWatch struct {
	// Pid is the member process; Kill says the restart was an exec in
	// place, so Pid is still the member and a live one at the deadline is
	// a hung image the watchdog kills.
	Pid  int  `json:"pid"`
	Kill bool `json:"kill,omitempty"`
	// Binary is where the member's binary lives; Backup the old one, kept
	// beside it until the member came back.
	Binary string `json:"binary"`
	Backup string `json:"backup"`
	// Deadline is the watchdog's: past it, a record not Done is restored.
	// The member may move it (an in-process rollback takes time too).
	Deadline time.Time `json:"watch_deadline"`
	// Done: the member came back (the record may also simply be gone).
	Done bool `json:"done,omitempty"`
	// Restored is set by the watchdog when it put the old binary back.
	Restored bool `json:"restored,omitempty"`
}

// ReadUpgradeWatch reads the watch fields of the record at path.
func ReadUpgradeWatch(path string) (UpgradeWatch, error) {
	var w UpgradeWatch
	b, err := os.ReadFile(path)
	if err != nil {
		return w, err
	}
	err = json.Unmarshal(b, &w)
	return w, err
}

// UpdateRecord rewrites the record at path with f applied to its keys,
// atomically (a temp file in the same directory, fsync, rename): a crash
// mid-write leaves the old record, never half of one. Keys f does not
// touch are kept byte for byte.
func UpdateRecord(path string, f func(map[string]json.RawMessage) error) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	if err := f(m); err != nil {
		return err
	}
	out, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, out, 0o600)
}

// WriteFileAtomic writes b to path through a temp file in path's
// directory: fsync, rename, fsync the directory.
func WriteFileAtomic(path string, b []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	SyncDir(dir)
	return nil
}

// SyncDir fsyncs a directory (a rename's durability); errors are ignored:
// some file systems refuse fsync on a directory, and the rename stands.
func SyncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// RestoreBackup puts backup back at binary (a rename in one directory)
// when backup is still there. A missing backup is no error: it was
// restored or removed already.
func RestoreBackup(binary, backup string) (bool, error) {
	if backup == "" {
		return false, nil
	}
	if _, err := os.Lstat(backup); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err := os.Rename(backup, binary); err != nil {
		return false, err
	}
	SyncDir(filepath.Dir(binary))
	return true, nil
}

// watchPoll is how often the watchdog reads the record.
const watchPoll = 100 * time.Millisecond

// StartUpgradeWatch starts `<old> upgrade-watch <record>`: the watchdog,
// from the OLD binary, in a session of its own (a signal to the member's
// group does not reach it), stdin and stdout closed, stderr the member's.
// The caller reaps it (the returned process); after an exec in place the
// successor does, by pid.
func StartUpgradeWatch(old, record string) (*os.Process, error) {
	cmd := exec.Command(old, upgradeWatchArg, record)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd.Process, nil
}

// serveUpgradeWatch is the watchdog's loop (upgrade-watch). It returns
// when the member came back (the record gone or Done), or once it acted
// at the deadline.
func serveUpgradeWatch(record string, now func() time.Time, kill func(pid int) error) error {
	for {
		w, err := ReadUpgradeWatch(record)
		if errors.Is(err, os.ErrNotExist) {
			return nil // the member came back and removed it
		}
		if err == nil && w.Done {
			return nil
		}
		if err == nil && !w.Deadline.IsZero() && now().After(w.Deadline) {
			restored, rerr := RestoreBackup(w.Binary, w.Backup)
			if rerr != nil {
				return fmt.Errorf("upgrade-watch: restore %s: %w", w.Binary, rerr)
			}
			_ = UpdateRecord(record, func(m map[string]json.RawMessage) error {
				m["restored"] = json.RawMessage("true")
				m["watch_deadline"] = json.RawMessage(`"0001-01-01T00:00:00Z"`)
				return nil
			})
			fmt.Fprintf(os.Stderr, "upgrade-watch: the member did not come back by %s: old binary restored at %s (%v)\n", w.Deadline.Format(time.RFC3339), w.Binary, restored)
			if w.Kill && w.Pid > 0 {
				// A hung image in the member's pid: the supervisor starts
				// the restored binary once it is gone.
				_ = kill(w.Pid)
			}
			return nil
		}
		time.Sleep(watchPoll)
	}
}
