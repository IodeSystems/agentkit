package isolation

// A box's own cgroup: a child made under a caller-given, delegated cgroup v2
// parent, so the parent's memory.peak still counts the box (aw4's session
// cgroup, which host_mem admission reads) while the box's own peak is
// readable separately. The box's first process is cloned straight into it
// (clone3 CLONE_INTO_CGROUP via SysProcAttr.CgroupFD): nothing it starts
// runs outside, even for the instant a "start, then move the pid" would
// leave.

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// emptyWait bounds how long release waits for a killed cgroup to empty
// before rmdir. cgroup.kill is synchronous for the signal but the exits are
// not; a few ms is typical.
const emptyWait = 5 * time.Second

type boxCgroup struct {
	dir string
	fd  int

	once sync.Once
	use  Usage
	err  error
}

// newCgroup makes the box's cgroup under parent with l applied. Every gap is
// an *UnavailableError: a box asked for limits and cannot have them, so it
// does not run.
func newCgroup(kind Kind, parent string, l Limits) (*boxCgroup, error) {
	gap := func(format string, a ...any) error {
		return &UnavailableError{Kind: kind, Reason: fmt.Sprintf(format, a...)}
	}
	if !filepath.IsAbs(parent) {
		return nil, gap("cgroup parent %q is not an absolute path", parent)
	}
	ctl, err := os.ReadFile(filepath.Join(parent, "cgroup.controllers"))
	if err != nil {
		return nil, gap("cgroup parent %s is not a cgroup v2 directory: %v", parent, err)
	}
	want := []string{"memory"}
	if l.CPUWeight != 0 {
		want = append(want, "cpu")
	}
	if l.Pids != 0 {
		want = append(want, "pids")
	}
	have := strings.Fields(string(ctl))
	for _, c := range want {
		if !contains(have, c) {
			return nil, gap("cgroup parent %s does not offer the %s controller (delegated: %s)", parent, c, strings.Join(have, " "))
		}
		// Enabling one already on is a no-op; a parent that holds processes
		// refuses (EBUSY: the no-internal-processes rule).
		if err := os.WriteFile(filepath.Join(parent, "cgroup.subtree_control"), []byte("+"+c), 0); err != nil {
			return nil, gap("cannot enable %s for children of %s (a cgroup that holds processes cannot): %v", c, parent, err)
		}
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	dir := filepath.Join(parent, "isolation-"+hex.EncodeToString(b[:]))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, gap("cannot make the box's cgroup: %v", err)
	}
	cg := &boxCgroup{dir: dir, fd: -1}
	if err := cg.set(l); err != nil {
		_ = os.Remove(dir)
		return nil, gap("%v", err)
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = os.Remove(dir)
		return nil, gap("cannot open the box's cgroup: %v", err)
	}
	cg.fd = fd
	return cg, nil
}

func (c *boxCgroup) set(l Limits) error {
	w := func(file string, v int64) error {
		if v == 0 {
			return nil
		}
		if err := os.WriteFile(filepath.Join(c.dir, file), []byte(strconv.FormatInt(v, 10)), 0); err != nil {
			return fmt.Errorf("cannot set %s=%d: %w", file, v, err)
		}
		return nil
	}
	return errors.Join(w("memory.high", l.MemoryHigh), w("memory.max", l.MemoryMax),
		w("cpu.weight", l.CPUWeight), w("pids.max", l.Pids))
}

// sample reads the cgroup's usage now.
func (c *boxCgroup) sample() Usage {
	var u Usage
	u.MemoryPeak = readInt(filepath.Join(c.dir, "memory.peak"))
	u.MemoryCurrent = readInt(filepath.Join(c.dir, "memory.current"))
	stat := readKV(filepath.Join(c.dir, "memory.stat"))
	u.MemoryAnon, u.MemoryFile = stat["anon"], stat["file"]
	u.CPUMS = readKV(filepath.Join(c.dir, "cpu.stat"))["usage_usec"] / 1000
	return u
}

// release samples, kills what is left, waits for it to empty, removes it.
// started says a process was meant to run in it, so an unused cgroup (its
// FD dropped by a SysProcAttr replaced after Command) is reported. Once.
func (c *boxCgroup) release(started bool) (Usage, error) {
	c.once.Do(func() {
		c.use = c.sample()
		if started && readKV(filepath.Join(c.dir, "cpu.stat"))["usage_usec"] == 0 && c.use.MemoryPeak == 0 {
			c.err = ErrCgroupUnused
		}
		if c.fd >= 0 {
			_ = syscall.Close(c.fd)
			c.fd = -1
		}
		if err := c.kill(); err != nil {
			c.err = errors.Join(c.err, err)
			return
		}
		if err := os.Remove(c.dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
			c.err = errors.Join(c.err, fmt.Errorf("isolation: remove the box's cgroup: %w", err))
		}
	})
	return c.use, c.err
}

// kill ends every process in the cgroup (cgroup.kill, 5.14+: it reaches a
// process that left its group with setsid) and waits until it is empty.
func (c *boxCgroup) kill() error {
	if !c.populated() {
		return nil
	}
	if err := os.WriteFile(filepath.Join(c.dir, "cgroup.kill"), []byte("1"), 0); err != nil {
		return fmt.Errorf("isolation: kill the box's cgroup: %w", err)
	}
	deadline := time.Now().Add(emptyWait)
	for c.populated() {
		if time.Now().After(deadline) {
			return fmt.Errorf("isolation: the box's cgroup %s did not empty within %v of cgroup.kill", c.dir, emptyWait)
		}
		time.Sleep(2 * time.Millisecond)
	}
	return nil
}

func (c *boxCgroup) populated() bool {
	return readKV(filepath.Join(c.dir, "cgroup.events"))["populated"] == 1
}

func readInt(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n
}

// readKV reads a cgroup "key value" file.
func readKV(path string) map[string]int64 {
	out := map[string]int64{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err == nil {
			out[k] = n
		}
	}
	return out
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
