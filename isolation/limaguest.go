package isolation

// The guest half of the lima kind (design §5, lima.go): what the guest's
// box-agent runs. `box-agent probe` is LimaGuestProbe; `box-agent run` is
// LimaGuestRun. Both run the bwrap driver itself, in the guest, so a lima
// box is exactly a bwrap box there: the same argv, the same walls, the
// same release checks, the same report.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// guestRunSpec is the Spec the guest's bwrap starts for req: a bwrap box,
// with the Mac's addresses as extra egress rejects (lima.go: a reject the
// guest cannot read is refused as one it can; one that does not parse
// fails the start, since a box missing a reject the host meant is worse
// than no box), and every share in the guest's mountinfo hidden like the
// mount points limactl reports (guestSpec; the Tree and Mounts are bound
// back over them) unless a directory every bwrap box sees empty holds it.
func guestRunSpec(req limaRunRequest, mountinfo []byte) (Spec, error) {
	spec := req.Spec
	if spec.Kind != KindBwrap {
		return spec, fmt.Errorf("run: a %q box: the guest runs bwrap boxes only", spec.Kind)
	}
	spec.extraNets = nil
	for _, s := range req.HostRejects {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return spec, fmt.Errorf("run: host reject %q: %w", s, err)
		}
		spec.extraNets = append(spec.extraNets, p.Masked())
	}
	spec.Hide = slices.Clone(spec.Hide)
	for _, pt := range guestShareMounts(mountinfo) {
		// Under a directory every bwrap box sees empty (/mnt, where
		// cloud-init's seed is), the share is hidden already; hiding it
		// again would make its mount point, an empty directory naming it.
		if slices.Contains(spec.Hide, pt) || slices.ContainsFunc(hiddenDirs, func(d string) bool { return strings.HasPrefix(pt, d+"/") }) {
			continue
		}
		spec.Hide = append(spec.Hide, pt)
	}
	return spec, nil
}

// guestShareFS are the filesystem types that carry the Mac's (or a
// seed's) data into the guest: lima's virtiofs, 9p and sshfs mounts, and
// cloud-init's iso9660 seed (/mnt/lima-cidata).
var guestShareFS = []string{"virtiofs", "9p", "fuse.sshfs", "sshfs", "iso9660"}

// guestShareMounts is the mount point of every share in a mountinfo
// (proc(5): field 5 is the mount point, octal-escaped; the type follows
// " - "), "/" and the kernel's trees excepted.
func guestShareMounts(mountinfo []byte) []string {
	var out []string
	for _, line := range strings.Split(string(mountinfo), "\n") {
		pre, post, ok := strings.Cut(line, " - ")
		f, g := strings.Fields(pre), strings.Fields(post)
		if !ok || len(f) < 5 || len(g) < 1 || !slices.Contains(guestShareFS, g[0]) {
			continue
		}
		pt := unescapeMountinfo(f[4])
		if pt == "/" || !filepath.IsAbs(pt) || slices.Contains(out, pt) {
			continue
		}
		if under := func(d string) bool { return pt == d || strings.HasPrefix(pt, d+"/") }; under("/proc") || under("/sys") || under("/dev") {
			continue
		}
		out = append(out, filepath.Clean(pt))
	}
	return out
}

// unescapeMountinfo undoes mountinfo's octal escapes (\040 is a space).
func unescapeMountinfo(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctal(s[i+1]) && isOctal(s[i+2]) && isOctal(s[i+3]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }

// LimaGuestProbe is `box-agent probe`: the guest's bwrap probe (the full
// one, its throwaway user namespace included), with the guest's arch and
// OS, as one JSON object on w.
func LimaGuestProbe(w io.Writer) error {
	return json.NewEncoder(w).Encode(limaGuestProbe{Probe: withSyscallProbe(bwrapDriver{}.Probe()), Arch: runtime.GOARCH, OS: runtime.GOOS})
}

// LimaGuestRun is `box-agent run`, the guest helper of one box: it reads
// the box's Spec from stdin (a 4-byte big-endian length, then
// {"spec": ...}), starts it with the bwrap driver (this binary as the
// box's agent), and joins the box's link to stdin and stdout until either
// end closes: stdin raw, stdout framed (lima.go: the start frame, the
// link's data, then the release's end frame). It ends the box as the host
// would (Kill before the link closes, then Wait, then Release) and writes
// its report before it returns, so the host gets the guest's own checks.
// A start that fails is reported in the start frame, and returned.
func LimaGuestRun(stdin io.Reader, stdout io.Writer) error {
	out := &limaFrames{w: stdout}
	if _, err := io.WriteString(stdout, limaMagic); err != nil {
		return err
	}
	refuse := func(err error) error {
		_ = out.json(limaFrameStart, limaStart{Error: err.Error()})
		return err
	}
	var h [4]byte
	if _, err := io.ReadFull(stdin, h[:]); err != nil {
		return refuse(fmt.Errorf("run: no request on stdin: %w", err))
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > limaFrameMax {
		return refuse(fmt.Errorf("run: a request of %d bytes (more than %d)", n, limaFrameMax))
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(stdin, raw); err != nil {
		return refuse(fmt.Errorf("run: the request ended early: %w", err))
	}
	var req limaRunRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return refuse(fmt.Errorf("run: the request: %w", err))
	}
	mi, _ := os.ReadFile("/proc/self/mountinfo")
	spec, err := guestRunSpec(req, mi)
	if err != nil {
		return refuse(err)
	}
	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		return refuse(fmt.Errorf("run: this binary's path: %w", err))
	}
	st, err := bwrapDriver{}.Start(context.Background(), spec, self)
	if err != nil {
		return refuse(err)
	}
	host, _ := os.Hostname()
	if err := out.json(limaFrameStart, limaStart{Provided: st.Provided, Arch: runtime.GOARCH, Hostname: host}); err != nil {
		// Nobody to serve: end the box at once.
		_ = st.Kill()
		_ = st.Link.Close()
		_ = st.Wait()
		_, _ = st.Release()
		return err
	}

	end := make(chan struct{})
	var endOnce sync.Once
	stop := func() { endOnce.Do(func() { close(end) }) }
	go func() {
		// The host's bytes to the box; EOF (the host closed the link, or
		// limactl's ssh went away) ends the box.
		_, _ = io.Copy(st.Link, stdin)
		stop()
	}()
	linkDone := make(chan struct{})
	go func() {
		defer close(linkDone)
		buf := make([]byte, limaDataMax)
		for {
			n, err := st.Link.Read(buf)
			if n > 0 {
				if out.frame(limaFrameData, buf[:n]) != nil {
					stop() // the host is gone
				}
			}
			if err != nil {
				stop()
				return
			}
		}
	}()
	waited := make(chan error, 1)
	go func() { waited <- st.Wait() }()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sigs)
	// The box's own exit is its agent's: the report says what was left.
	exited := false
	select {
	case <-end:
	case <-sigs:
	case <-waited:
		exited = true
	}
	// The host's order (host.go release): Kill before the link closes, so
	// the check learns the box's namespaces from its processes first.
	_ = st.Kill()
	_ = st.Link.Close()
	if !exited {
		<-waited
	}
	<-linkDone // every data frame before the end frame
	rep, rerr := st.Release()
	e := limaEnd{Report: rep, Stderr: st.Stderr()}
	if rerr != nil {
		e.Error = rerr.Error()
	}
	if b := st.Bootstrap(); b != nil {
		var be *BootstrapError
		if !errors.As(b, &be) {
			be = &BootstrapError{Kind: KindBwrap, Exit: ExitBootstrap, Reason: b.Error()}
		}
		e.Bootstrap = be
	}
	return out.json(limaFrameEnd, e)
}
