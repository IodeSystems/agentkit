package isolation

// A host agent somewhere a link must be carried to (inside a Lima VM, aw4's
// exec host): one long-lived process serving a LocalHost on a unix socket,
// so a link that drops (the daemon restarting, ssh breaking) leaves the
// boxes and their main jobs running under their orphan timers, and a
// redial reopens them. A host agent started per link would take its boxes
// down with the link. The link is carried by HostAgentDial: stdio joined
// to the socket, so `ssh host limactl shell vm -- box-agent dial <sock>`
// is a link (aw4: its daemon runs on another machine). dun-agent keeps its
// own accept loop or uses HostAgent; HostAgent is the same shape.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// HostAgentConfig is a socket host agent's configuration.
type HostAgentConfig struct {
	// Host is the LocalHost's; an empty AgentPath is this executable (the
	// same binary serves the boxes: `box-agent box`).
	Host LocalHostConfig
	// Accept, when set, sees each link's identity (SO_PEERCRED /
	// LOCAL_PEERCRED) before its first call is read; an error closes the
	// link unserved (dun: refuse other uids at the door).
	Accept func(Identity) error
	// Events is the record served scopes' access events go to
	// (ServeHostConfig.Events).
	Events func(Event) Event
}

// HostAgent is a socket host agent as a value: its LocalHost is the
// caller's (dun-agent's own in-process calls), Listen binds its socket
// (the ready point), Serve accepts until its ctx ends, and Close releases every box (dun: a signal must end the boxes, not
// leave them to their orphan timers).
type HostAgent struct {
	cfg HostAgentConfig
	h   *LocalHost

	mu     sync.Mutex
	ln     *net.UnixListener // Listen's
	peers  map[*Peer]bool
	closed bool
}

// NewHostAgent makes the LocalHost (an empty cfg.Host.AgentPath is this
// executable).
func NewHostAgent(cfg HostAgentConfig) (*HostAgent, error) {
	if cfg.Host.AgentPath == "" {
		self, err := os.Executable()
		if err != nil {
			return nil, err
		}
		cfg.Host.AgentPath = self
	}
	h, err := NewLocalHost(cfg.Host)
	if err != nil {
		return nil, err
	}
	return &HostAgent{cfg: cfg, h: h, peers: map[*Peer]bool{}}, nil
}

// Host is the agent's LocalHost.
func (a *HostAgent) Host() *LocalHost { return a.h }

// Listen binds the host's unix socket at path (mode 0600): when it
// returns nil, a client can dial path, so a caller (cmd/box-agent, a test)
// signals ready AFTER Listen and never races the bind. A socket at path
// that ANSWERS is another host agent's: Listen returns ErrBusy and removes
// nothing. Only a socket that refuses (left by a dead agent) is replaced;
// anything at path that is not a socket is an error. The parent directory
// is made 0700 when missing; an existing one that group or others can
// write is refused (another uid could swap the socket). One Listen per
// agent.
func (a *HostAgent) Listen(path string) error {
	a.mu.Lock()
	ln0 := a.ln
	a.mu.Unlock()
	if ln0 != nil {
		return fmt.Errorf("isolation: the host agent already listens on %s", ln0.Addr())
	}
	if err := socketDir(filepath.Dir(path)); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("isolation: %s exists and is not a socket", path)
		}
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return fmt.Errorf("isolation: another host agent serves %s: %w", path, ErrBusy)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	if len(path) >= maxSocketPath {
		return fmt.Errorf("isolation: socket path %s is %d bytes, at most %d", path, len(path), maxSocketPath-1)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return ErrClosed
	}
	if a.ln != nil {
		return fmt.Errorf("isolation: the host agent already listens on %s", a.ln.Addr())
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return err
	}
	a.ln = ln
	return nil
}

// Serve accepts links on Listen's socket until ctx ends (nil), Close
// (nil), or the listener fails. It needs Listen first.
//
// A Serve that STARTS after Close returns ErrClosed, not nil: it served
// nothing, and a caller whose shutdown signal landed between Listen and
// Serve (a SIGTERM handler calling Close) should see that, not mistake it
// for a session that ran. Treat both nil and ErrClosed as a clean stop.
func (a *HostAgent) Serve(ctx context.Context) error {
	a.mu.Lock()
	ln, closed := a.ln, a.closed
	a.mu.Unlock()
	if closed {
		return ErrClosed
	}
	if ln == nil {
		return errors.New("isolation: HostAgent.Serve before Listen")
	}
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			a.mu.Lock()
			closed := a.closed
			a.mu.Unlock()
			if ctx.Err() != nil || closed {
				return nil
			}
			return err
		}
		id, err := UnixPeerIdentity(c)
		if err != nil {
			c.Close()
			continue
		}
		if a.cfg.Accept != nil {
			if err := a.cfg.Accept(id); err != nil {
				c.Close()
				continue
			}
		}
		p := ServeHost(c, id, a.h, ServeHostConfig{Events: a.cfg.Events})
		a.mu.Lock()
		a.peers[p] = true
		a.mu.Unlock()
		go func() {
			<-p.Done()
			a.mu.Lock()
			delete(a.peers, p)
			a.mu.Unlock()
		}()
	}
}

// Close stops every Serve, closes every link and releases every box
// (Discard).
func (a *HostAgent) Close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	ln := a.ln
	ps := make([]*Peer, 0, len(a.peers))
	for p := range a.peers {
		ps = append(ps, p)
	}
	a.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	for _, p := range ps {
		p.Close()
	}
	return a.h.Close()
}

// maxSocketPath is sun_path's size on macOS (104; Linux has 108): a longer
// path is a bare EINVAL from bind, so it is refused with its length first.
const maxSocketPath = 104

// socketDir makes dir 0700 when it is missing, and refuses one that group
// or others may write.
func socketDir(dir string) error {
	fi, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("isolation: %s is not a directory", dir)
	}
	if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
		return fmt.Errorf("isolation: %s is writable by group or others: %w", dir, ErrDenied)
	}
	return nil
}

// HostAgentDial joins stdin and stdout to the host agent's socket at path
// until either side ends. It waits up to wait for the socket to accept (an
// agent just started).
func HostAgentDial(path string, wait time.Duration) error {
	return dialHostAgent(path, wait, os.Stdin, os.Stdout)
}

func dialHostAgent(path string, wait time.Duration, in io.Reader, out io.Writer) error {
	deadline := time.Now().Add(wait)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var c net.Conn
	for {
		var err error
		if c, err = net.Dial("unix", path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return err
		}
		<-tick.C
	}
	defer c.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(c, in); done <- struct{}{} }()
	go func() { _, _ = io.Copy(out, c); done <- struct{}{} }()
	<-done
	return nil
}
