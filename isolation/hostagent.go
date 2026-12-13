package isolation

// A host agent somewhere a link must be carried to (inside a Lima VM, aw4's
// exec host): one long-lived process serving a LocalHost on a unix socket,
// so a link that drops (the daemon restarting, ssh breaking) leaves the
// boxes and their main jobs running under their orphan timers, and a
// redial reopens them. A host agent started per link would take its boxes
// down with the link. The link is carried by HostAgentDial: stdio joined
// to the socket, so `ssh host limactl shell vm -- box-agent dial <sock>`
// is a link (aw4: its daemon runs on another machine). dun-agent keeps its
// own main; this is the same shape, for a host that needs no more.

import (
	"context"
	"io"
	"net"
	"os"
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

// HostAgentServe serves a LocalHost on a unix socket at path (replacing a
// stale one, mode 0600) until the listener fails. Each link's identity is
// its peer's uid: the socket's owner, the VM's user, is Owner.
func HostAgentServe(path string, cfg HostAgentConfig) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return err
	}
	return serveHostAgent(context.Background(), ln, cfg)
}

// serveHostAgent is HostAgentServe on ln until ctx ends or ln fails.
func serveHostAgent(ctx context.Context, ln *net.UnixListener, cfg HostAgentConfig) error {
	defer ln.Close()
	if cfg.Host.AgentPath == "" {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		cfg.Host.AgentPath = self
	}
	h, err := NewLocalHost(cfg.Host)
	if err != nil {
		return err
	}
	defer h.Close()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		id, err := UnixPeerIdentity(c)
		if err != nil {
			c.Close()
			continue
		}
		if cfg.Accept != nil {
			if err := cfg.Accept(id); err != nil {
				c.Close()
				continue
			}
		}
		p := ServeHost(c, id, h, ServeHostConfig{Events: cfg.Events})
		context.AfterFunc(ctx, func() { p.Close() })
	}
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
