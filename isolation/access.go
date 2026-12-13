package isolation

// Who may do what, and the record of what was done. The access surface
// (Scope) is authorized AT THE AGENT, by the identity the transport bound
// to the caller's link: a unix socket's peer, an ssh key, a dun device
// pairing. The transport is the implementor's, so the identity is too;
// this package only carries it and asks.

import (
	"context"
	"net"
	"time"
)

// Identity is who is on a link, as the transport established it.
type Identity struct {
	// ID names the caller: "unix:1000", "ssh:SHA256:…", "dun:device/…".
	ID string `json:"id"`
	// Owner is set for the host's owner: only an owner link may change
	// configuration (SetMCPServers, a workspace's project trust).
	Owner bool `json:"owner,omitempty"`
}

// Access is one call an Authorizer is asked about.
type Access struct {
	Who       Identity `json:"who"`
	Op        string   `json:"op"` // the wire method: "fs.get", "port.dial", "mcp.open"…
	Box       string   `json:"box,omitempty"`
	Workspace string   `json:"workspace,omitempty"`
	// Target is the path, address, job or server the call names.
	Target string `json:"target,omitempty"`
}

// Authorizer decides an access. nil error allows; any error denies (wrap
// ErrDenied). The agent asks before the call runs, and records the
// decision either way. Owner-only operations are refused for a non-owner
// link before an Authorizer is asked.
type Authorizer func(ctx context.Context, a Access) error

// Event is one entry in a box's record. Seq is monotonic per box: an
// engine resumes Events from the last it saw.
type Event struct {
	Seq  int64     `json:"seq"`
	Time time.Time `json:"time"`
	// Kind: "access" (allowed or denied), "job.end", "job.main-exit",
	// "lease.acquire", "lease.release", "edit", "workspace.start",
	// "workspace.end", "endpoint.publish", "endpoint.unpublish",
	// "endpoint.gone", "endpoint.ferry" (who, which box, which endpoint,
	// bytes in and out; on both host agents).
	Kind   string  `json:"kind"`
	Access *Access `json:"access,omitempty"`
	Denied string  `json:"denied,omitempty"`
	// Unconfined marks an exec in a root box (the host itself, the owner's
	// explicit choice: /isolate none, AW4_SANDBOX=off).
	Unconfined bool       `json:"unconfined,omitempty"`
	Job        *JobInfo   `json:"job,omitempty"`
	Lease      *LeaseInfo `json:"lease,omitempty"`
	Workspace  string     `json:"workspace,omitempty"`
	Endpoint   *Endpoint  `json:"endpoint,omitempty"`
	// BytesIn and BytesOut are a ferry's, at its end.
	BytesIn  int64 `json:"bytes_in,omitempty"`
	BytesOut int64 `json:"bytes_out,omitempty"`
}

// Conn is a proxied connection: a net.Conn whose addresses are the box
// side's. For udp, each Write is one datagram and each Read one datagram.
type Conn = net.Conn

// Listener is a socket listening in a box's network namespace.
type Listener struct {
	Proto string `json:"proto"` // tcp, udp
	Addr  string `json:"addr"`
	Port  int    `json:"port"`
	// PID, Workspace and Job are the owner when known.
	PID       int    `json:"pid,omitempty"`
	Workspace string `json:"workspace,omitempty"`
	Job       string `json:"job,omitempty"`
}
