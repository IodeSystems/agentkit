package isolation

// Reachability (isolation model §6, 6a; Carl: "a database may be
// connectable via one dun-agent, but not another"; "think of docker
// expose"). What a box can reach depends on where it runs, so endpoints
// are NAMED and each host agent says which it reaches. Two scopes:
//
//   - host: the owner declares them in the host agent's config; the agent
//     probes reach (a TCP connect, an HTTP HEAD, an MCP initialize).
//   - box: Spec.Expose, or published at runtime (Box.Publish: docker
//     expose for boxes), named "<box>/<name>", private to the owning
//     session unless Visible widens it, gone with the box (lease holders
//     get "endpoint.gone").
//
// A box uses an endpoint by being placed near it (placement's job), by a
// FERRY (Expose dialing through the reaching host agent over the caller's
// links: never a raw port on the LAN), or through MCP on the reaching host
// (whose credentials never leave). Endpoints are resources (the "endpoint"
// ResourceProvider: shared, exclusive, fork) and rules may name
// "endpoint:<name>". Ferry is closed ([]) unless the owner, or a box
// endpoint's Visible, opens it; every ferry is an event on both host
// agents. The cross-host ferry lands with the remote transport; credential
// proxies (postgres, http) come later.

import (
	"context"
	"time"
)

// Endpoint is a named thing a box may need to reach.
type Endpoint struct {
	// Name is the person's ("db/app-staging"), or "<box>/<name>" for a box
	// endpoint.
	Name  string `json:"name"`
	Proto string `json:"proto"` // "tcp", "udp", "http", "mcp"
	// Addr is as seen from the reaching host (or inside the box).
	Addr string `json:"addr"`
	// Scope is "host" or "box"; Box names the box for a box endpoint.
	Scope string `json:"scope"`
	Box   string `json:"box,omitempty"`
	// Ferry is the hosts it may be carried to: nil or empty is none (use it
	// where it is reachable, or through MCP); ["*"] is any paired host.
	Ferry []string `json:"ferry,omitempty"`
	// Secret names a credential the reaching host holds and never ships;
	// SecretShip is the owner's exception (a client in the box must hold
	// it): then it is passed per exec as ExecSpec.Secrets, never stored.
	Secret     string `json:"secret,omitempty"`
	SecretShip bool   `json:"secret_ship,omitempty"`
	// Visible is a box endpoint's audience (default: the owning session).
	Visible Visibility `json:"visible,omitzero"`
}

// Visibility is who may lease a box endpoint. Widening it past the
// project's policy is the person's choice; an agent cannot.
type Visibility struct {
	// Scope: "session" (the default), "sessions", "host", "hosts".
	Scope string `json:"scope,omitempty"`
	// Names lists the sessions or hosts for "sessions" / "hosts".
	Names []string `json:"names,omitempty"`
}

// Reach is one host's probe of an endpoint.
type Reach struct {
	Host      string    `json:"host"`
	Reachable bool      `json:"reachable"`
	Checked   time.Time `json:"checked"`
	Error     string    `json:"error,omitempty"`
	// Latency of the probe, for placement.
	Latency time.Duration `json:"latency,omitempty"`
}

// EndpointInfo is an endpoint and its reach as a host knows it.
type EndpointInfo struct {
	Endpoint
	Reach []Reach `json:"reach,omitempty"`
}

// Publish is a box endpoint to publish.
type Publish struct {
	Name    string     `json:"name"`
	Port    int        `json:"port"`
	Proto   string     `json:"proto,omitempty"` // default "tcp"
	Visible Visibility `json:"visible,omitzero"`
}

// Endpoints is the endpoint surface: a Host lists its own (owner-declared,
// with probed reach) and the box endpoints it holds; a Box publishes its
// own.
type HostEndpoints interface {
	Endpoints(ctx context.Context) ([]EndpointInfo, error)
}

// BoxEndpoints is a box's publishing ("docker expose for boxes").
type BoxEndpoints interface {
	// Publish names a port the box listens on as "<box>/<name>". Unpublish
	// ends it: leases on it end and their holders get "endpoint.gone".
	Publish(ctx context.Context, p Publish) (Endpoint, error)
	Unpublish(ctx context.Context, name string) error
	Endpoints(ctx context.Context) ([]EndpointInfo, error)
}
