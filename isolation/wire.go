package isolation

// The wire protocol: newline-framed JSON-RPC 2.0 over any io.ReadWriteCloser,
// both directions able to send requests (the box agent calls back for an
// Expose connection).
//
// Handshake: the first message each side sends is the request
// "isolation.hello" {version, role, features}; the answer carries the far
// side's. Versions are "MAJOR.MINOR": a different MAJOR closes the link with
// an error naming both, a lower MINOR on either side disables features the
// other lacks (features lists them: "pty", "jobs", "watch", "expose", "mcp").
//
// Methods (params carry "box" for every box.* method when spoken to a host
// agent, which multiplexes its boxes on one link; a box agent ignores it):
//
//	host.capacity  host.health  host.create {spec}  host.list
//	host.open {id}  host.destroy {id}
//	box.info  box.exec {spec, stdin, stdout, stderr: stream ids}  box.job {id}
//	box.jobs  box.signal {proc, sig}  box.resize {proc, size}  box.detach
//	fs.read  fs.write  fs.stat  fs.readdir  fs.remove  fs.watch
//	tree.push {dir, stream}  tree.changes {dir, stream}
//	port.dial {addr, stream}  port.expose {addr} → (agent calls) port.accept {stream}
//	mcp.open {name, stream}
//	box.limits  box.usage
//
// Notifications:
//
//	proc.exit {proc, status}
//	stream.data {id, data (base64)}  stream.close {id, err}  stream.credit {id, n}
//
// Streams are numbered by whoever opens them (odd: the client side, even:
// the server side, so neither needs to ask). A sender may have at most the
// credit its peer granted in flight (64 KiB initially, re-granted as the
// peer's reader consumes), so one stalled stream (a reader not draining a
// tar) never blocks the link's other streams or its RPCs.
//
// Errors cross as JSON-RPC errors whose data.kind names a sentinel
// ("not_found", "not_implemented", "closed", "denied", "unavailable") so
// errors.Is works on the far side.

// ProtocolVersion is this package's wire version.
const ProtocolVersion = "1.0"

// MaxRead caps one fs.read answer; ReadFile pages beyond it.
const MaxRead = 16 << 20
