package isolation

// The wire protocol: newline-framed JSON-RPC 2.0 over any io.ReadWriteCloser,
// both directions able to send requests (the box agent calls back for an
// Expose connection).
//
// Handshake: the first message each side sends is the request
// "isolation.hello" {version, role, features, window}; the answer carries
// the far side's. window is that side's receive credit per stream (absent
// on a 1.0 side: 64 KiB); a stream uses the smaller of the two. Versions
// are "MAJOR.MINOR": a different MAJOR closes the link with an error naming
// both, a lower MINOR on either side disables features the other lacks
// (features lists them: "pty", "jobs", "watch", "expose", "mcp",
// "tree.gzip" since 1.1, "keep-background": exec.start's
// spec.keep_background, and stray jobs in exec.jobs with kind "stray").
//
// Methods. Every box-level call carries "box" when spoken to a host agent
// (which multiplexes its boxes on one link) and "ws" when aimed at a
// workspace rather than the box's default scope. Each is authorized by the
// link's Identity before it runs, and recorded (access.go).
//
//	host.capacity  host.health  host.resolve {spec}  host.acquire {spec}
//	host.list  host.open {id}  host.release {id, discard, apply} (changes
//	stream first, for a pushed tree: the host calls host.apply {token,
//	stream, where, deleted, encoding, refused} back, encoded as tree.changes is;
//	refused: what a profile dropped from it)
//	host.mcp {name, stream, dial} → {transport, url}  host.mcp-list → [{name, transport}]
//	  (the root box's servers alone, gated as mcp.open: no root handle)
//	mcp.servers  mcp.set {servers} (owner)  mcp.open {name, stream}
//	box.info  box.limits  box.usage  box.events {from}
//	box.quiesce {stop} (host agent to box agent: every other box process
//	  stopped or continued, around Release's read of a pushed tree)
//	ws.start {spec} (host agent to box agent: + grants, dir, roots)
//	ws.list  ws.info {ws}  ws.leases {ws}  ws.port {ws, name}  ws.close {ws}
//	ws.call {ws, method, params}: any Scope or tree method, in the workspace
//	exec.start {spec, stdin, stdout, stderr: stream ids}  exec.job {id, from}
//	exec.jobs  exec.signal  exec.resize  exec.background {name}  exec.detach
//	fs.read  fs.write  fs.stat  fs.readdir  fs.remove  fs.edit  fs.watch
//	fs.put {path, perm, stream} → sum   fs.get {path, stream} → sum
//	tree.push {dir, stream, encoding}  tree.changes {dir, stream, encoding} → deleted
//	  (encoding "gzip" only when both sides list "tree.gzip"; "" = a plain tar)
//	net.dial {network, addr, stream}  net.expose {network, addr}
//	  → (agent calls) net.accept {expose, stream}
//	net.listeners
//	ep.list  ep.publish {publish}  ep.unpublish {name}
//
// Notifications:
//
//	exec.exit {proc, status}   box.event {event}
//	stream.data {id, data (base64)}  stream.close {id, err, reset}  stream.credit {id, n}
//
// Streams are numbered by whoever opens them (odd: the client side, even:
// the server side, so neither needs to ask). A byte stream (exec stdio, a
// file, a tar, a tcp connection, MCP stdio) is ordered bytes; a DATAGRAM
// stream (udp) keeps each stream.data as one datagram. A sender may have at
// most the credit its peer granted in flight (the link's window initially,
// re-granted as the peer's reader consumes), so one stalled stream (a reader not
// draining a tar) never blocks the link's other streams or its RPCs; a
// datagram that does not fit the credit is dropped, as udp would. A byte
// stream sent past its credit fails the link (the far end is broken).
// stream.close without reset is a half close (CloseWrite: the sender reads
// on); with reset the sender reads no more either (Close). A stream is
// forgotten once both ends closed their sending, or at a reset; a late
// frame for a forgotten id is dropped.
//
// Errors cross as JSON-RPC errors whose data.kind names a sentinel
// ("not_found", "not_implemented", "closed", "denied", "busy",
// "unavailable", "unmet", "conflict") with the typed error's fields, so
// errors.Is and errors.As work on the far side.

// ProtocolVersion is this package's wire version.
const ProtocolVersion = "1.1"

// MaxRead caps one fs.read answer; ReadFile pages beyond it.
const MaxRead = 16 << 20
