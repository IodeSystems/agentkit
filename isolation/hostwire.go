package isolation

// A Host over a link: ServeHost (the host agent's side, dun-agent) answers
// host.* calls from any Host, and RemoteHost (the client's side, dund) is a
// Host whose Box values survive the link: it redials and reopens them.
//
// Identity is the transport's (UnixPeerIdentity: SO_PEERCRED), fixed for
// the link. An OWNER link (the person's own uid) may act as any session it
// names (WithSession, RemoteHostOptions.As): the calls are then decided as
// Identity{ID: session}, not Owner, so one owner link carrying several
// sessions keeps them Sideways to each other; with no session it is the
// person, who owns every box and the root box. A non-owner link cannot
// name a session: it is who the transport says.
//
// Every Open (and Acquire, and Root) on the link is a HANDLE: the box's
// Scope served as the identity that opened it, addressed by box.call.
// Streams and callbacks (net.accept, host.apply) share the link. A link
// that ends DROPS the handles still open on it (host.go's "Drop and
// close"): each box's orphan timer starts, and a box without
// Spec.Reattach whose last handle that was has its jobs killed. A
// handle's own box.close is a close, not a drop.

import (
	"context"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// ErrGone is a box that ended without this caller: while its client could
// not reach the host (its orphan timer fired, its main job exited) a
// reconnect found it released, or a Release found its release run by
// another caller (release.go: the report is that release's). It is also
// ErrNotFound. Its text names neither cause: a late Release on a host that
// was reachable throughout matches it too, and a message that blamed the
// link sent the reader looking for an outage that never happened.
var ErrGone = errors.New("isolation: the box is gone")

type goneError struct{ id string }

func (e goneError) Error() string { return ErrGone.Error() + ": " + e.id }
func (e goneError) Is(t error) bool {
	return t == ErrGone || t == ErrNotFound
}

// UnixPeerIdentity is the identity of a unix socket's peer, from the
// kernel (SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS): "unix:<uid>", Owner when the peer runs as this
// process's user.
func UnixPeerIdentity(c *net.UnixConn) (Identity, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Identity{}, err
	}
	var uid int
	var cerr error
	if err := raw.Control(func(fd uintptr) { uid, cerr = peerUID(int(fd)) }); err != nil {
		return Identity{}, err
	}
	if cerr != nil {
		return Identity{}, cerr
	}
	return Identity{ID: "unix:" + strconv.Itoa(uid), Owner: uid == os.Getuid(), Kind: UnixPeer}, nil
}

// WithSession is ctx naming the session a RemoteHost call acts as.
func WithSession(ctx context.Context, session string) context.Context {
	return context.WithValue(ctx, sessionKey{}, session)
}

type sessionKey struct{}

// ServeHostConfig is a served Host's link-side settings. Its decisions are
// the host's: ServeHost asks the Authorizer of the Host it serves, found
// through AuthorizerSource (a LocalHost's LocalHostConfig.Authorizer), so
// there is one to set. There is still one to forget: a Host that WRAPS
// another (aw4's PolicyHost, fleet.Manager) embeds the Host interface,
// which does not carry the method, so the wrapper must forward
// Authorizer() (and Decisions(), for Pending) itself. One that does not is
// served fail-closed: every non-owner gated call is denied, naming the
// missing AuthorizerSource rather than looking like a refused grant. There
// is deliberately no ServeHostConfig.Authorizer: a second place to set it
// is a second place for the link and the host to disagree.
type ServeHostConfig struct {
	// Events is the record the served scopes' access events are kept in
	// (ServeConfig.Events; nil: none kept), and host.mcp's opens with them:
	// each one's decision, as a box's mcp.open is recorded (hostmcp.go).
	Events func(Event) Event
	// Link is this end's link limits (link.go): its stream window and the
	// most a tree pushed to it may unpack. An invalid value makes every
	// call on the link fail with its error (ServeHost cannot fail).
	Link LinkOptions
	// Forwarded marks the link as a fleet manager's (design §10a: the
	// member's end, box-agent connect): a call's "via" envelope names the
	// ORIGINAL caller's Who and Link, and the call is decided, recorded and
	// owned as that caller, never as the manager. The manager decided the
	// call already (its Authorizer); the member's own Host still sees the
	// real caller for OpSecretUse, owner-scoped keys and its record. A
	// host.acquire's via (and a host.move's, for its new box) may carry
	// the box's manager-resolved secret values (WithResolvedSecrets).
	// Default false. Honoured only on an OWNER link authenticated by a
	// securelink static key (Identity.Kind SecureKey: the member's pinned
	// manager key, fleet.Member), so a unix
	// owner link (a local client that runs as the person) cannot name
	// someone else unless ForwardedAnyLink says it may. A via on any other
	// link is refused, not ignored. Every call on a link that may forward
	// carries the link's own identity as Access.Via, so the member's
	// record shows both the caller the manager named and the manager.
	Forwarded bool
	// ForwardedAnyLink honours Forwarded on an owner link of any transport
	// (a unix socket, an in-process pipe): set it only where that link is
	// a fleet manager the host trusts to name callers. Default false.
	ForwardedAnyLink bool
	// Calls answers the far end's calls by method, before the host.*
	// methods (a fleet member's member.ping, member.redial and member.bye
	// from its manager). A method listed here shadows nothing: host.* and
	// box.* names are refused in it.
	Calls map[string]func(ctx context.Context, params json.RawMessage) (any, error)
}

// forwardedCall is a host call's "via": who the fleet manager is calling
// for, and the values it resolved for a box (hostwire.go: Forwarded).
type forwardedCall struct {
	Who         Identity          `json:"who"`
	Link        Identity          `json:"link"`
	Secrets     []string          `json:"secrets,omitempty"`
	SecretFiles map[string]string `json:"secret_files,omitempty"`
}

// AuthorizerSource is a Host that names the Authorizer it decides with:
// how ServeHost finds the one to ask about the calls it gates on the link
// (box scopes, taints). *LocalHost implements it; a wrapper around a Host
// forwards it, or its link denies every non-owner gated call. A source
// whose Authorizer is nil is the ordinary fail-closed default (exactly
// the Sideways calls are denied).
type AuthorizerSource interface {
	Authorizer() Authorizer
}

// DecisionsSource is a Host that names the Decisions its Authorizer's
// Pending verdicts are answered through. Optional beside AuthorizerSource:
// without it a Pending on the link is a deny ("pending with no Decisions
// to wait on"), never a wait nobody can end.
type DecisionsSource interface {
	Decisions() *Decisions
}

// noAuthorizerSource is what ServeHost decides with for a Host that is not
// an AuthorizerSource: nil's verdicts (deny exactly the Sideways calls),
// with a reason that names the missing method. Without it a wrapper that
// forgot to forward read as an Authorizer that refused every grant, which
// is where aw4 spent its time looking.
func noAuthorizerSource(_ context.Context, a Access) (Decision, error) {
	if a.Sideways {
		return Decision{Verdict: Deny, Reason: "no Authorizer is reachable through this Host (implement isolation.AuthorizerSource)"}, nil
	}
	return Decision{Verdict: Allow}, nil
}

// ServeHost answers link's calls from h. It returns at once; the link
// serves until it closes, and then its handles are closed.
func ServeHost(rw io.ReadWriteCloser, link Identity, h Host, cfg ServeHostConfig) *Peer {
	s := &hostServer{h: h, cfg: cfg, link: link, handles: map[string]*hostHandle{}}
	if a, ok := h.(AuthorizerSource); ok {
		s.az = a.Authorizer()
	} else {
		s.az = noAuthorizerSource
	}
	if d, ok := h.(DecisionsSource); ok {
		s.ds = d.Decisions()
	}
	handler := s.handle
	if err := cfg.Link.check(); err != nil {
		// ServeHost cannot fail, so an invalid option fails every call
		// instead of serving with limits other than the ones asked for.
		cfg.Link = LinkOptions{}
		handler = func(context.Context, *Peer, string, json.RawMessage) (any, error) {
			return nil, fmt.Errorf("ServeHostConfig.Link: %w", err)
		}
	}
	pc := newPeerConfig(cfg.Link)
	pc.hostErrs = true // a host peer: its typed errors are decoded
	p := acceptPeer(rw, "host", link, handler, pc)
	go func() {
		<-p.Done()
		s.mu.Lock()
		hs := s.handles
		s.handles = map[string]*hostHandle{}
		s.mu.Unlock()
		for _, hh := range hs {
			dropBox(hh.box)
		}
	}()
	return p
}

// dropBox is a handle the link ended under: DropBox (drop.go), so a
// LocalHost's box hears it as a drop, a RemoteHost's sends box.drop on
// (a fleet Manager's boxes are these, so the member's LocalHost hears the
// drop too), and a Box that is no Dropper is Closed.
func dropBox(b Box) { _ = DropBox(b) }

type hostServer struct {
	h    Host
	cfg  ServeHostConfig
	link Identity
	az   Authorizer
	ds   *Decisions

	mu      sync.Mutex
	handles map[string]*hostHandle
	next    int
}

type hostHandle struct {
	box Box
	srv *server
	who Identity
}

// forwarded is the call's via, when this link may carry one: a fleet
// manager's (Forwarded), which is the member's owner. Anything else that
// sends one is refused rather than ignored: a client that believed it
// acted as someone else must learn it did not.
func (s *hostServer) forwarded(v *forwardedCall) (*forwardedCall, error) {
	if v == nil {
		return nil, nil
	}
	if !s.forwarding() {
		return nil, fmt.Errorf("%w: only a fleet manager's link may forward a caller", ErrDenied)
	}
	return v, nil
}

// forwarding reports whether this link may forward callers: Forwarded, an
// owner link, and a securelink key's unless ForwardedAnyLink.
func (s *hostServer) forwarding() bool {
	return s.cfg.Forwarded && s.link.Owner && (s.link.Kind == SecureKey || s.cfg.ForwardedAnyLink)
}

// visibleBoxes is what of all who may read: every box for the owner, else
// its own. A session sees its own boxes: another's labels, spec, usage and
// workspaces are not its to read. host.list and host.capacity's Held both
// answer through it, so the two cannot disagree.
func visibleBoxes(who Identity, all []BoxInfo) []BoxInfo {
	if who.Owner {
		return all
	}
	var mine []BoxInfo
	for _, bi := range all {
		if bi.Owner == who.ID {
			mine = append(mine, bi)
		}
	}
	return mine
}

// who is the identity a call acts as.
func (s *hostServer) who(as string) (Identity, error) {
	if as == "" {
		return s.link, nil
	}
	if !s.link.Owner {
		return Identity{}, fmt.Errorf("%w: only the owner's link may act as a session", ErrDenied)
	}
	// Namespaced, so a session can never be mistaken for a link's
	// identity ("unix:<uid>"), whatever it is called.
	return Identity{ID: "session:" + as, Kind: SessionOf}, nil
}

type hostParams struct {
	As      string       `json:"as,omitempty"`
	Spec    *Spec        `json:"spec,omitempty"`
	ID      string       `json:"id,omitempty"`
	Handle  string       `json:"handle,omitempty"`
	Discard bool         `json:"discard,omitempty"`
	Apply   string       `json:"apply,omitempty"` // the client's token for host.apply
	Limits  Limits       `json:"limits,omitzero"`
	List    *ListOptions `json:"list,omitempty"`
	// Via is a fleet manager's forwarded caller (ServeHostConfig.Forwarded).
	Via *forwardedCall `json:"via,omitempty"`
	// ResubmitOf is the caller's Resubmitting(ctx): the denied request
	// this call refines, set on the served ctx (approvaldenied.go). A
	// claim the Authorizer checks, not a capability.
	ResubmitOf string `json:"resubmit_of,omitempty"`
	// The box.resource-* calls' (resourcehost.go): the resource's name, the
	// caller's params, a release's force, an acquire's TTL and NoWait, an
	// extension.
	Name   string            `json:"name,omitempty"`
	Params map[string]string `json:"params,omitempty"`
	Force  bool              `json:"force,omitempty"`
	TTL    time.Duration     `json:"ttl,omitempty"`
	NoWait bool              `json:"no_wait,omitempty"`
	Extend time.Duration     `json:"extend,omitempty"`
	// Medium is an acquire's data dir medium (ResourceAcquireOptions).
	Medium Medium `json:"medium,omitempty"`
	// Syscalls is a host.syscalls update (seccomphost.go).
	Syscalls *SyscallUpdate `json:"syscalls,omitempty"`
	// Profile is a host.profile update (profilehost.go).
	Profile *ProfileUpdate `json:"profile,omitempty"`
	// Move is a host.move's (move.go); Spec is the new box's.
	Move *moveParams `json:"move,omitempty"`
}

type openResult struct {
	Handle     string      `json:"handle"`
	Info       BoxInfo     `json:"info"`
	Resolution *Resolution `json:"resolution,omitempty"`
}

// applyParams are host.apply's: the host calling the client back with one
// pushed tree's changes, on Stream. The tar is a tree on the wire like
// tree.push's and tree.changes' (treewire.go): Encoding is "gzip" only when
// both ends offer tree.gzip, and the client bounds it by its own
// LinkOptions. It is the same tree in the other direction, often the
// bigger one (a build's output), so a plain tar here would give back on
// the way home what tree.push saved on the way out.
type applyParams struct {
	Token    string   `json:"token"`
	Stream   uint64   `json:"stream"`
	Where    TreeRef  `json:"where"`
	Deleted  []string `json:"deleted,omitempty"`
	Encoding string   `json:"encoding,omitempty"` // as treeParams.Encoding
	// Refused is the entries the host dropped from this tree's changes
	// before the tar was sent (RefusedOf: a profiled box's .git entries
	// and escaping links). The client hands them to Apply with the tar,
	// so its ApplyChangesWith reports them as it does in-process.
	Refused []RefusedChange `json:"refused,omitempty"`
}

// releaseResult is host.release's answer. A release that ran (it has a
// report: a dirty one above all) carries its error HERE, beside the report,
// because the wire's error frame has no result: sent as a frame, the one
// report that matters most (what a dirty release left) would be lost. A
// release that never ran (denied, a pushed tree with no Apply, an Apply
// that failed) is an error frame as before: there is no report to carry.
type releaseResult struct {
	Report CleanupReport `json:"report"`
	Error  *rpcError     `json:"error,omitempty"`
}

func (s *hostServer) handle(ctx context.Context, p *Peer, method string, raw json.RawMessage) (any, error) {
	if method == "box.call" {
		var in boxCall
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		hh := s.handleOf(in.Handle)
		if hh == nil {
			return nil, fmt.Errorf("isolation: handle %s: %w", in.Handle, ErrNotFound)
		}
		return hh.srv.handle(ctx, p, in.Method, in.Params)
	}
	if fn := s.cfg.Calls[method]; fn != nil && !strings.HasPrefix(method, "host.") && !strings.HasPrefix(method, "box.") {
		return fn(ctx, raw)
	}
	var in hostParams
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
	}
	who, err := s.who(in.As)
	if err != nil {
		return nil, err
	}
	via, err := s.forwarded(in.Via)
	if err != nil {
		return nil, err
	}
	link := s.link
	if via != nil {
		who, link = via.Who, via.Link
	}
	hctx := withLink(WithIdentity(ctx, who), link)
	if s.forwarding() {
		hctx = withVia(hctx, s.link)
	}
	if in.ResubmitOf != "" {
		hctx = Resubmitting(hctx, in.ResubmitOf)
	}
	switch method {
	case "host.drain":
		// A fleet manager's: the member takes no new box (ErrDraining),
		// and the ones it has run on until released (design §10a).
		if !who.Owner {
			return nil, fmt.Errorf("%w: host.drain is the owner's", ErrDenied)
		}
		dh, ok := s.h.(interface{ Drain(context.Context) error })
		if !ok {
			return nil, fmt.Errorf("%w: host.drain", ErrNotImplemented)
		}
		return nil, dh.Drain(hctx)
	case "host.reprobe":
		// The owner's only: it re-runs every probe, which starts throwaway
		// processes (bwrap's user-namespace check).
		if !who.Owner {
			return nil, fmt.Errorf("%w: host.reprobe is the owner's", ErrDenied)
		}
		var ps []Probe
		if rc, ok := s.h.(ContextReprober); ok {
			// A host that decides per call (a fleet member's session: its
			// HostAdmin grant and Ceiling) refuses with an error, not an
			// empty list a caller would read as "no driver".
			var err error
			if ps, err = rc.ReprobeContext(hctx); err != nil {
				return nil, err
			}
		} else if rp, ok := s.h.(interface{ Reprobe() []Probe }); ok {
			ps = rp.Reprobe()
		} else {
			return nil, fmt.Errorf("%w: host.reprobe", ErrNotImplemented)
		}
		if lh, ok := s.h.(*LocalHost); ok {
			lh.event(Event{Kind: "host.reprobe", Access: &Access{Who: who, Link: s.link, Op: "host.reprobe"}})
		}
		return ps, nil
	case "host.syscalls":
		// The box's holder for an update that tightens; the owner's, or
		// an OpSyscallsLoosen grant's, for one that loosens (the host's
		// UpdateSyscalls decides which).
		sh, ok := s.h.(syscallsHost)
		if !ok || in.Syscalls == nil {
			return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
		}
		return nil, sh.UpdateSyscalls(hctx, in.ID, *in.Syscalls)
	case "host.profile":
		// The box's holder for a tightening; a loosening is the
		// dimension's owner op (the host's UpdateProfile decides).
		ph, ok := s.h.(profileHost)
		if !ok || in.Profile == nil {
			return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
		}
		return nil, ph.UpdateProfile(hctx, in.ID, *in.Profile)
	case "host.taints", "host.clear-taint":
		// The owner's, or a grant's (OpTaintRead, OpTaintClear): a taint's
		// report names what was left on the machine (taintaccess.go).
		th, ok := s.h.(taintHost)
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
		}
		if method == "host.taints" {
			return s.taints(hctx, th, who)
		}
		return nil, s.clearTaint(hctx, th, who, in.ID)
	case "host.capacity":
		c, err := s.h.Capacity(hctx)
		if err != nil {
			return nil, err
		}
		// Held is boxes, filtered as host.list filters them: a Host's
		// Capacity (a LocalHost's, a fleet Manager's) holds every owner's.
		c.Held = visibleBoxes(who, c.Held)
		return c, nil
	case "host.health":
		h, err := s.h.Health(hctx)
		if err != nil || who.Owner {
			return h, err
		}
		// The owner's disk paths, caches and warnings are not another's.
		return h.Redacted(), nil
	case "host.endpoints":
		return s.h.Endpoints(hctx)
	case "host.resolve":
		if in.Spec == nil {
			return nil, errors.New("isolation: no spec")
		}
		return s.h.Resolve(hctx, *in.Spec)
	case "host.acquire":
		if in.Spec == nil {
			return nil, errors.New("isolation: no spec")
		}
		// The box outlives this call: the link's handles end it, not ctx.
		actx := withLink(WithIdentity(context.WithoutCancel(ctx), who), link)
		if s.forwarding() {
			actx = withVia(actx, s.link)
		}
		if via != nil && (len(via.Secrets) > 0 || len(via.SecretFiles) > 0) {
			actx = WithResolvedSecrets(actx, via.Secrets, via.SecretFiles)
		}
		b, res, err := s.h.Acquire(actx, *in.Spec)
		if err != nil {
			return nil, err
		}
		return s.keep(hctx, b, who, false, &res)
	case "host.open":
		b, err := s.h.Open(hctx, in.ID)
		if err != nil {
			return nil, err
		}
		return s.keep(hctx, b, who, false, nil)
	case "host.root":
		b, err := s.h.Root(hctx)
		if err != nil {
			return nil, err
		}
		return s.keep(hctx, b, who, true, nil)
	case "host.mcp", "host.mcp-list":
		return s.handleMCP(hctx, p, method, raw)
	case "host.list":
		var opts ListOptions
		if in.List != nil {
			opts = *in.List
		}
		all, err := s.h.List(hctx, opts)
		if err != nil {
			return nil, err
		}
		return visibleBoxes(who, all), nil
	case "host.release":
		opts := ReleaseOptions{Discard: in.Discard}
		if in.Apply != "" {
			opts.Apply = s.applyBack(ctx, p, in.Apply)
		}
		rep, err := s.h.Release(hctx, in.ID, opts)
		rep = rep.counted() // a Host outside this package may not count
		if !who.Owner {
			// What was left on the machine is the owner's to see.
			rep = rep.Redacted()
		}
		if err != nil && rep.Box == "" {
			return nil, err
		}
		out := releaseResult{Report: rep}
		if err != nil {
			out.Error = encodeErr(err)
		}
		return out, nil
	case "host.move":
		// The new box's manager-resolved secrets come as host.acquire's do
		// (a fleet Manager's move: fleet/profilemove.go).
		mctx := hctx
		if via != nil && (len(via.Secrets) > 0 || len(via.SecretFiles) > 0) {
			mctx = WithResolvedSecrets(hctx, via.Secrets, via.SecretFiles)
		}
		return s.move(ctx, mctx, p, who, in)
	case "host.resources":
		ih, ok := s.h.(ResourceInventoryHost)
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
		}
		return ih.ResourceInventory(hctx)
	case "box.resource-acquire", "box.resource-release", "box.resource-clean", "box.resources",
		"box.resource-extend", "box.resource-heartbeat":
		hh := s.handleOf(in.Handle)
		if hh == nil {
			return nil, fmt.Errorf("isolation: handle %s: %w", in.Handle, ErrNotFound)
		}
		// Decided as the handle's opener, as its scope's calls are; the
		// host gates each (OpHostResource). Its link is the opener's too:
		// the forwarded caller's on a fleet manager's link (keep recorded
		// it), with the manager's as Via, not the manager's own link.
		link := s.link
		if hh.srv.cfg.link != nil {
			link = *hh.srv.cfg.link
		}
		rctx := withLink(WithIdentity(ctx, hh.who), link)
		if hh.srv.cfg.via != nil {
			rctx = withVia(rctx, *hh.srv.cfg.via)
		}
		switch method {
		case "box.resource-acquire":
			return hh.box.AcquireResource(rctx, in.Name, ResourceAcquireOptions{Params: in.Params, TTL: in.TTL, NoWait: in.NoWait, Medium: in.Medium})
		case "box.resource-release":
			return nil, hh.box.ReleaseResource(rctx, in.Name, ResourceReleaseOptions{Force: in.Force})
		case "box.resource-clean":
			return nil, hh.box.CleanResource(rctx, in.Name)
		case "box.resources":
			return hh.box.Resources(rctx)
		case "box.resource-extend":
			at, err := hh.box.ExtendResource(rctx, in.Name, in.Extend)
			return map[string]time.Time{"expires": at}, err
		default:
			return nil, hh.box.HeartbeatResources(rctx)
		}
	case "box.info", "box.close", "box.drop", "box.setlimits", "box.usage":
		hh := s.handleOf(in.Handle)
		if hh == nil {
			if method == "box.close" || method == "box.drop" {
				return nil, nil
			}
			return nil, fmt.Errorf("isolation: handle %s: %w", in.Handle, ErrNotFound)
		}
		// box.info and box.usage are not gated: they read the box the
		// handle's opener was let open, and open's answer is its BoxInfo
		// already (info is that again, current; usage is its counters).
		// box.setlimits CHANGES the box: a Sideways opener (granted open
		// on another's box) could shrink its memory to an OOM, so it is
		// its own op, decided as the box's other calls are (the owner's
		// is not Sideways; anyone else's goes to the Authorizer).
		switch method {
		case "box.info":
			return hh.box.Info(hctx)
		case "box.usage":
			return hh.box.Usage(hctx)
		case "box.setlimits":
			// Decided by direction (limits.go): a raise is its own op,
			// with the per-field from/to on TargetLabels, measured from
			// the limits the box has now; the host that owns the box
			// refuses it if they changed before it lands.
			info, err := hh.box.Info(hctx)
			if err != nil {
				return nil, err
			}
			cur := info.Limits
			if cur.IsZero() {
				cur = info.Spec.Limits // a Box that does not report its current ones
			}
			cs, raise, err := limitChanges(cur, in.Limits)
			if err != nil {
				return nil, err
			}
			if err := hh.srv.gate(hctx, p, limitsOp(raise), in.Limits.String(), func(a *Access) {
				a.TargetLabels = limitLabels(a.TargetLabels, cs)
			}); err != nil {
				return nil, err
			}
			return nil, hh.box.SetLimits(withLimitsDecided(hctx, cur), in.Limits)
		default:
			s.mu.Lock()
			delete(s.handles, in.Handle)
			s.mu.Unlock()
			if method == "box.drop" {
				// A drop the client relays (a fleet Manager whose own
				// client's link ended): what this link ending under the
				// handle would do. Not gated, as box.close is not: the
				// caller could end its link and get the same.
				return nil, DropBox(hh.box)
			}
			return nil, hh.box.Close()
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
}

func (s *hostServer) handleOf(id string) *hostHandle {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handles[id]
}

// keep serves b as a handle on this link, decided as who.
func (s *hostServer) keep(ctx context.Context, b Box, who Identity, root bool, res *Resolution) (openResult, error) {
	info, err := b.Info(ctx)
	if err != nil {
		_ = b.Close()
		return openResult{}, err
	}
	cfg := ServeConfig{Scope: b, Tree: b, Box: info.ID, Owner: info.Owner, Root: root, Hostname: info.Hostname,
		Labels: info.Spec.Labels, Guarantees: info.Provided.Guarantees, Provided: &info.Provided,
		Authorizer: s.az, Decisions: s.ds, Events: s.cfg.Events, ws: boxWorkspaces{b}}
	if l := linkFrom(ctx); l != s.link {
		cfg.link = &l // a forwarded caller's: the handle's calls name it
	}
	if v := viaFrom(ctx); v != (Identity{}) {
		cfg.via = &v // the manager's link: the handle's calls name it as Via
	}
	w := who
	s.mu.Lock()
	s.next++
	id := "h" + strconv.Itoa(s.next)
	s.handles[id] = &hostHandle{box: b, srv: newServer(cfg, &w), who: who}
	s.mu.Unlock()
	return openResult{Handle: id, Info: info, Resolution: res}, nil
}

// RemoteHostOptions configures a RemoteHost.
type RemoteHostOptions struct {
	// As is the session calls act as when ctx names none (WithSession).
	As string
	// OnBoxGone is told when a reconnect finds a box released (its Box
	// then returns ErrGone).
	OnBoxGone func(id string)
	// OnReconnect is told after each redial and reopen.
	OnReconnect func()
	// NoRedial: the first drop is final (aw4: its daemon owns reconnect,
	// one layer per link). Every box then returns ErrGone, and OnBoxGone
	// is told for each; the host's own calls fail with the dropped link's
	// error. The boxes themselves live on at the host, per their orphan
	// timers, for a NEW RemoteHost to Open.
	NoRedial bool
	// Link is this end's link limits (link.go): its stream window and the
	// most a tree it fetches (Changes) or is given back at Release (Apply)
	// may unpack. An invalid value is an error at NewRemoteHost, before
	// any dial.
	Link LinkOptions
	// Name is the host as errors name it (mcpmgr.HostUnavailableError.Host).
	Name string
	// Forward sends each call's caller (IdentityFrom and LinkFrom of its
	// ctx) in the call's via envelope, and a host.acquire's
	// WithResolvedSecrets values: a fleet Manager's link to a member, whose
	// ServeHost (ServeHostConfig.Forwarded) decides and records the call as
	// that caller. A ctx whose IdentityFrom is the zero Identity, with no
	// values, sends none: the call is the forwarder's own, as its link's
	// owner. Set it on a link to a host that
	// trusts you to name callers; any other refuses every forwarded call.
	Forward bool
	// Calls answers the far end's calls by method, beside host.apply and
	// the exposures': a fleet member's member.hello, host.drained and
	// host.preempt to its manager. An unlisted method is ErrNotImplemented.
	Calls map[string]func(ctx context.Context, params json.RawMessage) (any, error)
}

// RemoteHost is a Host over a link it redials.
type RemoteHost struct {
	dial func(context.Context) (io.ReadWriteCloser, error)
	opts RemoteHostOptions
	ctx  context.Context
	stop context.CancelFunc
	mux  *clientMux

	mu      sync.Mutex
	p       *Peer
	up      chan struct{} // closed while connected
	boxes   map[*remoteBox]bool
	applies map[string]func(TreeRef, io.Reader, []string) error
	closed  bool
}

// NewRemoteHost dials and handshakes; later drops are redialed.
func NewRemoteHost(ctx context.Context, dial func(context.Context) (io.ReadWriteCloser, error), opts RemoteHostOptions) (*RemoteHost, error) {
	if err := opts.Link.check(); err != nil {
		return nil, fmt.Errorf("RemoteHostOptions.Link: %w", err)
	}
	hctx, stop := context.WithCancel(context.Background())
	rh := &RemoteHost{dial: dial, opts: opts, ctx: hctx, stop: stop, mux: newClientMux(),
		boxes: map[*remoteBox]bool{}, applies: map[string]func(TreeRef, io.Reader, []string) error{}}
	p, err := rh.connect(ctx)
	if err != nil {
		stop()
		return nil, err
	}
	rh.p = p
	go rh.watch(p)
	return rh, nil
}

func (rh *RemoteHost) connect(ctx context.Context) (*Peer, error) {
	rw, err := rh.dial(ctx)
	if err != nil {
		return nil, err
	}
	pc := newPeerConfig(rh.opts.Link)
	pc.hostErrs = true // a host peer: its typed errors are decoded
	return dialPeer(ctx, rw, rh.handle, pc)
}

// handle serves the host's callbacks: an exposure's connection, an Apply.
func (rh *RemoteHost) handle(ctx context.Context, p *Peer, method string, raw json.RawMessage) (any, error) {
	if fn := rh.opts.Calls[method]; fn != nil && method != "host.apply" {
		return fn(ctx, raw)
	}
	if method != "host.apply" {
		return rh.mux.handle(ctx, p, method, raw)
	}
	var in applyParams
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	rh.mu.Lock()
	fn := rh.applies[in.Token]
	rh.mu.Unlock()
	st := p.AcceptStream(in.Stream, false)
	defer st.Close()
	if fn == nil {
		return nil, fmt.Errorf("isolation: apply %s: %w", in.Token, ErrNotFound)
	}
	if err := checkEncoding(in.Encoding); err != nil {
		return nil, err
	}
	// This end's limits, whatever the host sent: Apply sees only a tar
	// that was decoded and checked entry by entry (treewire.go).
	tr, err := treeReader(st, in.Encoding, p.cfg.link)
	if err != nil {
		return nil, err
	}
	err = fn(in.Where, withRefused(tr, in.Refused), in.Deleted)
	if lerr := tr.limitErr(); lerr != nil {
		return nil, lerr // the cause; Apply's error only quotes it
	}
	return nil, err
}

// watch redials when p drops, with jittered backoff, then reopens every box.
func (rh *RemoteHost) watch(p *Peer) {
	<-p.Done()
	if rh.opts.NoRedial {
		rh.mu.Lock()
		bs := make([]*remoteBox, 0, len(rh.boxes))
		for b := range rh.boxes {
			bs = append(bs, b)
		}
		rh.boxes = map[*remoteBox]bool{}
		rh.mu.Unlock()
		for _, b := range bs {
			b.conn.Store(&scopeConn{p: p, err: goneError{b.id}})
			if rh.opts.OnBoxGone != nil {
				rh.opts.OnBoxGone(b.id)
			}
		}
		return
	}
	delay := time.Second
	for {
		rh.mu.Lock()
		closed := rh.closed
		rh.mu.Unlock()
		if closed {
			return
		}
		ctx, cancel := context.WithTimeout(rh.ctx, 30*time.Second)
		np, err := rh.connect(ctx)
		cancel()
		if err == nil {
			rh.mu.Lock()
			rh.p = np
			bs := make([]*remoteBox, 0, len(rh.boxes))
			for b := range rh.boxes {
				bs = append(bs, b)
			}
			rh.mu.Unlock()
			for _, b := range bs {
				b.reopen(np)
			}
			if rh.opts.OnReconnect != nil {
				rh.opts.OnReconnect()
			}
			go rh.watch(np)
			return
		}
		t := time.NewTimer(delay + time.Duration(rand.Int64N(int64(delay)/5+1)))
		select {
		case <-rh.ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		delay = min(delay*2, 30*time.Second)
	}
}

func (rh *RemoteHost) peer() *Peer {
	rh.mu.Lock()
	defer rh.mu.Unlock()
	return rh.p
}

func (rh *RemoteHost) as(ctx context.Context) string {
	if s, ok := ctx.Value(sessionKey{}).(string); ok {
		return s
	}
	return rh.opts.As
}

// via is ctx's caller for the envelope (RemoteHostOptions.Forward), or nil.
func (rh *RemoteHost) via(ctx context.Context) *forwardedCall {
	if !rh.opts.Forward {
		return nil
	}
	who, link := IdentityFrom(ctx), linkFrom(ctx)
	env, files := resolvedSecretsFrom(ctx)
	// No caller, and no values: the forwarder's own call. A ctx that set
	// the zero Identity over a link's is one (fleet's own calls).
	if who == (Identity{}) && len(env) == 0 && len(files) == 0 {
		return nil
	}
	return &forwardedCall{Who: who, Link: link, Secrets: env, SecretFiles: files}
}

func (h hostParams) setSpec(s *Spec) hostParams        { h.Spec = s; return h }
func (h hostParams) setID(id string) hostParams        { h.ID = id; return h }
func (h hostParams) setList(l *ListOptions) hostParams { h.List = l; return h }

// params is a host call's envelope for ctx: its session and, forwarding,
// its caller.
func (rh *RemoteHost) params(ctx context.Context) hostParams {
	return hostParams{As: rh.as(ctx), Via: rh.via(ctx), ResubmitOf: ResubmitOf(ctx)}
}

// Drain asks the host to take no new box (host.drain: the owner's; a fleet
// member answers it, design §10a). Its boxes run on until released.
func (rh *RemoteHost) Drain(ctx context.Context) error {
	return rh.call(ctx, "host.drain", rh.params(ctx), nil)
}

// call is one host.* call on the current link: a link that drops under
// it is a *mcpmgr.HostUnavailableError naming the host (RemoteHostOptions.Name),
// on every call path, so a caller tells "the host is unreachable" from
// "the box or call is closed" the same way an MCP call does.
func (rh *RemoteHost) call(ctx context.Context, method string, in, out any) error {
	p := rh.peer()
	if err := p.Call(ctx, method, in, out); err != nil {
		return rh.unavailable(p, err)
	}
	return nil
}

// Peer is the link's current peer: for a far end's own calls beyond the
// Host methods (a fleet manager's, on a member's link).
func (rh *RemoteHost) Peer() *Peer { return rh.peer() }

func (rh *RemoteHost) Capacity(ctx context.Context) (Capacity, error) {
	var out Capacity
	return out, rh.call(ctx, "host.capacity", rh.params(ctx), &out)
}

// ContextReprober is a served Host's host.reprobe with the call's ctx
// (its caller, and Via on a fleet link) and an error: ServeHost prefers it
// to a bare Reprobe() []Probe, so a host that gates the act can refuse it.
type ContextReprober interface {
	ReprobeContext(ctx context.Context) ([]Probe, error)
}

// Reprobe asks the host to run every probe again (the owner's link only:
// ErrDenied otherwise), for a doctor on a long-lived remote host agent.
func (rh *RemoteHost) Reprobe(ctx context.Context) ([]Probe, error) {
	var out []Probe
	return out, rh.call(ctx, "host.reprobe", rh.params(ctx), &out)
}

// ResourceInventory is host.resources: each registration's slots at the
// host.
func (rh *RemoteHost) ResourceInventory(ctx context.Context) ([]ResourceInventory, error) {
	var out []ResourceInventory
	return out, rh.call(ctx, "host.resources", hostParams{As: rh.as(ctx)}, &out)
}

func (rh *RemoteHost) Health(ctx context.Context) (Health, error) {
	var out Health
	return out, rh.call(ctx, "host.health", rh.params(ctx), &out)
}

func (rh *RemoteHost) Endpoints(ctx context.Context) ([]EndpointInfo, error) {
	var out []EndpointInfo
	return out, rh.call(ctx, "host.endpoints", rh.params(ctx), &out)
}

func (rh *RemoteHost) Resolve(ctx context.Context, spec Spec) (Resolution, error) {
	var out Resolution
	return out, rh.call(ctx, "host.resolve", rh.params(ctx).setSpec(&spec), &out)
}

func (rh *RemoteHost) Acquire(ctx context.Context, spec Spec) (Box, Resolution, error) {
	var out openResult
	p := rh.peer()
	if err := p.Call(ctx, "host.acquire", rh.params(ctx).setSpec(&spec), &out); err != nil {
		return nil, Resolution{}, rh.unavailable(p, err)
	}
	var res Resolution
	if out.Resolution != nil {
		res = *out.Resolution
	}
	return rh.track(p, out, rh.as(ctx), false), res, nil
}

func (rh *RemoteHost) Open(ctx context.Context, id string) (Box, error) {
	var out openResult
	p := rh.peer()
	if err := p.Call(ctx, "host.open", rh.params(ctx).setID(id), &out); err != nil {
		return nil, rh.unavailable(p, err)
	}
	return rh.track(p, out, rh.as(ctx), false), nil
}

func (rh *RemoteHost) Root(ctx context.Context) (Box, error) {
	var out openResult
	p := rh.peer()
	if err := p.Call(ctx, "host.root", rh.params(ctx), &out); err != nil {
		return nil, rh.unavailable(p, err)
	}
	return rh.track(p, out, rh.as(ctx), true), nil
}

func (rh *RemoteHost) List(ctx context.Context, opts ListOptions) ([]BoxInfo, error) {
	var out []BoxInfo
	return out, rh.call(ctx, "host.list", rh.params(ctx).setList(&opts), &out)
}

// Release runs opts.Apply HERE: the host calls back with each pushed
// tree's changes, and an Apply error keeps the box. The tar Apply reads is
// bounded by RemoteHostOptions.Link: over it, the read fails with
// ErrTreeLimit, Release returns it and the box is kept.
func (rh *RemoteHost) Release(ctx context.Context, id string, opts ReleaseOptions) (CleanupReport, error) {
	in := rh.params(ctx)
	in.ID, in.Discard = id, opts.Discard
	if opts.Apply != nil && !opts.Discard {
		in.Apply = crand.Text()
		rh.mu.Lock()
		rh.applies[in.Apply] = opts.Apply
		rh.mu.Unlock()
		defer func() { rh.mu.Lock(); delete(rh.applies, in.Apply); rh.mu.Unlock() }()
	}
	var out releaseResult
	if err := rh.call(ctx, "host.release", in, &out); err != nil {
		return CleanupReport{}, err
	}
	if out.Error != nil {
		return out.Report, decodeErr(out.Error)
	}
	return out.Report, nil
}

// Taints is the host's tainted boxes with their reports. The owner reads
// every one whole; anyone else what the host's Authorizer grants it: the
// boxes it may clear (OpTaintClear) whole, every other one Redacted when
// it may read (OpTaintRead), and ErrDenied with neither.
func (rh *RemoteHost) Taints(ctx context.Context) ([]Taint, error) {
	var out []Taint
	return out, rh.call(ctx, "host.taints", rh.params(ctx), &out)
}

// ClearTaint clears box's taint at the host: a person's act, the owner's
// or one the Authorizer grants OpTaintClear on box (ErrDenied otherwise).
// The host records it as host.taint-cleared, with who.
func (rh *RemoteHost) ClearTaint(ctx context.Context, box string) error {
	return rh.call(ctx, "host.clear-taint", rh.params(ctx).setID(box), nil)
}

// Close ends the link and stops redialing. The boxes are not released:
// at the host their open handles are DROPPED with the link (not closed:
// a box without Spec.Reattach has its jobs killed; Close each Box first
// to keep them), and their orphan timers decide.
func (rh *RemoteHost) Close() error {
	rh.mu.Lock()
	rh.closed = true
	p := rh.p
	rh.mu.Unlock()
	rh.stop()
	return p.Close()
}

var _ Host = (*RemoteHost)(nil)

func (rh *RemoteHost) track(p *Peer, out openResult, as string, root bool) *remoteBox {
	b := &remoteBox{rh: rh, id: out.Info.ID, as: as, root: root}
	b.RemoteScope = &RemoteScope{mux: rh.mux}
	b.conn.Store(&scopeConn{p: p, handle: out.Handle})
	rh.mu.Lock()
	rh.boxes[b] = true
	rh.mu.Unlock()
	return b
}

// remoteBox is a Box over a RemoteHost: its Scope is a RemoteScope whose
// link and handle the host swaps on a reconnect.
type remoteBox struct {
	*RemoteScope
	rh   *RemoteHost
	id   string
	as   string
	root bool

	wsMu sync.Mutex
	wss  map[string]*remoteWorkspace // one value per name (workspaces.go)
}

// reopen takes a new handle on p after a redial, or marks the box gone.
func (b *remoteBox) reopen(p *Peer) {
	method, in := "host.open", hostParams{As: b.as, ID: b.id}
	if b.root {
		method = "host.root"
	}
	var out openResult
	err := p.Call(b.rh.ctx, method, in, &out)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			b.conn.Store(&scopeConn{p: p, err: goneError{b.id}})
			b.rh.mu.Lock()
			delete(b.rh.boxes, b)
			b.rh.mu.Unlock()
			if b.rh.opts.OnBoxGone != nil {
				b.rh.opts.OnBoxGone(b.id)
			}
			return
		}
		b.conn.Store(&scopeConn{p: p, err: err})
		return
	}
	b.conn.Store(&scopeConn{p: p, handle: out.Handle})
}

func (b *remoteBox) ID() string { return b.id }

// MCP is the box's server over this link, with the host's reach in its
// errors: when the link to the host is down, opening the server and every
// read or write on an open one is a *mcpmgr.HostUnavailableError naming the host
// (RemoteHostOptions.Name). There is no fallback: the client never
// connects to the server itself, so a host it cannot reach is a server it
// cannot use (design §13).
func (b *remoteBox) MCP(ctx context.Context, name string) (MCPConn, error) {
	c := b.c()
	conn, err := b.RemoteScope.MCP(ctx, name)
	if err != nil {
		return MCPConn{}, b.rh.unavailable(c.p, err)
	}
	if conn.Stdio != nil {
		conn.Stdio = &hostStdio{rwc: conn.Stdio, rh: b.rh, p: c.p}
	}
	if dial := conn.Dial; dial != nil {
		conn.Dial = func(ctx context.Context) (Conn, error) {
			p := b.c().p
			cn, err := dial(ctx)
			if err != nil {
				return nil, b.rh.unavailable(p, err)
			}
			return cn, nil
		}
	}
	return conn, nil
}

// unavailable is err as a *mcpmgr.HostUnavailableError when it is the link to the
// host going down (p's own ErrClosed, or p is done), else err. A far end's
// ErrClosed (a box that closed) arrives as a decoded remote error, not the
// sentinel itself, so it stays what it is.
func (rh *RemoteHost) unavailable(p *Peer, err error) error {
	down := err == ErrClosed
	if !down && p != nil {
		select {
		case <-p.Done():
			down = true
		default:
		}
	}
	if !down {
		return err
	}
	return &mcpmgr.HostUnavailableError{Host: rh.opts.Name, Err: err}
}

// hostStdio is a relayed server's stream whose errors say when the host
// went away: a link that drops fails every stream on it with ErrClosed
// (Peer.fail), which is the host being unreachable, not the server ending.
type hostStdio struct {
	rwc    io.ReadWriteCloser
	rh     *RemoteHost
	p      *Peer
	closed atomic.Bool
}

func (h *hostStdio) wrap(err error) error {
	if err == nil || h.closed.Load() || errors.Is(err, io.EOF) {
		return err
	}
	return h.rh.unavailable(h.p, err)
}

func (h *hostStdio) Read(b []byte) (int, error) {
	n, err := h.rwc.Read(b)
	return n, h.wrap(err)
}

func (h *hostStdio) Write(b []byte) (int, error) {
	n, err := h.rwc.Write(b)
	return n, h.wrap(err)
}

func (h *hostStdio) Close() error {
	h.closed.Store(true)
	return h.rwc.Close()
}

// Exec is the box's exec with the host's reach in its errors: a link that
// drops under the exec (before it starts, while it runs, or under a
// Signal) is a *mcpmgr.HostUnavailableError naming the host, as every host call
// and MCP stream on the link already was, so a caller tells "the host is
// unreachable" from the command's own end by type (aw4's review, item 4),
// where it got the bare ErrClosed.
func (b *remoteBox) Exec(ctx context.Context, spec ExecSpec) (Process, error) {
	p := b.c().p
	proc, err := b.RemoteScope.Exec(ctx, spec)
	if err != nil {
		return nil, b.rh.unavailable(p, err)
	}
	return &hostProc{Process: proc, rh: b.rh, p: p}, nil
}

// hostProc is a Process over a host link whose link errors say so.
type hostProc struct {
	Process
	rh *RemoteHost
	p  *Peer
}

func (h *hostProc) wrap(err error) error {
	if err == nil {
		return nil
	}
	return h.rh.unavailable(h.p, err)
}

func (h *hostProc) Wait() (ExitStatus, error) {
	st, err := h.Process.Wait()
	return st, h.wrap(err)
}

func (h *hostProc) Signal(sig syscall.Signal) error { return h.wrap(h.Process.Signal(sig)) }
func (h *hostProc) Resize(size PtySize) error       { return h.wrap(h.Process.Resize(size)) }
func (h *hostProc) Background(name string) error    { return h.wrap(h.Process.Background(name)) }
func (h *hostProc) Detach() error                   { return h.wrap(h.Process.Detach()) }

func (b *remoteBox) hostCall(ctx context.Context, method string, in hostParams, out any) error {
	c := b.c()
	if c.err != nil {
		return c.err
	}
	in.Handle = c.handle
	if err := c.p.Call(ctx, method, in, out); err != nil {
		return b.rh.unavailable(c.p, err)
	}
	return nil
}

func (b *remoteBox) Info(ctx context.Context) (BoxInfo, error) {
	var out BoxInfo
	return out, b.hostCall(ctx, "box.info", hostParams{}, &out)
}

func (b *remoteBox) Usage(ctx context.Context) (Usage, error) {
	var out Usage
	return out, b.hostCall(ctx, "box.usage", hostParams{}, &out)
}

func (b *remoteBox) SetLimits(ctx context.Context, l Limits) error {
	return b.hostCall(ctx, "box.setlimits", hostParams{Limits: l}, nil)
}

// AcquireResource is box.resource-acquire: the facts come back without
// Secrets (they never cross a link to a client).
func (b *remoteBox) AcquireResource(ctx context.Context, name string, opts ResourceAcquireOptions) (ResourceFacts, error) {
	var out ResourceFacts
	return out, b.hostCall(ctx, "box.resource-acquire", hostParams{Name: name, Params: opts.Params, TTL: opts.TTL, NoWait: opts.NoWait, Medium: opts.Medium}, &out)
}
func (b *remoteBox) ReleaseResource(ctx context.Context, name string, opts ResourceReleaseOptions) error {
	return b.hostCall(ctx, "box.resource-release", hostParams{Name: name, Force: opts.Force}, nil)
}
func (b *remoteBox) CleanResource(ctx context.Context, name string) error {
	return b.hostCall(ctx, "box.resource-clean", hostParams{Name: name}, nil)
}
func (b *remoteBox) Resources(ctx context.Context) ([]HeldResource, error) {
	var out []HeldResource
	return out, b.hostCall(ctx, "box.resources", hostParams{}, &out)
}
func (b *remoteBox) ExtendResource(ctx context.Context, name string, d time.Duration) (time.Time, error) {
	var out struct {
		Expires time.Time `json:"expires"`
	}
	err := b.hostCall(ctx, "box.resource-extend", hostParams{Name: name, Extend: d}, &out)
	return out.Expires, err
}
func (b *remoteBox) HeartbeatResources(ctx context.Context) error {
	return b.hostCall(ctx, "box.resource-heartbeat", hostParams{}, nil)
}

func (b *remoteBox) Publish(ctx context.Context, p Publish) (Endpoint, error) {
	return Endpoint{}, fmt.Errorf("isolation: publish: %w", ErrNotImplemented)
}
func (b *remoteBox) Unpublish(ctx context.Context, name string) error {
	return fmt.Errorf("isolation: unpublish: %w", ErrNotImplemented)
}
func (b *remoteBox) Endpoints(ctx context.Context) ([]EndpointInfo, error) { return nil, nil }

// Close detaches this handle (the box lives on, per its orphan timer).
func (b *remoteBox) Close() error {
	b.rh.mu.Lock()
	delete(b.rh.boxes, b)
	b.rh.mu.Unlock()
	err := b.hostCall(context.Background(), "box.close", hostParams{}, nil)
	if errors.Is(err, ErrGone) {
		return nil
	}
	return err
}

// Drop detaches this handle as a drop (Dropper): box.drop, so the host
// that serves the box does what its link ending under the handle would
// (a LocalHost: jobs killed unless Spec.Reattach), while this link, and
// every other handle on it, lives on. A fleet Manager's boxes are these:
// it is how a drop at a ServeHost serving a Manager reaches the member.
func (b *remoteBox) Drop() error {
	b.rh.mu.Lock()
	delete(b.rh.boxes, b)
	b.rh.mu.Unlock()
	err := b.hostCall(context.Background(), "box.drop", hostParams{}, nil)
	if errors.Is(err, ErrGone) {
		return nil
	}
	return err
}

var (
	_ Box     = (*remoteBox)(nil)
	_ Dropper = (*remoteBox)(nil)
)
