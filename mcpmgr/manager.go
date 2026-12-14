package mcpmgr

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// secretFilePlaceholder is the literal token substituted in an MCP
// config's Args/Env with the path of the rendered 0600 secret file.
const secretFilePlaceholder = "{{secret_file}}"

// How we identify in the initialize handshake. Servers log this and a few
// gate behaviour on it. It names the LIBRARY, not the host: this used to say
// "autowork3", which meant every consumer of the package announced itself as
// somebody else's daemon.
const (
	clientName    = "agentkit-mcpmgr"
	clientVersion = "0"
)

// MCPConfig holds the configuration for an MCP server connection.
//
// Scope:
//   - ""        — backwards-compat default, treated as "project"
//   - "project" — one shared instance per integration, spawned at
//     daemon boot. Use when the MCP server is workspace-
//     agnostic OR indexes the project's canonical
//     repo_path.
//   - "thread"  — one instance per (integration, thread) pair,
//     spawned lazily when the thread's first dev session
//     activates. The Args list may contain
//     "{{worktree_root}}" placeholders that the
//     scheduler substitutes with the thread's worktree
//     directory at spawn time. Tears down on thread
//     close. Use for per-workspace indexers (poly-lsp-mcp
//     and friends) where each thread has its own
//     worktree.
type MCPConfig struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
	Env     []string `json:"env"`
	Timeout int      `json:"timeout"` // seconds, default 30
	Scope   string   `json:"scope"`

	// ClientCapabilities is the capabilities object sent in initialize, for
	// what the host will answer: {"roots":{"listChanged":true}} with a
	// RequestHandler that serves roots/list. Nil or empty sends {} as
	// before. Declaring a capability without a handler for it makes the
	// server's requests fail with -32601.
	ClientCapabilities map[string]any `json:"clientCapabilities,omitempty"`

	// MaxFrameBytes caps one frame from this server: a stdio line, an HTTP
	// JSON body, an SSE line, one SSE event's data (framecap.go). 0 takes
	// the Manager's (SetMaxFrameBytes), whose 0 is DefaultMaxFrameBytes
	// (256 MiB). Over it, a stdio server's connection is closed and torn
	// down; an HTTP request fails alone. Either way the error is a
	// *FrameTooLargeError (errors.Is ErrFrameTooLarge). Raise it for a
	// trusted server whose results are bigger. It caps each request's
	// frames, not the connection: concurrent HTTP requests each read under
	// their own (framecap.go).
	MaxFrameBytes int64 `json:"maxFrameBytes,omitempty"`

	// URL selects the Streamable HTTP transport (http.go) instead of
	// spawning Command. Headers go on every request — Authorization: Bearer
	// <token> for a server that takes a static token. A redirect is an
	// error, never followed; an http:// URL that is not loopback is refused
	// when the request would carry Headers or an Authorization (httpsafe.go).
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`

	// Host names the paired host that OWNS this server: one that is only
	// reachable or only authenticatable from another machine (corp VPN, an
	// OAuth flow needing a browser). With Host set the server is
	// host-routed — the manager registers the host with RegisterHost and the
	// engine reaches the server through it, never locally: Command is not
	// spawned and URL is not dialed, whatever they hold. URL stays the
	// server's address, as information for the host. An unreachable owner
	// fails the start with an *HostUnavailableError (errors.Is
	// ErrHostUnavailable) rather than connecting some other way. See host.go.
	//
	// The seam is engine→host only. This side holds no connection to the
	// server, so a host-routed server pushes nothing: its notifications and
	// its server→client requests are dropped, and neither
	// Manager.SetNotificationHandler nor Manager.SetRequestHandler reaches
	// it. A challenge from such a server (a 401, or a 403 with
	// WWW-Authenticate) is reported by the host too, as an
	// *UnauthorizedError coming out of HostConn.Call: the engine holds no
	// wire to read one off, and OnUnauthorized below does not run for it.
	// What the engine does with that report is publish mcp.auth-needed
	// naming the server and the host, run the MCPAuth the owning host
	// registered (RegisterMCPAuth), and publish mcp.auth-done. See
	// hostauth.go. The frame cap applies to what HostConn.Call returns, and
	// a done ctx returns at once; bounding the read itself and telling the
	// server a call was cancelled are the host's (HostConn).
	Host string `json:"host,omitempty"`

	// Authorization, when set, is called before every HTTP request and its
	// return value is sent as the Authorization header ("Bearer <token>"),
	// replacing any in Headers; "" sends none. It is called often and from
	// several goroutines: cache the token, and return quickly. An error
	// fails the request. Not serialized — a host sets it in code.
	Authorization func(ctx context.Context) (string, error) `json:"-"`
	// OnUnauthorized, when set, runs when a request gets HTTP 401, with the
	// response's WWW-Authenticate header (resource_metadata in it starts
	// RFC 9728 discovery — see mcpauth). It should refresh or obtain the
	// token that Authorization returns; the request is then retried once.
	// A second 401, or no hook, fails with an *UnauthorizedError
	// (errors.Is ErrUnauthorized). Concurrent 401s run it one at a time,
	// and not at all when Authorization already returns a value different
	// from the one that failed. Not serialized.
	OnUnauthorized func(ctx context.Context, wwwAuthenticate string) error `json:"-"`
	// OnStderr, when set, gets each line a spawned server writes on stderr,
	// as it writes it: from the spawn on, through the handshake and for the
	// life of the process (ServerStderr only has the tail of a server that
	// finished its handshake). It runs on the stderr reader's goroutine, so
	// it hands off and returns; blocking it stalls the server's stderr pipe.
	// Blank lines are skipped and long ones cut, as in the tail.
	OnStderr func(line string) `json:"-"`

	// SecretRef names a row in the secrets table whose plaintext is a
	// JSON object (a flat KV map). When set, spawn() resolves it,
	// renders it to SecretFormat, writes it to a per-server 0600 temp
	// file, and substitutes the literal token {{secret_file}} in every
	// Args and Env entry with that file's path. No secret value ever
	// lands in Args/Env directly — only the file path. Carried in the
	// integration's JSONB config (type=mcp); no schema column.
	SecretRef string `json:"secret_ref"`
	// SecretFormat selects the on-disk encoding of the rendered secret
	// file: one of env|properties|json. Only consulted when SecretRef is
	// set. A server wanting YAML takes json — YAML 1.2 is a superset of
	// JSON.
	SecretFormat string `json:"secret_format"`
}

// MCPTool represents a tool discovered from an MCP server.
type MCPTool struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	InputSchema map[string]interface{} `json:"inputSchema"`
	ServerID    string                 `json:"server_id"`
	// OutputSchema and Annotations are tools/list's outputSchema and
	// annotations exactly as the server sent them (nil when absent). Not
	// normalized: a host decides what readOnlyHint or an output shape means.
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
}

// MCPServer wraps a connected MCP client.
type MCPServer struct {
	Config MCPConfig
	client mcpClient
	Tools  []MCPTool
	// Capabilities is what the server declared in the handshake: "tools",
	// "resources", "prompts", … — a client asks only for what is there.
	Capabilities map[string]any
	// Info is what the server said about itself in the handshake.
	Info     ServerInfo
	ready    chan struct{}
	readyErr error
	// secretDir is the per-server temp directory holding the rendered
	// 0600 secret file (empty when SecretRef is unset). Teardown
	// (Close / StopServer / StopThreadServers + the delete+replace
	// branches in StartServer / StartThreadServer) os.RemoveAll's it so
	// app-password files don't leak across restarts.
	secretDir string
	// stderr is the bounded tail of what the process wrote to stderr — the
	// only place a server that refuses to run explains why. See stderr.go.
	stderr *stderrTail
}

// Manager manages MCP server connections, both project-scoped
// (one shared instance per integration) and thread-scoped (one
// instance per (integration, thread) pair). Thread-scoped servers
// are what makes a per-thread editor MCP work: each thread's
// poly-lsp-mcp indexes only that thread's worktree, so file
// operations stay single-threaded within a thread (the dev-lane
// lock already serializes Turns) while threads make progress
// independently.
//
// Key conventions:
//   - servers[cfg.ID]                  — project-scoped, started at boot
//   - threadServers[integID][threadID] — thread-scoped, started lazily
//     when the first dev session for the thread activates
type Manager struct {
	mu            sync.RWMutex
	servers       map[string]*MCPServer
	threadServers map[string]map[string]*MCPServer
	// spawnLocks serializes StartServer/StartThreadServer per key; see
	// lockSpawn. Guarded by spawnMu, never by mu: a spawn holds its key lock
	// for the whole handshake and must not block readers of the maps.
	spawnMu    sync.Mutex
	spawnLocks map[string]*sync.Mutex
	// secrets resolves an MCPConfig.SecretRef into a KV map at spawn
	// time. Nil when the daemon has no secrets store (e.g. config.json
	// absent); spawn() errors clearly if a config sets SecretRef in
	// that mode. Set via SetSecretResolver.
	secrets SecretResolver
	// onNotify receives server→client notifications. Until this existed the
	// manager was request/response only — CallTool and nothing else — so a
	// server could observe something (a file changing under it, a merge
	// conflict appearing) and have no way to say so until the next call.
	// Consumers routed around it instead: dun made sub-agents in-process
	// PURELY so a child could notify its parent.
	//
	// Nil is the safe default and stays the common case: a manager that
	// registers no handler simply drops notifications, exactly as before.
	onNotify func(Notification)
	// onRequest answers server→client requests; see request.go.
	onRequest RequestHandler
	// maxFrame is the frame cap for a server whose MCPConfig sets none;
	// 0 = DefaultMaxFrameBytes. See SetMaxFrameBytes.
	maxFrame int64
	// hosts are the paired machines owning host-routed servers, by
	// MCPConfig.Host name; see host.go. Nil is the common case: no server is
	// host-routed unless its config says Host.
	hosts map[string]Host
	// hostAuth is the authentication each owning host registered for its own
	// host-routed servers, by MCPConfig.Host name; see hostauth.go. The
	// engine never holds a credential — it publishes mcp.auth-needed and runs
	// the host's Reauth.
	hostAuth map[string]MCPAuth
	// hostAuthGates is the one-refresh gate per owning host, so N requests
	// that 401 together cost one notice and one Reauth. Created lazily by
	// hostAuthGateFor; held by each hostTransport from spawn.
	hostAuthGates map[string]*AuthGate
}

// SetMaxFrameBytes sets the frame cap (framecap.go) for every server
// started after it whose MCPConfig.MaxFrameBytes is 0. n <= 0 restores
// DefaultMaxFrameBytes (256 MiB). A running server keeps the cap it was
// started with.
func (m *Manager) SetMaxFrameBytes(n int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxFrame = n
}

// Notification is one server→client message, flattened to what a consumer
// acts on. The raw params are kept because MCP's notification methods are
// open-ended and this package should not become a bottleneck on which ones
// mean something.
type Notification struct {
	ServerID string
	Method   string
	Params   map[string]any
}

// Level is the notifications/message severity, when the method carries one.
// Empty for methods that do not.
func (n Notification) Level() string {
	s, _ := n.Params["level"].(string)
	return s
}

// Text renders the human-readable payload of a notifications/message, which
// is where servers put anything they want a person or a model to read. `data`
// is by spec any JSON value; a bare string is the common case and is returned
// as-is rather than re-encoded with quotes around it.
func (n Notification) Text() string {
	switch v := n.Params["data"].(type) {
	case string:
		return v
	case nil:
		return ""
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

// SetNotificationHandler registers the sink for server→client notifications.
// Call before StartServer: handlers are attached at spawn, so a server
// already running keeps whatever sink it was spawned with. Every method of a
// server the engine reaches itself arrives here, stdio and HTTP alike,
// including "notifications/tools/list_changed" (Notification.ServerID is
// MCPConfig.ID). A host-routed server is the exception, and not because a
// handler skips it: this side holds no connection to read from, so its
// notifications never arrive — see MCPConfig.Host.
// The manager does not re-list tools itself.
func (m *Manager) SetNotificationHandler(fn func(Notification)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onNotify = fn
}

// lockSpawn serializes start-or-restart of one server key and returns the
// unlock. Without it two callers both see "nothing running", both spawn, and
// the second map write orphans the first process: unreachable, never closed.
// Keys are never removed; the set is the set of ids a host ever starts.
func (m *Manager) lockSpawn(key string) (unlock func()) {
	m.spawnMu.Lock()
	l, ok := m.spawnLocks[key]
	if !ok {
		l = &sync.Mutex{}
		m.spawnLocks[key] = l
	}
	m.spawnMu.Unlock()
	l.Lock()
	return l.Unlock
}

func NewManager() *Manager {
	return &Manager{
		servers:       make(map[string]*MCPServer),
		threadServers: make(map[string]map[string]*MCPServer),
		spawnLocks:    make(map[string]*sync.Mutex),
	}
}

// StartServer spawns a project-scoped MCP server process and
// connects to it. Idempotent: calling twice for the same cfg.ID
// closes the previous instance.
func (m *Manager) StartServer(ctx context.Context, cfg MCPConfig) error {
	defer m.lockSpawn("project\x00" + cfg.ID)()
	m.mu.Lock()
	if existing, ok := m.servers[cfg.ID]; ok {
		m.mu.Unlock()
		existing.close()
		m.mu.Lock()
		delete(m.servers, cfg.ID)
	}
	m.mu.Unlock()

	srv, err := m.spawn(ctx, cfg)
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.servers[cfg.ID] = srv
	m.mu.Unlock()

	log.Printf("mcp: started %s (%s), discovering tools...", cfg.Name, cfg.ID)
	return nil
}

// StartThreadServer spawns a thread-scoped MCP server. integrationID
// identifies the project_integration the config came from;
// (integrationID, threadID) is the spawn key — a second call for the
// same pair restarts the server. Tool dispatch uses cfg.ID for
// routing, so callers should set cfg.ID = threadServerID(integID,
// threadID) before calling.
func (m *Manager) StartThreadServer(ctx context.Context, integrationID, threadID string, cfg MCPConfig) error {
	defer m.lockSpawn("thread\x00" + integrationID + "\x00" + threadID)()
	m.mu.Lock()
	if byThread, ok := m.threadServers[integrationID]; ok {
		if existing, ok := byThread[threadID]; ok {
			m.mu.Unlock()
			existing.close()
			m.mu.Lock()
			delete(byThread, threadID)
		}
	} else {
		m.threadServers[integrationID] = map[string]*MCPServer{}
	}
	m.mu.Unlock()

	srv, err := m.spawn(ctx, cfg)
	if err != nil {
		return err
	}

	m.mu.Lock()
	// Close may have emptied the map while this server was spawning.
	if m.threadServers[integrationID] == nil {
		m.threadServers[integrationID] = map[string]*MCPServer{}
	}
	m.threadServers[integrationID][threadID] = srv
	m.mu.Unlock()

	log.Printf("mcp: started thread-scoped %s (integration=%s thread=%s)",
		cfg.Name, integrationID, threadID)
	return nil
}

// ServerStarted reports whether a project-scoped MCP server is already
// running for id (== cfg.ID). The Phase 3 decision executor uses this
// to spawn the write server (gmail-exec) on demand WITHOUT the
// idempotent-restart of StartServer tearing down a live process on
// every apply (which would kill in-flight IMAP/SMTP calls).
func (m *Manager) ServerStarted(id string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.servers[id]
	return ok
}

// ThreadServerStarted reports whether a thread-scoped MCP server is
// already running for (integrationID, threadID). The scheduler's
// per-Turn collectTools uses this to avoid re-spawning on every tool
// list.
func (m *Manager) ThreadServerStarted(integrationID, threadID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if byThread, ok := m.threadServers[integrationID]; ok {
		_, ok := byThread[threadID]
		return ok
	}
	return false
}

// StopThreadServers tears down every thread-scoped MCP server bound
// to threadID, across all integrations. Called on thread close.
func (m *Manager) StopThreadServers(threadID string) {
	m.mu.Lock()
	type kill struct {
		integrationID string
		srv           *MCPServer
	}
	var toClose []kill
	for integID, byThread := range m.threadServers {
		if srv, ok := byThread[threadID]; ok {
			toClose = append(toClose, kill{integID, srv})
			delete(byThread, threadID)
		}
	}
	m.mu.Unlock()
	for _, k := range toClose {
		k.srv.close()
		log.Printf("mcp: stopped thread-scoped %s (integration=%s thread=%s)",
			k.srv.Config.Name, k.integrationID, threadID)
	}
}

// GetThreadTools returns the tool set the scheduler should expose to
// developers on threadID: project-scoped tools (unchanged behaviour)
// PLUS any thread-scoped tools bound to this thread. Callers that
// don't care about thread scoping can continue using GetTools.
func (m *Manager) GetThreadTools(threadID string) []MCPTool {
	all := m.GetTools()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, byThread := range m.threadServers {
		srv, ok := byThread[threadID]
		if !ok {
			continue
		}
		select {
		case <-srv.ready:
			if srv.readyErr != nil {
				log.Printf("mcp: thread-scoped %s ready error: %v", srv.Config.Name, srv.readyErr)
				continue
			}
			all = append(all, srv.Tools...)
		default:
			continue
		}
	}
	return all
}

// ThreadServerID is the convention for cfg.ID on thread-scoped
// servers — composite so the scheduler's resolveTool can recover the
// (integration, thread) pair from a single ServerID field and so tool
// names stay collision-free across threads.
func ThreadServerID(integrationID, threadID string) string {
	return integrationID + ":" + threadID
}

// spawn does the actual subprocess + handshake dance. Shared by
// StartServer and StartThreadServer.
func (m *Manager) spawn(ctx context.Context, cfg MCPConfig) (*MCPServer, error) {
	timeout := time.Duration(cfg.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	args := cfg.Args
	env := cfg.Env
	var secretDir string
	var t transport
	var stdio *stdioClient

	maxFrame := cfg.MaxFrameBytes
	if maxFrame <= 0 {
		m.mu.RLock()
		maxFrame = m.maxFrame
		m.mu.RUnlock()
	}
	if cfg.Host != "" {
		// Host-routed. Decided before any transport is built, so the local
		// paths below are unreachable for this server rather than skipped by
		// a condition a later change could drop: there is no fallback.
		// A rendered secret file is for a process this machine spawns, and
		// this server has none — the host resolves its own credentials.
		if cfg.SecretRef != "" {
			return nil, fmt.Errorf("mcp: %s sets secret_ref and host %q: a host-routed server has no local process; the host must resolve the secret itself", cfg.Name, cfg.Host)
		}
		// The host is told the cap the engine holds it to (HostConn).
		hcfg := cfg
		hcfg.MaxFrameBytes = frameCap(maxFrame)
		conn, err := m.reachHost(ctx, hcfg)
		if err != nil {
			return nil, err
		}
		t = &hostTransport{conn: conn, mgr: m, cfg: hcfg, gate: m.hostAuthGateFor(cfg.Host)}
	} else {
		if cfg.SecretRef != "" {
			var err error
			args, env, secretDir, err = m.materializeSecret(ctx, cfg)
			if err != nil {
				return nil, err
			}
		}
		if cfg.URL != "" {
			t = newHTTPClient(cfg.URL, cfg.Headers, newAuthHooks(cfg.Authorization, cfg.OnUnauthorized), maxFrame)
		} else {
			stdio = newStdioClient(cfg.Command, env, args, maxFrame)
			t = stdio
		}
	}
	mc := mcpClient{t}

	// Server→client push. Registered before start() so nothing a server emits
	// during initialization is missed. The handler runs on the client's read
	// goroutine, so it hands off and returns rather than doing work here —
	// blocking it would stall every response on this connection.
	m.mu.RLock()
	onNotify := m.onNotify
	onRequest := m.onRequest
	m.mu.RUnlock()
	if onRequest != nil {
		id := cfg.ID
		mc.setRequestHandler(func(ctx context.Context, method string, params json.RawMessage) (any, error) {
			return onRequest(ctx, id, method, params)
		})
	}
	if onNotify != nil {
		id := cfg.ID
		mc.setNotificationHandler(func(method string, params map[string]any) {
			onNotify(Notification{ServerID: id, Method: method, Params: params})
		})
	}

	// The subprocess is NOT tied to ctx — see stdioClient.start. It lives as
	// long as the Manager does; Manager.Close() and StopThreadServers tear it
	// down. ctx bounds the handshake below, nothing more.
	// An HTTP server has no process and no stderr: its tail stays empty.
	tail := watchStderr(nil, nil)
	if stdio != nil {
		if err := stdio.start(); err != nil {
			if secretDir != "" {
				os.RemoveAll(secretDir)
			}
			return nil, fmt.Errorf("mcp: start %s: %w", cfg.Name, err)
		}
		// Drain stderr for the life of the process: it is where a server
		// explains itself when it refuses to start, and nobody else reads the
		// pipe.
		tail = watchStderr(stdio.stderrPipe(), cfg.OnStderr)
	}

	handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	init, err := mc.initialize(handshakeCtx, clientName, clientVersion, cfg.ClientCapabilities)
	if err != nil {
		// Settle BEFORE close: close shuts the stderr pipe, and a drain that
		// has not yet read the dying server's complaint then gets "file
		// already closed" and an empty tail.
		tail.settle()
		mc.close()
		if secretDir != "" {
			os.RemoveAll(secretDir)
		}
		return nil, fmt.Errorf("mcp: initialize %s: %w%s", cfg.Name, err, tail.suffix())
	}

	srv := &MCPServer{
		Config:       cfg,
		client:       mc,
		Capabilities: init.Capabilities,
		Info: ServerInfo{Name: init.ServerInfo.Name, Title: init.ServerInfo.Title, Version: init.ServerInfo.Version,
			ProtocolVersion: init.ProtocolVersion, Instructions: init.Instructions, Raw: init.raw},
		ready:     make(chan struct{}),
		secretDir: secretDir,
		stderr:    tail,
	}

	go func() {
		// Detached from ctx: this runs after StartServer returns, and a caller
		// that cancels its ctx on return (defer cancel) would otherwise kill
		// discovery. The timeout is the bound.
		toolsCtx, toolsCancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer toolsCancel()

		tools, err := mc.listTools(toolsCtx, cfg.Name)
		if err != nil {
			tail.settle()
			srv.readyErr = fmt.Errorf("mcp: list tools %s: %w%s", cfg.Name, err, tail.suffix())
			close(srv.ready)
			return
		}

		srv.Tools = toMCPTools(cfg.ID, tools)

		srv.readyErr = nil
		close(srv.ready)
	}()

	return srv, nil
}

// toMCPTools converts tools/list descriptors to MCPTools: inputSchema
// normalized, outputSchema/annotations verbatim. Shared by discovery and
// RefreshTools so a refreshed list is shaped exactly like the first.
func toMCPTools(serverID string, descs []toolDesc) []MCPTool {
	var out []MCPTool
	for _, t := range descs {
		out = append(out, MCPTool{
			Name:         t.Name,
			Description:  t.Description,
			InputSchema:  normalizeSchema(t.InputSchema),
			ServerID:     serverID,
			OutputSchema: t.OutputSchema,
			Annotations:  t.Annotations,
		})
	}
	return out
}

// RefreshTools re-runs tools/list on the LIVE connection of serverID and
// replaces the manager's cached tools for it; the new list is returned. The
// process (or HTTP session) is not restarted, so server state survives.
//
// The manager never refreshes on its own: a server that sends
// notifications/tools/list_changed only tells the host (see
// SetNotificationHandler), and the host decides whether and when to refresh.
// A host that wants it calls RefreshTools from that notification, off the
// handler's goroutine: the handler runs on the connection's read loop, and a
// blocking call there would deadlock the reply it waits for.
//
// serverID is resolved like CallTool's: a project-scoped id or a
// thread-scoped ThreadServerID. Holding the id is the access, as it is for
// CallTool; nothing is reached by name or by guess. Errors: unknown server,
// discovery not finished or failed, or the list call failing (the cached
// tools are then left as they were). Safe against concurrent CallTool and
// GetTools: the cache is replaced as a whole slice under the write lock.
func (m *Manager) RefreshTools(ctx context.Context, serverID string) ([]MCPTool, error) {
	srv, err := m.server(serverID)
	if err != nil {
		return nil, err
	}
	select {
	case <-srv.ready:
		if srv.readyErr != nil {
			return nil, fmt.Errorf("mcp server %s: %w", serverID, srv.readyErr)
		}
	default:
		return nil, fmt.Errorf("mcp server %s: tool discovery not finished", serverID)
	}
	descs, err := srv.client.listTools(ctx, srv.Config.Name)
	if err != nil {
		return nil, fmt.Errorf("mcp refresh tools %s: %w", serverID, err)
	}
	tools := toMCPTools(srv.Config.ID, descs)
	m.mu.Lock()
	srv.Tools = tools
	m.mu.Unlock()
	return append([]MCPTool(nil), tools...), nil
}

// materializeSecret resolves cfg.SecretRef, renders the KV map to
// cfg.SecretFormat, writes it to a 0600 file inside a fresh per-server
// temp dir, and returns Args/Env copies with every {{secret_file}}
// token replaced by that file's path. The caller is responsible for
// os.RemoveAll(secretDir) on teardown. Returns a clear error when no
// resolver is wired (e.g. the daemon has no secrets store) so a
// secret-bearing config fails loudly rather than spawning with an
// empty or literal-placeholder file.
func (m *Manager) materializeSecret(ctx context.Context, cfg MCPConfig) (args, env []string, secretDir string, err error) {
	m.mu.RLock()
	resolver := m.secrets
	m.mu.RUnlock()
	if resolver == nil {
		return nil, nil, "", fmt.Errorf("mcp: %s sets secret_ref=%q but no secret resolver is configured", cfg.Name, cfg.SecretRef)
	}

	kv, err := resolver.Resolve(ctx, cfg.SecretRef)
	if err != nil {
		return nil, nil, "", fmt.Errorf("mcp: %s resolve secret_ref=%q: %w", cfg.Name, cfg.SecretRef, err)
	}

	rendered, err := RenderSecret(cfg.SecretFormat, kv)
	if err != nil {
		return nil, nil, "", fmt.Errorf("mcp: %s: %w", cfg.Name, err)
	}

	dir, err := os.MkdirTemp("", "mcpmgr-secret-")
	if err != nil {
		return nil, nil, "", fmt.Errorf("mcp: %s secret tmp dir: %w", cfg.Name, err)
	}
	path := filepath.Join(dir, "secret")
	if err := os.WriteFile(path, rendered, 0o600); err != nil {
		os.RemoveAll(dir)
		return nil, nil, "", fmt.Errorf("mcp: %s write secret file: %w", cfg.Name, err)
	}

	args = substitutePlaceholder(cfg.Args, secretFilePlaceholder, path)
	env = substitutePlaceholder(cfg.Env, secretFilePlaceholder, path)
	return args, env, dir, nil
}

// substitutePlaceholder returns a copy of in with every occurrence of
// token replaced by val. Returns nil for a nil/empty slice so the
// transport branch on len()==0 stays intact.
func substitutePlaceholder(in []string, token, val string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ReplaceAll(s, token, val)
	}
	return out
}

// StopServer disconnects and kills an MCP server.
func (m *Manager) StopServer(id string) {
	m.mu.Lock()
	srv, ok := m.servers[id]
	if !ok {
		m.mu.Unlock()
		return
	}
	delete(m.servers, id)
	m.mu.Unlock()

	srv.close()
	log.Printf("mcp: stopped %s", srv.Config.Name)
}

// ServerReadyErr reports why a project-scoped server discovered no tools, once
// discovery has finished. Returns nil while still discovering, when discovery
// succeeded, or when no such server is running — a caller that wants to
// distinguish those cases should pair it with ServerStarted.
//
// This exists because tool discovery is async: StartServer returning nil only
// means the handshake worked, and a server that then fails ListTools otherwise
// shows up as a silent absence of tools.
func (m *Manager) ServerReadyErr(id string) error {
	m.mu.RLock()
	srv, ok := m.servers[id]
	m.mu.RUnlock()
	if !ok {
		return nil
	}
	select {
	case <-srv.ready:
		return srv.readyErr
	default:
		return nil
	}
}

// ServerReady reports whether a project-scoped server finished tool
// discovery without error. A server with no tools at all (one that serves
// only resources or prompts) is ready once discovery returns empty.
func (m *Manager) ServerReady(id string) bool {
	m.mu.RLock()
	srv, ok := m.servers[id]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	select {
	case <-srv.ready:
		return srv.readyErr == nil
	default:
		return false
	}
}

// ServerStderr returns the tail of what a running server wrote to stderr, or ""
// when it has said nothing (or is not running). Useful for reporting a server
// that started but is misbehaving, where no error was ever returned.
func (m *Manager) ServerStderr(id string) string {
	m.mu.RLock()
	srv, ok := m.servers[id]
	m.mu.RUnlock()
	if !ok || srv.stderr == nil {
		return ""
	}
	return strings.TrimPrefix(srv.stderr.suffix(), " — server stderr:\n")
}

// GetTools returns all tools from all connected MCP servers.
func (m *Manager) GetTools() []MCPTool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var all []MCPTool
	for _, srv := range m.servers {
		// Wait briefly for tool discovery
		select {
		case <-srv.ready:
			if srv.readyErr != nil {
				log.Printf("mcp: %s ready error: %v", srv.Config.Name, srv.readyErr)
				continue
			}
			all = append(all, srv.Tools...)
		default:
			// Still discovering, skip for now
			continue
		}
	}
	return all
}

// CallTool invokes a tool on the appropriate MCP server. ServerID
// may be a project-scoped id (one of m.servers' keys) OR a
// thread-scoped id produced by ThreadServerID(integID, threadID).
// Routes to whichever map holds it.
func (m *Manager) CallTool(ctx context.Context, serverID string, toolName string, args map[string]interface{}) (string, error) {
	srv, err := m.server(serverID)
	if err != nil {
		return "", err
	}

	result, err := srv.client.callTool(ctx, toolName, args)
	if err != nil {
		return "", fmt.Errorf("mcp call %s: %w", toolName, err)
	}

	if result.IsError {
		return "", fmt.Errorf("mcp tool error: %v", contentText(result.Content))
	}

	return renderResult(result), nil
}

// CallToolRaw is CallTool without the rendering: the result as the server sent
// it. isError is data (CallToolResult.IsError), not a Go error; the error is
// for transport or protocol failure only. Same routing, scoping and
// cancellation as CallTool.
func (m *Manager) CallToolRaw(ctx context.Context, serverID string, toolName string, args map[string]interface{}) (*CallToolResult, error) {
	srv, err := m.server(serverID)
	if err != nil {
		return nil, err
	}
	res, err := srv.client.callToolRaw(ctx, toolName, args)
	if err != nil {
		return nil, fmt.Errorf("mcp call %s: %w", toolName, err)
	}
	return res, nil
}

// server finds a connected server by id: a project-scoped id (one of
// m.servers' keys) OR a thread-scoped id produced by ThreadServerID.
func (m *Manager) server(serverID string) (*MCPServer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if srv, ok := m.servers[serverID]; ok {
		return srv, nil
	}
	// Iterate rather than parse — the integration id is opaque and may
	// itself contain colons.
	for _, byThread := range m.threadServers {
		for _, s := range byThread {
			if s.Config.ID == serverID {
				return s, nil
			}
		}
	}
	return nil, fmt.Errorf("mcp server %s not connected", serverID)
}

// Capabilities returns what a connected server declared in the handshake, or
// nil when it is not connected.
func (m *Manager) Capabilities(serverID string) map[string]any {
	srv, err := m.server(serverID)
	if err != nil {
		return nil
	}
	return srv.Capabilities
}

// ServerInfo is what a server said about itself in the initialize handshake:
// serverInfo's name, title (newer servers) and version, the negotiated
// protocol version, its instructions (what it is for and how to use it, when
// it says), and the whole result as sent, for fields beside the spec's.
type ServerInfo struct {
	Name, Title, Version string
	ProtocolVersion      string
	Instructions         string
	Raw                  json.RawMessage
}

// ServerInfo returns what a connected server said about itself in the
// handshake; ok=false when it is not connected.
func (m *Manager) ServerInfo(serverID string) (ServerInfo, bool) {
	srv, err := m.server(serverID)
	if err != nil {
		return ServerInfo{}, false
	}
	return srv.Info, true
}

// ListResources returns a server's resources (resources/list).
func (m *Manager) ListResources(ctx context.Context, serverID string) ([]Resource, error) {
	srv, err := m.server(serverID)
	if err != nil {
		return nil, err
	}
	return srv.client.listResources(ctx, srv.Config.Name)
}

// ReadResource returns the contents of one resource (resources/read).
func (m *Manager) ReadResource(ctx context.Context, serverID, uri string) ([]ResourceContent, error) {
	srv, err := m.server(serverID)
	if err != nil {
		return nil, err
	}
	return srv.client.readResource(ctx, uri)
}

// ListPrompts returns a server's prompts (prompts/list).
func (m *Manager) ListPrompts(ctx context.Context, serverID string) ([]Prompt, error) {
	srv, err := m.server(serverID)
	if err != nil {
		return nil, err
	}
	return srv.client.listPrompts(ctx, srv.Config.Name)
}

// GetPrompt renders one prompt with its arguments (prompts/get): the
// prompt's description and its messages.
func (m *Manager) GetPrompt(ctx context.Context, serverID, name string, args map[string]string) (string, []PromptMessage, error) {
	srv, err := m.server(serverID)
	if err != nil {
		return "", nil, err
	}
	return srv.client.getPrompt(ctx, name, args)
}

// Close disconnects all MCP servers (project + thread scope). The maps are
// emptied under the lock and the servers closed outside it, in parallel: a
// wedged server takes seconds to escalate to SIGKILL, and holding mu for that
// long froze every reader, while leaving the maps populated reported dead
// servers as started.
func (m *Manager) Close() {
	m.mu.Lock()
	var all []*MCPServer
	for _, srv := range m.servers {
		all = append(all, srv)
	}
	for _, byThread := range m.threadServers {
		for _, srv := range byThread {
			all = append(all, srv)
		}
	}
	m.servers = make(map[string]*MCPServer)
	m.threadServers = make(map[string]map[string]*MCPServer)
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, srv := range all {
		wg.Add(1)
		go func() {
			defer wg.Done()
			srv.close()
		}()
	}
	wg.Wait()
}

// close tears down the MCP client and removes any per-server secret
// temp dir. Safe to call when secretDir is empty.
func (s *MCPServer) close() {
	if err := s.client.close(); err != nil {
		log.Printf("mcp: closing %s: %v", s.Config.Name, err)
	}
	if s.secretDir != "" {
		os.RemoveAll(s.secretDir)
	}
}
