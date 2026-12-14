package mcpmgr

// NewStreamConn: a HostConn for a host that hands the engine a STREAM — a
// newline-framed JSON-RPC connection to the server, the shape of a stdio
// server's pipes and of isolation's relayed MCP conn (MCPConn.Stdio, which a
// host agent serves for its own servers, HTTP ones included: relay.go).
//
// It is the stdio client without the process: the same framing, id
// correlation and read loop (jsonrpc.go), so the two things a bare HostConn
// leaves to its host are done here — every line is read under the frame cap
// (a line over it ends the connection, as on stdio), and a call whose ctx is
// done sends notifications/cancelled for its id. What the server pushes
// (notifications, server→client requests) is not delivered: the seam is
// engine→host (MCPConfig.Host). A server→client request is answered
// method-not-found, as a stdio server with no handler is, so a server that
// waits on its reply does not wedge.

import (
	"context"
	"encoding/json"
	"io"
)

// NewStreamConn is a HostConn over rwc, which it owns: Close closes it.
// maxFrameBytes caps one line from the server; 0 is DefaultMaxFrameBytes
// (Host.Reach gets the server's cap in cfg.MaxFrameBytes).
func NewStreamConn(rwc io.ReadWriteCloser, maxFrameBytes int64) HostConn {
	c := newStdioClient("", nil, nil, maxFrameBytes)
	c.stdin = rwc
	c.stdoutPipe = rwc
	c.stdout = newFrameReader(countReader{rwc, &c.readBytes}, c.maxFrame,
		"a line from the host's stream", raiseManager)
	go c.readLoop()
	return streamConn{c}
}

type streamConn struct{ c *stdioClient }

func (s streamConn) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	var raw json.RawMessage
	if err := s.c.call(ctx, method, params, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func (s streamConn) Notify(ctx context.Context, method string, params any) error {
	return s.c.notify(ctx, method, params)
}

func (s streamConn) Close() error { return s.c.close() }
