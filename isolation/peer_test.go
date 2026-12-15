package isolation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// pair is a client and a server peer over an in-memory link.
func pair(t *testing.T, h Handler) (client, server *Peer) {
	t.Helper()
	a, b := net.Pipe()
	server = Accept(b, "box", Identity{ID: "test"}, h)
	client, err := Dial(t.Context(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

func TestACallRoundTripsAndTheHandshakeNamesTheRole(t *testing.T) {
	c, _ := pair(t, func(ctx context.Context, p *Peer, m string, params json.RawMessage) (any, error) {
		var in struct{ N int }
		json.Unmarshal(params, &in)
		return map[string]any{"m": m, "n": in.N + 1, "who": p.Identity.ID}, nil
	})
	var out struct {
		M   string
		N   int
		Who string
	}
	if err := c.Call(t.Context(), "x.y", map[string]int{"n": 41}, &out); err != nil {
		t.Fatal(err)
	}
	if out.M != "x.y" || out.N != 42 || out.Who != "test" || c.Hello.Role != "box" {
		t.Errorf("%+v %+v", out, c.Hello)
	}
}

func TestSentinelsAndTypedErrorsSurviveTheLink(t *testing.T) {
	errs := map[string]error{
		"nf":   ErrNotFound,
		"deny": &remoteErr{msg: "x", errs: []error{ErrDenied}},
		"una":  &UnavailableError{Kind: KindBwrap, Reason: "r"},
		"conf": &ConflictError{Path: "/a", CurrentSHA: "abc"},
		"boot": &BootstrapError{Kind: KindBwrap, Exit: 1, Reason: "r"},
	}
	c, _ := pair(t, func(ctx context.Context, p *Peer, m string, _ json.RawMessage) (any, error) { return nil, errs[m] })
	if err := c.Call(t.Context(), "nf", nil, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("nf: %v", err)
	}
	if err := c.Call(t.Context(), "deny", nil, nil); !errors.Is(err, ErrDenied) {
		t.Errorf("deny: %v", err)
	}
	// A box link decodes a typed error as its sentinel only.
	var ue *UnavailableError
	if err := c.Call(t.Context(), "una", nil, nil); errors.As(err, &ue) || !errors.Is(err, ErrUnavailable) {
		t.Errorf("una: %v", err)
	}
	var ce *ConflictError
	if err := c.Call(t.Context(), "conf", nil, nil); !errors.As(err, &ce) || ce.CurrentSHA != "abc" {
		t.Errorf("conf: %v", err)
	}
	if err := c.Call(t.Context(), "boot", nil, nil); !errors.Is(err, ErrBootstrap) {
		t.Errorf("boot: %v", err)
	}
}

func TestADifferentMajorVersionIsRefusedAtTheHandshake(t *testing.T) {
	a, b := net.Pipe()
	srv := Accept(b, "box", Identity{}, nil)
	defer srv.Close()
	cl := newPeer(a, true, "client", Identity{}, nil, newPeerConfig(LinkOptions{}))
	defer cl.Close()
	err := cl.Call(t.Context(), "isolation.hello", Hello{Version: "9.0"}, nil)
	if err == nil {
		t.Fatal("a 9.0 client was accepted")
	}
}

func TestACallBeforeTheHandshakeIsDenied(t *testing.T) {
	a, b := net.Pipe()
	srv := Accept(b, "box", Identity{}, func(context.Context, *Peer, string, json.RawMessage) (any, error) { return "ran", nil })
	defer srv.Close()
	cl := newPeer(a, true, "client", Identity{}, nil, newPeerConfig(LinkOptions{}))
	defer cl.Close()
	if err := cl.Call(t.Context(), "fs.read", nil, nil); !errors.Is(err, ErrDenied) {
		t.Errorf("got %v", err)
	}
}

// A megabyte through a 64 KiB window arrives whole and in order.
func TestAStreamCarriesMoreThanItsWindowInOrder(t *testing.T) {
	got := make(chan []byte, 1)
	c, _ := pair(t, func(ctx context.Context, p *Peer, m string, params json.RawMessage) (any, error) {
		var in struct{ Stream uint64 }
		json.Unmarshal(params, &in)
		s := p.AcceptStream(in.Stream, false)
		b, err := io.ReadAll(s)
		got <- b
		return len(b), err
	})
	want := make([]byte, 1<<20)
	rand.Read(want)
	s := c.OpenStream(false)
	done := make(chan error, 1)
	go func() {
		var n int
		done <- c.Call(t.Context(), "sink", map[string]uint64{"stream": s.ID()}, &n)
	}()
	if _, err := s.Write(want); err != nil {
		t.Fatal(err)
	}
	s.CloseWrite()
	if !bytes.Equal(<-got, want) {
		t.Error("the stream's bytes differ")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A reader that never drains its stream blocks only that stream: calls
// still go through.
func TestAStalledStreamDoesNotBlockTheLink(t *testing.T) {
	c, _ := pair(t, func(ctx context.Context, p *Peer, m string, params json.RawMessage) (any, error) {
		if m == "stall" {
			var in struct{ Stream uint64 }
			json.Unmarshal(params, &in)
			p.AcceptStream(in.Stream, false) // never read
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return "pong", nil
	})
	s := c.OpenStream(false)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go c.Call(ctx, "stall", map[string]uint64{"stream": s.ID()}, nil)
	wrote := make(chan struct{})
	go func() { s.Write(make([]byte, 4*c.window())); close(wrote) }()
	var out string
	if err := c.Call(t.Context(), "ping", nil, &out); err != nil || out != "pong" {
		t.Fatalf("ping behind a stalled stream: %q %v", out, err)
	}
	select {
	case <-wrote:
		t.Error("the writer did not wait for credit")
	default:
	}
	s.Close()
}

func TestADatagramStreamKeepsMessageBoundaries(t *testing.T) {
	got := make(chan []string, 1)
	c, _ := pair(t, func(ctx context.Context, p *Peer, m string, params json.RawMessage) (any, error) {
		var in struct{ Stream uint64 }
		json.Unmarshal(params, &in)
		s := p.AcceptStream(in.Stream, true)
		var msgs []string
		buf := make([]byte, 100)
		for range 3 {
			n, err := s.Read(buf)
			if err != nil {
				return nil, err
			}
			msgs = append(msgs, string(buf[:n]))
		}
		got <- msgs
		return nil, nil
	})
	s := c.OpenStream(true)
	for _, m := range []string{"a", "bc", "def"} {
		s.Write([]byte(m))
	}
	go c.Call(t.Context(), "dgram", map[string]uint64{"stream": s.ID()}, nil)
	if m := <-got; len(m) != 3 || m[0] != "a" || m[1] != "bc" || m[2] != "def" {
		t.Errorf("got %q", m)
	}
}

func TestACanceledCallCancelsTheHandler(t *testing.T) {
	canceled := make(chan struct{})
	started := make(chan struct{})
	c, _ := pair(t, func(ctx context.Context, p *Peer, m string, _ json.RawMessage) (any, error) {
		close(started)
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithCancel(t.Context())
	errc := make(chan error, 1)
	go func() { errc <- c.Call(ctx, "slow", nil, nil) }()
	<-started
	cancel()
	<-canceled
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

func TestClosingTheLinkFailsPendingCalls(t *testing.T) {
	started := make(chan struct{})
	c, s := pair(t, func(ctx context.Context, p *Peer, m string, _ json.RawMessage) (any, error) {
		close(started)
		<-ctx.Done()
		return nil, nil
	})
	errc := make(chan error, 1)
	go func() { errc <- c.Call(context.Background(), "slow", nil, nil) }()
	<-started
	s.Close()
	if err := <-errc; !errors.Is(err, ErrClosed) {
		t.Errorf("got %v", err)
	}
}

// The order inside Close that the test above samples: fail cancels the
// handlers' ctx before it closes the transport, so a handler that returns
// on its canceled ctx replies inside that window. The reply got onto the
// wire and the far end's pending call SUCCEEDED, with what a canceled
// handler returns, after this end was closed (about 1 in 75 under -race).
// Pinned here without the race: once the cancel has happened, a reply is
// refused and the far end's call is not answered by it.
func TestAReplyFromAHandlerCanceledByCloseIsNeverSent(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	replied := make(chan error, 1)
	c, s := pair(t, func(ctx context.Context, p *Peer, m string, _ json.RawMessage) (any, error) {
		close(started)
		<-release
		replied <- p.reply(new(int64), "answered after the close", nil)
		return nil, nil
	})
	errc := make(chan error, 1)
	go func() { errc <- c.Call(context.Background(), "slow", nil, nil) }()
	<-started
	s.cancel() // fail's first step, held there: the transport is still open
	close(release)
	if err := <-replied; !errors.Is(err, ErrClosed) {
		t.Errorf("a reply after the cancel was written: %v", err)
	}
	s.Close()
	if err := <-errc; !errors.Is(err, ErrClosed) {
		t.Errorf("the pending call: %v", err)
	}
}

// A sender's close can reach the far end before the call that names its
// stream does: a refused tree (the host's limiter stops it before a frame
// of the gzip buffer was flushed) is a stream.close and no data, sent
// while tree.push to the box is still on its way, and an empty Put or
// Apply is a bare CloseWrite. The close was dropped as late, so the
// handler that named the stream read forever and the call never ended
// (the TestATreeOverTheHostsLimitLeavesNothingInTheBox hang). The ping
// makes the order certain: the far read loop has taken the close before
// the call that names the stream runs.
func TestACloseThatBeatsTheCallNamingItsStreamIsNotLost(t *testing.T) {
	for _, c := range []struct {
		name  string
		close func(*Stream)
		want  string
	}{
		{"refused", func(s *Stream) { s.CloseWithError(errors.New("over the limit")) }, "over the limit"},
		{"empty", func(s *Stream) { s.CloseWrite() }, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			cl, _ := pair(t, func(ctx context.Context, p *Peer, m string, params json.RawMessage) (any, error) {
				if m == "ping" {
					return "pong", nil
				}
				var in struct{ Stream uint64 }
				json.Unmarshal(params, &in)
				s := p.AcceptStream(in.Stream, false)
				defer s.Close()
				b, err := io.ReadAll(s)
				if err != nil {
					return nil, err
				}
				return len(b), nil
			})
			s := cl.OpenStream(false)
			defer s.Close()
			c.close(s)
			if err := cl.Call(t.Context(), "ping", nil, nil); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var n int
			err := cl.Call(ctx, "sink", map[string]uint64{"stream": s.ID()}, &n)
			switch {
			case errors.Is(err, context.DeadlineExceeded):
				t.Fatal("the handler never saw the close: it read until the deadline")
			case c.want == "" && (err != nil || n != 0):
				t.Fatalf("an empty stream: %d bytes, %v", n, err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("got %v, want the sender's error %q", err, c.want)
			}
		})
	}
}

// A box agent writes its own error frames: a typed error it sends (a
// *ProfileRefusedError with records, an *UnmetError naming tokens) is
// decoded as the sentinel its type matches, never as the host's typed
// word. A host peer's (ServeHost, RemoteHost) typed errors are decoded.
func TestTypedErrorsAreDecodedOnlyFromAHostPeer(t *testing.T) {
	forged := &ProfileRefusedError{Profile: ProfileStamp{Name: "paranoid"}, Records: []ProfileRecord{{Dimension: "kinds", Item: "x", Sentence: "s"}}}
	h := func(context.Context, *Peer, string, json.RawMessage) (any, error) { return nil, forged }
	c, _ := pair(t, h)
	var pr *ProfileRefusedError
	if err := c.Call(t.Context(), "x", nil, nil); errors.As(err, &pr) || !errors.Is(err, ErrDenied) {
		t.Errorf("a box link's typed error: %v (typed %v)", err, pr != nil)
	}
	// A box forging a refine-and-resubmit (a request id a caller would
	// name in Resubmitting) is ErrDenied and text only.
	fake := &ApprovalDeniedError{Op: OpSyscallsLoosen, Box: "box-1", Request: "req-forged", Resubmit: true}
	cd, _ := pair(t, func(context.Context, *Peer, string, json.RawMessage) (any, error) {
		return nil, fmt.Errorf("x: %w", fake)
	})
	var ad *ApprovalDeniedError
	if err := cd.Call(t.Context(), "x", nil, nil); errors.As(err, &ad) || !errors.Is(err, ErrDenied) {
		t.Errorf("a box link's approval denial: %v (typed %v)", err, ad != nil)
	}
	a, b := net.Pipe()
	hc := newPeerConfig(LinkOptions{})
	hc.hostErrs = true
	srv := acceptPeer(b, "host", Identity{}, h, newPeerConfig(LinkOptions{}))
	cl, err := dialPeer(t.Context(), a, nil, hc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Close(); srv.Close() })
	if err := cl.Call(t.Context(), "x", nil, nil); !errors.As(err, &pr) || len(pr.Records) != 1 {
		t.Errorf("a host peer's typed error: %v", err)
	}
	// The same approval denial from a host peer is typed.
	a, b = net.Pipe()
	srv2 := acceptPeer(b, "host", Identity{}, func(context.Context, *Peer, string, json.RawMessage) (any, error) {
		return nil, fmt.Errorf("x: %w", fake)
	}, newPeerConfig(LinkOptions{}))
	cl2, err := dialPeer(t.Context(), a, nil, hc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl2.Close(); srv2.Close() })
	if err := cl2.Call(t.Context(), "x", nil, nil); !errors.As(err, &ad) || ad.Request != "req-forged" || !ad.Resubmit {
		t.Errorf("a host peer's approval denial: %v", err)
	}
}
