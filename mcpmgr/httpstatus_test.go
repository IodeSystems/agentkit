package mcpmgr

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// statusServer answers every request with status and body "gone".
func statusServer(t *testing.T, status int) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gone", status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A dropped shared server answers 404: a host must be able to tell that from
// any other failure by errors.As, through the Manager's wrapping, not by
// matching "HTTP 404 from " in the text. The full URL rides in the field;
// the text keeps only the origin, and the old wording.
func TestA404IsAnHTTPStatusErrorAHostCanReadWithoutMatchingText(t *testing.T) {
	srv := statusServer(t, http.StatusNotFound)
	u := strings.Replace(srv.URL, "http://", "http://user:PASS@", 1) + "/mcp/PATH-SECRET?api_key=URL-SECRET"
	err := NewManager().StartServer(t.Context(), MCPConfig{ID: "s", Name: "s", URL: u})
	var he *HTTPStatusError
	if !errors.As(err, &he) {
		t.Fatalf("want an *HTTPStatusError through the wrapping, got %#v", err)
	}
	if he.Status != 404 || he.URL != u || he.SessionEnded || he.Body != "gone" {
		t.Errorf("fields: %+v", he)
	}
	if l := leaked(err.Error()); l != nil {
		t.Errorf("the error text carries %v of the URL: %s", l, err)
	}
	if !strings.Contains(err.Error(), "mcp: HTTP 404 from "+srv.URL+": gone") {
		t.Errorf("the text changed under callers still matching it: %s", err)
	}
	if errors.Is(err, ErrUnauthorized) {
		t.Errorf("a 404 reads as a refused credential: %v", err)
	}
}

// A 404 after the server issued a session id is the session ending, and
// says so; the field carries that too.
func TestA404ToASessionIsMarkedSessionEnded(t *testing.T) {
	c := newHTTPClient("http://127.0.0.1:1/mcp?k=URL-SECRET", nil, newAuthHooks(nil, nil), 0)
	c.sessionID = "s-1"
	_, err := c.checkStatus(&http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))})
	var he *HTTPStatusError
	if !errors.As(err, &he) || !he.SessionEnded || !strings.Contains(err.Error(), "the server ended the session; restart the server") {
		t.Fatalf("want a SessionEnded 404 with the old text, got %v", err)
	}
	if l := leaked(err.Error()); l != nil {
		t.Errorf("leaked %v: %s", l, err)
	}
}

// A 500 is an HTTPStatusError with its own status, not folded into a
// generic error a host cannot tell apart.
func TestA500CarriesItsStatus(t *testing.T) {
	srv := statusServer(t, http.StatusInternalServerError)
	c := newHTTPClient(srv.URL, nil, newAuthHooks(nil, nil), 0)
	err := c.call(t.Context(), "tools/list", nil, nil)
	var he *HTTPStatusError
	if !errors.As(err, &he) || he.Status != 500 || he.URL != srv.URL {
		t.Fatalf("want a 500 HTTPStatusError, got %#v", err)
	}
}

// A 401 stays an UnauthorizedError (log in again), matched first; it also
// unwraps to an HTTPStatusError so a host reading every status sees it.
func TestA401IsStillTheUnauthorizedError(t *testing.T) {
	srv := statusServer(t, http.StatusUnauthorized)
	c := newHTTPClient(srv.URL, nil, newAuthHooks(nil, nil), 0)
	err := c.call(t.Context(), "tools/list", nil, nil)
	var ue *UnauthorizedError
	if !errors.As(err, &ue) || !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("want *UnauthorizedError, got %#v", err)
	}
	var he *HTTPStatusError
	if !errors.As(err, &he) || he.Status != 401 {
		t.Errorf("a 401 does not read as status 401: %#v", err)
	}
}

// The relay's non-2xx answers are HTTPStatusErrors with no URL (the text
// goes to the engine and names nothing), and the engine gets the status
// as data.status, so it need not match the message either.
func TestARelay404IsAnHTTPStatusErrorAndTheEngineGetsItsStatus(t *testing.T) {
	r := &httpRelay{sessionID: "s-1"}
	_, err := r.checkStatus(&http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))})
	var he *HTTPStatusError
	if !errors.As(err, &he) || he.Status != 404 || he.URL != "" || !he.SessionEnded ||
		!strings.Contains(err.Error(), "HTTP 404 from the server — the server ended the session; open the server again") {
		t.Fatalf("want a relay 404 HTTPStatusError, got %#v", err)
	}

	srv := statusServer(t, http.StatusNotFound)
	rw, err := NewHTTPRelay(t.Context(), HTTPRelayConfig{URL: srv.URL + "/mcp/PATH-SECRET?api_key=URL-SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	l := relayLine(t, rw, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	rw.Close()
	var msg struct {
		Error struct {
			Message string `json:"message"`
			Data    struct {
				Status int `json:"status"`
			} `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(l), &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Error.Data.Status != 404 || !strings.Contains(msg.Error.Message, "HTTP 404 from the server") {
		t.Errorf("engine got %s", l)
	}
	if lk := leaked(l); lk != nil {
		t.Errorf("leaked %v: %s", lk, l)
	}
}
