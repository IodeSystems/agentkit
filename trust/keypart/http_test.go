package keypart_test

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/keypart"
	"github.com/iodesystems/agentkit/trust/keypart/keyparttest"
)

// The handler: no session is 401 before anything; a POST that is not
// application/json (a cross-site form) is refused; an unknown field is
// refused; refusals carry their stable code; and one approval goes
// through the routes as the JS client drives them.
func TestHandlerCodesAndAnApprovalOverHTTP(t *testing.T) {
	var w *world
	w = newWorld(t, worldOpt{auth: func(r *http.Request) (keypart.Person, error) {
		if r.Header.Get("X-User") != "alice" {
			return keypart.Person{}, errors.New("no")
		}
		return w.alice, nil
	}})
	mux := http.NewServeMux()
	mux.Handle("/kp/", http.StripPrefix("/kp", w.kp.Handler()))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	web := keyparttest.HTTP{Base: srv.URL + "/kp", Header: http.Header{"X-User": {"alice"}}}
	code := func(err error) string {
		var e *keyparttest.Error
		if !errors.As(err, &e) {
			t.Fatalf("not a wire refusal: %v", err)
		}
		return e.Code
	}
	r := w.askRun()
	anon := keyparttest.HTTP{Base: web.Base}
	if _, err := anon.Begin(keypart.BeginIn{Request: r.ID}); code(err) != "unauthenticated" {
		t.Fatalf("no session: %v", err)
	}
	resp, err := http.Post(srv.URL+"/kp/begin", "application/x-www-form-urlencoded", strings.NewReader("request="+r.ID))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a form post: %v %d", err, resp.StatusCode)
	}
	req, _ := http.NewRequest("POST", srv.URL+"/kp/begin", strings.NewReader("request="+r.ID))
	req.Header.Set("X-User", "alice")
	req.Header.Set("Content-Type", "text/plain")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain: %d", resp.StatusCode)
	}
	var out keypart.BeginOut
	if err := web.Post("/begin", map[string]any{"request": r.ID, "verdict": "approve"}, &out); code(err) != "invalid" {
		t.Fatalf("an unknown field: %v", err)
	}
	var part bytes.Buffer
	keypart.WritePart(&part, w.parts[0][1])
	if _, err := web.Begin(keypart.BeginIn{Request: r.ID, Reason: part.String()}); code(err) != "part_misplaced" || !strings.Contains(err.Error(), "part 3") {
		t.Fatalf("a part as the reason: %v", err)
	}
	if _, err := web.Begin(keypart.BeginIn{Request: r.ID, Key: "ed25519:0000000000000000"}); code(err) != "no_key" {
		t.Fatalf("no such key: %v", err)
	}
	if err := web.Post("/round", keypart.RoundIn{Ceremony: "nope"}, &keypart.RoundOut{}); code(err) != "no_ceremony" {
		t.Fatalf("no ceremony: %v", err)
	}
	out, err = web.Begin(keypart.BeginIn{Request: r.ID})
	if err != nil {
		t.Fatal(err)
	}
	if ro, err := w.device(0, 2).Finish(web, out); err != nil || ro.State != keypart.StateApproved {
		t.Fatalf("over the wire: %v", err)
	}
	if w.get(r.ID).State != trust.StateApproved {
		t.Fatal("not recorded")
	}
	req, _ = http.NewRequest("GET", srv.URL+"/kp/keys", nil)
	req.Header.Set("X-User", "alice")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 200 {
		t.Fatalf("GET /keys: %d", resp.StatusCode)
	}
}
