package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// connect_to is curl --connect-to: exec dials the tunnel's address, and
// the url still names trust in the SNI, the certificate check and the
// Host header (a proxy that routes by Host answers 503 to "host:port").
func TestConnectToDialsTheTunnelAndKeepsTrustsNameForTLSAndHost(t *testing.T) {
	type seen struct{ host, sni string }
	got := make(chan seen, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.Host, r.TLS.ServerName}
		c, err := securelink.WSAccept(w, r, securelink.WSOptions{})
		if err == nil {
			c.Close()
		}
	}))
	srv.EnableHTTP2 = false
	srv.StartTLS() // its certificate is for example.com (and 127.0.0.1)
	defer srv.Close()

	o := execDialOptions(trust.ExecConfig{ConnectTo: srv.Listener.Addr().String()})
	o.WS.TLSConfig = &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	c, err := securelink.WSDial(t.Context(), "wss://example.com/link", o.WS)
	if err != nil {
		t.Fatalf("dial through connect_to: %v", err)
	}
	c.Close()
	if s := <-got; s.host != "example.com" || s.sni != "example.com" {
		t.Fatalf("Host %q, SNI %q: want example.com for both", s.host, s.sni)
	}

	// Without connect_to exec dials the url's own address.
	if o := execDialOptions(trust.ExecConfig{}); o.WS.Dial != nil {
		t.Fatal("no connect_to, but a dial override")
	}
}
