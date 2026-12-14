package isolation

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/iodesystems/agentkit/securelink"
)

// serveSecure serves h on an in-memory link sealed by securelink; the
// identity is the pinned key's, mapped by its Attrs.
func serveSecure(t *testing.T, h Host, client securelink.Keypair, attrs map[string]string) func(context.Context) (io.ReadWriteCloser, error) {
	t.Helper()
	server, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pinned := securelink.Pinned(map[string]securelink.Accepted{securelink.KeyID(client.Public): {Attrs: attrs}})
	isOwner := func(a securelink.Accepted) bool { return a.Attrs["owner"] == "yes" }
	return func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		go func() {
			tr, acc, err := securelink.Respond(context.Background(), securelink.FrameConn(b), securelink.RespConfig{
				Prologue: "agentkit-host/1", Static: server, Verify: pinned})
			if err != nil {
				return
			}
			ServeHost(tr.Stream(), SecureIdentity(acc, isOwner), h, ServeHostConfig{})
		}()
		tr, _, err := securelink.Initiate(ctx, securelink.FrameConn(a), securelink.InitConfig{
			Prologue: "agentkit-host/1", Static: client, PeerStatic: server.Public})
		if err != nil {
			return nil, err
		}
		return tr.Stream(), nil
	}
}

func TestTheHostWorksOverASecureLinkAsThePinnedKey(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	owner, _ := securelink.GenerateKeypair()
	rh, err := NewRemoteHost(t.Context(), serveSecure(t, h, owner, map[string]string{"owner": "yes"}), RemoteHostOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	b, _, err := rh.Acquire(WithSession(t.Context(), "session-a"), boxSpec)
	if err != nil {
		t.Fatal(err)
	}
	if out := runIn(t, b, "echo sealed"); out != "sealed\n" {
		t.Errorf("%q", out)
	}
	if r, err := rh.Root(t.Context()); err != nil {
		t.Errorf("the owner's key could not reach root: %v", err)
	} else {
		r.Close()
	}
}

func TestAPinnedKeyThatIsNotTheOwnersCannotActAsASession(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	peer, _ := securelink.GenerateKeypair()
	rh, err := NewRemoteHost(t.Context(), serveSecure(t, h, peer, nil), RemoteHostOptions{As: "session-a"})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	if _, _, err := rh.Acquire(t.Context(), boxSpec); !errors.Is(err, ErrDenied) {
		t.Errorf("a peer's key acted as a session: %v", err)
	}
}

func TestSecureIdentityDefaultsToTheKeyID(t *testing.T) {
	k, _ := securelink.GenerateKeypair()
	id := SecureIdentity(securelink.Accepted{Static: k.Public}, nil)
	if id.ID != securelink.KeyID(k.Public) || id.Owner {
		t.Errorf("%+v", id)
	}
}

// Owners and grants compare Identity.ID as a string across transports, and
// SecureIdentity took a Verifier's ID verbatim: a key named "unix:1000"
// owned uid 1000's boxes, one named "session:x" session x's, one named
// another key's KeyID that key's. Such a name is the key's own KeyID now;
// a name in no minted form is kept.
func TestAVerifierNamedIDCannotTakeAnotherTransportsNamespace(t *testing.T) {
	k, _ := securelink.GenerateKeypair()
	other, _ := securelink.GenerateKeypair()
	own := securelink.KeyID(k.Public)
	for _, named := range []string{"unix:1000", "session:x", securelink.KeyID(other.Public)} {
		if id := SecureIdentity(securelink.Accepted{ID: named, Static: k.Public}, nil); id.ID != own {
			t.Errorf("a key named %q is %q, want its own %q", named, id.ID, own)
		}
		if err := CheckSecureID(named, k.Public); !errors.Is(err, ErrIdentityNamespace) {
			t.Errorf("CheckSecureID(%q): %v", named, err)
		}
	}
	for _, named := range []string{"exec_host:build-1", "aw4:" + own, own} {
		if id := SecureIdentity(securelink.Accepted{ID: named, Static: k.Public}, nil); id.ID != named {
			t.Errorf("a key named %q is %q", named, id.ID)
		}
	}
}
