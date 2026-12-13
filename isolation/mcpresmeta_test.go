package isolation

import "testing"

// A challenge's resource_metadata is the SERVER's choice, and Reauth
// fetches it from the host's network: one naming the cloud's metadata
// service, the host's loopback or a LAN address, or plain http, is not
// handed to Reauth as Challenge.ResourceMetadata (mcpauth's discovery
// rules). Loopback stays for a server that is itself on loopback.
func TestAChallengesResourceMetadataIsCheckedBeforeReauthSeesIt(t *testing.T) {
	const remote, local = "https://corp.example/mcp", "http://127.0.0.1:8080/mcp"
	ch := func(u string) string { return `Bearer resource_metadata="` + u + `", scope="mcp"` }
	for _, c := range []struct{ server, md, want string }{
		{remote, "https://corp.example/.well-known/oauth-protected-resource", "https://corp.example/.well-known/oauth-protected-resource"},
		{remote, "http://169.254.169.254/latest/meta-data/", ""},
		{remote, "https://169.254.169.254/latest/meta-data/", ""},
		{remote, "https://[fe80::1]/prm", ""},
		{remote, "https://127.0.0.1:9/admin", ""},
		{remote, "https://localhost/admin", ""},
		{remote, "https://10.0.0.1/prm", ""},
		{remote, "http://corp.example/prm", ""},
		{local, "http://127.0.0.1:8080/.well-known/oauth-protected-resource", "http://127.0.0.1:8080/.well-known/oauth-protected-resource"},
		{local, "https://169.254.169.254/prm", ""},
	} {
		if got := resourceMetadata(ch(c.md), c.server); got != c.want {
			t.Errorf("server %s, resource_metadata %s: got %q, want %q", c.server, c.md, got, c.want)
		}
	}
	if got := resourceMetadata(`Basic realm="x"`, remote); got != "" {
		t.Errorf("no Bearer challenge: %q", got)
	}
}
