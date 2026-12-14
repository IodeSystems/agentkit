package trust

import (
	"errors"
	"testing"
)

// A path parameter (Tomcat and Spring drop ";x") and a double encoding
// (%252e decodes to %2e, then ".") would let /v1/a/ cover /admin through a
// router that cleans what NormalizePath refused to (secreview-3 M4).
func TestAPermitPathWithAPathParameterOrADoubleEncodingIsRefused(t *testing.T) {
	for _, p := range []string{"/v1/a;/../admin", "/v1/a/..;/admin", "/v1/a;jsessionid=x", "/v1/a/%252e%252e/admin", "/v1/%25", "/v1/a%252F"} {
		if _, err := NormalizePath(p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted", p)
		}
	}
	for _, p := range []string{"/v1/a/", "/v1/a/b%41", "/v1/repos/x-y_z.json"} {
		if _, err := NormalizePath(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
}
