package trust

// Permits (wire §8 v1.1): a signed, single-use permission for ONE upstream
// request, so a broker can use a service on a box's behalf without the box
// ever holding a credential. The service checks it with the pinned trust
// key and nothing else: VerifyPermit is the SERVICE's half, usable on its
// own.
//
// The canonical JSON is the fields in PermitBody's order with no spaces
// and no HTML escaping, exactly as a run grant; it is signed over
// DomainPermit‖canon; the header is Trust-Permit: base64url(canon) "."
// base64url(sig), unpadded (RFC 4648 §5 without "="), both halves.
//
// Path rules, checked at issue AND at the service (so a permit for
// /v1/thing/ never authorises /v1/thing/../admin however the service's
// router would resolve it): a path starts with "/", and "..", "."
// segments, "//", "%2f"/"%2F" (an encoded "/"), "%2e"/"%2E" (an encoded
// "."), "%5c"/"%5C" and "\" (a backslash some routers read as "/"),
// "%25" (an encoded "%": a router that decodes twice turns %252e into
// "."), ";" (a path parameter: Tomcat and Spring drop ";x" from a segment,
// so /v1/a;/../admin is /admin to them), "?", "#" and control characters
// are refused, not cleaned: a path that needs cleaning is not one a
// person approved. A path ending in "/" is a prefix; otherwise exact.
// ".", "%5c", "\", "%25", ";", "?" and "#" go beyond wire §8's list, for
// the same reason.
//
// What NormalizePath guarantees, and what it does not: a path it accepts
// has no dot segment, no empty segment, and no encoding of "/", ".", "\"
// or "%", so decoding it once or twice, or resolving dot segments, does
// not move it out from under a prefix, and no path-parameter or query
// syntax can hide a segment. It does not decode other escapes (%41 stays
// %41: the service compares the raw path it received, byte for byte, as
// VerifyPermit does), and it says nothing about case: a service whose
// router matches paths case-insensitively must not grant by prefix.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// MaxPermitTTL is the longest a permit is valid.
const MaxPermitTTL = 15 * time.Minute

// PermitBody is a permit's content. Field order is the canonical order.
type PermitBody struct {
	V         int    `json:"v"`
	Kind      string `json:"kind"`
	Key       string `json:"key"` // the signing key's KeyID (v2)
	ID        string `json:"id"`
	Aud       string `json:"aud"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Box       string `json:"box"`
	For       string `json:"for"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	Nonce     string `json:"nonce"`
}

// Canonical is the permit's one encoding.
func (p PermitBody) Canonical() []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		panic(err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// NormalizePath checks a request path by the rules above and returns it.
// It refuses rather than rewrites, so the returned path is the input.
func NormalizePath(p string) (string, error) {
	bad := func(why string) (string, error) {
		return "", fmt.Errorf("%w: path %q: %s", ErrInvalid, p, why)
	}
	if !strings.HasPrefix(p, "/") {
		return bad("must start with /")
	}
	if strings.Contains(p, "//") {
		return bad("// is refused")
	}
	low := strings.ToLower(p)
	for _, enc := range []string{"%2f", "%2e", "%5c", "%25"} {
		if strings.Contains(low, enc) {
			return bad(enc + " (an encoded / . \\ or %) is refused")
		}
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f || c == '\\' || c == '?' || c == '#' || c == ';' {
			return bad(fmt.Sprintf("%q is refused", c))
		}
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == ".." || seg == "." {
			return bad(seg + " segments are refused")
		}
	}
	return p, nil
}

// NormalizeAud is aud as scheme://host:port: lower-cased, the port always
// present (443 for https, 80 for http), and nothing else (no path but "/",
// no query, no user).
func NormalizeAud(aud string) (string, error) {
	u, err := url.Parse(aud)
	if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("%w: aud %q: scheme://host:port only", ErrInvalid, aud)
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		default:
			return "", fmt.Errorf("%w: aud %q: no port, and no default for %q", ErrInvalid, aud, scheme)
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port), nil
}

func checkMethod(m string) error {
	if m == "" || strings.ToUpper(m) != m || strings.ContainsFunc(m, func(r rune) bool { return r < 'A' || r > 'Z' }) {
		return fmt.Errorf("%w: method %q: an upper-case HTTP method", ErrInvalid, m)
	}
	return nil
}

// pathAllows reports whether permit path p covers request path req.
func pathAllows(p, req string) bool {
	if strings.HasSuffix(p, "/") {
		return strings.HasPrefix(req, p)
	}
	return req == p
}

// SignPermit signs b with s (Ed25519 via crypto.Signer) and returns the
// header value. b.Key is set to s's KeyID.
func SignPermit(s crypto.Signer, b PermitBody) (string, error) {
	if pub, ok := s.Public().(ed25519.PublicKey); ok {
		b.Key = KeyID(pub)
	}
	canon := b.Canonical()
	sig, err := s.Sign(rand.Reader, append([]byte(DomainPermit), canon...), crypto.Hash(0))
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(canon) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ParsePermit checks a Trust-Permit header's signature by the pin its key
// names (ErrNotPinned), that its body is canonical and well formed, and
// that it is within that pin's scope (ErrOutOfScope). It checks nothing
// about the request (VerifyPermit does).
func ParsePermit(pins Pins, header string) (PermitBody, error) {
	var b PermitBody
	c64, s64, ok := strings.Cut(header, ".")
	if !ok {
		return b, errors.New("the permit is not canon.sig")
	}
	canon, err1 := base64.RawURLEncoding.DecodeString(c64)
	sig, err2 := base64.RawURLEncoding.DecodeString(s64)
	if err1 != nil || err2 != nil {
		return b, errors.New("the permit is not base64url")
	}
	pin, err := pins.verify(ScopePermit, canon, sig)
	if err != nil {
		return b, err
	}
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return b, fmt.Errorf("the permit: %w", err)
	}
	if dec.More() || !bytes.Equal(b.Canonical(), canon) {
		return b, errors.New("the permit is not in its canonical encoding")
	}
	if b.V != 2 || b.Kind != "permit" {
		return b, fmt.Errorf("the permit is v%d %q, not a v2 permit", b.V, b.Kind)
	}
	if !GrantIDRE.MatchString(b.ID) || len(b.Nonce) < 32 {
		return b, errors.New("the permit's id or nonce is malformed")
	}
	if a, err := NormalizeAud(b.Aud); err != nil || a != b.Aud {
		return b, errors.New("the permit's aud is not normalised")
	}
	if err := checkMethod(b.Method); err != nil {
		return b, err
	}
	if _, err := NormalizePath(b.Path); err != nil {
		return b, err
	}
	if _, err := time.Parse(time.RFC3339, b.NotBefore); err != nil {
		return b, errors.New("the permit's not_before is malformed")
	}
	if _, err := time.Parse(time.RFC3339, b.NotAfter); err != nil {
		return b, errors.New("the permit's not_after is malformed")
	}
	if err := pin.Scope.covers(b.subject()); err != nil {
		return b, fmt.Errorf("key %s: %w", b.Key, err)
	}
	return b, nil
}

// permitSkew is how early a permit may be used (clock difference).
const permitSkew = time.Minute

// VerifyPermit is the service's whole check of one request: a pinned
// trust key, the permit within that pin's scope, aud is the service itself, the method, the normalised path,
// the time, and the nonce once. seen records the nonce until its time and
// reports whether it was fresh: a service that answers false for a nonce
// it saw makes the permit single use, as it must be.
func VerifyPermit(pins Pins, header, aud, method, path string, now time.Time, seen func(nonce string, until time.Time) (fresh bool)) (PermitBody, error) {
	b, err := ParsePermit(pins, header)
	if err != nil {
		return b, err
	}
	self, err := NormalizeAud(aud)
	if err != nil {
		return b, err
	}
	if b.Aud != self {
		return b, fmt.Errorf("the permit is for %s, not %s", b.Aud, self)
	}
	if b.Method != method {
		return b, fmt.Errorf("the permit is for %s, not %s", b.Method, method)
	}
	if _, err := NormalizePath(path); err != nil {
		return b, err
	}
	if !pathAllows(b.Path, path) {
		return b, fmt.Errorf("the permit is for %s, not %s", b.Path, path)
	}
	nb, _ := time.Parse(time.RFC3339, b.NotBefore)
	na, _ := time.Parse(time.RFC3339, b.NotAfter)
	if now.Before(nb.Add(-permitSkew)) {
		return b, fmt.Errorf("the permit is valid from %s", b.NotBefore)
	}
	if now.After(na) {
		return b, fmt.Errorf("the permit expired at %s", b.NotAfter)
	}
	if seen == nil || !seen(b.Nonce, na) {
		return b, errors.New("the permit was used already: a permit is one request")
	}
	return b, nil
}
