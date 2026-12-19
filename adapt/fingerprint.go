package adapt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
)

// Fingerprint names what answered a request: build, weights, template. Empty
// means unknown, and an empty fingerprint matches nothing but itself.
type Fingerprint string

// HeaderServedDigest is corrallm's fingerprint of the backend that answered
// (activity.served_digest): its spawned command, which pins the tool build,
// plus each model file's path, size and modification time; for a remote
// upstream, its URL and model. On a stream whose headers went first it comes
// as a late SSE comment, ": x-corrallm-served-digest: sha256:...".
const HeaderServedDigest = "X-Corrallm-Served-Digest"

// FromHeader is the served digest of a reply, "" when it carries none.
func FromHeader(h http.Header) Fingerprint {
	if h == nil {
		return ""
	}
	return Fingerprint(strings.TrimSpace(h.Get(HeaderServedDigest)))
}

// FromSSEComment reads the late digest from one SSE line; ok false for any
// other line.
func FromSSEComment(line string) (Fingerprint, bool) {
	rest, ok := strings.CutPrefix(strings.TrimRight(line, "\r\n"), ":")
	if !ok {
		return "", false
	}
	name, val, ok := strings.Cut(strings.TrimSpace(rest), ":")
	if !ok || !strings.EqualFold(strings.TrimSpace(name), HeaderServedDigest) {
		return "", false
	}
	val = strings.TrimSpace(val)
	return Fingerprint(val), val != ""
}

// propsFields are the /props members that decide how a request is rendered and
// served. Slot counts, timings and sampling defaults are left out: they change
// without changing what a request means.
var propsFields = []string{"chat_template", "chat_template_tool_use", "chat_template_caps", "model_path", "build_info", "basalt"}

// FromProps fingerprints a server's GET /props body (llama.cpp, basalt): a hash
// of its template, template caps, model path and build. "" when the body is
// not a JSON object or holds none of them.
func FromProps(body []byte) Fingerprint {
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) != nil {
		return ""
	}
	h := sha256.New()
	any := false
	for _, k := range propsFields {
		v, ok := m[k]
		if !ok {
			continue
		}
		any = true
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write(canonical(v))
		h.Write([]byte{0})
	}
	if !any {
		return ""
	}
	return Fingerprint("props:sha256:" + hex.EncodeToString(h.Sum(nil))[:16])
}

// canonical re-encodes a JSON value with sorted object keys, so a server that
// reorders its caps map does not read as a new build.
func canonical(raw json.RawMessage) []byte {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return raw
	}
	b, err := json.Marshal(v) // encoding/json sorts map keys
	if err != nil {
		return raw
	}
	return b
}
