package isolation

// Masking's own rules (mask.go): which forms are caught, the carry-over
// across writes, and the limits the docs name, pinned so a change to any of
// them is a decision.

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
)

// genSecret is a fresh value per call: never a real secret in a test.
func genSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "gen-" + hex.EncodeToString(b) // 28 bytes: 28 % 3 != 0
}

func maskAll(values []string, s string) string { return newMasker(values).String(s) }

func TestEveryFormOfASecretTheDocsNameIsMasked(t *testing.T) {
	v := genSecret(t) + "/+ &?"                                   // characters every encoding treats differently
	echoed := base64.StdEncoding.EncodeToString([]byte(v + "\n")) // echo "$S" | base64
	for name, form := range map[string]string{
		"raw":                v,
		"base64":             base64.StdEncoding.EncodeToString([]byte(v)),
		"base64 unpadded":    base64.RawStdEncoding.EncodeToString([]byte(v)),
		"base64url":          base64.URLEncoding.EncodeToString([]byte(v)),
		"query escaped":      url.QueryEscape(v),
		"path escaped":       url.PathEscape(v),
		"echo | base64":      echoed,
		"in a URL":           "postgres://u:" + url.QueryEscape(v) + "@db/x",
		"base64 in a header": "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(v)),
	} {
		got := maskAll([]string{v}, "<"+form+">")
		if !strings.Contains(got, maskWith) {
			t.Errorf("%s: %q came through unmasked", name, got)
		}
		n := len(v) / 3 * 3
		for _, leak := range []string{v, base64.RawStdEncoding.EncodeToString([]byte(v[:n]))} {
			if strings.Contains(got, leak) {
				t.Errorf("%s: %q still holds %q", name, got, leak)
			}
		}
	}
}

func TestAShortSecretMasksOnlyItsRawValue(t *testing.T) {
	v := "k9#q" // under maskMinEncoded: its encodings would mask ordinary output
	b64 := base64.RawStdEncoding.EncodeToString([]byte(v))
	got := maskAll([]string{v}, "x "+v+" "+b64)
	if got != "x *** "+b64 {
		t.Errorf("%q", got)
	}
}

// The limits mask.go's doc names: a test fails the day one is lifted (so
// the doc is updated) or a "caught" claim quietly grows.
func TestTheLimitsTheDocsNameAreNotCaught(t *testing.T) {
	v := genSecret(t)
	for name, form := range map[string]string{
		"hex":                         hex.EncodeToString([]byte(v)),
		"base64 of a blob it is in":   base64.StdEncoding.EncodeToString([]byte("x" + v)),
		"reversed (any other coding)": reverse(v),
	} {
		if got := maskAll([]string{v}, form); got != form {
			t.Errorf("%s: %q was masked: the docs say it is not, update them", name, got)
		}
	}
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// TestASecretIsMaskedAcrossAWriteBoundary is the design's (§9): a pipe
// read can end anywhere in a value, so every split point is tried, on a
// sink that is a job's (the ring) with a live writer.
func TestASecretIsMaskedAcrossAWriteBoundary(t *testing.T) {
	v := genSecret(t)
	b64 := base64.StdEncoding.EncodeToString([]byte(v))
	for _, form := range []string{v, b64} {
		msg := "before " + form + " after\n"
		for cut := 1; cut < len(msg); cut++ {
			var out bytes.Buffer
			s := &outSink{stdout: &out, cap: 1 << 16, ring: []byte{}}
			s.setMasker(newMasker([]string{v}))
			s.write(1, []byte(msg[:cut]))
			s.write(1, []byte(msg[cut:]))
			s.finish()
			want := maskAll([]string{v}, msg) // the whole message, masked in one piece
			if strings.Contains(want, v) || !strings.Contains(want, "before ***") {
				t.Fatalf("unmasked whole: %q", want)
			}
			if out.String() != want || string(s.ring) != want {
				t.Fatalf("cut at %d: writer %q, ring %q", cut, out.String(), s.ring)
			}
		}
	}
}

func TestAHeldPrefixThatIsNotASecretIsWrittenAtTheEnd(t *testing.T) {
	v := genSecret(t)
	var out bytes.Buffer
	s := &outSink{stdout: &out, cap: 1 << 16}
	s.setMasker(newMasker([]string{v}))
	s.write(1, []byte("tail "+v[:5]))
	if strings.Contains(out.String(), v[:5]) {
		t.Fatalf("a possible start of a secret was written before it was known: %q", out.String())
	}
	s.finish()
	if out.String() != "tail "+v[:5] {
		t.Errorf("the stream's end lost its carry-over: %q", out.String())
	}
}

func TestAStreamWithNoSecretsIsNotTouched(t *testing.T) {
	if m := newMasker([]string{"", ""}); m != nil {
		t.Fatal("an empty value made a masker: it would mask every position")
	}
	var out bytes.Buffer
	s := &outSink{stdout: &out, cap: 16}
	s.setMasker(nil)
	s.write(1, []byte("plain"))
	if out.String() != "plain" {
		t.Errorf("%q", out.String())
	}
}

func TestARecordedEventIsMaskedAndTheCallersCopyIsNot(t *testing.T) {
	v := genSecret(t)
	r := newRecord()
	r.secrets.add(v)
	a := &Access{Op: "exec.start", Target: "/bin/" + v}
	job := &JobInfo{Argv: []string{"sh", "-c", "echo " + v}, Name: v, Exit: &ExitStatus{Reason: "no " + v}}
	got := r.add(Event{Kind: "access", Access: a, Job: job, Denied: "denied " + v})
	all := got.Denied + got.Access.Target + strings.Join(got.Job.Argv, " ") + got.Job.Name + got.Job.Exit.Reason
	if strings.Contains(all, v) {
		t.Errorf("the record kept a secret: %+v", got)
	}
	if !strings.Contains(a.Target, v) || !strings.Contains(job.Argv[2], v) {
		t.Error("masking the record rewrote the caller's own event")
	}
}
