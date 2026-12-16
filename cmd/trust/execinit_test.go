package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// runApp runs the CLI as a test: argv after the program name, stdout and
// stderr as text, deps (when set) for exec.
func runApp(t *testing.T, d *execDeps, args ...string) (int, string, string) {
	t.Helper()
	var out, errb strings.Builder
	a := &app{name: "trust", stdin: strings.NewReader(""), stdout: &out, stderr: &errb, ctx: t.Context(), execDeps: d}
	code := a.run(args)
	return code, out.String(), errb.String()
}

// initConfig writes an exec-link.json naming a host key in a temp dir, and
// returns its path and the key's.
func initConfig(t *testing.T) (cfgPath, keyPath string) {
	t.Helper()
	dir := tdir(t)
	keyPath = filepath.Join(dir, "host.key")
	cfgPath = filepath.Join(dir, "exec-link.json")
	b := fmt.Sprintf(`{"url":"unix:///x","trust_link":"%s","names":["web1.example.com","web1"],"host_key":"%s"}`, strings.Repeat("ab", 32), keyPath)
	if err := os.WriteFile(cfgPath, []byte(b), 0o644); err != nil {
		t.Fatal(err)
	}
	return cfgPath, keyPath
}

// --init --json prints one JSON object, trust.ExecInit, on stdout: the key
// file, the name to enroll, all the names, the link key and its
// fingerprint, the same identity the key file holds. A second run reads
// the key it made and prints the same object.
func TestExecInitJSONPrintsOneObjectWithTheHostsIdentity(t *testing.T) {
	cfgPath, keyPath := initConfig(t)
	code, out, e := runApp(t, nil, "exec", "--init", "--json", "--config", cfgPath)
	if code != 0 {
		t.Fatal(code, e)
	}
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "}\n") {
		t.Fatalf("not one object on a line: %q", out)
	}
	dec := json.NewDecoder(strings.NewReader(out))
	dec.DisallowUnknownFields()
	var in trust.ExecInit
	if err := dec.Decode(&in); err != nil {
		t.Fatal(err)
	}
	k, err := readHostKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey()
	want := trust.ExecInit{HostKey: keyPath, Host: "web1.example.com", Names: []string{"web1.example.com", "web1"},
		LinkKey: hex.EncodeToString(pub[:]), Fingerprint: securelink.Fingerprint(pub[:])}
	if fmt.Sprint(in) != fmt.Sprint(want) {
		t.Fatalf("got %+v\nwant %+v", in, want)
	}
	if !strings.Contains(e, `names no "queue"`) {
		t.Fatalf("no queue, no notice: %q", e)
	}
	if _, again, _ := runApp(t, nil, "exec", "--init", "--json", "--config", cfgPath); again != out {
		t.Fatalf("a second --init --json: %q, then %q", out, again)
	}
}

// Without --json the text form is the one it always was, line for line: a
// script that parsed "host …, link key …" still reads it.
func TestExecInitTextFormIsUnchanged(t *testing.T) {
	cfgPath, keyPath := initConfig(t)
	code, out, e := runApp(t, nil, "exec", "--init", "--config", cfgPath)
	if code != 0 {
		t.Fatal(code, e)
	}
	k, _ := readHostKey(keyPath)
	pub := k.PublicKey()
	want := "host key " + keyPath + "\n" +
		"host web1.example.com, link key " + hex.EncodeToString(pub[:]) + "\n" +
		"fingerprint " + securelink.Fingerprint(pub[:]) + "\n" +
		"enroll it: trust enroll --name web1.example.com (with this key), or approve its host.enroll\n"
	if out != want {
		t.Fatalf("got\n%s\nwant\n%s", out, want)
	}
}

// A config with a queue: --init --json records it, and says nothing on
// stderr; the text form's stdout is unchanged either way.
func TestExecInitRecordsTheQueueAndWarnsOnlyWithoutOne(t *testing.T) {
	cfgPath, _ := initConfig(t)
	b, _ := os.ReadFile(cfgPath)
	q := "/var/lib/dun-acp-trust/queue"
	os.WriteFile(cfgPath, []byte(strings.TrimSuffix(string(b), "}")+`,"queue":"`+q+`"}`), 0o644)
	code, out, e := runApp(t, nil, "exec", "--init", "--json", "--config", cfgPath)
	var in trust.ExecInit
	if code != 0 || json.Unmarshal([]byte(out), &in) != nil || in.Queue != q || e != "" {
		t.Fatalf("%d %q %q", code, out, e)
	}
	if code, out, e := runApp(t, nil, "exec", "--init", "--config", cfgPath); code != 0 || strings.Contains(out, "queue") || e != "" {
		t.Fatalf("text: %d %q %q", code, out, e)
	}
}
