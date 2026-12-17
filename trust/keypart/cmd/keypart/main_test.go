package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func cli(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	now := func() time.Time { return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) }
	code := run(args, strings.NewReader(stdin), &out, &errb, now)
	return code, out.String(), errb.String()
}

// deal, keys, part check (which part, never its text), enroll, import of
// trust's state, usage errors, and the store's one-process rule.
func TestCLI(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "keypart.json")
	if code, _, _ := cli(t, "", "keys"); code != 2 {
		t.Fatalf("no -store: %d", code)
	}
	code, out, errs := cli(t, "", "deal", "-store", store, "-out", dir, "-product", "dun")
	if code != 0 {
		t.Fatalf("deal: %d %s", code, errs)
	}
	if strings.Contains(out, "trust-part-v1.") {
		t.Fatal("deal printed a part")
	}
	parts, _ := filepath.Glob(filepath.Join(dir, "part2-*.txt"))
	if len(parts) != 1 {
		t.Fatalf("part 2 files: %v", parts)
	}
	if fi, _ := os.Stat(parts[0]); fi.Mode().Perm() != 0o600 {
		t.Fatalf("part 2's mode %v", fi.Mode())
	}
	code, out, errs = cli(t, "", "part", "check", "-store", store, parts[0])
	if code != 0 || !strings.Contains(out, "part 2 of key") || strings.Contains(out, "trust-part-v1.") {
		t.Fatalf("part check: %d %q %s", code, out, errs)
	}
	text, _ := os.ReadFile(parts[0])
	if code, out, _ = cli(t, string(text), "part", "check", "-store", store, "-"); code != 0 {
		t.Fatalf("part check from stdin: %d %s", code, out)
	}
	if code, out, _ = cli(t, "", "keys", "-store", store); code != 0 || !strings.Contains(out, "active") || !strings.Contains(out, `product "dun"`) {
		t.Fatalf("keys: %q", out)
	}
	if code, out, _ = cli(t, "", "enroll", "-store", store, "-sub", "alice"); code != 0 || len(strings.TrimSpace(out)) != 32 {
		t.Fatalf("enroll: %d %q", code, out)
	}
	if code, _, _ = cli(t, "", "enroll", "-store", store, "-sub", "alice", "-ttl", "48h"); code != 1 {
		t.Fatalf("a 48h code: %d", code)
	}
	b, err := os.ReadFile("../../testdata/trust_js.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		KeyID      string          `json:"key_id"`
		StateSplit json.RawMessage `json:"state_split"`
	}
	json.Unmarshal(b, &fx)
	st := filepath.Join(dir, "state.json")
	os.WriteFile(st, []byte(`{"version":3,"splits":{"root":`+string(fx.StateSplit)+`}}`), 0o600)
	if code, out, errs = cli(t, "", "import", "-store", store, "-state", st, "-split", "root", "-minisign-id", fx.KeyID); code != 0 || !strings.Contains(out, fx.KeyID) {
		t.Fatalf("import: %d %q %s", code, out, errs)
	}
	if code, _, errs = cli(t, "", "import", "-store", store, "-state", st, "-split", "root", "-minisign-id", fx.KeyID); code != 1 || !strings.Contains(errs, "held already") {
		t.Fatalf("importing a held key's part 1 again: %d %s", code, errs)
	}
	if code, _, errs = cli(t, "", "deal", "-store", store, "-out", dir, "-product", "dun"); code != 1 || !strings.Contains(errs, "product dun has an active split key") {
		t.Fatalf("a second active key for a product: %d %s", code, errs)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "part2-*.txt")); len(left) != 1 {
		t.Fatalf("a refused deal wrote parts: %v", left)
	}
	if code, _, _ = cli(t, "", "deal", "-store", store, "-out", dir, "-product", "Bad_Name"); code != 2 {
		t.Fatalf("a bad product name: %d", code)
	}
	if code, _, _ = cli(t, "", "wraps", "list", "-store", store); code != 2 {
		t.Fatalf("wraps list without -sub: %d", code)
	}
	if code, _, _ = cli(t, "", "frobnicate", "-store", store); code != 2 {
		t.Fatalf("an unknown command: %d", code)
	}
}
