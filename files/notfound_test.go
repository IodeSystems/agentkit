package files

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A missing path's refusal names same-named files elsewhere, but only what
// the walk finds within sameNameBudget: a slow tree (a root at $HOME on a
// loaded box: 4.5-8.3 s per refusal, dun on v0.55.0) gets a partial hint, or
// none, rather than a slow refusal. The budget spent at once stops the walk
// at its first file, before it reaches the same-named one.
func TestASlowTreeGetsAPartialSameNameHintNotASlowRefusal(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"a/first.txt", "b/x.txt"} {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ts := mount(t, Config{Root: root})
	mustErr(t, call(t, ts, Read, map[string]any{"path": "x.txt"}), "Files with that name: b/x.txt")

	old := sameNameBudget
	sameNameBudget = -1
	t.Cleanup(func() { sameNameBudget = old })
	out := call(t, ts, Read, map[string]any{"path": "x.txt"})
	mustErr(t, out, "does not exist")
	if strings.Contains(out, "Files with that name") {
		t.Fatalf("the walk ran past its budget: %s", out)
	}
}
