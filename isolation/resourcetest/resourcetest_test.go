package resourcetest

// The suite run over a fake manifest provider in-tree, so the suite itself
// is tested without a database (design §4b). The verbs are this test
// binary, re-executed (RESOURCETEST_FAKE=1); its "shared service" is a
// directory of one file per resource, named from Key, which Snapshot lists.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

func TestMain(m *testing.M) {
	if os.Getenv("RESOURCETEST_FAKE") == "1" {
		os.Exit(fakeVerb())
	}
	os.Exit(m.Run())
}

var keyRE = regexp.MustCompile(`^[0-9a-f]{20}$`)

// fakeVerb is one verb: argv[1] the registration file, stdin the request.
// It names everything from Key and refuses a Key that is not one. With
// RESOURCETEST_UNSAFE=1 it names a file from a param instead: the mutation
// the Hostile pass must catch.
func fakeVerb() int {
	var reg struct {
		Dir string `json:"dir"`
	}
	raw, err := os.ReadFile(os.Args[1])
	if err == nil {
		err = json.Unmarshal(raw, &reg)
	}
	if err != nil || reg.Dir == "" {
		fmt.Fprintln(os.Stderr, "bad registration:", err)
		return 2
	}
	var in struct {
		Verb   string            `json:"verb"`
		Key    string            `json:"key"`
		Params map[string]string `json:"params"`
	}
	if b, err := io.ReadAll(os.Stdin); err != nil || json.Unmarshal(b, &in) != nil {
		fmt.Fprintln(os.Stderr, "bad request")
		return 2
	}
	if in.Verb == "capacity" {
		fmt.Println(`{"free":10,"in_use":0}`)
		return 0
	}
	if !keyRE.MatchString(in.Key) {
		fmt.Fprintln(os.Stderr, "not a key")
		return 2
	}
	db := filepath.Join(reg.Dir, "box_"+in.Key)
	cpu := db + ".cpu"
	switch in.Verb {
	case "acquire":
		if os.Getenv("RESOURCETEST_UNSAFE") == "1" && in.Params["hostile"] != "" {
			os.WriteFile(filepath.Join(reg.Dir, in.Params["hostile"][:min(len(in.Params["hostile"]), 40)]), nil, 0o600)
		}
		if err := os.WriteFile(db, []byte("made"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		out, _ := json.Marshal(map[string]any{
			"handle":   map[string]string{"db": "box_" + in.Key},
			"env":      map[string]string{"FAKE_DB": "box_" + in.Key},
			"secrets":  map[string]string{"FAKE_PASSWORD": "pw-" + in.Key},
			"provided": map[string]string{"isolation": "logical", "provenance": "declared"},
		})
		os.Stdout.Write(out)
	case "check":
		_, err := os.Stat(db)
		fmt.Printf(`{"ready":%v,"reason":"no such db"}`, err == nil)
	case "clean":
		if _, err := os.Stat(db); err == nil {
			os.WriteFile(db, []byte("made"), 0o600)
		}
		fmt.Print("{}")
	case "release", "destroy":
		os.Remove(db)
		os.Remove(cpu)
		fmt.Print("{}")
	case "usage":
		if _, err := os.Stat(db); err != nil {
			fmt.Print(`{}`) // half made: NotMeasured
			return 0
		}
		b, _ := os.ReadFile(cpu)
		n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		fmt.Printf(`{"cpu_ms":{"value":%d,"prov":"measured"}}`, n)
	default:
		fmt.Fprintln(os.Stderr, "unknown verb", in.Verb)
		return 2
	}
	return 0
}

func fakeManifest(t *testing.T) (isolation.ResourceProvider, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	service := filepath.Join(dir, "service")
	os.Mkdir(service, 0o700)
	reg := filepath.Join(dir, "registration.json")
	b, _ := json.Marshal(map[string]string{"dir": service})
	os.WriteFile(reg, b, 0o600)
	m := isolation.Manifest{Where: isolation.WhereHost, Registration: reg, Verbs: map[string][]string{},
		Env: []string{"RESOURCETEST_FAKE=1", "RESOURCETEST_UNSAFE=" + os.Getenv("RESOURCETEST_UNSAFE")}}
	for _, v := range append(isolation.ManifestVerbs, isolation.VerbCapacity) {
		m.Verbs[v] = []string{exe, v}
	}
	return isolation.NewManifestProvider("fake-db", m), service
}

func TestTheSuitePassesAFakeManifestProvider(t *testing.T) {
	p, service := fakeManifest(t)
	RunSuite(t, p, Suite{
		Load: func(ctx context.Context, h isolation.ResourceHandle, f isolation.ResourceFacts) error {
			cpu := filepath.Join(service, f.Env["FAKE_DB"]+".cpu")
			b, _ := os.ReadFile(cpu)
			n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			return os.WriteFile(cpu, []byte(strconv.Itoa(n+5)), 0o600)
		},
		Snapshot: func(ctx context.Context) ([]byte, error) {
			ents, err := os.ReadDir(service)
			if err != nil {
				return nil, err
			}
			var names []string
			for _, e := range ents {
				names = append(names, e.Name())
			}
			sort.Strings(names)
			return []byte(strings.Join(names, "\n")), nil
		},
		Reach: func(ctx context.Context, facts, other isolation.ResourceFacts) (bool, error) {
			// The fake's "role" reaches its own database only.
			return facts.Env["FAKE_DB"] == other.Env["FAKE_DB"], nil
		},
	})
	if ents, _ := os.ReadDir(service); len(ents) != 0 {
		t.Errorf("the suite left resources behind: %v", ents)
	}
}

func TestRunWithNoHooksPassesAFakeManifestProvider(t *testing.T) {
	p, _ := fakeManifest(t)
	Run(t, p, nil)
}
