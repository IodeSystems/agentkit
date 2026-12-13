package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// verbEnv marks a test binary started as the provider's verb (in a box,
// by the manifest): the test binary is the provider, so nothing is built.
const verbEnv = "POSTGRES_RESOURCE_VERB"

func TestMain(m *testing.M) {
	// The test binary is also the box's agent (`<agent> box`).
	isolation.MaybeServeBoxAgent()
	if os.Getenv(verbEnv) == "1" && len(os.Args) == 2 {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// needPostgres skips a test where this host has no PostgreSQL: nothing is
// downloaded or pulled.
func needPostgres(t *testing.T) {
	t.Helper()
	if pgBin("initdb") == "" || pgBin("postgres") == "" {
		t.Skip("no PostgreSQL here (initdb, postgres): on PATH, $PG_BIN or /usr/lib/postgresql/<v>/bin")
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func load(t *testing.T, name string) (isolation.Manifest, map[string]any) {
	t.Helper()
	m, err := isolation.LoadManifest(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	b, _ := os.ReadFile(name)
	var raw map[string]any
	_ = json.Unmarshal(b, &raw)
	return m, raw
}

// The three manifests load and say what they are: the default is durable
// and disk-only; memory is memory; unsafe-fast is disk and says plainly
// that a crash corrupts it.
func TestTheManifestsLoadAndStateTheirDurability(t *testing.T) {
	def, raw := load(t, "manifest.json")
	if !def.DataDir || def.DataMedium != "" || !def.DataDiskOnly || def.Verbs["acquire"][1] != "durable" {
		t.Errorf("the default is not durable and disk-only: %+v", def)
	}
	if d, _ := raw["durability"].(string); !strings.HasPrefix(d, "DURABLE") {
		t.Errorf("the default's durability: %q", d)
	}
	mem, raw := load(t, "memory.manifest.json")
	if mem.DataMedium != isolation.MediumMemory || mem.DataDiskOnly || mem.Verbs["acquire"][1] != "memory" {
		t.Errorf("memory: %+v", mem)
	}
	if d, _ := raw["durability"].(string); !strings.Contains(d, "dies with the lease") {
		t.Errorf("memory's durability: %q", d)
	}
	fast, raw := load(t, "unsafe-fast.manifest.json")
	if fast.DataMedium != "" || fast.DataDiskOnly || fast.Verbs["acquire"][1] != "unsafe-fast" {
		t.Errorf("unsafe-fast: %+v", fast)
	}
	if d, _ := raw["durability"].(string); !strings.Contains(d, "CORRUPTS THE DATABASE") || !strings.Contains(d, "never the default") {
		t.Errorf("unsafe-fast does not say plainly that a crash corrupts it: %q", d)
	}
	for _, m := range []isolation.Manifest{def, mem, fast} {
		if m.Where != isolation.WhereBox || len(m.Ports) != 1 || m.Ports[0] != "port" {
			t.Errorf("%+v", m)
		}
	}
	if !strings.Contains(strings.Join(Variants["unsafe-fast"].Settings, ","), "fsync = off") || len(Variants["durable"].Settings) != 0 {
		t.Error("the variants' settings are not what the manifests say")
	}
}

// Hostile params never reach a command: a port that is not one, and names
// that are not plain identifiers, are refused before anything runs.
func TestHostileParamsAreRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	for _, p := range []map[string]string{
		{"port": "5432; rm -rf /"}, {"port": "0"}, {"port": "05432"},
		{"port": "5432", "user": "x'; DROP"}, {"port": "5432", "database": "../etc"},
	} {
		in, _ := json.Marshal(Request{Verb: "acquire", Params: p, DataDir: dir})
		if _, err := run("memory", bytes.NewReader(in)); err == nil {
			t.Errorf("%v was taken", p)
		}
	}
	in, _ := json.Marshal(Request{Verb: "acquire", Params: map[string]string{"port": "5432"}, DataDir: "relative"})
	if _, err := run("durable", bytes.NewReader(in)); err == nil {
		t.Error("a relative data_dir was taken")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("a refused acquire made the data dir")
	}
}

func verb(t *testing.T, variant, v string, params map[string]string, dir string) map[string]any {
	t.Helper()
	in, _ := json.Marshal(Request{Verb: v, Params: params, DataDir: dir, Medium: "disk"})
	out, err := run(variant, bytes.NewReader(in))
	if err != nil {
		t.Fatalf("%s %s: %v", variant, v, err)
	}
	b, _ := json.Marshal(out)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

// The verbs on this host: acquire twice (idempotent), check ready, a
// server that answers, usage measured, clean back to ready, destroy twice
// leaving nothing.
func TestTheVerbsRunAServerAndDestroyLeavesNothing(t *testing.T) {
	needPostgres(t)
	for _, variant := range []string{"durable", "unsafe-fast"} {
		t.Run(variant, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data")
			port := strconv.Itoa(freePort(t))
			params := map[string]string{"port": port, "database": "app"}
			defer destroy(dir)
			a := verb(t, variant, "acquire", params, dir)
			if env, _ := a["env"].(map[string]any); env["PGPORT"] != port || env["PGDATABASE"] != "app" {
				t.Fatalf("facts: %v", a)
			}
			verb(t, variant, "acquire", params, dir)
			if c := verb(t, variant, "check", params, dir); c["ready"] != true {
				t.Fatalf("check: %v", c)
			}
			conn, err := net.Dial("tcp", "127.0.0.1:"+port)
			if err != nil {
				t.Fatalf("the server does not answer: %v", err)
			}
			conn.Close()
			if u := verb(t, variant, "usage", params, dir); u["disk_bytes"].(map[string]any)["prov"] != "measured" {
				t.Errorf("usage: %v", u)
			}
			auto, _ := os.ReadFile(filepath.Join(dir, "pgdata", "postgresql.auto.conf"))
			if (variant == "unsafe-fast") != strings.Contains(string(auto), "fsync = off") {
				t.Errorf("%s's settings: %s", variant, auto)
			}
			verb(t, variant, "clean", params, dir)
			if c := verb(t, variant, "check", params, dir); c["ready"] != true {
				t.Fatalf("check after clean: %v", c)
			}
			verb(t, variant, "destroy", params, dir)
			verb(t, variant, "destroy", params, dir)
			if _, err := os.Stat(dir); err == nil {
				t.Error("destroy left the data dir")
			}
			if c := verb(t, variant, "check", params, dir); c["ready"] == true {
				t.Error("ready after destroy")
			}
		})
	}
}

// The memory variant in a real bwrap box, through the resources API: its
// data dir is the box's own sized tmpfs, the server answers inside the
// box, and a release removes the data.
func TestTheMemoryVariantRunsInABoxOnItsTmpfs(t *testing.T) {
	needPostgres(t)
	bwrap := false
	for _, p := range isolation.Probes() {
		bwrap = bwrap || p.Kind == isolation.KindBwrap && p.Available
	}
	if !bwrap {
		t.Skip("no bwrap box here")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m, _ := load(t, "memory.manifest.json")
	for v := range m.Verbs {
		m.Verbs[v] = []string{exe, "memory"}
	}
	h, err := isolation.NewLocalHost(isolation.LocalHostConfig{AgentPath: exe, StateDir: t.TempDir(), Disk: isolation.DiskPolicy{Sweep: -1}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ctx := isolation.WithIdentity(t.Context(), isolation.Identity{ID: "test"})
	port := strconv.Itoa(freePort(t))
	spec := isolation.Spec{Kind: isolation.KindBwrap, Network: isolation.NetNone, TmpfsMax: 256 << 20,
		Env:       []string{"PATH=/usr/bin:/bin", verbEnv + "=1"},
		Mounts:    []isolation.Mount{{Src: filepath.Dir(exe)}},
		Resources: []isolation.Resource{{Name: "db", Manifest: &m, Params: map[string]string{"port": port}}}}
	b, _, err := h.Acquire(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, b.ID(), isolation.ReleaseOptions{Discard: true})
	run := func(script string) string {
		var out, errb bytes.Buffer
		p, err := b.Exec(ctx, isolation.ExecSpec{Argv: []string{"sh", "-c", script}, Stdout: &out, Stderr: &errb})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Wait(); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out.String() + errb.String())
	}
	data := "/run/isolation/mem/res/db"
	if out := run("stat -f -c %T " + data + "/pgdata"); out != "tmpfs" {
		t.Fatalf("the data dir is not on the box's tmpfs: %q", out)
	}
	if out := run(`echo "$PGHOST:$PGPORT"`); out != "127.0.0.1:"+port {
		t.Errorf("the box's env: %q", out)
	}
	if ready := pgBin("pg_isready"); ready != "" {
		if out := run(ready + " -h 127.0.0.1 -p " + port); !strings.Contains(out, "accepting connections") {
			t.Errorf("the server does not answer in the box: %q", out)
		}
	}
	if err := b.ReleaseResource(ctx, "db", isolation.ResourceReleaseOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	if out := run("test -e " + data + " && echo there || echo gone"); out != "gone" {
		t.Errorf("the memory data outlived its release: %q", out)
	}
}
