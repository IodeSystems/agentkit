// Command postgres-resource is an EXAMPLE box resource (design §4c entry
// 6, §16): a PostgreSQL server per box, run inside the box by a box
// manifest (Where "box") on the resources API, its data directory given by
// the library on a medium (Manifest.DataDir). Nothing here is part of the
// isolation package, and nothing is downloaded or pulled: it runs the
// host's own PostgreSQL binaries (initdb, postgres), found on the box's
// PATH, in $PG_BIN, or under /usr/lib/postgresql/<v>/bin.
//
// One binary, three variants, one manifest each:
//
//   - manifest.json, "durable" (THE DEFAULT): stock PostgreSQL settings on
//     a disk data dir, DataDiskOnly: a caller cannot move it to RAM.
//   - memory.manifest.json, "memory": the data dir on the box's own sized
//     tmpfs (DataMedium memory). It dies with the lease (release removes
//     it) and with the box, its pages count against the box's MemoryMax,
//     and a full tmpfs is ENOSPC inside PostgreSQL, not the OOM killer.
//     fsync and friends are off: there is no disk to sync to. For tests.
//   - unsafe-fast.manifest.json, "unsafe-fast": a DISK data dir with
//     fsync=off, synchronous_commit=off and full_page_writes=off. A crash,
//     a kill -9 of the server or a power loss CORRUPTS the database beyond
//     repair. Never the default; for throwaway test data that is faster
//     than memory allows (bigger than RAM).
//
// The verbs (isolation.Manifest): argv is `postgres-resource <variant>`,
// the request on stdin as JSON ({"verb", "key", "params", "handle",
// "data_dir", "medium"}), the answer on stdout. Params: port (required,
// a box-loopback port: refused on a HostPorts clash), user and database
// (default "postgres"). The server listens on 127.0.0.1:<port> only, no
// unix socket, trust auth: it is reachable from inside the box alone, so
// the box's own processes are its only clients (Provided: process).
//
// Install it on the box's PATH (or rewrite argv[0] in the manifest) and
// name a manifest in Spec.Resources:
//
//	m, _ := isolation.LoadManifest("examples/resources/postgres/memory.manifest.json")
//	spec.Resources = []isolation.Resource{{Name: "db", Manifest: &m, Params: map[string]string{"port": "5432"}}}
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: postgres-resource durable|memory|unsafe-fast < request.json")
		os.Exit(2)
	}
	out, err := run(os.Args[1], os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "postgres-resource:", err)
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}

// Variant is one of the three: its server settings, beyond the stock ones.
type Variant struct {
	Name     string
	Settings []string // postgresql.auto.conf lines
	// NoSync passes initdb --no-sync (nothing to protect yet, or nothing
	// durable at all).
	NoSync bool
}

// unsafeSettings are what make a server fast and a crash fatal.
var unsafeSettings = []string{"fsync = off", "synchronous_commit = off", "full_page_writes = off"}

// Variants is the three, by name.
var Variants = map[string]Variant{
	"durable":     {Name: "durable"},
	"memory":      {Name: "memory", Settings: unsafeSettings, NoSync: true},
	"unsafe-fast": {Name: "unsafe-fast", Settings: unsafeSettings, NoSync: true},
}

// Request is a verb's stdin (isolation's manifest verb input).
type Request struct {
	Verb    string            `json:"verb"`
	Key     string            `json:"key"`
	Params  map[string]string `json:"params"`
	Handle  json.RawMessage   `json:"handle"`
	DataDir string            `json:"data_dir"`
	Medium  string            `json:"medium"`
}

// Handle is this provider's own: what it made, so every later verb acts
// on the request's data dir alone.
type Handle struct {
	DataDir string `json:"data_dir"`
	Port    int    `json:"port"`
}

func run(variant string, stdin io.Reader) (any, error) {
	v, ok := Variants[variant]
	if !ok {
		return nil, fmt.Errorf("variant %q is not durable, memory or unsafe-fast", variant)
	}
	var req Request
	if err := json.NewDecoder(stdin).Decode(&req); err != nil {
		return nil, fmt.Errorf("the request: %w", err)
	}
	// The data dir is the library's, the same on every verb; never a
	// param's.
	dir := req.DataDir
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, fmt.Errorf("no usable data_dir %q (the manifest needs data_dir: true)", dir)
	}
	switch req.Verb {
	case "acquire":
		return acquire(v, req, dir)
	case "check":
		ready, why := check(dir)
		return map[string]any{"ready": ready, "reason": why}, nil
	case "clean":
		port, err := portOf(req)
		if err != nil {
			return nil, err
		}
		if err := destroy(dir); err != nil {
			return nil, err
		}
		if err := start(v, req, dir, port); err != nil {
			return nil, err
		}
		return struct{}{}, nil
	case "release", "destroy":
		return struct{}{}, destroy(dir)
	case "usage":
		return usage(dir), nil
	}
	return nil, fmt.Errorf("verb %q is not one of acquire, check, clean, release, destroy, usage", req.Verb)
}

func portOf(req Request) (int, error) {
	p, err := strconv.Atoi(req.Params["port"])
	if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != req.Params["port"] {
		return 0, fmt.Errorf("param port %q is not a port", req.Params["port"])
	}
	return p, nil
}

// ident is a role or database name: plain, so it needs no quoting
// anywhere it goes (initdb -U, the env).
func ident(what, s, def string) (string, error) {
	if s == "" {
		return def, nil
	}
	if len(s) > 63 {
		return "", fmt.Errorf("param %s is over 63 bytes", what)
	}
	for i, c := range s {
		if !(c == '_' || c >= 'a' && c <= 'z' || i > 0 && c >= '0' && c <= '9') {
			return "", fmt.Errorf("param %s %q: lowercase letters, digits and _ only", what, s)
		}
	}
	return s, nil
}

func acquire(v Variant, req Request, dir string) (any, error) {
	port, err := portOf(req)
	if err != nil {
		return nil, err
	}
	user, err := ident("user", req.Params["user"], "postgres")
	if err != nil {
		return nil, err
	}
	db, err := ident("database", req.Params["database"], "postgres")
	if err != nil {
		return nil, err
	}
	if ready, _ := check(dir); !ready {
		// Idempotent: a second acquire finds its server running.
		if err := start(v, req, dir, port); err != nil {
			return nil, err
		}
	}
	h, _ := json.Marshal(Handle{DataDir: dir, Port: port})
	addr := "127.0.0.1:" + strconv.Itoa(port)
	return map[string]any{
		"handle": json.RawMessage(h),
		"env": map[string]string{"PGHOST": "127.0.0.1", "PGPORT": strconv.Itoa(port), "PGUSER": user, "PGDATABASE": db,
			"DATABASE_URL_NOAUTH": "postgres://" + user + "@" + addr + "/" + db + "?sslmode=disable"},
		"addrs": []string{addr},
		"provided": map[string]string{"isolation": "process", "provenance": "declared",
			"basis": "own server in the box (" + v.Name + ", data on " + req.Medium + "), 127.0.0.1 only, trust auth: the box's processes are its only clients"},
	}, nil
}

// pgBin finds name: $PG_BIN, the PATH, then the newest
// /usr/lib/postgresql/<v>/bin. "" when there is none.
func pgBin(name string) string {
	if d := os.Getenv("PG_BIN"); d != "" {
		if p := filepath.Join(d, name); isExec(p) {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	vs, _ := filepath.Glob("/usr/lib/postgresql/*/bin/" + name)
	sort.Slice(vs, func(i, j int) bool { return verOf(vs[i]) > verOf(vs[j]) })
	if len(vs) > 0 {
		return vs[0]
	}
	return ""
}

func verOf(p string) int {
	n, _ := strconv.Atoi(filepath.Base(filepath.Dir(filepath.Dir(p))))
	return n
}

func isExec(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0
}

// start makes the cluster (initdb, once) and starts its server in a
// session of its own, so it outlives the verb's process; then waits for it.
func start(v Variant, req Request, dir string, port int) error {
	initdb, postgres := pgBin("initdb"), pgBin("postgres")
	if initdb == "" || postgres == "" {
		return errors.New("bin:postgres: no initdb/postgres on PATH, in $PG_BIN or under /usr/lib/postgresql")
	}
	user, _ := ident("user", req.Params["user"], "postgres")
	db, _ := ident("database", req.Params["database"], "postgres")
	pgdata := filepath.Join(dir, "pgdata")
	if _, err := os.Stat(filepath.Join(pgdata, "PG_VERSION")); err != nil {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		_ = os.RemoveAll(pgdata) // a half-made one
		args := []string{"-D", pgdata, "-U", user, "--auth=trust", "-E", "UTF8", "--locale=C"}
		if v.NoSync {
			args = append(args, "--no-sync")
		}
		if out, err := exec.Command(initdb, args...).CombinedOutput(); err != nil {
			return fmt.Errorf("initdb: %v: %s", err, tail(out))
		}
		conf := []string{
			"listen_addresses = '127.0.0.1'",
			"port = " + strconv.Itoa(port),
			"unix_socket_directories = ''",
			// /dev/shm may be missing or tiny in a box: the data dir's
			// own medium holds it.
			"dynamic_shared_memory_type = mmap",
		}
		conf = append(conf, v.Settings...)
		f, err := os.OpenFile(filepath.Join(pgdata, "postgresql.auto.conf"), os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(strings.Join(conf, "\n") + "\n")
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if db != "postgres" {
			// Made at first start, below, by connecting as user to the
			// template; simpler: initdb's own "postgres" database is
			// renamed in single-user mode.
			if out, err := singleUser(postgres, pgdata, "ALTER DATABASE postgres RENAME TO "+db); err != nil {
				return fmt.Errorf("rename the database: %v: %s", err, tail(out))
			}
		}
	}
	logf, err := os.OpenFile(filepath.Join(dir, "server.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command(postgres, "-D", pgdata)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if ready, _ := check(dir); ready {
			if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second); err == nil {
				c.Close()
				return nil
			}
		}
		select {
		case err := <-exited:
			b, _ := os.ReadFile(filepath.Join(dir, "server.log"))
			return fmt.Errorf("postgres exited: %v: %s", err, tail(b))
		case <-time.After(50 * time.Millisecond):
		}
	}
	return errors.New("postgres did not become ready in 20s")
}

func singleUser(postgres, pgdata, sql string) ([]byte, error) {
	cmd := exec.Command(postgres, "--single", "-D", pgdata, "template1")
	cmd.Stdin = strings.NewReader(sql + ";\n")
	return cmd.CombinedOutput()
}

// pidOf is the server's pid and status from postmaster.pid (line 1 and
// line 8: "ready" once it accepts connections).
func pidOf(dir string) (int, string) {
	b, err := os.ReadFile(filepath.Join(dir, "pgdata", "postmaster.pid"))
	if err != nil {
		return 0, ""
	}
	lines := strings.Split(string(b), "\n")
	pid, _ := strconv.Atoi(strings.TrimSpace(lines[0]))
	status := ""
	if len(lines) > 7 {
		status = strings.TrimSpace(lines[7])
	}
	return pid, status
}

func alive(pid int) bool { return pid > 0 && syscall.Kill(pid, 0) == nil }

func check(dir string) (bool, string) {
	pid, status := pidOf(dir)
	switch {
	case pid == 0:
		return false, "no server: no postmaster.pid in " + dir
	case !alive(pid):
		return false, fmt.Sprintf("server %d is not running", pid)
	case status != "ready":
		return false, "server " + strconv.Itoa(pid) + " is " + cmpOr(status, "starting")
	}
	return true, ""
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// destroy stops the server (fast shutdown, then SIGKILL after 10 s) and
// removes the data dir. Idempotent: a half-made or gone one is fine.
func destroy(dir string) error {
	if pid, _ := pidOf(dir); alive(pid) {
		_ = syscall.Kill(pid, syscall.SIGINT)
		for i := 0; i < 200 && alive(pid); i++ {
			time.Sleep(50 * time.Millisecond)
		}
		if alive(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	if err := os.RemoveAll(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// usage is the data dir's size, measured; nothing else is (no
// pg_stat_statements here).
func usage(dir string) map[string]any {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return map[string]any{"disk_bytes": map[string]any{"value": n, "prov": "measured"}}
}

func tail(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 800 {
		s = "..." + s[len(s)-800:]
	}
	return s
}
