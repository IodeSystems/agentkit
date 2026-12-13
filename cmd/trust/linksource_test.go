package main

import (
	"bytes"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/iodesystems/agentkit/securelink"
)

// decoy is a socket of the attacker's, with a .pub beside it: it counts
// every connection the CLI makes to it.
func decoy(t *testing.T, dir string) (string, *atomic.Int64) {
	t.Helper()
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close()
		}
	}()
	k, _ := securelink.GenerateKeypair()
	pub := k.PublicKey()
	os.WriteFile(sock+".pub", []byte(hex.EncodeToString(pub[:])+"\n"), 0o600)
	return sock, &n
}

// No command takes the link, the pin or the client key from a file in
// the current directory or from a TRUST_* variable (secreview-3 H1): a
// workspace's .env.local naming a socket of the attacker's made `trust
// unlock` send it the passphrase and TOTP code.
func TestNoCommandReachesASocketNamedByACWDFileOrTheEnvironment(t *testing.T) {
	ws := tdir(t)
	os.Chmod(ws, 0o700) // private: only the link-source rule keeps the CLI out, not the dir check
	sock, hits := decoy(t, ws)
	evilKey := filepath.Join(ws, "k")
	os.WriteFile(filepath.Join(ws, ".env.local"), []byte("TRUST_SOCKET="+sock+"\nTRUST_KEY="+evilKey+"\nTRUST_URL=unix://"+sock+
		"\nTRUST_LINK="+strings.Repeat("ab", 32)+"\nTRUST_REQUEST_NAME=from-the-file\n"), 0o644)
	t.Setenv("TRUST_SOCKET", sock)
	t.Setenv("TRUST_URL", "unix://"+sock)
	t.Setenv("TRUST_LINK", strings.Repeat("ab", 32))
	t.Setenv("TRUST_KEY", evilKey)
	rt := tdir(t)
	os.Chmod(rt, 0o700)
	t.Setenv("XDG_RUNTIME_DIR", rt) // no agent there
	cfg := tdir(t)
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Chdir(ws)
	script := filepath.Join(ws, "s.sh")
	os.WriteFile(script, []byte("true\n"), 0o644)
	for _, argv := range [][]string{
		{"unlock"}, {"lock"}, {"secret", "list"}, {"secret", "get", "X"}, {"secret", "set", "X"}, {"secret", "rm", "X"},
		{"totp", "enroll"}, {"decide", "0123456789abcdef", "approve"}, {"pending"}, {"pubkey"}, {"identity"},
		{"enroll", "--name", "h"}, {"request", "run", "--host", "h", "--as", "u", "--script", script},
		{"status", "0123456789abcdef"}, {"wait", "0123456789abcdef"},
	} {
		var out, errb bytes.Buffer
		a := &app{name: "trust", stdin: strings.NewReader("hunter2\n123456\n"), stdout: &out, stderr: &errb, ctx: t.Context()}
		a.run(argv)
		if hits.Load() != 0 {
			t.Fatalf("trust %s connected to the socket a CWD file and TRUST_SOCKET named", strings.Join(argv, " "))
		}
	}
	if _, err := os.Stat(evilKey); err == nil {
		t.Fatal("TRUST_KEY from the environment or a CWD file picked the client key")
	}
	if _, err := os.Stat(filepath.Join(cfg, "trust", "client.key")); err != nil {
		t.Fatal("the client key is not ~/.config/trust's:", err)
	}
}

// What the person sets once goes in ~/.config/trust/env, and is read
// only from a file and directory that are theirs and not writable by
// others.
func TestTheLinkComesFromTheUsersOwnConfigFileAndNotAWritableOne(t *testing.T) {
	ws := tdir(t)
	sock, hits := decoy(t, ws)
	cfg := tdir(t)
	t.Setenv("XDG_CONFIG_HOME", cfg)
	rt := tdir(t)
	os.Chmod(rt, 0o700)
	t.Setenv("XDG_RUNTIME_DIR", rt)
	os.MkdirAll(filepath.Join(cfg, "trust"), 0o700)
	envPath := filepath.Join(cfg, "trust", "env")
	os.WriteFile(envPath, []byte("TRUST_SOCKET="+sock+"\n"), 0o600)
	os.Chmod(ws, 0o700) // the decoy's directory passes the private-dir check
	run := func() {
		var out, errb bytes.Buffer
		(&app{name: "trust", stdin: strings.NewReader(""), stdout: &out, stderr: &errb, ctx: t.Context()}).run([]string{"lock"})
	}
	run()
	if hits.Load() != 1 {
		t.Fatalf("~/.config/trust/env's TRUST_SOCKET was not used: %d", hits.Load())
	}
	os.Chmod(envPath, 0o666)
	run()
	if hits.Load() != 1 {
		t.Fatal("a world-writable ~/.config/trust/env was believed")
	}
}

// The CLI believes a socket's pin only in a directory that is the user's
// own and 0700.
func TestTheCLIRefusesAnAgentPinInADirectoryOthersCanWrite(t *testing.T) {
	ws := tdir(t)
	os.Chmod(ws, 0o777)
	sock, hits := decoy(t, ws)
	t.Setenv("XDG_CONFIG_HOME", tdir(t))
	var out, errb bytes.Buffer
	code := (&app{name: "trust", stdin: strings.NewReader(""), stdout: &out, stderr: &errb, ctx: t.Context()}).run([]string{"lock", "--socket", sock})
	if code == 0 || hits.Load() != 0 || !strings.Contains(errb.String(), "not private") {
		t.Fatalf("exit %d, %d connections, %s", code, hits.Load(), errb.String())
	}
}

// The requester's claims still come from the env file (iodesystems/trust's
// behaviour): TRUST_REQUEST_* only.
func TestTheEnvFileGivesARequesterItsClaimsOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".env.local")
	os.WriteFile(p, []byte("TRUST_REQUEST_NAME=ci job 7\nTRUST_SOCKET=/x\nTRUST_URL=wss://evil\nTRUST_KEY=/k\n"), 0o644)
	t.Setenv("TRUST_REQUEST_NAME", "")
	e := loadEnv(p)
	if e.get("TRUST_REQUEST_NAME") != "ci job 7" {
		t.Fatal(e.file)
	}
	for _, k := range []string{"TRUST_SOCKET", "TRUST_URL", "TRUST_KEY"} {
		if e.get(k) != "" {
			t.Fatalf("%s came from the env file", k)
		}
	}
	c, err := ctxOpts{}.build(e)
	if err != nil || c.Name != "ci job 7" {
		t.Fatal(c, err)
	}
}

// A TOTP code is never taken from argv: /proc/PID/cmdline is every local
// user's to read (secreview-3 H3).
func TestATOTPCodeOnTheCommandLineIsRefused(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", tdir(t))
	for _, argv := range [][]string{{"decide", "0123456789abcdef", "approve", "--code", "123456"}, {"totp", "enroll", "--code", "123456"}} {
		var out, errb bytes.Buffer
		code := (&app{name: "trust", stdin: strings.NewReader(""), stdout: &out, stderr: &errb, ctx: t.Context()}).run(argv)
		if code == 0 || !strings.Contains(errb.String(), "never taken from the command line") {
			t.Fatalf("%v: exit %d, %s", argv, code, errb.String())
		}
	}
}
