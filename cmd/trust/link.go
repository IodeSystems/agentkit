package main

// link.go: how a CLI command reaches trust. The default is the local
// agent's socket ($XDG_RUNTIME_DIR/trust/agent.sock), pinned by the key it
// writes next to itself (agent.sock.pub: same uid, a 0700 directory). With
// TRUST_URL (wss://...) it is a delegated trust instead, pinned by
// TRUST_LINK (its X25519 key, hex) and, when set, TRUST_PUB (trust.pub:
// the signing key, which the client checks trust.keys against). Either
// way the CLI is known by its own key, ~/.config/trust/client.key (made on
// first use, 0600): the key that unlocks the agent is its owner.

import (
	"bufio"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// env is the environment, then an env file (KEY=VALUE lines).
type env struct {
	path string
	file map[string]string
}

func loadEnv(path string) env {
	e := env{path: path, file: map[string]string{}}
	f, err := os.Open(path)
	if err != nil {
		return e
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimPrefix(l, "export "), "=")
		if ok {
			e.file[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return e
}

func (e env) get(k string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return e.file[k]
}

// linkOpts are the flags every command that talks to trust takes:
// trust's --env and --socket.
type linkOpts struct {
	env, socket, url string
}

func (o *linkOpts) flags(fs *flag.FlagSet) {
	fs.StringVar(&o.env, "env", ".env.local", "the env file with TRUST_URL, TRUST_LINK, TRUST_PUB, TRUST_SOCKET")
	fs.StringVar(&o.socket, "socket", "", "the local agent's socket (default TRUST_SOCKET, "+defaultSocket()+")")
}

func defaultSocket() string { return filepath.Join(runtimeDir(), "agent.sock") }

func (a *app) link(o linkOpts) (*trust.Client, error) {
	if a.connect != nil {
		return a.connect(o)
	}
	return dialLink(a, o)
}

func dialLink(a *app, o linkOpts) (*trust.Client, error) {
	e := loadEnv(o.env)
	me, err := clientKey(e)
	if err != nil {
		return nil, err
	}
	opts := trust.DialOptions{Timeout: 30 * time.Second}
	u := o.url
	if u == "" && o.socket == "" {
		u = e.get("TRUST_URL")
	}
	if u != "" {
		var pin trust.TrustKeys
		lk := e.get("TRUST_LINK")
		b, err := hex.DecodeString(lk)
		if err != nil || len(b) != 32 {
			return nil, errors.New("TRUST_URL needs TRUST_LINK: trust's X25519 link key, hex (trust identity prints it)")
		}
		copy(pin.X25519[:], b)
		if p := e.get("TRUST_PUB"); p != "" {
			txt, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			if pin.Ed25519, err = trust.ParsePub(string(txt)); err != nil {
				return nil, fmt.Errorf("TRUST_PUB %s: %w", p, err)
			}
		}
		return trust.Dial(a.ctx, u, me, pin, opts)
	}
	sock := o.socket
	if sock == "" {
		sock = e.get("TRUST_SOCKET")
	}
	if sock == "" {
		sock = defaultSocket()
	}
	pb, err := os.ReadFile(sock + ".pub")
	if err != nil {
		return nil, fmt.Errorf("no local agent at %s (trust serve starts it): %w", sock, err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(pb)))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("%s.pub: not an agent key", sock)
	}
	var pin trust.TrustKeys
	copy(pin.X25519[:], b)
	return trust.Dial(a.ctx, "unix://"+sock, me, pin, opts)
}

// clientKey is the CLI's own link key: TRUST_KEY's file, else
// ~/.config/trust/client.key, made 0600 on first use (O_EXCL).
func clientKey(e env) (securelink.Keypair, error) {
	p := e.get("TRUST_KEY")
	if p == "" {
		p = filepath.Join(configDir(), "client.key")
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		k, err := securelink.GenerateKeypair()
		if err != nil {
			return k, err
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return k, err
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return k, err
		}
		_, err = f.WriteString(hex.EncodeToString(k.Private) + "\n")
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return k, err
	}
	if err != nil {
		return securelink.Keypair{}, err
	}
	if fi, err := os.Stat(p); err == nil && fi.Mode().Perm()&0o077 != 0 {
		return securelink.Keypair{}, fmt.Errorf("%s: mode %v: the client key must be 0600", p, fi.Mode().Perm())
	}
	priv, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(priv) != 32 {
		return securelink.Keypair{}, fmt.Errorf("%s: not a client key", p)
	}
	return securelink.KeypairFromPrivate(priv)
}

func parseAddr(s string) (netip.Addr, error) { return netip.ParseAddr(s) }

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// echoOff turns the terminal's echo off for a passphrase (stty: the
// stdlib has no termios), and returns how to turn it back on. Without
// stty, the passphrase echoes; a warning says so.
func echoOff(f *os.File) func() {
	cmd := exec.Command("stty", "-echo")
	cmd.Stdin = f
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "(warning: could not turn echo off; what you type is shown)")
		return func() {}
	}
	return func() {
		cmd := exec.Command("stty", "echo")
		cmd.Stdin = f
		_ = cmd.Run()
	}
}
