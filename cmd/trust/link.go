package main

// link.go: how a CLI command reaches trust, and who it is when it does.
//
// WHERE THE LINK COMES FROM. Every command that reaches trust takes the
// link (socket, URL, trust's pinned link key, a pin file), and the CLI's
// own key, from its FLAGS or from ~/.config/trust, and from nothing else:
// never from a file in the current directory (.env.local) and never from
// an environment variable (TRUST_SOCKET, TRUST_URL, TRUST_LINK, TRUST_KEYS,
// TRUST_KEY). secreview-3 H1: a workspace a box can write is a directory
// the user cd's into, and its .env.local naming a socket of the
// attacker's made `trust unlock` send the passphrase and TOTP code there;
// `trust pubkey` read the same way would have the user pin the attacker's
// key on every target. An environment variable is the same hole one step
// removed (direnv loads a repo's .envrc; a box's tooling sets variables in
// the shells it spawns), so the safe default is that none is honoured for
// any of these. What a person sets once, they set in ~/.config/trust/env
// (KEY=VALUE lines, TRUST_SOCKET, TRUST_URL, TRUST_LINK, TRUST_KEYS,
// TRUST_KEY, TRUST_AGENT_USER; the file and its directory the user's own,
// not writable by others) or pass as flags.
//
// The standard session variables that LOCATE those directories are read:
// XDG_CONFIG_HOME (else ~/.config) and XDG_RUNTIME_DIR (else
// /tmp/trust-UID). Neither picks a key or a pin by itself: the config
// directory must be the user's own and not writable by others, and the
// runtime directory the user's own, 0700 (trust.CheckPrivateDir), and the
// agent behind the socket must run as this uid (SO_PEERCRED). With
// TRUST_AGENT_USER (the agent as a user of its own), the socket's
// directory must be that user's, writable by nobody else
// (trust.CheckSharedDir), and the agent must run as that uid.
//
// THE ENV FILE. The requester commands (request run, status, wait,
// enroll, sign) keep iodesystems/trust's --env file (.env.local) for what
// it holds that is a requester's own claim: TRUST_REQUEST_NAME,
// TRUST_REQUEST_HOSTS, TRUST_REQUEST_LINKS (also read from the
// environment), shown to the approver as claims. iodesystems/trust's env
// file also held the proposer's token and trust's URL (WEBSIGN_TOKEN,
// WEBSIGN_URL); a link here is a key and a pin, not a token, so those are
// not read from it: a repo's file can no longer say where a request goes
// or who sends it.
//
// Either way the CLI is known by its own key, ~/.config/trust/client.key
// (made on first use, 0600), or --client-key: the key that unlocks the agent is
// its owner.

import (
	"bufio"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// requestEnvKeys are what an env file (or the environment) may give a
// requester command: its own claims, never a link, a key or a pin.
var requestEnvKeys = map[string]bool{"TRUST_REQUEST_NAME": true, "TRUST_REQUEST_HOSTS": true, "TRUST_REQUEST_LINKS": true}

// linkConfigKeys are what ~/.config/trust/env may set.
var linkConfigKeys = map[string]bool{"TRUST_SOCKET": true, "TRUST_URL": true, "TRUST_LINK": true, "TRUST_KEYS": true, "TRUST_KEY": true, "TRUST_AGENT_USER": true}

// env is a requester's claims: the environment, then the env file, for
// requestEnvKeys only.
type env struct {
	path string
	file map[string]string
}

func parseEnvFile(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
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
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

// loadEnv reads a requester's env file; only requestEnvKeys are kept.
func loadEnv(path string) env {
	e := env{path: path, file: map[string]string{}}
	if path == "" {
		return e
	}
	for k, v := range parseEnvFile(path) {
		if requestEnvKeys[k] {
			e.file[k] = v
		}
	}
	return e
}

// get is a requester claim k: the environment, then the env file.
func (e env) get(k string) string {
	if !requestEnvKeys[k] {
		return "" // a link, key or pin never comes from here
	}
	if v := os.Getenv(k); v != "" {
		return v
	}
	return e.file[k]
}

// ownConfigFile refuses a config file (or directory) that is not this
// user's or that others can write: what it says picks a key or a pin.
func ownConfigFile(path string, secret bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s: a symlink; name the file itself", path)
	case !ok || int(st.Uid) != os.Getuid():
		return fmt.Errorf("%s: not owned by uid %d", path, os.Getuid())
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s: mode %v: writable by others", path, fi.Mode().Perm())
	case secret && fi.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s: mode %v: must be 0600", path, fi.Mode().Perm())
	}
	return nil
}

// linkConfig is ~/.config/trust/env: linkConfigKeys only, from a file and
// directory that are the user's own and not writable by others. Missing:
// empty.
func linkConfig() (map[string]string, error) {
	dir := configDir()
	p := filepath.Join(dir, "env")
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err := ownConfigFile(dir, false); err != nil {
		return nil, err
	}
	if err := ownConfigFile(p, false); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, v := range parseEnvFile(p) {
		if linkConfigKeys[k] {
			out[k] = v
		}
	}
	return out, nil
}

// linkOpts are the flags every command that talks to trust takes: where
// trust is, how it is pinned, and the CLI's own key. Each falls back to
// ~/.config/trust/env, then the default (the local agent's socket,
// ~/.config/trust/client.key), never to the environment or a CWD file.
type linkOpts struct {
	env, socket, url, trustLink, pub, key, agentUser string
	// exec: the link says which trust exec this binary is (execInfo), as
	// `trust enroll` does: the host's enrollment records it
	// (HostRecord.Exec). The enrolling CLI is the same binary as the
	// host's exec, so its version is the exec's.
	exec bool
}

func (o *linkOpts) flags(fs *flag.FlagSet) {
	fs.StringVar(&o.socket, "socket", "", "the local agent's socket (default ~/.config/trust/env's TRUST_SOCKET, else "+defaultSocket()+")")
	fs.StringVar(&o.url, "url", "", "a delegated trust's link, wss://... (default ~/.config/trust/env's TRUST_URL; else the local agent)")
	fs.StringVar(&o.trustLink, "trust-link", "", "with --url: trust's X25519 link key, hex (trust identity prints it; default TRUST_LINK in ~/.config/trust/env)")
	fs.StringVar(&o.pub, "keys", "", "with --url: a pin file (trust pubkey --kind all), whose keys trust must hold; permits it sends are verified by it (default TRUST_KEYS in ~/.config/trust/env)")
	fs.StringVar(&o.key, "client-key", "", "this client's key file (default TRUST_KEY in ~/.config/trust/env, else ~/.config/trust/client.key)")
	fs.StringVar(&o.agentUser, "agent-user", "", "the user (name or uid) the local agent runs as, when not this one (default TRUST_AGENT_USER in ~/.config/trust/env; docs/trust.md \"The safe setup\")")
}

// agentUID is the uid the local agent must run as: o's --agent-user or
// the config's TRUST_AGENT_USER (a name or a number), else this uid.
// named says the uid was named: the agent then serves a shared directory
// (requester_uids), even when the uid is this one (the person unlocking
// as the agent's own user: sudo -u trust trust unlock).
func agentUID(o linkOpts, cfg map[string]string) (uid int, named bool, err error) {
	name := pick(o.agentUser, cfg, "TRUST_AGENT_USER")
	if name == "" {
		return os.Getuid(), false, nil
	}
	uid, err = lookupUID(name)
	return uid, true, err
}

func lookupUID(name string) (int, error) {
	if n, err := strconv.Atoi(name); err == nil && n >= 0 {
		return n, nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return -1, fmt.Errorf("the agent's user %s: %w", name, err)
	}
	n, err := strconv.Atoi(u.Uid)
	if err != nil {
		return -1, fmt.Errorf("the agent's user %s: uid %q", name, u.Uid)
	}
	return n, nil
}

// envFlag is the requester commands' --env (iodesystems/trust's): read
// for the requester's claims only (TRUST_REQUEST_*).
func (o *linkOpts) envFlag(fs *flag.FlagSet) {
	fs.StringVar(&o.env, "env", ".env.local", "the env file with TRUST_REQUEST_NAME, TRUST_REQUEST_HOSTS, TRUST_REQUEST_LINKS (claims only: never a link, key or pin)")
}

func defaultSocket() string { return filepath.Join(runtimeDir(), "agent.sock") }

func (a *app) link(o linkOpts) (*trust.Client, error) {
	if a.connect != nil {
		return a.connect(o)
	}
	return dialLink(a, o)
}

// pick is a flag's value, else the config's.
func pick(flagVal string, cfg map[string]string, k string) string {
	if flagVal != "" {
		return flagVal
	}
	return cfg[k]
}

func dialLink(a *app, o linkOpts) (*trust.Client, error) {
	cfg, err := linkConfig()
	if err != nil {
		return nil, err
	}
	me, err := clientKey(pick(o.key, cfg, "TRUST_KEY"))
	if err != nil {
		return nil, err
	}
	opts := trust.DialOptions{Timeout: 30 * time.Second}
	if o.exec {
		opts.Exec = execInfo()
	}
	u := o.url
	if u == "" && o.socket == "" {
		u = cfg["TRUST_URL"]
	}
	if u != "" {
		var pin trust.TrustKeys
		b, err := hex.DecodeString(pick(o.trustLink, cfg, "TRUST_LINK"))
		if err != nil || len(b) != 32 {
			return nil, errors.New("a --url needs --trust-link: trust's X25519 link key, hex (trust identity prints it), or TRUST_LINK in ~/.config/trust/env")
		}
		copy(pin.X25519[:], b)
		if p := pick(o.pub, cfg, "TRUST_KEYS"); p != "" {
			txt, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			if pin.Keys, err = trust.ParsePins(txt); err != nil {
				return nil, fmt.Errorf("pin file %s: %w", p, err)
			}
		}
		return trust.Dial(a.ctx, u, me, pin, opts)
	}
	sock := pick(o.socket, cfg, "TRUST_SOCKET")
	if sock == "" {
		sock = defaultSocket()
	}
	// The pin lives beside the socket: only a directory that is this
	// user's own, 0700, is believed (trust.CheckPrivateDir), and the
	// server must be this uid. With the agent as a user of its own
	// (TRUST_AGENT_USER), a directory that user owns and nobody else can
	// write (trust.CheckSharedDir), and the server must be that uid.
	uid, named, err := agentUID(o, cfg)
	if err != nil {
		return nil, err
	}
	if !named {
		err = trust.CheckPrivateDir(filepath.Dir(sock))
	} else {
		err = trust.CheckSharedDir(filepath.Dir(sock), uid)
	}
	if err != nil {
		return nil, fmt.Errorf("the local agent's socket directory: %w", err)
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
	opts.PeerUID = &uid
	return trust.Dial(a.ctx, "unix://"+sock, me, pin, opts)
}

// clientKey is the CLI's own link key: path (a flag or the config's
// TRUST_KEY), else ~/.config/trust/client.key, made 0600 on first use
// (O_EXCL). An existing key must be the user's own and 0600.
func clientKey(p string) (securelink.Keypair, error) {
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
	if err := ownConfigFile(p, true); err != nil {
		return securelink.Keypair{}, fmt.Errorf("the client key: %w", err)
	}
	// The last non-comment line, as readHostKey reads it: a host key made by
	// `trust exec --init` (a header line, then the hex) is a client key too,
	// which is what --init's "enroll it: trust enroll ... (with this key)"
	// promises. The bare-hex file this function writes reads the same.
	priv, err := hex.DecodeString(trust.LastLine(string(b)))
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
