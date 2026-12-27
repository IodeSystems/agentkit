// Command trust-sign makes and checks minisign signatures, and asks a
// trust to sign a release with a product key it holds.
//
//	trust-sign keygen  -p KEY.pub -s KEY.key [-W] [-ops N -mem N]
//	trust-sign sign    -s KEY.key -m FILE [-x SIG] [-t TRUSTED] [-c UNTRUSTED] [-l] [-W]
//	trust-sign verify  (-p KEY.pub | -P BASE64) -m FILE [-x SIG] [-allow-legacy] [-q]
//	trust-sign hash    -m FILE
//	trust-sign request --product P [--version V] -m FILE [-t TRUSTED] [-x SIG] [-p KEY.pub]
//	                   [--expires-in D] [--no-wait | --request ID | --fetch ID]
//	                   [--socket S | --url U --trust-link HEX] [--client-key F] [--reason R] [--timeout D]
//
// keygen, sign and verify are the reference tool's -G, -S and -V, in its
// formats, with its defaults (a prehashed signature; the key encrypted
// with scrypt at 1 GiB unless -W). A password is read from the terminal
// (echo off) or from stdin, never from a flag.
//
// verify differs from the reference tool in two defaults, both toward
// refusing: the key is -p or -P, never ./minisign.pub (a release
// directory that holds the attacker's file, its .minisig and a
// minisign.pub verified, printing the same success line), and the
// signature must be prehashed (-H, now the default: a legacy signature
// signs the whole file and is what a pre-0.11 tool makes; -allow-legacy
// accepts one).
//
// request is the requester's side of agentkit/trust's product signing:
// it hashes FILE (BLAKE2b-512) here, asks the trust (the local agent's
// socket by default, or a delegated trust's --url) for a signature by
// product P's key, waits for a person to approve, and writes the
// signature file. With -p it checks the signature against the product's
// public key before writing anything. The file itself never leaves this
// machine; the key never reaches it. Its SHA-256 and size go with the ask
// for the person to recognize the file by; they are not what is signed.
// The version is optional (shown as "-").
//
// --request ID takes up a request this command filed before (its id is
// printed while it waits): it claims the signature by the id alone
// (sign.claim), waiting while a person has not decided, so a run that
// lost its link need not ask again. Claiming again returns the same
// signature until the trust sweeps the request.
//
// Sign now, review later: a sign request waits 7 days for a person by
// default (at most 30, or what the trust's embedder sets), so a release
// job need not wait with it. --no-wait files the request, prints its id
// on stdout and exits 0; --fetch ID later claims it once without waiting:
// the signature is written (0), or it still waits (exit 5), or it was
// denied (3, 6) or expired (4). --expires-in asks for a wait of its own
// (90m, 36h, 7d); past the trust's cap it is refused, not cut.
//
// The link comes from flags only (or the defaults: the local agent's
// socket, $XDG_RUNTIME_DIR/trust/agent.sock, pinned by the agent.sock.pub
// beside it in a directory that must be this user's own, 0700; the
// client key ~/.config/trust/client.key, which `trust` makes): never from
// the environment or a file in the current directory.
//
// Exit codes: 0 ok, 1 an error (verify: the signature does not verify), 3
// denied, 4 expired, 5 still waiting (--fetch), 6 denied: refine and
// resubmit (the codes of agentkit's `trust` CLI).
//
// This command is in the nested module
// github.com/iodesystems/agentkit/trust/minisign, not in agentkit's root
// (whose `trust` binary takes no third-party dependency):
//
//	go install github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign@latest
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/minisign"
)

const (
	exitOK       = 0
	exitError    = 1
	exitDenied   = 3
	exitExpired  = 4
	exitWaiting  = 5 // --fetch: a person has not decided yet
	exitResubmit = 6
)

// errWaiting is --fetch's answer while the request waits.
var errWaiting = errors.New("still waits for a person")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args, os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type app struct {
	ctx    context.Context
	stdin  *bufio.Reader
	in     io.Reader
	stdout io.Writer
	stderr io.Writer
}

var commands = map[string]func(*app, []string) error{
	"keygen":  (*app).keygen,
	"sign":    (*app).sign,
	"verify":  (*app).verify,
	"hash":    (*app).hash,
	"request": (*app).request,
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: trust-sign keygen|sign|verify|hash|request [flags] (trust-sign CMD -h for its flags)")
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		usage(stderr)
		return exitError
	}
	f, ok := commands[args[1]]
	if !ok {
		usage(stderr)
		return exitError
	}
	a := &app{ctx: ctx, stdin: bufio.NewReader(stdin), in: stdin, stdout: stdout, stderr: stderr}
	err := f(a, args[2:])
	var d *trust.Denied
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, flag.ErrHelp):
		return exitError
	case errors.As(err, &d):
		fmt.Fprintln(stderr, "trust-sign:", err)
		if d.Resubmit {
			return exitResubmit
		}
		return exitDenied
	case errors.Is(err, trust.ErrExpired):
		fmt.Fprintln(stderr, "trust-sign:", err)
		return exitExpired
	case errors.Is(err, errWaiting):
		fmt.Fprintln(stderr, "trust-sign:", err)
		return exitWaiting
	}
	fmt.Fprintln(stderr, "trust-sign:", err)
	return exitError
}

func (a *app) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("trust-sign "+name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %q", fs.Args())
	}
	return nil
}

// password reads one line: from the terminal with echo off, else stdin.
func (a *app) password(prompt string) ([]byte, error) {
	f, tty := a.in.(*os.File)
	if tty {
		fi, err := f.Stat()
		tty = err == nil && fi.Mode()&os.ModeCharDevice != 0
	}
	if tty {
		fmt.Fprint(a.stderr, prompt)
		if err := stty(f, "-echo"); err == nil {
			defer func() { _ = stty(f, "echo"); fmt.Fprintln(a.stderr) }()
		}
	}
	line, err := a.stdin.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return nil, fmt.Errorf("reading the password: %w", err)
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

// stty sets the terminal's mode (the standard library has no termios).
func stty(f *os.File, mode string) error {
	c := exec.Command("stty", mode)
	c.Stdin = f
	return c.Run()
}

func (a *app) keygen(args []string) error {
	fs := a.flags("keygen")
	pubPath := fs.String("p", "minisign.pub", "the public key file")
	secPath := fs.String("s", "minisign.key", "the secret key file")
	plain := fs.Bool("W", false, "do not encrypt the secret key with a password")
	force := fs.Bool("f", false, "overwrite existing key files")
	ops := fs.Uint64("ops", minisign.DefaultKDF.OpsLimit, "scrypt opslimit (default: the reference tool's)")
	mem := fs.Uint64("mem", minisign.DefaultKDF.MemLimit, "scrypt memlimit in bytes (default: the reference tool's, 1 GiB)")
	if err := parse(fs, args); err != nil {
		return err
	}
	sk, err := minisign.GenerateKey(nil)
	if err != nil {
		return err
	}
	var file []byte
	if *plain {
		file = sk.EncodeUnencrypted()
	} else {
		pw, err := a.password("password: ")
		if err != nil {
			return err
		}
		again, err := a.password("password (again): ")
		if err != nil {
			return err
		}
		if string(pw) != string(again) {
			return errors.New("the passwords differ")
		}
		if file, err = sk.Encrypt(pw, minisign.KDF{OpsLimit: *ops, MemLimit: *mem}, nil); err != nil {
			return err
		}
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if *force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	if err := writeFile(*secPath, file, flags, 0o600); err != nil {
		return err
	}
	if err := writeFile(*pubPath, sk.Public().File(), flags, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(a.stderr, "key %s: secret %s, public %s\nverify with: trust-sign verify -P %s -m FILE\n", sk.ID, *secPath, *pubPath, sk.Public())
	return nil
}

func writeFile(p string, b []byte, flags int, mode os.FileMode) error {
	f, err := os.OpenFile(p, flags, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (a *app) secretKey(p string) (*minisign.SecretKey, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	enc, err := minisign.SecretKeyEncrypted(b)
	if err != nil {
		return nil, err
	}
	var pw []byte
	if enc {
		if pw, err = a.password("password: "); err != nil {
			return nil, err
		}
	}
	return minisign.ParseSecretKeyFile(b, pw)
}

func (a *app) sign(args []string) error {
	fs := a.flags("sign")
	secPath := fs.String("s", filepath.Join(homeDir(), ".minisign", "minisign.key"), "the secret key file")
	file := fs.String("m", "", "the file to sign")
	out := fs.String("x", "", "the signature file (default FILE.minisig)")
	trusted := fs.String("t", "", "the trusted comment (default timestamp and file name, as the reference tool's)")
	untrusted := fs.String("c", "", "the untrusted comment")
	legacy := fs.Bool("l", false, "sign the whole file (legacy, for verifiers before 0.11)")
	_ = fs.Bool("W", false, "accepted for the reference tool's flags: an unencrypted key needs no password anyway")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("-m FILE is required")
	}
	sk, err := a.secretKey(*secPath)
	if err != nil {
		return err
	}
	msg, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	tc := *trusted
	if tc == "" {
		tc = fmt.Sprintf("timestamp:%d\tfile:%s\thashed", time.Now().Unix(), filepath.Base(*file))
		if *legacy {
			tc = strings.TrimSuffix(tc, "\thashed")
		}
	}
	var sig []byte
	if *legacy {
		sig, err = sk.SignLegacy(msg, *untrusted, tc)
	} else {
		sig, err = sk.Sign(msg, *untrusted, tc)
	}
	if err != nil {
		return err
	}
	return writeSig(*out, *file, sig, a.stdout)
}

func writeSig(out, file string, sig []byte, stdout io.Writer) error {
	if out == "-" {
		_, err := stdout.Write(sig)
		return err
	}
	if out == "" {
		out = file + ".minisig"
	}
	return writeFile(out, sig, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
}

func publicKey(path, b64 string) (minisign.PublicKey, error) {
	if b64 != "" {
		return minisign.ParsePublicKey(b64)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return minisign.PublicKey{}, err
	}
	return minisign.ParsePublicKeyFile(b)
}

func (a *app) verify(args []string) error {
	fs := a.flags("verify")
	pubPath := fs.String("p", "", "the public key file (required, or -P: never read from the current directory)")
	pubB64 := fs.String("P", "", "the public key, as its base64 line")
	file := fs.String("m", "", "the file to verify")
	sigPath := fs.String("x", "", "the signature file (default FILE.minisig)")
	_ = fs.Bool("H", true, "require a prehashed signature (the default; kept for the reference tool's command lines)")
	allowLegacy := fs.Bool("allow-legacy", false, "also accept a legacy (whole-file) signature")
	quiet := fs.Bool("q", false, "print nothing on success")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("-m FILE is required")
	}
	switch {
	case *pubPath == "" && *pubB64 == "":
		return errors.New("-p KEY.pub or -P BASE64 is required: the key that must have signed is never taken from the current directory")
	case *pubPath != "" && *pubB64 != "":
		return errors.New("-p or -P, not both")
	}
	pub, err := publicKey(*pubPath, *pubB64)
	if err != nil {
		return err
	}
	if *sigPath == "" {
		*sigPath = *file + ".minisig"
	}
	sigFile, err := os.ReadFile(*sigPath)
	if err != nil {
		return err
	}
	msg, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	s, err := minisign.Verify(pub, msg, sigFile)
	if err != nil {
		return err
	}
	if !*allowLegacy && s.Algorithm != minisign.Prehashed {
		return errors.New("a legacy signature (it signs the whole file): verify requires a prehashed one unless -allow-legacy")
	}
	if !*quiet {
		fmt.Fprintf(a.stdout, "Signature and comment signature verified\nTrusted comment: %s\n", s.TrustedComment)
	}
	return nil
}

func hashFile(p string) (string, error) {
	h, _, _, err := hashFileAll(p)
	return h, err
}

// hashFileAll is p's BLAKE2b-512 prehash, and its SHA-256 and size (for
// the person: not what is signed), in one read.
func hashFileAll(p string) (prehash, sha string, size int64, err error) {
	f, err := os.Open(p)
	if err != nil {
		return "", "", 0, err
	}
	defer f.Close()
	sh := sha256.New()
	cr := &countReader{r: io.TeeReader(f, sh)}
	h, err := minisign.PrehashReader(cr)
	if err != nil {
		return "", "", 0, err
	}
	return hex.EncodeToString(h[:]), hex.EncodeToString(sh.Sum(nil)), cr.n, nil
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

func (a *app) hash(args []string) error {
	fs := a.flags("hash")
	file := fs.String("m", "", "the file")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("-m FILE is required")
	}
	h, err := hashFile(*file)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, h)
	return nil
}

func (a *app) request(args []string) error {
	fs := a.flags("request")
	product := fs.String("product", "", "the product whose key signs")
	version := fs.String("version", "", "the release, as the person reads it")
	file := fs.String("m", "", "the file to sign (hashed here; it is never sent)")
	name := fs.String("name", "", "the file's name as the person sees it (default its base name)")
	trusted := fs.String("t", "", "the trusted comment (default \"PRODUCT VERSION NAME\")")
	out := fs.String("x", "", "the signature file (default FILE.minisig; - is stdout)")
	pubPath := fs.String("p", "", "the product's public key file: check the signature before writing it")
	reason := fs.String("reason", "", "why, for the person")
	reqID := fs.String("request", "", "take up this earlier request by its id (claim its signature, waiting while it is pending) instead of asking again")
	fetchID := fs.String("fetch", "", "claim this earlier request's signature once, without waiting: exit 5 while it still waits")
	noWait := fs.Bool("no-wait", false, "file the request, print its id and exit 0; fetch the signature later with --fetch ID")
	expiresIn := fs.String("expires-in", "", "how long the request may wait for a person: 90m, 36h, 7d (default 7d; past the trust's cap, 30d by default, it is refused)")
	socket := fs.String("socket", filepath.Join(runtimeDir(), "agent.sock"), "the local agent's socket")
	url := fs.String("url", "", "a delegated trust's link (wss://..., unix:///...): instead of the socket")
	trustLink := fs.String("trust-link", "", "with --url: trust's X25519 link key, hex (trust identity prints it)")
	clientKey := fs.String("client-key", filepath.Join(configDir(), "client.key"), "this client's link key (trust makes it)")
	timeout := fs.Duration("timeout", 30*time.Minute, "how long to wait for the person")
	if err := parse(fs, args); err != nil {
		return err
	}
	modes := 0
	for _, on := range []bool{*reqID != "", *fetchID != "", *noWait} {
		if on {
			modes++
		}
	}
	if modes > 1 {
		return errors.New("one of --no-wait, --request ID, --fetch ID")
	}
	if *fetchID != "" {
		*reqID = *fetchID // the same claim, made once
	}
	if *file == "" || (*product == "" && *reqID == "") {
		return errors.New("--product and -m FILE are required (with --request or --fetch, -m FILE)")
	}
	var wait time.Duration
	if *expiresIn != "" {
		if *reqID != "" {
			return errors.New("--expires-in is for a new request (an approver extends a waiting one: trust extend)")
		}
		d, err := trust.ParseExpiresIn(*expiresIn)
		if err != nil {
			return err
		}
		wait = d
	}
	var pub *minisign.PublicKey
	if *pubPath != "" {
		p, err := publicKey(*pubPath, "")
		if err != nil {
			return err
		}
		pub = &p
	}
	pre, sha, size, err := hashFileAll(*file)
	if err != nil {
		return err
	}
	if *name == "" {
		*name = filepath.Base(*file)
	}
	if *trusted == "" && *reqID == "" {
		*trusted = strings.Join(slices.DeleteFunc([]string{*product, *version, *name}, func(s string) bool { return s == "" }), " ")
	}
	c, err := dial(a.ctx, *socket, *url, *trustLink, *clientKey)
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(a.ctx, *timeout)
	defer cancel()
	var ps trust.ProductSignature
	if *reqID != "" {
		if *fetchID != "" {
			ps, err = c.ClaimSign(ctx, *reqID)
			if errors.Is(err, trust.ErrNotYet) {
				v, serr := c.Status(ctx, *reqID)
				if serr != nil {
					return fmt.Errorf("request %s %w", *reqID, errWaiting)
				}
				return fmt.Errorf("request %s %w, until %s: %s", *reqID, errWaiting, v.Expires, v.URL)
			}
		} else {
			ps, err = claimSign(ctx, c, *reqID)
		}
		if err != nil {
			return err
		}
		// The claim names its artifact: it must be this file, and the
		// product and comment asked for here, if any were.
		switch {
		case ps.Prehash != pre:
			return fmt.Errorf("request %s signs another file (BLAKE2b-512 %s), not %s", *reqID, ps.Prehash, *file)
		case *product != "" && ps.Product != *product:
			return fmt.Errorf("request %s is product %s's, not %s", *reqID, ps.Product, *product)
		case *trusted != "" && ps.Comment != *trusted:
			return fmt.Errorf("request %s's trusted comment is %q, not %q", *reqID, ps.Comment, *trusted)
		}
		*trusted = ps.Comment
	} else {
		host, _ := os.Hostname()
		q := trust.SignAsk{Product: *product, Version: *version, File: *name, FileSHA256: sha, FileSize: size, Prehash: pre,
			Comment: *trusted, Reason: *reason, Ctx: trust.Context{Name: "trust-sign on " + strings.SplitN(host, ".", 2)[0]},
			ExpiresIn: trust.Seconds(wait),
			OnPending: func(id, url string) {
				fmt.Fprintf(a.stderr, "trust-sign: %s waits for a person: %s (if this run ends, take it up with --request %s)\n", id, url, id)
			}}
		if *noWait {
			// One round: filed (or joined to an identical waiting one),
			// never waited on. The id is the only stdout, for a script.
			var p trust.Pending
			if ps, p, err = c.AskSign(ctx, q, ""); err != nil {
				return err
			}
			if p.ID != "" {
				fmt.Fprintln(a.stdout, p.ID)
				until := ""
				if v, err := c.Status(ctx, p.ID); err == nil {
					until = " until " + v.Expires
				}
				fmt.Fprintf(a.stderr, "trust-sign: %s waits for a person%s: %s (fetch the signature with --fetch %s)\n", p.ID, until, p.URL, p.ID)
				return nil
			}
		} else if ps, err = c.Sign(ctx, q); err != nil {
			return err
		}
	}
	if pub != nil {
		if _, err := minisign.VerifyProductSignature(*pub, ps); err != nil {
			return fmt.Errorf("the signature trust returned does not verify with %s: %w", *pubPath, err)
		}
	} else if s, err := minisign.ParseSignature(ps.Signature); err != nil || s.TrustedComment != *trusted {
		return fmt.Errorf("trust returned something that is not this signature: %v", err)
	}
	if err := writeSig(*out, *file, ps.Signature, a.stdout); err != nil {
		return err
	}
	fmt.Fprintf(a.stderr, "signed by product %s key %s (request %s)\n", ps.Product, ps.KeyID, ps.Request)
	return nil
}

// claimSign claims request id's signature, waiting while it is pending.
func claimSign(ctx context.Context, c *trust.Client, id string) (trust.ProductSignature, error) {
	for {
		ps, err := c.ClaimSign(ctx, id)
		if !errors.Is(err, trust.ErrNotYet) {
			return ps, err
		}
		if _, err := c.Wait(ctx, id, trust.StatePending, trust.MaxWait); err != nil {
			return ps, err
		}
	}
}

// dial is the link: --url with its pin, else the local agent's socket,
// pinned by the key file beside it.
func dial(ctx context.Context, socket, url, trustLink, keyPath string) (*trust.Client, error) {
	me, err := loadClientKey(keyPath)
	if err != nil {
		return nil, err
	}
	opts := trust.DialOptions{Timeout: 30 * time.Second}
	var pin trust.TrustKeys
	if url != "" {
		b, err := hex.DecodeString(trustLink)
		if err != nil || len(b) != 32 {
			return nil, errors.New("--url needs --trust-link: trust's X25519 link key, hex")
		}
		copy(pin.X25519[:], b)
		return trust.Dial(ctx, url, me, pin, opts)
	}
	if err := trust.CheckPrivateDir(filepath.Dir(socket)); err != nil {
		return nil, fmt.Errorf("the local agent's socket directory: %w", err)
	}
	pb, err := os.ReadFile(socket + ".pub")
	if err != nil {
		return nil, fmt.Errorf("no local agent at %s: %w", socket, err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(pb)))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("%s.pub: not an agent key", socket)
	}
	copy(pin.X25519[:], b)
	uid := os.Getuid()
	opts.PeerUID = &uid
	return trust.Dial(ctx, "unix://"+socket, me, pin, opts)
}

// loadClientKey reads the link key `trust` made: hex, the user's own,
// mode 0600, no symlink.
func loadClientKey(p string) (securelink.Keypair, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return securelink.Keypair{}, fmt.Errorf("the client key: %w (run a trust command once to make it)", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return securelink.Keypair{}, fmt.Errorf("%s: a symlink; name the file itself", p)
	case !ok || int(st.Uid) != os.Getuid():
		return securelink.Keypair{}, fmt.Errorf("%s: not owned by uid %d", p, os.Getuid())
	case fi.Mode().Perm()&0o077 != 0:
		return securelink.Keypair{}, fmt.Errorf("%s: mode %v: must be 0600", p, fi.Mode().Perm())
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return securelink.Keypair{}, err
	}
	priv, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(priv) != 32 {
		return securelink.Keypair{}, fmt.Errorf("%s: not a client key", p)
	}
	return securelink.KeypairFromPrivate(priv)
}

func homeDir() string {
	h, _ := os.UserHomeDir()
	return h
}

func configDir() string {
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "trust")
	}
	return filepath.Join(homeDir(), ".config", "trust")
}

func runtimeDir() string {
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "trust")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("trust-%d", os.Getuid()))
}
