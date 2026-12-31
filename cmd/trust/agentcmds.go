package main

// agentcmds.go: serve, enroll, sign, pubkey, and the local agent's own
// commands (init, identity, unlock, lock, secret, totp, verify, decide,
// pending). These exit 1 on an error, as trust's serve/enroll/sign did.

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// AgentConfig is `trust serve --config`'s file (all optional).
type AgentConfig struct {
	Vault    string `json:"vault,omitempty"`
	Socket   string `json:"socket,omitempty"`
	Policy   string `json:"policy,omitempty"`
	Audit    string `json:"audit,omitempty"`
	IdleLock string `json:"idle_lock,omitempty"` // "15m"; "0s": never
	// Listen, when set, also serves the link on HTTP (/link, /healthz):
	// enrolled hosts only, with trust's own key. TLS with TLSCert and
	// TLSKey; without them plain HTTP, for a proxy that terminates TLS
	// (the link is Noise end to end either way).
	Listen  string `json:"listen,omitempty"`
	TLSCert string `json:"tls_cert,omitempty"`
	TLSKey  string `json:"tls_key,omitempty"`
	// RequesterUIDs are the uids let through the socket besides the
	// agent's own (trust.Agent.RequesterUIDs): set when the agent runs as
	// a user of its own (docs/trust.md "The safe setup"). The socket is
	// then 0666 in a 0755 directory, and its path must be one those uids
	// can reach (not $XDG_RUNTIME_DIR: /run/trust/agent.sock).
	RequesterUIDs []int `json:"requester_uids,omitempty"`
	// SameUserOK silences the startup warning that the agent serves its
	// own uid (no requester_uids). It changes nothing else.
	SameUserOK bool `json:"same_user_ok,omitempty"`
}

func defaultVault() string { return filepath.Join(configDir(), "vault") }

func serveCmd() *command {
	return &command{name: "serve", short: "run the local agent (locked until trust unlock)",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var cfgPath string
			var sameUserOK bool
			fs.StringVar(&cfgPath, "config", filepath.Join(configDir(), "agent.json"), "the agent's configuration file (missing: the defaults)")
			fs.BoolVar(&sameUserOK, "same-user-ok", false, "do not warn that the agent runs as the user it serves (agent.json same_user_ok)")
			return func(pos []string) error {
				if err := nArgs(pos, 0, "no arguments"); err != nil {
					return err
				}
				var cfg AgentConfig
				if b, err := os.ReadFile(cfgPath); err == nil {
					dec := json.NewDecoder(bytes.NewReader(b))
					dec.DisallowUnknownFields()
					if err := dec.Decode(&cfg); err != nil {
						return fmt.Errorf("%s: %w", cfgPath, err)
					}
				} else if !errors.Is(err, os.ErrNotExist) {
					return err
				}
				cfg.SameUserOK = cfg.SameUserOK || sameUserOK
				return a.serve(cfg)
			}
		}}
}

func (a *app) serve(cfg AgentConfig) error {
	if cfg.Vault == "" {
		cfg.Vault = defaultVault()
	}
	if cfg.Socket == "" {
		cfg.Socket = defaultSocket()
	}
	ag := &trust.Agent{VaultPath: cfg.Vault, AuditPath: cfg.Audit, RequesterUIDs: cfg.RequesterUIDs, OnNotify: func(v trust.View) {
		fmt.Fprintf(a.stderr, "trust: [%s] %s %s from %s waits for you: trust pending, trust decide %s approve|deny\n", v.Fingerprint, v.Kind, v.ID, esc(v.From), v.ID)
	}}
	if cfg.Policy != "" {
		p, err := trust.LoadPolicy(cfg.Policy)
		if err != nil {
			return err
		}
		ag.Policy = p
	}
	if cfg.IdleLock != "" {
		d, err := time.ParseDuration(cfg.IdleLock)
		if err != nil {
			return fmt.Errorf("idle_lock: %w", err)
		}
		if d == 0 {
			d = -1
		}
		ag.IdleLock = d
	}
	ln, err := ag.Listen(cfg.Socket)
	if err != nil {
		return err
	}
	if w := sameUserWarning(ag, cfg); w != "" {
		fmt.Fprintln(a.stderr, w)
	}
	ctx, stop := signal.NotifyContext(a.ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.Listen != "" {
		rs, err := ag.RemoteServer()
		if err != nil {
			return err
		}
		hl, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			return err
		}
		hs := &http.Server{Handler: rs.HTTPHandler(securelink.WSOptions{}), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			<-ctx.Done()
			hs.Close()
		}()
		go func() {
			if cfg.TLSCert != "" {
				_ = hs.ServeTLS(hl, cfg.TLSCert, cfg.TLSKey)
			} else {
				_ = hs.Serve(hl)
			}
		}()
		fmt.Fprintf(a.stderr, "trust: the link on %s (/link, /healthz)\n", cfg.Listen)
	}
	fmt.Fprintf(a.stderr, "trust: agent on %s, locked: trust unlock\n", cfg.Socket)
	err = ag.Serve(ctx, ln, time.Minute)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// sameUserWarning is serve's one warning when the agent serves its own
// uid only (no requester_uids) and same_user_ok is not set; "" otherwise.
func sameUserWarning(ag *trust.Agent, cfg AgentConfig) string {
	if !ag.SameUser() || cfg.SameUserOK {
		return ""
	}
	return fmt.Sprintf("trust: warning: the agent runs as uid %d, the user it serves: a process of that user (an AI agent) can read the owner's client key, stop this agent and serve its own socket in its place, or edit the policy. Fresh codes with fingerprints still stop it approving with the key alone. The safe setup runs the agent as a user of its own with requester_uids (docs/trust.md \"The safe setup\"); same_user_ok in agent.json, or --same-user-ok, silences this", os.Getuid())
}

func enrollCmd() *command {
	return &command{name: "enroll", short: "ask trust to enroll this client's key as a host (a person approves)",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var product, name string
			var names listFlag
			var wait, replace bool
			var expires expiresFlag
			o.exec = true // the enrollment records which exec this is
			o.flags(fs)
			o.envFlag(fs)
			fs.Var(&expires, "expires-in", expiresHelp("24h", "7d"))
			fs.StringVar(&product, "product", "", "not served here: product keys are trust-sign's (trust/minisign); refused when set")
			fs.StringVar(&name, "name", "", "the host name to enroll as (default this machine's)")
			fs.Var(&names, "also", "another name it answers to (repeat)")
			fs.BoolVar(&wait, "wait", false, "wait until the enrollment is decided")
			fs.BoolVar(&replace, "replace", false, "replace an enrolled name's key or names (shown as a REPLACEMENT)")
			return func(pos []string) error {
				if err := nArgs(pos, 0, "no arguments"); err != nil {
					return err
				}
				if product != "" {
					return errors.New("--product: a product's key is not enrolled by a host: products are trust-sign's (github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign)")
				}
				if name == "" {
					hn, err := os.Hostname()
					if err != nil {
						return err
					}
					name, _, _ = strings.Cut(hn, ".")
				}
				c, err := a.link(o)
				if err != nil {
					return err
				}
				defer c.Close()
				v, err := c.Enroll(a.ctx, name, names, replace, time.Duration(expires))
				if err != nil {
					return err
				}
				fmt.Fprintf(a.stderr, "enroll %s: %s, %s (waits until %s)\n", name, v.State, v.ID, v.Expires)
				if !wait {
					return nil
				}
				if a.onWait != nil {
					a.onWait(v)
				}
				if v, err = a.waitEnroll(c, v); err != nil {
					return err
				}
				if v.State != trust.StateClaimed {
					return fmt.Errorf("enroll %s: %s %s", name, v.State, v.DecisionReason)
				}
				fmt.Fprintf(a.stderr, "enrolled as %s\n", name)
				return nil
			}
		}}
}

// waitEnroll waits on enrollment v until it is final or its deadline
// passes: the request's own (24 hours by default, or as asked), read from
// each view, not once. An owner may Extend it meanwhile; a bound fixed at
// the start gave up at the old deadline and said "not claimed" of a
// request still waiting. Before giving up it reads the request once more,
// since the view in hand may predate an Extend.
func (a *app) waitEnroll(c *trust.Client, v trust.View) (trust.View, error) {
	// The server ends the request at its deadline (expired); MaxWait past
	// it is slack for that answer to arrive.
	deadline := func(v trust.View) time.Time {
		exp, err := time.Parse(time.RFC3339, v.Expires)
		if err != nil {
			return a.now() // no deadline to read: one more look, then stop
		}
		return exp.Add(trust.MaxWait)
	}
	for !v.State.Final() {
		if !a.now().Before(deadline(v)) {
			nv, err := c.Status(a.ctx, v.ID)
			if err != nil {
				return v, err
			}
			if v = nv; v.State.Final() || !a.now().Before(deadline(v)) {
				return v, nil
			}
		}
		if a.onRound != nil {
			a.onRound(v)
		}
		nv, err := c.Wait(a.ctx, v.ID, v.State, min(deadline(v).Sub(a.now()), trust.MaxWait))
		if err != nil {
			return v, err
		}
		v = nv
	}
	return v, nil
}

func signCmd() *command {
	return &command{name: "sign", short: "not in this binary: use trust-sign request (trust/minisign/cmd/trust-sign)",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var co ctxOpts
			var product, comment, out, name string
			var timeout time.Duration
			o.flags(fs)
			o.envFlag(fs)
			fs.StringVar(&product, "product", "", "the product to sign for")
			fs.StringVar(&comment, "comment", "", "the trusted comment")
			fs.StringVar(&out, "o", "", "the signature file (default FILE.minisig; - is stdout)")
			fs.StringVar(&name, "name", "", "the file's name on the page")
			fs.DurationVar(&timeout, "timeout", 30*time.Minute, "how long to wait for the signature")
			co.flags(fs)
			return func([]string) error {
				// KindSign is served (trust/productsign.go), but asking
				// needs the file's BLAKE2b-512, which is not in the
				// standard library: this module takes no dependency, so the
				// requester is trust-sign, in the nested module
				// trust/minisign (its `request` takes these flags).
				return errors.New("sign: this binary cannot hash for minisign (BLAKE2b is outside the standard library); use trust-sign request, from github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign")
			}
		}}
}

// keysOf is trust's public keys and their scopes: from the local agent or
// a delegated trust (--url), or, with --vault, from the vault itself.
func (a *app) keysOf(o linkOpts, vault string) (trust.KeysInfo, error) {
	if vault != "" {
		pass, err := a.readLine("passphrase: ", true)
		if err != nil {
			return trust.KeysInfo{}, err
		}
		v, err := trust.OpenVault(vault, []byte(pass))
		if err != nil {
			return trust.KeysInfo{}, err
		}
		defer v.Close()
		return v.KeysInfo(), nil
	}
	c, err := a.link(o)
	if err != nil {
		return trust.KeysInfo{}, err
	}
	defer c.Close()
	return c.Keys(a.ctx)
}

func pubkeyCmd() *command {
	return &command{name: "pubkey", short: "print the pin file of trust's keys that can sign a kind (default run): exec-link.json's \"keys\"",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var vault, kind string
			var ignoredEnv string
			fs.StringVar(&vault, "config", "", "the vault file: read its keys (asks for the passphrase)")
			fs.StringVar(&kind, "kind", trust.ScopeRun, "the keys whose scope can sign this kind: run, permit, profile, proposal, keys, or all (every kind but keys)")
			o.flags(fs)
			// iodesystems/trust read WEBSIGN_URL from it; a key printed
			// here is pinned on targets, so where it comes from is never
			// a file in the current directory (link.go).
			fs.StringVar(&ignoredEnv, "env", "", "accepted for iodesystems/trust's CLI and NOT read: the link comes from flags or ~/.config/trust only")
			return func(pos []string) error {
				if err := nArgs(pos, 0, "no arguments"); err != nil {
					return err
				}
				switch kind {
				case "all":
					kind = trust.ScopeAny
				case trust.ScopeRun, trust.ScopePermit, trust.ScopeProfile, trust.ScopeProposal, trust.ScopeKeys:
				default:
					return usage("--kind run, permit, profile, proposal, keys or all")
				}
				k, err := a.keysOf(o, vault)
				if err != nil {
					return err
				}
				// The pin file, with TRUST'S scopes: a host narrows each
				// to what it should honour (the pin is the verifier's).
				p := k.Pins(kind)
				if len(p) == 0 {
					return fmt.Errorf("trust has no key whose scope can sign a %s: nothing to pin", kind)
				}
				a.stdout.Write(p.JSON())
				return nil
			}
		}}
}

// printIdentity prints trust's keys: a "key" line per signing key (its ID,
// public key and scope), then the link key and its fingerprint.
func (a *app) printIdentity(k trust.KeysInfo) {
	for _, s := range k.Keys {
		ext := ""
		if s.External {
			ext = " external"
		}
		fmt.Fprintf(a.stdout, "key %s %s %s%s\n", s.ID, base64.StdEncoding.EncodeToString(s.Pub), s.Scope, ext)
	}
	fmt.Fprintf(a.stdout, "x25519 %s\nfingerprint %s\n", hex.EncodeToString(k.X25519[:]), securelink.Fingerprint(k.X25519[:]))
}

func initCmd() *command {
	return &command{name: "init", short: "make a vault: trust's keys, under a passphrase",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var vault string
			var iter int
			fs.StringVar(&vault, "vault", defaultVault(), "the vault file (never overwritten)")
			fs.IntVar(&iter, "iterations", trust.DefaultIterations, "PBKDF2-SHA256 iterations")
			return func(pos []string) error {
				if err := nArgs(pos, 0, "no arguments"); err != nil {
					return err
				}
				p1, err := a.readLine("new passphrase: ", true)
				if err != nil {
					return err
				}
				p2, err := a.readLine("again: ", true)
				if err != nil {
					return err
				}
				if p1 != p2 {
					return errors.New("the passphrases differ")
				}
				v, err := trust.CreateVault(vault, []byte(p1), iter, false)
				if err != nil {
					return err
				}
				defer v.Close()
				fmt.Fprintf(a.stderr, "vault %s\n", vault)
				a.printIdentity(v.KeysInfo())
				fmt.Fprintln(a.stderr, "next: trust serve, trust unlock, trust totp enroll (until a seed is enrolled, every approval a person makes is refused: each needs a fresh code)")
				return nil
			}
		}}
}

func identityCmd() *command {
	return &command{name: "identity", short: "print trust's keys: each signing key's ID and scope, and the link key's fingerprint",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var vault string
			o.flags(fs)
			fs.StringVar(&vault, "vault", "", "read the vault itself (asks for the passphrase)")
			return func(pos []string) error {
				if err := nArgs(pos, 0, "no arguments"); err != nil {
					return err
				}
				k, err := a.keysOf(o, vault)
				if err != nil {
					return err
				}
				a.printIdentity(k)
				return nil
			}
		}}
}

func unlockCmd() *command {
	return &command{name: "unlock", short: "unlock the local agent: passphrase and TOTP code; this client becomes its owner",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			o.flags(fs)
			return func(pos []string) error {
				if err := nArgs(pos, 0, "no arguments"); err != nil {
					return err
				}
				c, err := a.link(o)
				if err != nil {
					return err
				}
				defer c.Close()
				pass, err := a.readLine("passphrase: ", true)
				if err != nil {
					return err
				}
				code, _ := a.readLine("TOTP code (empty if none is enrolled): ", false)
				if err := c.Call(a.ctx, trust.MAgentUnlock, trust.UnlockParams{Passphrase: pass, Code: code}, nil); err != nil {
					return err
				}
				fmt.Fprintln(a.stderr, "unlocked")
				var st trust.AgentStatus
				if err := c.Call(a.ctx, trust.MAgentStatus, struct{}{}, &st); err == nil && !st.TOTP {
					fmt.Fprintln(a.stderr, noTOTPHint)
				}
				return nil
			}
		}}
}

// noTOTPHint is what unlock says with no seed enrolled.
const noTOTPHint = `no TOTP seed is enrolled: every approval that needs a fresh code (by default, all of them) is refused until one is. Enroll one: trust totp enroll. Or opt classes out in the policy file ("fresh": {"no_code": [...]}), giving up what docs/trust.md "Approving with a code" says`

func ownerCall(name, short string, method string) *command {
	return &command{name: name, short: short, flags: func(a *app, fs *flag.FlagSet) func([]string) error {
		var o linkOpts
		o.flags(fs)
		return func(pos []string) error {
			if err := nArgs(pos, 0, "no arguments"); err != nil {
				return err
			}
			c, err := a.link(o)
			if err != nil {
				return err
			}
			defer c.Close()
			return c.Call(a.ctx, method, struct{}{}, nil)
		}
	}}
}

func lockCmd() *command {
	return ownerCall("lock", "lock the local agent: its vault and pending requests leave memory", trust.MAgentLock)
}

func secretCmds() []*command {
	call := func(a *app, o linkOpts, method string, in, out any) error {
		c, err := a.link(o)
		if err != nil {
			return err
		}
		defer c.Close()
		return c.Call(a.ctx, method, in, out)
	}
	return []*command{
		{name: "set", short: "set NAME from stdin (one value; --key K=... for more)", flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var key string
			var expires time.Duration
			o.flags(fs)
			fs.StringVar(&key, "key", "value", "the key the value is stored under (NAME/KEY)")
			fs.DurationVar(&expires, "expires", 0, "rotate by: from now (0: no expiry)")
			return func(pos []string) error {
				if err := nArgs(pos, 1, "NAME"); err != nil {
					return err
				}
				val, err := a.readLine("value: ", true)
				if err != nil {
					return err
				}
				p := trust.SecretParams{Name: pos[0], Values: map[string]string{key: val}}
				if expires > 0 {
					p.Expires = time.Now().Add(expires)
				}
				return call(a, o, trust.MSecretSet, p, nil)
			}
		}},
		{name: "get", short: "print NAME's values", flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var asJSON bool
			o.flags(fs)
			fs.BoolVar(&asJSON, "json", false, "print JSON")
			return func(pos []string) error {
				if err := nArgs(pos, 1, "NAME"); err != nil {
					return err
				}
				var s trust.VaultSecret
				p := trust.SecretParams{Name: pos[0]}
				err := call(a, o, trust.MSecretGet, p, &s)
				if errors.Is(err, trust.ErrNeedPassphrase) {
					// The policy gates reading a value by the passphrase
					// (a pasted code is not enough to read the vault).
					if p.Passphrase, err = a.readLine("passphrase: ", true); err != nil {
						return err
					}
					err = call(a, o, trust.MSecretGet, p, &s)
				}
				if err != nil {
					return err
				}
				if asJSON {
					b, _ := json.MarshalIndent(s, "", "  ")
					a.stdout.Write(append(b, '\n'))
					return nil
				}
				for _, k := range sortedKeys(s.Values) {
					fmt.Fprintf(a.stdout, "%s=%s\n", k, s.Values[k])
				}
				return nil
			}
		}},
		{name: "list", short: "the secrets' names", flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			o.flags(fs)
			return func(pos []string) error {
				var names []string
				if err := call(a, o, trust.MSecretList, struct{}{}, &names); err != nil {
					return err
				}
				for _, n := range names {
					fmt.Fprintln(a.stdout, n)
				}
				return nil
			}
		}},
		{name: "rm", short: "remove NAME", flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			o.flags(fs)
			return func(pos []string) error {
				if err := nArgs(pos, 1, "NAME"); err != nil {
					return err
				}
				return call(a, o, trust.MSecretRm, trust.SecretParams{Name: pos[0]}, nil)
			}
		}},
	}
}

// errCodeInArgv refuses a TOTP code given as a flag. A code in argv is in
// /proc/PID/cmdline for every local user to read, and in shell history:
// one read is a fresh approval, or the current seed's proof for a
// re-enrollment, for whoever reads it first (the code is good for its
// step, and the replay check only stops the SECOND use). So it is read
// from the terminal (echo off) or stdin, as unlock reads it.
func errCodeInArgv(flagName string) error {
	return fmt.Errorf("--%s: a TOTP code is never taken from the command line (other users can read it in the process list); type it when asked, or pipe it on stdin", flagName)
}

func totpEnrollCmd() *command {
	return &command{name: "enroll", short: "enroll a TOTP seed: asks for the passphrase and a current code (to replace one), shows an otpauth:// URI, then asks for a code",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var account, code string
			o.flags(fs)
			fs.StringVar(&account, "account", "", "the account name the authenticator shows")
			fs.StringVar(&code, "code", "", "refused: a code is read from the terminal or stdin, never argv")
			return func(pos []string) error {
				if code != "" {
					return errCodeInArgv("code")
				}
				c, err := a.link(o)
				if err != nil {
					return err
				}
				defer c.Close()
				var st trust.AgentStatus
				if err := c.Call(a.ctx, trust.MAgentStatus, struct{}{}, &st); err != nil {
					return err
				}
				pass, err := a.readLine("passphrase: ", true)
				if err != nil {
					return err
				}
				var cur string
				if st.TOTP {
					if cur, err = a.readLine("a code from the CURRENT seed: ", true); err != nil {
						return err
					}
				}
				var res trust.TOTPEnrollResult
				if err := c.Call(a.ctx, trust.MTOTPEnroll, trust.TOTPEnrollParams{Account: account, Code: cur, Passphrase: pass}, &res); err != nil {
					return err
				}
				fmt.Fprintln(a.stdout, res.URI)
				nc, err := a.readLine("a code from the new seed: ", false)
				if err != nil {
					return err
				}
				return c.Call(a.ctx, trust.MTOTPConfirm, trust.TOTPEnrollParams{Code: nc}, nil)
			}
		}}
}

func verifyCmd() *command {
	return &command{name: "verify", short: "check a permit (Trust-Permit header) or a run grant against a pin file",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var keysPath, permit, aud, method, path, grant, sig string
			fs.StringVar(&keysPath, "keys", "", "the pin file: the keys and scopes honoured (trust pubkey prints one)")
			fs.StringVar(&permit, "permit", "", "the Trust-Permit header value")
			fs.StringVar(&aud, "aud", "", "the permit's service (scheme://host:port)")
			fs.StringVar(&method, "method", "GET", "the request's method")
			fs.StringVar(&path, "path", "/", "the request's path")
			fs.StringVar(&grant, "grant", "", "a run grant's canonical bytes, base64")
			fs.StringVar(&sig, "signature", "", "the grant's signature, base64")
			return func(pos []string) error {
				if keysPath == "" {
					return usage("--keys FILE (a pin file)")
				}
				b, err := os.ReadFile(keysPath)
				if err != nil {
					return err
				}
				pub, err := trust.ParsePins(b)
				if err != nil {
					return err
				}
				var out any
				switch {
				case permit != "":
					// Offline, there is no record of which nonces a service
					// has seen: a fresh set, so the check runs, and a line
					// saying what it cannot check. (With nil, VerifyPermit
					// refused every permit as "used already".)
					seen := map[string]bool{}
					out, err = trust.VerifyPermit(pub, permit, aud, method, path, time.Now(), func(n string, _ time.Time) bool {
						if seen[n] {
							return false
						}
						seen[n] = true
						return true
					})
					if err == nil {
						fmt.Fprintln(a.stderr, "trust verify: the pinned key, its scope, signature, aud, method, path and time check out; single use cannot be checked offline (only the service's nonce record can)")
					}
				case grant != "":
					canon, e1 := base64.StdEncoding.DecodeString(grant)
					s, e2 := base64.StdEncoding.DecodeString(sig)
					if e1 != nil || e2 != nil {
						return errors.New("--grant and --signature are base64")
					}
					out, err = trust.ParseRunGrant(pub, canon, s)
				default:
					return usage("--permit or --grant")
				}
				if err != nil {
					return err
				}
				j, _ := json.MarshalIndent(out, "", "  ")
				a.stdout.Write(append(j, '\n'))
				return nil
			}
		}}
}

func revokeCmd() *command {
	return &command{name: "revoke", short: "take back the approval of request ID before it is claimed (a run, secret, permit or grant)",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			o.flags(fs)
			return func(pos []string) error {
				if err := nArgs(pos, 1, "ID"); err != nil {
					return err
				}
				c, err := a.link(o)
				if err != nil {
					return err
				}
				defer c.Close()
				var v trust.View
				if err := c.Call(a.ctx, trust.MRequestRevoke, trust.RevokeParams{ID: pos[0]}, &v); err != nil {
					return err
				}
				fmt.Fprintf(a.stderr, "%s %s: %s\n", v.Kind, v.ID, v.State)
				return nil
			}
		}}
}

func extendCmd() *command {
	return &command{name: "extend", short: "give waiting request ID longer: ID DURATION (90m, 36h, 7d) from now, up to its kind's cap from its filing",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			o.flags(fs)
			return func(pos []string) error {
				if err := nArgs(pos, 2, "ID and DURATION"); err != nil {
					return err
				}
				d, err := trust.ParseExpiresIn(pos[1])
				if err != nil {
					return usage("%v", err)
				}
				c, err := a.link(o)
				if err != nil {
					return err
				}
				defer c.Close()
				var v trust.View
				if err := c.Call(a.ctx, trust.MRequestExtend, trust.ExtendParams{ID: pos[0], ExpiresIn: trust.Seconds(d)}, &v); err != nil {
					return err
				}
				fmt.Fprintf(a.stderr, "%s %s: %s until %s\n", v.Kind, v.ID, v.State, v.Expires)
				return nil
			}
		}}
}

func decideCmd() *command {
	return &command{name: "decide", short: "decide a pending request: ID approve|deny|resubmit",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var reason, code string
			var fresh bool
			var narrow listFlag
			o.flags(fs)
			fs.StringVar(&reason, "reason", "", "why (needed for resubmit: what to change)")
			fs.StringVar(&code, "code", "", "refused: the code is read from the terminal or stdin, never argv")
			fs.BoolVar(&fresh, "fresh", false, "ask for a TOTP code even when the request does not need one (an approval that needs one always asks)")
			fs.Var(&narrow, "narrow", "DIMENSION=VALUE: approve less than asked (repeat)")
			return func(pos []string) error {
				if err := nArgs(pos, 2, "ID and approve|deny|resubmit"); err != nil {
					return err
				}
				if code != "" {
					return errCodeInArgv("code")
				}
				p := trust.DecideParams{ID: pos[0], Reason: reason}
				switch pos[1] {
				case "approve":
					p.Verdict = trust.Approve
				case "deny":
					p.Verdict = trust.Deny
				case "resubmit":
					p.Verdict = trust.Resubmit
				default:
					return usage("%q: approve, deny or resubmit", pos[1])
				}
				for _, n := range narrow {
					if _, _, ok := strings.Cut(n, "="); !ok {
						return usage("--narrow %q: DIMENSION=VALUE", n)
					}
				}
				c, err := a.link(o)
				if err != nil {
					return err
				}
				defer c.Close()
				// The request as trust shows it, fingerprint first: the
				// person approves what is printed here, never what anyone
				// says it is.
				var shown trust.View
				if p.Verdict == trust.Approve || len(narrow) > 0 {
					if shown, err = c.Status(a.ctx, p.ID); err != nil {
						return err
					}
				}
				if p.Verdict == trust.Approve {
					printPending(a.stderr, shown)
				}
				if len(narrow) > 0 {
					// A narrowing restates the ask (its Kind and Ask) beside
					// what is approved: the authority refuses one that does
					// not, so a narrowing can never be read against a
					// different ask than the person saw. They come from the
					// request itself (View.Asked).
					v := shown
					for _, n := range narrow {
						dim, val, _ := strings.Cut(n, "=")
						i := slices.IndexFunc(v.Asked, func(c trust.Change) bool { return c.Dimension == dim })
						if i < 0 {
							var dims []string
							for _, c := range v.Asked {
								dims = append(dims, c.Dimension)
							}
							return usage("--narrow %s: request %s has no dimension %s (it has: %s)", esc(n), p.ID, esc(dim), esc(strings.Join(dims, ", ")))
						}
						ch := v.Asked[i]
						ch.Approved = val
						p.Narrowed = append(p.Narrowed, ch)
					}
				}
				if p.Verdict == trust.Approve && (fresh || shown.Fresh != "") {
					// Never filled in from the request: the fingerprint is
					// the person's word that they read it beside the request
					// above. An agent driving this CLI with a code pasted to
					// it must give the fingerprint that came with the code.
					prompt := fmt.Sprintf("approve [%s] above: TOTP code and fingerprint (123456 %s): ", shown.Fingerprint, shown.Fingerprint)
					if shown.Fresh != trust.FreshCodeAndFingerprint {
						prompt = "TOTP code: " // code_only, or --fresh on a request that needs none
					}
					line, err := a.readLine(prompt, true)
					if err != nil {
						return err
					}
					if p.Code, p.Fingerprint, err = trust.ParseCodeAndFingerprint(line); err != nil {
						return err
					}
				}
				var v trust.View
				if err := c.Call(a.ctx, trust.MAgentDecide, p, &v); err != nil {
					if errors.Is(err, trust.ErrFingerprint) {
						// The sentinel is library-shaped (embedders word it
						// for their own UI); the CLI says what to paste.
						return fmt.Errorf("%w: give the code AND the fingerprint printed beside the request (123456 %s)", err, shown.Fingerprint)
					}
					return err
				}
				fmt.Fprintf(a.stderr, "%s %s: %s\n", v.Kind, v.ID, v.State)
				return nil
			}
		}}
}

func pendingCmd() *command {
	return &command{name: "pending", short: "the requests waiting for you",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var asJSON bool
			o.flags(fs)
			fs.BoolVar(&asJSON, "json", false, "print JSON")
			return func(pos []string) error {
				c, err := a.link(o)
				if err != nil {
					return err
				}
				defer c.Close()
				var vs []trust.View
				if err := c.Call(a.ctx, trust.MAgentPending, struct{}{}, &vs); err != nil {
					return err
				}
				if asJSON {
					b, _ := json.MarshalIndent(vs, "", "  ")
					a.stdout.Write(append(b, '\n'))
					return nil
				}
				for _, v := range vs {
					printPending(a.stdout, v)
				}
				return nil
			}
		}}
}

// esc is a one-line field as the terminal prints it (trust.EscapeLine):
// everything a requester wrote reaches the person through it, or through
// escText for the run's script, so a CR or an escape sequence is shown as
// ‹U+000D›, never obeyed.
func esc(s string) string { return trust.EscapeLine(s) }

// escText is multi-line text (a script) as the terminal prints it:
// newlines and tabs kept, the rest as esc.
func escText(s string) string { return trust.EscapeText(s) }

// indent is text with every line indented four spaces.
func indent(s string) string { return "    " + strings.ReplaceAll(s, "\n", "\n    ") }

// escList is a list of one-line fields, quoted, as `trust pending` prints
// args: ["a" "b"].
func escList(l []string) string {
	q := make([]string, len(l))
	for i, x := range l {
		q[i] = `"` + esc(x) + `"`
	}
	return "[" + strings.Join(q, " ") + "]"
}

// printPending is one waiting request as `trust pending` shows it: every
// field the requester wrote escaped (secreview-4 C2: a raw script with
// "\r\x1b[2K" hid a command from the person), its unusual characters
// counted, and Explain's warnings.
func printPending(w io.Writer, v trust.View) {
	// The fingerprint leads the line: it is what a person gives with a code
	// (fingerprint.go), so it sits beside exactly what that approves.
	fmt.Fprintf(w, "[%s] %s %s from %s, waits until %s", esc(v.Fingerprint), v.ID, v.Kind, esc(v.From), v.Expires)
	switch v.Kind {
	case trust.KindRun:
		fmt.Fprintf(w, ": run on %s as %s, sha256 %s, args %s, secrets %s\n", esc(v.Host), esc(v.RunAs), v.ScriptSHA256, escList(v.Args), escList(v.Secrets))
		if v.Unusual > 0 {
			fmt.Fprintf(w, "  script: %d unusual character(s); hidden ones are shown as ‹U+XXXX›\n", v.Unusual)
		}
		fmt.Fprintf(w, "%s\n", escText(v.Script))
	case trust.KindSecret:
		fmt.Fprintf(w, ": secret %s for box \"%s\"\n", esc(v.Ref), esc(v.Box))
	case trust.KindPermit:
		fmt.Fprintf(w, ": %s %s%s\n", esc(v.Method), esc(v.Aud), esc(v.Path))
	case trust.KindProposal:
		if p := v.Proposal; p != nil {
			// Escaped already (View.Proposal); esc and escText are
			// idempotent, and keep this printer safe on its own.
			fmt.Fprintf(w, ": proposal %s, args sha256 %s\n", esc(p.Name), esc(p.ArgsSHA256))
			fmt.Fprintf(w, "  args:\n%s\n", indent(escText(p.Args)))
			if p.Summary != "" {
				fmt.Fprintf(w, "  summary:\n%s\n", indent(escText(p.Summary)))
			}
		} else {
			fmt.Fprintln(w)
		}
	case trust.KindGrant:
		fmt.Fprintf(w, ": grant for box \"%s\"\n", esc(v.Box))
		for _, c := range v.Asked {
			fmt.Fprintf(w, "  %s %s: %s\n", esc(c.Dimension), esc(string(c.Kind)), esc(c.Ask))
		}
	case trust.KindEnroll, trust.KindReplace:
		if e := v.Enroll; e != nil {
			fmt.Fprintf(w, ": host %s, key fingerprint %s, answers to %s\n", esc(e.Name), e.Fingerprint, esc(strings.Join(e.Names, ", ")))
		} else {
			fmt.Fprintln(w)
		}
	case trust.KindSign:
		if g := v.Sign; g != nil {
			ver := g.Version
			if ver == "" {
				ver = "-"
			}
			fmt.Fprintf(w, ": sign product %s version %s file \"%s\" with key %s, BLAKE2b-512 %s\n  trusted comment: \"%s\"\n",
				esc(g.Product), esc(ver), esc(g.File), esc(g.KeyID), esc(g.Prehash), esc(g.Comment))
		} else {
			fmt.Fprintln(w)
		}
	default:
		fmt.Fprintln(w)
	}
	if v.Reason != "" {
		fmt.Fprintf(w, "  reason: %s\n", escText(strings.ReplaceAll(v.Reason, "\n", "\n          ")))
	}
	for _, ac := range v.AskerContexts {
		c := ac.Context
		var parts []string
		if c.Name != "" {
			parts = append(parts, "name \""+esc(c.Name)+"\"")
		}
		for _, h := range c.Hosts {
			parts = append(parts, esc(h.Kind)+" "+esc(h.Name))
		}
		if c.Box != "" {
			parts = append(parts, "box \""+esc(c.Box)+"\"")
		}
		if c.For != "" {
			parts = append(parts, "for \""+esc(c.For)+"\"")
		}
		for _, l := range c.Links {
			parts = append(parts, "link "+esc(trust.RenderLink(l)))
		}
		if len(parts) > 0 {
			fmt.Fprintf(w, "  context (%s's claim): %s\n", esc(ac.From), strings.Join(parts, ", "))
		}
	}
	for _, x := range v.Warnings {
		fmt.Fprintf(w, "  ! %s\n", esc(x))
	}
}
