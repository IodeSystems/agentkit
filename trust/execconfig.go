package trust

// execconfig.go: exec-link.json, the target's config for `trust exec`, as a
// type a host can read and write without running exec. dun's setup writes
// this file for root and mirrored its JSON in a struct of its own
// (hosttrust.ExecLink) because the type lived in package main; a mirror
// drifts the first time a field is added, and the mirror's reader cannot
// tell a typo from a field exec does not know (exec refuses unknown
// fields, the mirror silently dropped them).
//
// What lives here is the pure part: the shape, the strict parse, the
// defaults and the checks of the values themselves. What does NOT is
// everything that reads the machine for exec's safety: who owns the file
// and every directory above it, the root-only config path, the legacy
// trust_pub file's contents. Those stay in cmd/trust (loadExecConfig),
// because they are what makes the file root's word, and a library caller
// checking a file a user wrote has no such word to check. Defaults takes
// the hostname as an argument for the same reason: validating a config is
// not asking this machine its name.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The defaults exec fills for a field exec-link.json leaves out.
const (
	ExecDefaultTrustPub = "/etc/trust/trust.pub"
	ExecDefaultUsed     = "/var/lib/trust/used"
	ExecDefaultHostKey  = "/etc/trust/host.key"
	ExecDefaultTimeout  = "15m"
)

// ExecConfig is /etc/trust/exec-link.json on a target. Root's, like every file
// it names.
type ExecConfig struct {
	// URL is trust's link: wss://trust.example.com/link, or unix:///path.
	URL string `json:"url"`
	// ConnectTo, set, is the "host:port" exec dials instead of the url's
	// own (curl --connect-to): only the TCP address changes. The url still
	// names trust in the TLS SNI, the certificate check and the Host
	// header, and the trust_link pin still checks the link end to end. For
	// a host that reaches trust only through a tunnel (an agent's ssh -R
	// 127.0.0.1:18443:trust.example.com:443). The host must be a literal IP
	// or "localhost", so an edit cannot point exec at a name some resolver
	// answers for: a wss:// url only (docs/trust.md "Reaching trust
	// through a tunnel").
	ConnectTo string `json:"connect_to,omitempty"`
	// TrustLink is trust's pinned X25519 link key (hex, `trust identity`).
	TrustLink string `json:"trust_link"`
	// Keys is the signing keys exec honours, each with the scope it
	// honours it for (`trust pubkey` prints trust's run keys in this
	// form; narrow each scope to what this host should run). A grant is
	// run only if the key it names is here, its signature is that key's,
	// and it is within that key's scope HERE (docs/trust.md "Keys and
	// their scopes"): what trust says a key may do is not consulted.
	Keys *Pins `json:"keys,omitempty"`
	// TrustPub is the LEGACY pin, a trust.pub file (default
	// /etc/trust/trust.pub), read only when Keys is absent: ONE key,
	// scoped to runs with no other limit, the power it had before scopes.
	// exec says so on stderr, once per host. A file with both is refused.
	TrustPub string `json:"trust_pub,omitempty"`
	// Used records the grants run here, one line each.
	Used string `json:"used,omitempty"`
	// Names this host answers to in a grant's host (default: its hostname,
	// full and short).
	Names []string `json:"names,omitempty"`
	// HostKey is this host's link key (`trust exec --init`); trust knows
	// this host by it, and accepts no other for its grants.
	HostKey string `json:"host_key,omitempty"`
	// SecretsDir is the old secrets path (cmd/trust/exec.go); no default.
	SecretsDir string `json:"secrets_dir,omitempty"`
	// Timeout ends a script that runs longer ("15m").
	Timeout string `json:"timeout,omitempty"`
	// MaxOutput is how many bytes of stdout and of stderr are kept (the
	// last ones; 65536).
	MaxOutput int `json:"max_output,omitempty"`
	// KeyList is where the accepted key list is kept (default: keylist.json
	// beside the host key, /etc/trust/keylist.json). Root's, in a directory
	// that is root's all the way up, like the used record.
	KeyList string `json:"key_list,omitempty"`
	// Queue is the directory `trust exec --drain` and `--watch` read as
	// root (docs/trust.md "The queue"): an absolute path, no default. As
	// root they take this directory only, as the config is the fixed path
	// only: a sudo caller naming another directory of root's (/etc) would
	// have exec remove what it found there that is not an entry.
	Queue string `json:"queue,omitempty"`
	// Unreported is where exec keeps a run's report that trust would not
	// take within the retry budget, one 0600 file per grant id, resent at
	// exec's next start (docs/trust.md "When trust cannot take the
	// result"). An absolute path; default "unreported" beside the used
	// record (/var/lib/trust/unreported). Root's, 0700, in a directory
	// that is root's all the way up, like the used record.
	Unreported string `json:"unreported,omitempty"`
	// Allow is this host's own limit on what any grant may do here, checked
	// after the signature and the pin's scope: a valid grant from trust
	// still cannot go past it. iodesystems/trust's exec.json "allow", the
	// same shape and meaning, so a host's block moves over unchanged.
	Allow ExecAllow `json:"allow,omitzero"`
}

// ExecAllow is what a grant may ask of this host. An empty list allows any
// (as before Allow existed); a host that sets one allows only what it
// lists. Ported from iodesystems/trust's exec.go: the pin's scope is what
// TRUST's key may sign for this host; this is the host's own word, kept in
// the host's file, and narrower if the operator likes.
type ExecAllow struct {
	// RunAs: the users a grant may run as ("root", "deploy").
	RunAs []string `json:"run_as,omitempty"`
	// Secrets: the secret names a grant may set ("ZITADEL_ADMIN_PAT").
	Secrets []string `json:"secrets,omitempty"`
	// MaxGrantLife: the longest not_before..not_after a grant may span
	// ("15m"; default: any). A grant valid for days is refused here.
	MaxGrantLife string `json:"max_grant_life,omitempty"`
}

// ParseExecConfig reads exec-link.json's bytes, strictly: a field exec does
// not know is an error (DisallowUnknownFields), so a typo in a cap the
// operator meant ("alow") is refused instead of read as no cap. It fills
// no default and checks no value: Defaults, then Validate, as exec does.
// One JSON value is read, as exec always has (what follows it is not
// looked at), so every file exec accepted parses the same.
func ParseExecConfig(b []byte) (ExecConfig, error) {
	var c ExecConfig
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return ExecConfig{}, err
	}
	return c, nil
}

// Defaults fills what the file leaves out, as exec reads it: the legacy pin
// path (only when there are no keys), the used record, the host key, the
// key list beside it, the unreported spool beside the used record, the
// timeout, max_output clamped to MaxOutput, and the names from hostname
// (full and short) when none are given. hostname is
// the caller's: exec passes os.Hostname, a setup checking a file for
// another machine passes that machine's, or "" to leave names empty (then
// Validate refuses it). It reads nothing, and running it twice changes
// nothing more. Validate applies it to a copy itself.
func (c *ExecConfig) Defaults(hostname string) {
	if c.Keys == nil && c.TrustPub == "" {
		c.TrustPub = ExecDefaultTrustPub
	}
	if c.Used == "" {
		c.Used = ExecDefaultUsed
	}
	if c.HostKey == "" {
		c.HostKey = ExecDefaultHostKey
	}
	c.KeyList = c.KeyListPath()
	c.Unreported = c.UnreportedPath()
	if c.Timeout == "" {
		c.Timeout = ExecDefaultTimeout
	}
	if c.MaxOutput <= 0 || c.MaxOutput > MaxOutput {
		c.MaxOutput = MaxOutput
	}
	if len(c.Names) == 0 && hostname != "" {
		c.Names = []string{hostname}
		if short, _, _ := strings.Cut(hostname, "."); short != hostname {
			c.Names = append(c.Names, short)
		}
	}
}

// ExecValidation is how Validate checks a config. The zero value is the
// file as exec would run it on a host whose names are all in the file.
type ExecValidation struct {
	// Hostname is what Defaults derives names from when the file gives none
	// (exec: os.Hostname; a setup: the target's name; "": names required).
	Hostname string
	// RequireQueue refuses a config with no "queue": for a setup whose host
	// is driven by `trust exec --drain`/`--watch`, which refuse such a
	// config as root, so it fails when written, not at the first drain. Off,
	// a config without one is valid: sudo-only use needs none.
	RequireQueue bool
}

// Validate refuses a config exec could not run by, or that could not mean
// what it says: no url; trust_link not a hex X25519 key; both pin forms or
// an empty key list (PinsShape); a timeout that is not a positive duration;
// no names; a queue that is not an absolute path (or none, with
// RequireQueue); an unreported spool that is not an absolute path; a bad
// allow block (ExecAllow.Validate).
//
// It checks a COPY with Defaults(v.Hostname) applied and never changes c:
// a writer validates exactly the bytes it will write, defaults left out of
// the file, and it holds the same whether or not Defaults ran before
// (Defaults is idempotent), so there is no order to get wrong. It does not
// read the legacy trust_pub file nor check who owns anything: cmd/trust
// does.
func (c ExecConfig) Validate(v ExecValidation) error {
	if c.Unreported != "" && !filepath.IsAbs(c.Unreported) { // the file's own value: the default is derived
		return fmt.Errorf("unreported %q: an absolute path", c.Unreported)
	}
	c.Defaults(v.Hostname) // c is a copy; Defaults writes no shared slice or pointer
	if c.URL == "" {
		return errors.New("url: trust's link address")
	}
	if err := checkConnectTo(c.URL, c.ConnectTo); err != nil {
		return err
	}
	if c.TrustLink == "" {
		return errors.New("trust_link: trust's pinned link key (trust identity)")
	}
	if k, err := hex.DecodeString(c.TrustLink); err != nil || len(k) != 32 {
		return errors.New("trust_link: not a hex X25519 key (trust identity)")
	}
	if _, _, err := c.PinsShape(); err != nil {
		return err
	}
	if d, err := time.ParseDuration(c.Timeout); err != nil || d <= 0 {
		return fmt.Errorf("timeout %q: a duration such as 15m", c.Timeout)
	}
	if len(c.Names) == 0 || slices.Contains(c.Names, "") {
		return errors.New("names: this host's names (none given, and no hostname to default to), none empty")
	}
	if c.Queue == "" && v.RequireQueue {
		return errors.New(`queue: none, and this host is driven by trust exec --drain/--watch, which as root take exec-link.json's "queue" only`)
	}
	if c.Queue != "" && !filepath.IsAbs(c.Queue) {
		return fmt.Errorf("queue %q: an absolute path", c.Queue)
	}
	return c.Allow.Validate()
}

// PinsShape refuses a config with both pin forms, or an empty key list,
// and says which form it uses.
func (c ExecConfig) PinsShape() (keys, legacy bool, err error) {
	switch {
	case c.Keys != nil && c.TrustPub != "":
		return false, false, errors.New(`exec-link.json has both "keys" and the legacy "trust_pub": keep "keys" only`)
	case c.Keys != nil && len(*c.Keys) == 0:
		return false, false, errors.New(`"keys" is empty: exec would honour no grant (trust pubkey prints trust's run keys)`)
	case c.Keys != nil:
		return true, false, nil
	}
	return false, true, nil
}

// KeyListPath is KeyList, or its default: keylist.json beside the host key.
func (c ExecConfig) KeyListPath() string {
	if c.KeyList != "" {
		return c.KeyList
	}
	hk := c.HostKey
	if hk == "" {
		hk = ExecDefaultHostKey
	}
	return filepath.Join(filepath.Dir(hk), "keylist.json")
}

// UnreportedPath is Unreported, or its default: "unreported" beside the
// used record.
func (c ExecConfig) UnreportedPath() string {
	if c.Unreported != "" {
		return c.Unreported
	}
	used := c.Used
	if used == "" {
		used = ExecDefaultUsed
	}
	return filepath.Join(filepath.Dir(used), "unreported")
}

// Validate refuses an allow block that could not mean what it says, at
// load: a bad duration (trust's text), a name that is not one (trust's),
// or a name twice (agentkit's addition: a duplicate is a typo's sign, and
// a list the operator meant to narrow would read the same either way).
// The secret check is SecretNameRE and ReservedEnvName (a reserved name
// cannot be in a grant, so allowing it is a mistake).
func (a ExecAllow) Validate() error {
	if a.MaxGrantLife != "" {
		if d, err := time.ParseDuration(a.MaxGrantLife); err != nil || d <= 0 {
			return fmt.Errorf("allow.max_grant_life %q: a duration such as 15m", a.MaxGrantLife)
		}
	}
	seen := map[string]bool{}
	for _, u := range a.RunAs {
		if !UserNameRE.MatchString(u) {
			return fmt.Errorf("allow.run_as %q: a user name", u)
		}
		if seen[u] {
			return fmt.Errorf("allow.run_as %q: listed twice", u)
		}
		seen[u] = true
	}
	clear(seen)
	for _, n := range a.Secrets {
		if !SecretNameRE.MatchString(n) || ReservedEnvName(n) {
			return fmt.Errorf("allow.secrets %q: a secret name (and not a reserved one)", n)
		}
		if seen[n] {
			return fmt.Errorf("allow.secrets %q: listed twice", n)
		}
		seen[n] = true
	}
	return nil
}

// Check refuses a grant this host does not allow (exec-link.json's allow):
// iodesystems/trust's check, its texts naming this file. life is
// not_after minus not_before.
func (a ExecAllow) Check(g RunGrant, life time.Duration) error {
	if len(a.RunAs) > 0 && !slices.Contains(a.RunAs, g.RunAs) {
		return fmt.Errorf("this host allows grants to run as %s only, not %s (exec-link.json allow.run_as)", strings.Join(a.RunAs, ", "), g.RunAs)
	}
	if len(a.Secrets) > 0 {
		for _, n := range g.Secrets {
			if !slices.Contains(a.Secrets, n) {
				return fmt.Errorf("this host does not allow secret %s (exec-link.json allow.secrets)", n)
			}
		}
	}
	if a.MaxGrantLife != "" {
		if max, _ := time.ParseDuration(a.MaxGrantLife); life > max {
			return fmt.Errorf("the grant is valid for %s; this host allows at most %s (exec-link.json allow.max_grant_life)", life, max)
		}
	}
	return nil
}

// ExecInit is what `trust exec --init` reports, to enroll the host with
// trust: --json prints it as one object, the text form says the same in
// lines. HostKey is the key FILE's path (its private half never leaves
// it); LinkKey is the public X25519 key trust pins this host by, in hex;
// Fingerprint is securelink.Fingerprint of it, the text a person compares;
// Host is the name to enroll it as (Names[0]), Names all it answers to.
// dun's setup parsed the text form ("host …, link key …"); the object is
// the form to parse.
//
// Queue is exec-link.json's "queue" ("" when it names none: sudo-only, and
// --drain/--watch refuse it as root), so a setup that relies on the drain
// sees the gap at enrollment.
type ExecInit struct {
	HostKey     string   `json:"host_key"`
	Host        string   `json:"host"`
	Names       []string `json:"names"`
	LinkKey     string   `json:"link_key"`
	Fingerprint string   `json:"fingerprint"`
	Queue       string   `json:"queue,omitempty"`
}

// checkConnectTo refuses a connect_to that is not "host:port" with a
// literal IP or "localhost" and a port 1..65535, or one beside a url it
// would not apply to (anything but wss:// or ws://).
func checkConnectTo(rawURL, ct string) error {
	if ct == "" {
		return nil
	}
	if u, err := url.Parse(rawURL); err != nil || (u.Scheme != "wss" && u.Scheme != "ws") {
		return fmt.Errorf("connect_to %q: only for a wss:// url, not %q", ct, rawURL)
	}
	host, port, err := net.SplitHostPort(ct)
	if err != nil {
		return fmt.Errorf("connect_to %q: host:port, such as 127.0.0.1:18443", ct)
	}
	if host != "localhost" && net.ParseIP(host) == nil {
		return fmt.Errorf("connect_to %q: the host must be a literal IP or localhost, not a name", ct)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("connect_to %q: port %q is not 1..65535", ct, port)
	}
	return nil
}
