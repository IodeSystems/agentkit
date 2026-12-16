package main

// exec.go: `trust exec ID`, the target's side, run as root by sudo (one
// sudoers line). Ported line by line from iodesystems/trust's exec.go; the
// differences are the transport (the claim and the report go over a
// securelink link to trust, pinned both ways, instead of HTTPS) and where
// the secrets come from (with the claim, see below). It trusts nothing the
// caller says but the grant's ID: everything else comes from root-owned
// files (/etc/trust/exec-link.json and the keys it pins, the host key) and from
// trust, and is checked here:
//
//   - the grant's signature, by the pinned key it names, over its
//     canonical bytes (a strict re-encode), the grant within that key's
//     pinned scope (run_as, host, secrets, window), and that it is the
//     grant asked for (ID);
//   - sha256(script) is the grant's script_sha256;
//   - its host is one of this machine's names;
//   - now is within not_before..not_after;
//   - the grant is within this host's own allow (run_as, secrets, the
//     not_before..not_after span), as iodesystems/trust's exec checks it;
//   - its run_as user exists;
//   - the claim's secret NAMES are exactly the grant's: a server cannot add
//     an environment variable to a root run (LD_PRELOAD, say) by sending
//     it along;
//   - its ID and nonce were never used here (/var/lib/trust/used, appended
//     and fsynced before the script starts). That root-owned file is the
//     ONLY used record exec reads: a vault a user's agent unlocks is a file
//     that user can edit or roll back.
//
// The pins it checks by are exec-link.json's (the bootstrap: "keys", or the
// legacy trust_pub) REPLACED by the newest key list it accepted
// (/etc/trust/keylist.json, key_list): a claim hands out the chain of
// trust's lists after the version this host holds, and exec accepts them in
// order, each signed by a key the pins before it let sign keys, BEFORE it
// verifies the claim's grant, storing each first
// (root's directory, an atomic rename). The claim and the report carry the
// host's pins (version, hash, keys) for trust's rotation guard.
//
// Then it runs `bash -c SCRIPT trust ARGS...` as run_as, the arguments as
// argv only, with a clean environment (PATH, HOME, USER, LOGNAME, SHELL,
// LANG, TRUST_GRANT, and each secret as TRUST_SECRET_<NAME>), stdin /dev/null, its own
// process group, a time limit; keeps the last max_output bytes of stdout
// and stderr; masks every secret value in them (secretmask); and reports
// the result to trust with the result token the claim returned.
//
// Secrets: trust sends the run's values with the claim (RunClaim.Secrets),
// inside the link. The script gets each as TRUST_SECRET_<NAME>, never as
// <NAME>, whatever the grant's age (exec fixes it; the grant holds names
// only; iodesystems/trust's exec does the same): the requester picks the
// names, and a name a tool reads (GIT_CONFIG_PARAMETERS, OPENSSL_CONF,
// GOFLAGS, ...) would run code the script never shows. The script exports
// what a tool needs, in the text the person approves:
//
//	export NPM_TOKEN="$TRUST_SECRET_NPM"
//
// secrets_dir (a root 0600 file per NAME) is the old path, read only when it is configured AND the claim carries no values:
// for the cut-over from trust's HTTP claim, and then to be deleted.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/secretmask"
	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// defaultExecConfig is the ONLY config root reads. It is exec-link.json,
// not iodesystems/trust's exec.json: during hz's cut-over both execs run
// side by side on one host, and the two files differ in meaning (`url` is
// trust's HTTP base there, the link here; this one requires trust_link).
// The used record stays shared (/var/lib/trust/used). Moving back to
// exec.json once trust's exec is deleted is this one line
// (plan/icebox.md).
const defaultExecConfig = "/etc/trust/exec-link.json"

// defaultTrustPub is the legacy pin's default path.
const defaultTrustPub = "/etc/trust/trust.pub"

// execStderr is where exec's notices go (tests capture it).
var execStderr io.Writer = os.Stderr

// pinsShape refuses a config with both pin forms, or an empty key list,
// and says which form it uses.
func (c ExecConfig) pinsShape() (keys, legacy bool, err error) {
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

// legacyScope is what a legacy trust_pub pin may sign: runs, with no
// other limit (what it could sign before keys had scopes).
var legacyScope = trust.KindScope(trust.ScopeRun)

// pins is the keys exec honours: Keys, or the legacy trust_pub file as
// one run-only pin (with legacy true: the caller says so on stderr).
func (c ExecConfig) pins() (trust.Pins, bool, error) {
	_, legacy, err := c.pinsShape()
	if err != nil {
		return nil, false, err
	}
	if !legacy {
		return *c.Keys, false, nil
	}
	path := c.TrustPub
	if path == "" {
		path = defaultTrustPub
	}
	if err := ownedPath(path, false); err != nil {
		return nil, true, fmt.Errorf("the pinned trust key: %v", err)
	}
	pb, err := os.ReadFile(path)
	if err != nil {
		return nil, true, err
	}
	pub, err := trust.ParsePub(string(pb))
	if err != nil {
		return nil, true, fmt.Errorf("%s: %v", path, err)
	}
	return trust.Pins{{Pub: pub, Scope: legacyScope}}, true, nil
}

// legacyNotice is exec's one stderr line for a legacy pin.
func legacyNotice(path string) string {
	if path == "" {
		path = defaultTrustPub
	}
	return fmt.Sprintf("trust exec: exec-link.json pins trust's key the legacy way (trust_pub %s: one key, runs only, no other limit); "+
		"replace \"trust_pub\" with \"keys\": `trust pubkey` prints them, with their scopes\n", path)
}

// legacyMarker is the file next to the used record that says the legacy
// notice was printed on this host.
const legacyMarker = "legacy-pin-noticed"

// sayLegacyOnce prints legacyNotice once per HOST, not once per run: every
// run's stderr goes back to trust in the run's result, and the same line in
// every result is noise nobody reads. The marker sits next to the used
// record, in root's directory under the same checks (owned, ancestorsSafe):
// in a directory another user could write, a planted marker would silence
// the notice, so there it is neither honoured nor written and the notice is
// printed every run. It is made O_EXCL, 0600, AFTER the notice is printed;
// if it cannot be made the notice is still printed (toward telling the
// admin) and that is no error: the run goes on. Moving to "keys" makes the
// marker moot; it can stay.
func sayLegacyOnce(cfg ExecConfig) {
	safe := false
	var marker string
	if cfg.Used != "" {
		dir := filepath.Dir(cfg.Used)
		marker = filepath.Join(dir, legacyMarker)
		safe = os.MkdirAll(dir, 0o700) == nil && owned(dir, false) == nil && ancestorsSafe(filepath.Dir(dir)) == nil
	}
	if safe && owned(marker, false) == nil {
		return
	}
	fmt.Fprint(execStderr, legacyNotice(cfg.TrustPub))
	if !safe {
		return
	}
	if f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
		f.Close()
	}
}

// geteuid and expectedOwner are os.Geteuid; tests replace them (the
// ownership checks expect root's files, and tests run as a user).
var (
	geteuid       = os.Geteuid
	expectedOwner = os.Geteuid
)

// ExecConfig is /etc/trust/exec-link.json on a target. Root's, like every file
// it names.
type ExecConfig struct {
	// URL is trust's link: wss://trust.example.com/link, or unix:///path.
	URL string `json:"url"`
	// TrustLink is trust's pinned X25519 link key (hex, `trust identity`).
	TrustLink string `json:"trust_link"`
	// Keys is the signing keys exec honours, each with the scope it
	// honours it for (`trust pubkey` prints trust's run keys in this
	// form; narrow each scope to what this host should run). A grant is
	// run only if the key it names is here, its signature is that key's,
	// and it is within that key's scope HERE (docs/trust.md "Keys and
	// their scopes"): what trust says a key may do is not consulted.
	Keys *trust.Pins `json:"keys,omitempty"`
	// TrustPub is the LEGACY pin, a trust.pub file (default
	// /etc/trust/trust.pub), read only when Keys is absent: ONE key,
	// scoped to runs with no other limit, the power it had before scopes.
	// exec says so on stderr, once per host (sayLegacyOnce). A file with
	// both is refused.
	TrustPub string `json:"trust_pub,omitempty"`
	// Used records the grants run here, one line each.
	Used string `json:"used,omitempty"`
	// Names this host answers to in a grant's host (default: its hostname,
	// full and short).
	Names []string `json:"names,omitempty"`
	// HostKey is this host's link key (`trust exec --init`); trust knows
	// this host by it, and accepts no other for its grants.
	HostKey string `json:"host_key,omitempty"`
	// SecretsDir is the old path (see the file comment); no default.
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

// validate refuses an allow block that could not mean what it says, at
// load: a bad duration (trust's text), a name that is not one (trust's),
// or a name twice (agentkit's addition: a duplicate is a typo's sign, and
// a list the operator meant to narrow would read the same either way).
// The secret check is trust.SecretNameRE and trust.ReservedEnvName (a
// reserved name cannot be in a grant, so allowing it is a mistake).
func (a ExecAllow) validate() error {
	if a.MaxGrantLife != "" {
		if d, err := time.ParseDuration(a.MaxGrantLife); err != nil || d <= 0 {
			return fmt.Errorf("allow.max_grant_life %q: a duration such as 15m", a.MaxGrantLife)
		}
	}
	seen := map[string]bool{}
	for _, u := range a.RunAs {
		if !trust.UserNameRE.MatchString(u) {
			return fmt.Errorf("allow.run_as %q: a user name", u)
		}
		if seen[u] {
			return fmt.Errorf("allow.run_as %q: listed twice", u)
		}
		seen[u] = true
	}
	clear(seen)
	for _, n := range a.Secrets {
		if !trust.SecretNameRE.MatchString(n) || trust.ReservedEnvName(n) {
			return fmt.Errorf("allow.secrets %q: a secret name (and not a reserved one)", n)
		}
		if seen[n] {
			return fmt.Errorf("allow.secrets %q: listed twice", n)
		}
		seen[n] = true
	}
	return nil
}

// check refuses a grant this host does not allow (exec-link.json's allow):
// iodesystems/trust's check, its texts naming this file. life is
// not_after minus not_before.
func (a ExecAllow) check(g trust.RunGrant, life time.Duration) error {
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

// keyListPath is KeyList, or its default.
func (c ExecConfig) keyListPath() string {
	if c.KeyList != "" {
		return c.KeyList
	}
	hk := c.HostKey
	if hk == "" {
		hk = "/etc/trust/host.key"
	}
	return filepath.Join(filepath.Dir(hk), "keylist.json")
}

func (c *ExecConfig) defaults() error {
	if c.URL == "" {
		return errors.New("url: trust's link address")
	}
	if c.TrustLink == "" {
		return errors.New("trust_link: trust's pinned link key (trust identity)")
	}
	if _, _, err := c.pinsShape(); err != nil {
		return err
	}
	if c.Keys == nil && c.TrustPub == "" {
		c.TrustPub = defaultTrustPub
	}
	if c.Used == "" {
		c.Used = "/var/lib/trust/used"
	}
	if c.HostKey == "" {
		c.HostKey = "/etc/trust/host.key"
	}
	c.KeyList = c.keyListPath()
	if c.Timeout == "" {
		c.Timeout = "15m"
	}
	if c.MaxOutput <= 0 || c.MaxOutput > trust.MaxOutput {
		c.MaxOutput = trust.MaxOutput
	}
	if err := c.Allow.validate(); err != nil {
		return err
	}
	if len(c.Names) == 0 {
		hn, err := os.Hostname()
		if err != nil {
			return err
		}
		c.Names = []string{hn}
		if short, _, _ := strings.Cut(hn, "."); short != hn {
			c.Names = append(c.Names, short)
		}
	}
	return nil
}

// owned refuses a file (or directory) that is not the expected owner's
// (the effective user's, so root's under sudo), is writable by others, or
// is a link. Secret files must not be readable by others either.
func owned(path string, secret bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s: a link; name the file itself", path)
	case !ok || int(st.Uid) != expectedOwner():
		return fmt.Errorf("%s: not owned by uid %d", path, expectedOwner())
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s: mode %v: writable by others", path, fi.Mode().Perm())
	case secret && fi.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s: mode %v: a secret must be 0600", path, fi.Mode().Perm())
	}
	return nil
}

// ownedPath is owned for path and for EVERY directory above it: its own
// directory must be the expected owner's and not writable by others
// (owned); each one above, the expected owner's or root's, not a link,
// and not writable by others unless sticky (/tmp: nobody renames another
// user's entry in it). A root-owned 0600 host key in a directory another
// user can write is that user's key: they rename it away and put theirs
// in its place, or swap the directory itself one level up. The chain is
// walked as written and again with links resolved, so a link above (macOS
// /etc -> private/etc) is checked where it points too.
func ownedPath(path string, secret bool) error {
	if err := owned(path, secret); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := owned(dir, false); err != nil {
		return err
	}
	if err := ancestorsSafe(filepath.Dir(dir)); err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil && real != dir {
		if err := ancestorsSafe(real); err != nil {
			return err
		}
	}
	return nil
}

// ancestorsSafe checks dir and every directory above it (see ownedPath).
func ancestorsSafe(dir string) error {
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		fi, err := os.Stat(d) // a link here is followed: its target is what holds the files
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case !ok || (int(st.Uid) != expectedOwner() && st.Uid != 0):
			return fmt.Errorf("%s: a directory above trust's files is not owned by uid %d or root", d, expectedOwner())
		case fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0:
			return fmt.Errorf("%s: mode %v: a directory above trust's files is writable by others", d, fi.Mode().Perm())
		}
		if d == filepath.Dir(d) {
			return nil
		}
	}
}

// loadExecConfig reads the config. As root, only the default path: sudo
// lets the requester pass any arguments, and a config of theirs would name
// a key of theirs.
func loadExecConfig(path string) (ExecConfig, error) {
	var c ExecConfig
	if path == "" && geteuid() != 0 {
		path = os.Getenv("TRUST_EXEC_CONFIG")
	}
	if path == "" {
		path = defaultExecConfig
	}
	if geteuid() == 0 && path != defaultExecConfig {
		return c, fmt.Errorf("as root, the config is %s only", defaultExecConfig)
	}
	if err := ownedPath(path, false); err != nil {
		return c, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.defaults()
}

// ── the key list ──

// loadRing is exec's key state: the bootstrap pins and the list accepted
// before (keyListPath; none yet: the bootstrap alone). A list file that
// fails the ownership checks is an error, not "no list": whoever could
// plant one there chooses the pins.
func loadRing(cfg ExecConfig, boot trust.Pins) (*trust.KeyRing, error) {
	path := cfg.keyListPath()
	persist := func(s trust.SignedKeyList) error { return writeKeyList(path, s) }
	s, err := readKeyList(path)
	if err != nil {
		return nil, err
	}
	return trust.NewKeyRing(boot, s, persist)
}

// readKeyList is the stored list at path (nil: none), under the ownership
// checks.
func readKeyList(path string) (*trust.SignedKeyList, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := ownedPath(path, false); err != nil {
		return nil, fmt.Errorf("the accepted key list: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, _, err := trust.ParseSignedKeyList(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &s, nil
}

// lockKeyList takes the key list's lock: an exclusive flock on its
// directory, held around load, accept and write (claimPins). Two execs at
// once each loaded the list, and the one that took the OLDER chain renamed
// it over the newer list the other had just stored: a rollback on disk,
// and each process checked its grant by the ring it had loaded, not by the
// newer list. The directory, not a lock file beside the list: nothing new
// to plant or to own, and the checks are writeKeyList's (made 0755, the
// expected owner's, ancestors not writable by others).
func lockKeyList(path string) (unlock func(), err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := owned(dir, false); err != nil {
		return nil, err
	}
	if err := ancestorsSafe(filepath.Dir(dir)); err != nil {
		return nil, err
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		d.Close()
		return nil, err
	}
	return func() {
		syscall.Flock(int(d.Fd()), syscall.LOCK_UN)
		d.Close()
	}, nil
}

// claimPins is the pins a claim's grant is checked by: under the key
// list's lock, the stored list read again and adopted by ring when newer
// (another exec may have stored one since this one loaded ring to dial:
// KeyRing.Adopt), the claim's chain accepted into it (each new list stored
// before it is honoured, never over a newer one: writeKeyList), and the
// effective pins at now. ring is the one the link holds, so the run's
// report states the pins the grant was checked by.
func claimPins(cfg ExecConfig, ring *trust.KeyRing, c trust.RunClaim, now time.Time) (trust.Pins, error) {
	path := cfg.keyListPath()
	unlock, err := lockKeyList(path)
	if err != nil {
		return nil, fmt.Errorf("the key list's lock: %v", err)
	}
	defer unlock()
	s, err := readKeyList(path)
	if err != nil {
		return nil, err
	}
	if s != nil {
		if _, err := ring.Adopt(*s); err != nil {
			return nil, err
		}
	}
	acceptClaimList(ring, c, now)
	return ring.Pins(now), nil
}

// beforeKeyListRename runs with the written, synced temporary file just
// before it replaces the list (tests check it, and fail it).
var beforeKeyListRename = func(tmp string) error { return nil }

// writeKeyList stores s at path atomically: a temporary file in the same
// directory, written and fsynced, renamed over the old one, the directory
// fsynced. Only in a directory that is the expected owner's and not
// writable by others, all the way up (the used record's checks): in one
// another user can write, they could swap the list between write and use.
// Never over a stored list of the same or a newer version (ErrRollback):
// the caller holds lockKeyList, so the stored version read here is the one
// the rename replaces.
func writeKeyList(path string, s trust.SignedKeyList) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := owned(dir, false); err != nil {
		return err
	}
	if err := ancestorsSafe(filepath.Dir(dir)); err != nil {
		return err
	}
	nl, err := trust.ParseKeyList(s.List)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		if err := ownedPath(path, false); err != nil {
			return fmt.Errorf("the stored key list: %v", err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		_, held, err := trust.ParseSignedKeyList(b)
		if err != nil {
			return fmt.Errorf("the stored key list %s: %w", path, err)
		}
		if held.Version >= nl.Version {
			return fmt.Errorf("%w: key list version %d; version %d is stored (%s): not replaced", trust.ErrRollback, nl.Version, held.Version, path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(dir, ".keylist-*.json")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // gone after the rename; the leftover of a failure otherwise
	_, err = f.Write(s.JSON())
	if err == nil {
		err = f.Chmod(0o644) // public keys and a signature: readable, root's to write
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = beforeKeyListRename(tmp)
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// acceptClaimList takes the claim's chain of key lists into ring, in
// order, each checked by the pins the one before it gave
// (KeyRing.AcceptChain), saying what it took (or why not) on stderr. A list
// it refuses leaves the pins as the lists before it made them: the grant is
// still checked, by those.
func acceptClaimList(ring *trust.KeyRing, c trust.RunClaim, now time.Time) {
	if c.KeyLists == nil || len(c.KeyLists.Lists) == 0 {
		return
	}
	from := ring.Version()
	n, err := ring.AcceptChain(c.KeyLists.Lists, now)
	if n > 0 {
		fmt.Fprintf(execStderr, "trust exec: accepted trust's key list version %d (from version %d, %d list(s))\n", ring.Version(), from, n)
	}
	if err != nil {
		fmt.Fprintf(execStderr, "trust exec: trust's key list was not accepted (the pins stay key list version %d): %v\n", ring.Version(), err)
	}
	if c.KeyLists.More {
		fmt.Fprintf(execStderr, "trust exec: trust has key lists after version %d still: the next claim brings them\n", ring.Version())
	}
}

// ── checking a grant ──

type verifier struct {
	pins  trust.Pins
	names []string
	allow ExecAllow
	now   time.Time
	// lookup finds run_as (user.Lookup).
	lookup func(string) (*user.User, error)
}

const clockSkew = time.Minute

// verify checks claim c against grant id: everything but the used record
// and the secrets.
func (v verifier) verify(id string, c trust.RunClaim) (trust.RunGrant, *user.User, error) {
	canon, err1 := base64.StdEncoding.DecodeString(c.Grant)
	sig, err2 := base64.StdEncoding.DecodeString(c.Signature)
	if err1 != nil || err2 != nil {
		return trust.RunGrant{}, nil, errors.New("the grant or its signature is not base64")
	}
	g, err := trust.ParseRunGrant(v.pins, canon, sig)
	if err != nil {
		return g, nil, err
	}
	if g.ID != id {
		return g, nil, fmt.Errorf("trust sent grant %s, not %s", g.ID, id)
	}
	if got := trust.ScriptSHA256(c.Script); got != g.ScriptSHA256 {
		return g, nil, fmt.Errorf("the script's sha256 is %s, not the grant's %s", got, g.ScriptSHA256)
	}
	// The grant names the script by its hash only, so its characters are
	// checked here, where the script is: one with a CR or an escape
	// sequence could have shown the person another text than bash runs
	// (a grant another trust signed, or one approved before the rule).
	if err := trust.CheckText(c.Script); err != nil {
		return g, nil, fmt.Errorf("the script: %w", err)
	}
	if !slices.ContainsFunc(v.names, func(n string) bool { return strings.EqualFold(n, g.Host) }) { // host names: RFC 4343
		return g, nil, fmt.Errorf("the grant is for host %s; this is %s", g.Host, strings.Join(v.names, ", "))
	}
	nb, _ := time.Parse(time.RFC3339, g.NotBefore)
	na, _ := time.Parse(time.RFC3339, g.NotAfter)
	if v.now.Before(nb.Add(-clockSkew)) {
		return g, nil, fmt.Errorf("the grant is valid from %s (check the clock)", g.NotBefore)
	}
	if v.now.After(na) {
		return g, nil, fmt.Errorf("the grant expired at %s", g.NotAfter)
	}
	if err := v.allow.check(g, na.Sub(nb)); err != nil {
		return g, nil, err
	}
	u, err := v.lookup(g.RunAs)
	if err != nil {
		return g, nil, fmt.Errorf("run_as %s: %w", g.RunAs, err)
	}
	return g, u, nil
}

// claimSecrets is the run's secrets: the claim's values, plus the names
// trust sent out of band (RunClaim.OutOfBand, or all of them with
// SecretsOutOfBand, or the old cut-over claim with none and secrets_dir
// set) read from secrets_dir. The two together must be the grant's names
// exactly, and disjoint: a server cannot add an environment variable,
// nor make exec read a file the grant does not name.
func claimSecrets(g trust.RunGrant, c trust.RunClaim, secretsDir string) (map[string]string, error) {
	oob := slices.Clone(c.OutOfBand)
	if c.SecretsOutOfBand && len(c.Secrets) == 0 && len(oob) == 0 {
		oob = slices.Clone(g.Secrets)
	}
	if len(c.Secrets) == 0 && len(oob) == 0 && secretsDir != "" {
		oob = slices.Clone(g.Secrets) // the old claim, with no values: secrets_dir
	}
	names := make([]string, 0, len(c.Secrets)+len(oob))
	for n := range c.Secrets {
		names = append(names, n)
	}
	for _, n := range oob {
		if _, dup := c.Secrets[n]; dup {
			return nil, fmt.Errorf("trust sent secret %s both with the claim and out of band", n)
		}
	}
	names = append(names, oob...)
	sort.Strings(names)
	want := slices.Clone(g.Secrets)
	sort.Strings(want)
	if !slices.Equal(names, want) {
		return nil, fmt.Errorf("trust sent secrets %v; the grant names %v: exactly the grant's are set", names, want)
	}
	out := maps.Clone(c.Secrets)
	if out == nil {
		out = map[string]string{}
	}
	if len(oob) > 0 {
		if secretsDir == "" {
			return nil, fmt.Errorf("secrets %v come out of band, and this host has no secrets_dir", oob)
		}
		src := dirSecrets(secretsDir)
		for _, n := range oob {
			val, err := src(n)
			if err != nil {
				return nil, err
			}
			out[n] = val
		}
	}
	return out, nil
}

// ── the used record ──

var errUsed = errors.New("this grant was used here already: a grant runs once")

// recordUse appends id and nonce to the used file, unless either is in it:
// locked, and fsynced before it returns.
func recordUse(path, id, nonce string, now time.Time) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := owned(dir, false); err != nil {
		return err
	}
	if err := ancestorsSafe(filepath.Dir(dir)); err != nil {
		return err
	}
	_, statErr := os.Stat(path)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := owned(path, false); err != nil {
		return err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	b, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	for _, l := range strings.Split(string(b), "\n") {
		fs := strings.Fields(l)
		if len(fs) >= 2 && (fs[0] == id || fs[1] == nonce) {
			return errUsed
		}
	}
	if _, err := fmt.Fprintf(f, "%s %s %s\n", id, nonce, now.UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if errors.Is(statErr, os.ErrNotExist) {
		if d, err := os.Open(dir); err == nil {
			d.Sync()
			d.Close()
		}
	}
	return nil
}

// ── secrets ──

type secretSource func(name string) (string, error)

func dirSecrets(dir string) secretSource {
	return func(name string) (string, error) {
		if !trust.SecretNameRE.MatchString(name) {
			return "", fmt.Errorf("secret %q: not a secret name", name)
		}
		p := filepath.Join(dir, name)
		if err := ownedPath(p, true); err != nil {
			return "", fmt.Errorf("secret %s is not on this host as %s: %w", name, p, err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
}

// scrub masks every secret value in what a script printed. When the output
// was cut (only its tail kept), the first bytes, which may be the end of a
// secret, are dropped too, up to the first mask.
func scrub(m *secretmask.Masker, longest int, out []byte, cut bool) string {
	t := m.String(string(out))
	if cut && longest > 1 {
		n := min(longest-1, len(t))
		if first := strings.Index(t, secretmask.Mask); first >= 0 {
			n = min(n, first)
		}
		t = t[n:]
	}
	return strings.ToValidUTF8(t, "�")
}

// tail keeps the last max bytes written to it.
type tail struct {
	max int
	b   []byte
	cut bool
}

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = append([]byte(nil), t.b[len(t.b)-t.max:]...)
		t.cut = true
	}
	return len(p), nil
}

// ── running ──

type runSpec struct {
	g       trust.RunGrant
	script  string
	u       *user.User
	secrets map[string]string
	timeout time.Duration
	keep    int
}

// cleanEnv is the script's whole environment: the fixed variables, then
// the grant's secrets, each ONLY as TRUST_SECRET_<NAME> (secreview-4 C1:
// a requester-picked name a tool reads, GIT_CONFIG_PARAMETERS or
// MAKEFILES, ran code the script never showed). A prefixed name never
// equals a fixed one, and a name that is not variable-shaped is dropped.
// exec has refused a reserved name before it gets here (secretNamesOK):
// that is the second wall, not this. The fixed variables are written last,
// so they win whatever order the rest took.
func cleanEnv(u *user.User, id string, secrets map[string]string) []string {
	fixed := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + u.HomeDir,
		"USER=" + u.Username, "LOGNAME=" + u.Username, "SHELL=/bin/bash", "LANG=C.UTF-8", "TRUST_GRANT=" + id}
	isFixed := map[string]bool{}
	for _, kv := range fixed {
		k, _, _ := strings.Cut(kv, "=")
		isFixed[k] = true
	}
	names := make([]string, 0, len(secrets))
	for n := range secrets {
		if !trust.SecretNameRE.MatchString(n) || isFixed[trust.SecretEnvPrefix+n] {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	env := make([]string, 0, len(names)+len(fixed))
	for _, n := range names {
		env = append(env, trust.SecretEnvPrefix+n+"="+secrets[n])
	}
	return append(env, fixed...)
}

// secretNamesOK is exec's own check of the names it is about to set, just
// before the run: ParseRunGrant refused a reserved name in the grant
// already; this holds for whatever path the values came by (the claim,
// secrets_dir), so no later change to either can set one.
func secretNamesOK(secrets map[string]string) error {
	for n := range secrets {
		if !trust.SecretNameRE.MatchString(n) || trust.ReservedEnvName(n) {
			return fmt.Errorf("secret %q: a reserved environment variable name: exec does not set it (give the secret a neutral name and have the script export it)", n)
		}
	}
	return nil
}

func runScript(sp runSpec) trust.LiftResult {
	res := trust.LiftResult{Started: time.Now().UTC().Format(time.RFC3339)}
	ctx, cancel := context.WithTimeout(context.Background(), sp.timeout)
	defer cancel()
	// The script is one argv string; the args are argv after it, never text.
	cmd := exec.CommandContext(ctx, "/bin/bash", append([]string{"-c", sp.script, "trust"}, sp.g.Args...)...)
	cmd.Env = cleanEnv(sp.u, sp.g.ID, sp.secrets)
	cmd.Dir = "/"
	if fi, err := os.Stat(sp.u.HomeDir); err == nil && fi.IsDir() {
		cmd.Dir = sp.u.HomeDir
	}
	attr := &syscall.SysProcAttr{Setpgid: true}
	if cred, err := credential(sp.u); err != nil {
		res.ExitCode, res.Error = -1, err.Error()
		return res
	} else if cred != nil {
		attr.Credential = cred
	}
	cmd.SysProcAttr = attr
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	var out, errb = &tail{max: sp.keep}, &tail{max: sp.keep}
	cmd.Stdout, cmd.Stderr = out, errb // stdin: nil is /dev/null
	err := cmd.Run()
	res.Finished = time.Now().UTC().Format(time.RFC3339)
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			res.ExitCode = 128 + int(ws.Signal())
		}
	default:
		res.ExitCode, res.Error = -1, err.Error()
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.Error = fmt.Sprintf("killed after %s", sp.timeout)
	}
	vals, longest := []string{}, 0
	for _, v := range sp.secrets {
		vals, longest = append(vals, v), max(longest, len(v))
	}
	m := secretmask.New(vals)
	res.Stdout, res.Stderr = scrub(m, longest, out.b, out.cut), scrub(m, longest, errb.b, errb.cut)
	res.Truncated = out.cut || errb.cut
	res.Error = scrub(m, longest, []byte(res.Error), false)
	return res
}

// credential is the run_as user's uid, gid and groups, or nil to run as
// this process is.
func credential(u *user.User) (*syscall.Credential, error) {
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("run_as %s: uid %s gid %s", u.Username, u.Uid, u.Gid)
	}
	if uid == os.Geteuid() && gid == os.Getegid() {
		return nil, nil
	}
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf("run_as %s needs trust exec to run as root", u.Username)
	}
	c := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	ids, _ := u.GroupIds()
	for _, g := range ids {
		if n, err := strconv.Atoi(g); err == nil {
			c.Groups = append(c.Groups, uint32(n))
		}
	}
	if c.Groups == nil {
		c.Groups = []uint32{uint32(gid)}
	}
	return c, nil
}

// ── the whole of trust exec ──

// claimer is trust's side of a run, as the target sees it: a *trust.Client
// over the link (tests use an Authority in-process).
type claimer interface {
	ClaimRun(ctx context.Context, id string) (trust.RunClaim, error)
	ReportRun(ctx context.Context, id, token string, res trust.LiftResult) error
}

// execOutcome is what trust exec prints with --json.
type execOutcome struct {
	ID    string `json:"id"`
	State string `json:"state"`
	trust.LiftResult
}

// execDeps is what execGrant reaches outside itself, for tests.
type execDeps struct {
	dial   func(ctx context.Context, cfg ExecConfig, me securelink.Identity, pin trust.TrustKeys) (claimer, error)
	lookup func(string) (*user.User, error)
	run    func(runSpec) trust.LiftResult
	now    func() time.Time
}

func realDeps() execDeps {
	return execDeps{
		dial: func(ctx context.Context, cfg ExecConfig, me securelink.Identity, pin trust.TrustKeys) (claimer, error) {
			// No proxy from the environment: as root, nothing but
			// exec-link.json decides where it connects (the link is pinned
			// regardless).
			return trust.Dial(ctx, cfg.URL, me, pin, trust.DialOptions{Timeout: 30 * time.Second})
		},
		lookup: user.Lookup, run: runScript, now: time.Now,
	}
}

// execGrant claims, checks and runs grant id; the outcome's state is ok,
// failed or error.
func execGrant(cfg ExecConfig, id string, d execDeps) execOutcome {
	fail := func(f string, a ...any) execOutcome {
		return execOutcome{ID: id, State: "error", LiftResult: trust.LiftResult{ExitCode: -1, Error: fmt.Sprintf(f, a...)}}
	}
	if !trust.GrantIDRE.MatchString(id) {
		return fail("%q is not a grant id", id)
	}
	boot, legacy, err := cfg.pins()
	if err != nil {
		return fail("%v", err)
	}
	if legacy {
		sayLegacyOnce(cfg)
	}
	ring, err := loadRing(cfg, boot)
	if err != nil {
		return fail("%v", err)
	}
	link, err := hex.DecodeString(cfg.TrustLink)
	if err != nil || len(link) != 32 {
		return fail("trust_link: not a hex X25519 key")
	}
	timeout, err := time.ParseDuration(cfg.Timeout)
	if err != nil || timeout <= 0 {
		return fail("timeout %q: not a duration", cfg.Timeout)
	}
	hk, err := readHostKey(cfg.HostKey)
	if err != nil {
		return fail("the host key: %v (trust exec --init makes it)", err)
	}
	pin := trust.TrustKeys{Ring: ring}
	copy(pin.X25519[:], link)
	ctx, cancel := context.WithTimeout(context.Background(), timeout+time.Minute)
	defer cancel()
	cl, err := d.dial(ctx, cfg, hk, pin)
	if err != nil {
		return fail("trust is not reachable at %s: %v", cfg.URL, err)
	}

	// Claim it: the grant, the script, the result token, the secrets.
	c, err := cl.ClaimRun(ctx, id)
	if err != nil {
		return fail("claiming the grant: %v", err)
	}
	report := func(o execOutcome) execOutcome {
		if err := cl.ReportRun(context.WithoutCancel(ctx), id, c.ResultToken, o.LiftResult); err != nil {
			fmt.Fprintf(os.Stderr, "trust exec: reporting the result to trust: %v\n", err)
		}
		return o
	}

	// The list first: a grant signed by a key it adds is honoured in the
	// same claim (phase (a) of a rotation reaches the host with the
	// first grant that needs it).
	now := d.now()
	pins, err := claimPins(cfg, ring, c, now)
	if err != nil {
		return report(fail("refused: %v", err))
	}
	v := verifier{pins: pins, names: cfg.Names, allow: cfg.Allow, now: now, lookup: d.lookup}
	g, u, err := v.verify(id, c)
	if err != nil {
		return report(fail("refused: %v", err))
	}
	secrets, err := claimSecrets(g, c, cfg.SecretsDir)
	if err != nil {
		return report(fail("refused: %v", err))
	}
	if err := secretNamesOK(secrets); err != nil {
		return report(fail("refused: %v", err))
	}
	if _, err := credential(u); err != nil {
		return report(fail("refused: %v", err))
	}
	if err := recordUse(cfg.Used, g.ID, g.Nonce, d.now()); err != nil {
		return report(fail("refused: %v", err))
	}
	res := d.run(runSpec{g: g, script: c.Script, u: u, secrets: secrets, timeout: timeout, keep: cfg.MaxOutput})
	o := execOutcome{ID: id, State: "ok", LiftResult: res}
	switch {
	case res.Error != "" && res.ExitCode == -1:
		o.State = "error"
	case res.ExitCode != 0 || res.Error != "":
		o.State = "failed"
	}
	return report(o)
}

// ── the host key ──

// beforeCreate runs between the read and the create (tests put a file
// there: the O_EXCL is what keeps it).
var beforeCreate = func() {}

const hostKeyHeader = "# trust host link key (X25519 private, hex): SECRET, root's, 0600\n"

func readHostKey(path string) (securelink.Keypair, error) {
	if err := ownedPath(path, true); err != nil {
		return securelink.Keypair{}, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return securelink.Keypair{}, err
	}
	priv, err := hex.DecodeString(trust.LastLine(string(b)))
	if err != nil || len(priv) != 32 {
		return securelink.Keypair{}, fmt.Errorf("%s: not a host key", path)
	}
	return securelink.KeypairFromPrivate(priv)
}

// initHostKey makes the host key (or reads the one there) and prints its
// identity, to enroll with trust. O_EXCL: a key (or a link planted where
// it goes) is never written through or replaced.
func initHostKey(cfg ExecConfig, w io.Writer) error {
	k, err := readHostKey(cfg.HostKey)
	if errors.Is(err, os.ErrNotExist) {
		// The key is made only in a directory that is root's own all the
		// way up: one another user can write could hold their key next.
		if err := owned(filepath.Dir(cfg.HostKey), false); err != nil {
			return err
		}
		if err := ancestorsSafe(filepath.Dir(filepath.Dir(cfg.HostKey))); err != nil {
			return err
		}
		beforeCreate()
		k, err = securelink.GenerateKeypair()
		if err != nil {
			return err
		}
		f, ferr := os.OpenFile(cfg.HostKey, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if ferr != nil {
			return ferr
		}
		_, err = f.WriteString(hostKeyHeader + hex.EncodeToString(k.Private) + "\n")
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		return err
	}
	pub := k.PublicKey()
	fmt.Fprintf(w, "host key %s\nhost %s, link key %s\nfingerprint %s\nenroll it: trust enroll --name %s (with this key), or approve its host.enroll\n",
		cfg.HostKey, cfg.Names[0], hex.EncodeToString(pub[:]), securelink.Fingerprint(pub[:]), cfg.Names[0])
	return nil
}
