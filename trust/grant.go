package trust

// Run grants, ported from iodesystems/trust's grant.go byte for byte in
// what matters: the struct's field order, the canonical encoding, the
// "trust grant v1\n" domain, and the strict re-encode on parse. A grant the
// live trust server signs verifies here and the reverse
// (testdata/trust-vectors.json was produced by trust's own SignGrant).
//
// A grant is what trust signs when a run request is approved, and what
// `trust exec` on the target checks before it runs anything. Its encoding
// is canonical: encoding/json of RunGrant (fields in the struct's order, no
// spaces, no HTML escaping, nil lists as []), and nothing else is accepted:
// the verifier re-encodes what it parsed and refuses bytes that differ.
// What is signed is DomainGrant followed by those bytes, so a grant
// signature can never be read as any other kind of signature by this key.
//
// What changed from trust's: signing goes through crypto.Signer (the key
// may live in a vault or be split later); the type is RunGrant, because
// Grant is the profile grant Trust.Grant returns.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// RunGrant is a signed permission to run one script, once, on one host, as
// one user, with these arguments. Field order is the canonical order.
type RunGrant struct {
	V    int    `json:"v"`
	Kind string `json:"kind"`
	// Key is the signing key's KeyID: which pin the verifier checks the
	// signature and the scope by. Covered by the signature (v2).
	Key          string   `json:"key"`
	ID           string   `json:"id"`
	ScriptSHA256 string   `json:"script_sha256"`
	Host         string   `json:"host"`
	RunAs        string   `json:"run_as"`
	Args         []string `json:"args"`
	Secrets      []string `json:"secrets"`
	NotBefore    string   `json:"not_before"`
	NotAfter     string   `json:"not_after"`
	Nonce        string   `json:"nonce"`
}

// SecretEnvPrefix is what `trust exec` sets a run's secret NAME under in
// the script's environment, always, whatever the grant's age: the secret
// NPM is TRUST_SECRET_NPM, and NPM itself is never set. The name is fixed
// by exec, not by the grant, so no grant format carries it (iodesystems/
// trust's exec does the same). The script exports what a tool needs, in
// the text the person approves: export NPM_TOKEN="$TRUST_SECRET_NPM".
// TRUST_ is a reserved family, so no secret name can collide with it.
const SecretEnvPrefix = "TRUST_SECRET_"

// The field checks, trust's exactly.
var (
	HostNameRE   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	UserNameRE   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	SecretNameRE = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	sha256HexRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	GrantIDRE    = regexp.MustCompile(`^[0-9a-f]{16,64}$`)
)

// Limits on what a run may carry (trust's).
const (
	MaxScript  = 100 << 10 // under Linux's 128 KiB limit on one argv string (bash -c SCRIPT)
	MaxArgs    = 64
	MaxArgLen  = 4096
	MaxSecrets = 16
)

// Canonical is the grant's one encoding.
func (g RunGrant) Canonical() []byte {
	if g.Args == nil {
		g.Args = []string{}
	}
	if g.Secrets == nil {
		g.Secrets = []string{}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(g); err != nil {
		panic(err) // strings and ints only
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// A run's secret NAMES are environment variable names, and `trust exec`
// sets each only as TRUST_SECRET_<NAME> (SecretEnvPrefix): the name a
// requester picks never reaches a tool's environment, and the script
// exports what a tool needs in the text the person approves. The list
// below is the SECOND wall (Carl, secreview-4 C1): it no longer gates
// what reaches the environment, it keeps a secret from being NAMED like
// the variables a script would export it to; it errs long because no deny list of
// tool variables is ever complete (secreview-4 found thirteen that ran
// code: git's config, make's, gcc's, OpenSSL's, Go's, less's, npm's, AWS's,
// the JVM's). So a name is also a lever on what runs: BASH_ENV names a file
// bash sources before the approved script, LD_PRELOAD a library every
// program loads, PATH which `ls` it is, GCONV_PATH a module glibc loads
// on iconv. A person approving "secret BASH_ENV" approves code the script
// never shows. The names below are refused as secret names, at the ask
// (CheckRunFields, so the grant cannot be signed with one), in every
// grant a target parses (ParseRunGrant, so a grant another trust signed
// is refused too) and again in exec just before it runs: the exact names
// of the loaders, shells and interpreters that read code or search paths
// from the environment, every name exec's clean environment sets itself
// (PATH HOME USER LOGNAME SHELL LANG TRUST_GRANT), and the prefixes of
// whole families (LD_ BASH_ LC_ TRUST_ ...). The list errs long: a
// secret can always be renamed, and a name that cannot change what runs
// is all a secret needs.
var reservedEnvNames = map[string]bool{
	// exec's own environment (cleanEnv)
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true, "SHELL": true, "LANG": true,
	// shells
	"ENV": true, "IFS": true, "PS1": true, "PS2": true, "PS4": true, "SHELLOPTS": true, "BASHOPTS": true,
	"GLOBIGNORE": true, "CDPATH": true, "PROMPT_COMMAND": true, "TMPDIR": true, "PWD": true, "OLDPWD": true, "SHLVL": true,
	// the C library and the resolver
	"GCONV_PATH": true, "NLSPATH": true, "LOCPATH": true, "HOSTALIASES": true, "RESOLV_HOST_CONF": true,
	"MALLOC_CHECK_": true, "MALLOC_PERTURB_": true, "LANGUAGE": true, "TZDIR": true,
	// interpreters, by exact name: the ones their docs (python's "Command
	// line and environment", perlrun's ENVIRONMENT, ruby(1)) say load or
	// run code, or move where code is loaded from. Not a PYTHON/PERL5/RUBY
	// prefix: that refused RUBY_TOKEN and PYTHON_PACKAGE_INDEX_TOKEN,
	// ordinary secret names, for no gain.
	//   python: the path and home; a startup file; the user site (its .pth
	//   files run); the platform lib dir; a .pyc tree (a planted .pyc is
	//   run); breakpoint()'s callable and the debug build's presite are
	//   imported; a warnings filter imports its category's module (with
	//   BROWSER, the known antigravity chain); case-insensitive and
	//   unfrozen imports change what an import finds; inspect and the
	//   macOS executable change what runs after or as the script.
	"PYTHONPATH": true, "PYTHONSTARTUP": true, "PYTHONHOME": true, "PYTHONINSPECT": true, "PYTHONUSERBASE": true,
	"PYTHONEXECUTABLE": true, "PYTHONPLATLIBDIR": true, "PYTHONPYCACHEPREFIX": true, "PYTHONBREAKPOINT": true,
	"PYTHON_PRESITE": true, "PYTHONWARNINGS": true, "PYTHONCASEOK": true, "PYTHON_FROZEN_MODULES": true, "BROWSER": true,
	//   perl: the lib paths; switches (-M loads a module); the debugger's
	//   code and options; "." back on @INC; Windows' shell for system().
	"PERL5LIB": true, "PERL5OPT": true, "PERLLIB": true, "PERL5DB": true, "PERLDB_OPTS": true,
	"PERL_USE_UNSAFE_INC": true, "PERL5SHELL": true,
	//   ruby: ruby(1)'s ENVIRONMENT: switches (-r loads a file); the lib
	//   path and its prefix; -S's script path; the shell for system()
	//   (Windows). Then what ruby(1) lists that is not code (RUBY_GC_*,
	//   RUBY_THREAD_*, RUBY_YJIT_ENABLE: tuning) is left alone, except
	//   RUBY_CRASH_REPORT, whose "|cmd" form runs cmd on a crash. irb
	//   ships with ruby and evaluates IRBRC. RubyGems: GEM_HOME and
	//   GEM_PATH are where `require` finds gems (a planted gem is
	//   loaded), GEM_SPEC_CACHE the specs it trusts, GEMRC its config,
	//   and RUBYGEMS_GEMDEPS makes every ruby start-up evaluate a Gemfile,
	//   which is Ruby. Exact names again: RUBYGEMS_API_KEY is a secret.
	//   Bundler and the debug gem are families (reservedEnvPrefixes).
	"RUBYOPT": true, "RUBYLIB": true, "RUBYLIB_PREFIX": true, "RUBYPATH": true, "RUBYSHELL": true,
	"RUBY_CRASH_REPORT": true, "IRBRC": true,
	"GEM_HOME": true, "GEM_PATH": true, "GEM_SPEC_CACHE": true, "GEMRC": true, "RUBYGEMS_GEMDEPS": true,
	"NODE_OPTIONS": true, "NODE_PATH": true, "JAVA_TOOL_OPTIONS": true, "_JAVA_OPTIONS": true,
	// git: the whole GIT_ family is a prefix (reservedEnvPrefixes).
	// Editors and pagers a tool starts.
	"EDITOR": true, "VISUAL": true, "PAGER": true, "MANPAGER": true, "MANOPT": true, "FCEDIT": true,
	"SYSTEMD_PAGER": true, "SYSTEMD_EDITOR": true, "SYSTEMD_LESS": true,
	// less: an input preprocessor (LESSOPEN "|cmd %s" runs cmd), its
	// close hook, its key file, and its options ("+!cmd").
	"LESSOPEN": true, "LESSCLOSE": true, "LESSKEY": true, "LESSKEYIN": true, "LESS": true,
	// XDG_ is a family: XDG_CONFIG_HOME is where git, and many more, read
	// their config (git's core.fsmonitor runs a command).
	// make: extra makefiles read first ($(shell ...)), its flags.
	"MAKEFILES": true, "MAKEFLAGS": true, "MFLAGS": true,
	// compilers: where gcc finds as/ld/cc1 (it runs them), and the
	// compilers themselves.
	"COMPILER_PATH": true, "GCC_EXEC_PREFIX": true, "LIBRARY_PATH": true, "CPATH": true, "C_INCLUDE_PATH": true,
	"CPLUS_INCLUDE_PATH": true, "CC": true, "CXX": true, "CPP": true,
	"RUSTC": true, "RUSTC_WRAPPER": true, "RUSTDOC": true, "RUSTFLAGS": true,
	// OpenSSL: a config loads provider and engine modules (.so).
	"OPENSSL_CONF": true, "OPENSSL_MODULES": true, "OPENSSL_ENGINES": true,
	// Go: GOFLAGS -toolexec runs a program around every tool; GOENV a
	// config of the same; GOTOOLCHAIN downloads and runs another go;
	// where modules come from.
	"GOFLAGS": true, "GOENV": true, "GOTOOLCHAIN": true, "GOROOT": true, "GOPROXY": true, "GOSUMDB": true,
	"GONOSUMDB": true, "GONOSUMCHECK": true, "GOINSECURE": true, "GOPRIVATE": true, "GOEXPERIMENT": true,
	// JVM: picked up by every java start (-javaagent loads code).
	"JDK_JAVA_OPTIONS": true, "CLASSPATH": true,
	// configs that name programs to run, or the trust roots TLS checks.
	"APT_CONFIG": true, "KRB5_CONFIG": true, "KUBECONFIG": true, "AWS_CONFIG_FILE": true, "AWS_SHARED_CREDENTIALS_FILE": true,
	"DOCKER_CONFIG": true, "DOCKER_HOST": true, "GNUPGHOME": true, "SSLKEYLOGFILE": true,
	"CURL_CA_BUNDLE": true, "CURL_HOME": true, "REQUESTS_CA_BUNDLE": true, "NODE_EXTRA_CA_CERTS": true, "WGETRC": true,
}

// reservedEnvSuffixes are whole families by their end: every *_PROXY
// (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NO_PROXY, FTP_PROXY) moves where
// a tool's traffic goes.
var reservedEnvSuffixes = []string{"_PROXY"}

// reservedEnvPrefixes are whole families: the dynamic loader (LD_, and
// DYLD_ on macOS), bash (BASH_ENV, BASH_FUNC_x%%), the locale (LC_ALL
// overrides LANG), glibc's tunables, sudo's, trust's own and websign's,
// Bundler's and the Ruby debug gem's. Only true families, every member of
// which is the family's: the interpreters' names are listed exactly in
// reservedEnvNames.
//
// Bundler is a prefix, not a list, because Bundler reads EVERY BUNDLE_X
// as its config key x (bundle-config(1)): the set is open, grows with
// each release, and many members choose code. BUNDLE_GEMFILE names the
// Gemfile Bundler evaluates (Ruby), BUNDLE_PATH and BUNDLE_BIN_PATH where
// gems and binstubs come from, BUNDLE_APP_CONFIG another config file,
// BUNDLE_LOCAL__<gem> a local checkout used in place of a gem,
// BUNDLE_MIRROR__<host> another gem source. Even the credential keys
// (BUNDLE_<HOST>, the one ordinary secret shape in it) share the
// namespace with those, so no rule tells them apart reliably. A script
// that needs one exports it itself (export BUNDLE_X="$MY_SECRET"), in
// the text the person approves. BUNDLER_ (BUNDLER_VERSION picks which
// Bundler runs) is its own family, as "BUNDLE_" does not cover it.
// RUBY_DEBUG_ is the debug gem's (RUBY_DEBUG_INIT_SCRIPT runs a file,
// RUBY_DEBUG_OPEN opens a remote debugger), loaded by any app whose
// Gemfile requires it.
//
// GIT_ is git's whole namespace, as open as Bundler's: GIT_CONFIG_PARAMETERS
// and GIT_CONFIG_COUNT/KEY_n/VALUE_n set any config (core.fsmonitor,
// core.sshCommand run a command), GIT_EXTERNAL_DIFF, GIT_ASKPASS,
// GIT_PROXY_COMMAND, GIT_PAGER, GIT_EDITOR and GIT_SEQUENCE_EDITOR run
// one, GIT_TEMPLATE_DIR installs hooks on clone, GIT_DIR and
// GIT_WORK_TREE move the repository, GIT_TRACE* write files. XDG_ moves
// every XDG-reading tool's config (git's included). NPM_CONFIG_ is npm's
// config (script-shell runs every script), PIP_ pip's (an index, a config
// file), SSL_CERT_ OpenSSL's trust roots.
var reservedEnvPrefixes = []string{"LD_", "DYLD_", "BASH_", "LC_", "GLIBC_", "SUDO_", "TRUST_", "WEBSIGN_",
	"BUNDLE_", "BUNDLER_", "RUBY_DEBUG_", "GIT_", "XDG_", "NPM_CONFIG_", "PIP_", "SSL_CERT_"}

// ReservedEnvName reports whether name may not be a run's secret name
// (see reservedEnvNames): it would set a variable that changes what the
// run executes or overrides exec's own environment.
//
// A secret a tool reads under a reserved name (a Bundler credential,
// BUNDLE_GEMS__EXAMPLE__COM; anything under LD_ or BASH_) is still
// usable: give the secret a neutral name and let the script export it,
// `export BUNDLE_GEMS__EXAMPLE__COM="$GEMS_TOKEN"`. The export is then in
// the text the person approves, not a name chosen at claim time.
func ReservedEnvName(name string) bool {
	if reservedEnvNames[name] {
		return true
	}
	for _, p := range reservedEnvPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	for _, x := range reservedEnvSuffixes {
		if strings.HasSuffix(name, x) {
			return true
		}
	}
	return false
}

// CheckRunFields checks what a run request (and so its grant) may contain.
func CheckRunFields(script, host, runAs string, args, secrets []string) error {
	switch {
	case len(script) == 0 || len(script) > MaxScript:
		return fmt.Errorf("script: 1..%d bytes", MaxScript)
	case !HostNameRE.MatchString(host):
		return fmt.Errorf("host %q: a host name or address", host)
	case !UserNameRE.MatchString(runAs):
		return fmt.Errorf("run_as %q: a user name", runAs)
	case len(args) > MaxArgs:
		return fmt.Errorf("at most %d args", MaxArgs)
	case len(secrets) > MaxSecrets:
		return fmt.Errorf("at most %d secrets", MaxSecrets)
	}
	// The script and args are shown to the person who approves, byte for
	// byte: no control character but newline and tab, no Unicode format
	// character (text.go). A grant parsed here (ParseRunGrant) is held to
	// the args rule too, and trust exec to the script rule, so a request
	// signed by another trust, or stored before the rule, is refused as well.
	if err := CheckText(script); err != nil {
		return fmt.Errorf("script: %w", err)
	}
	for i, a := range args {
		if len(a) > MaxArgLen {
			return fmt.Errorf("arg %d: at most %d bytes", i+1, MaxArgLen)
		}
		if err := CheckText(a); err != nil {
			return fmt.Errorf("arg %d: %w", i+1, err)
		}
	}
	seen := map[string]bool{}
	for _, s := range secrets {
		if !SecretNameRE.MatchString(s) || seen[s] {
			return fmt.Errorf("secret %q: an environment variable name (A-Z, 0-9, _), once each", s)
		}
		if ReservedEnvName(s) {
			return fmt.Errorf("secret %q: a reserved environment variable (a loader, shell or interpreter setting, or one trust exec sets): give the secret a neutral name and have the script export it under %q", s, s)
		}
		seen[s] = true
	}
	return nil
}

// ScriptSHA256 is the hex SHA-256 of a script, as a grant names it.
func ScriptSHA256(script string) string {
	h := sha256.Sum256([]byte(script))
	return hex.EncodeToString(h[:])
}

// randomHex is n random bytes in hex.
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return hex.EncodeToString(b)
}

// SignRunGrant is the canonical bytes and their signature by s (an Ed25519
// signer: Sign(rand, DomainGrant‖canon, crypto.Hash(0))). g.Key is set to
// s's KeyID: a body always names the key that signed it.
func SignRunGrant(s crypto.Signer, g RunGrant) (canon, sig []byte, err error) {
	if pub, ok := s.Public().(ed25519.PublicKey); ok {
		g.Key = KeyID(pub)
	}
	canon = g.Canonical()
	sig, err = s.Sign(rand.Reader, append([]byte(DomainGrant), canon...), crypto.Hash(0))
	return canon, sig, err
}

// ParseRunGrant checks the signature over canon by the pin its key field
// names (ErrNotPinned when none), that canon is the canonical encoding of
// a well-formed v2 run grant, and that the grant is within that pin's
// scope (ErrOutOfScope). It checks nothing about the machine it runs on
// (trust exec does).
func ParseRunGrant(pins Pins, canon, sig []byte) (RunGrant, error) {
	var g RunGrant
	pin, err := pins.verify(ScopeRun, canon, sig)
	if err != nil {
		return g, err
	}
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return g, fmt.Errorf("the grant: %w", err)
	}
	if dec.More() || !bytes.Equal(g.Canonical(), canon) {
		return g, errors.New("the grant is not in its canonical encoding")
	}
	if g.V != 2 || g.Kind != "run" {
		return g, fmt.Errorf("the grant is v%d %q, not a v2 run grant", g.V, g.Kind)
	}
	if !GrantIDRE.MatchString(g.ID) || !sha256HexRE.MatchString(g.ScriptSHA256) || len(g.Nonce) < 32 {
		return g, errors.New("the grant's id, script_sha256 or nonce is malformed")
	}
	if _, err := time.Parse(time.RFC3339, g.NotBefore); err != nil {
		return g, errors.New("the grant's not_before is malformed")
	}
	if _, err := time.Parse(time.RFC3339, g.NotAfter); err != nil {
		return g, errors.New("the grant's not_after is malformed")
	}
	if err := CheckRunFields("x", g.Host, g.RunAs, g.Args, g.Secrets); err != nil {
		return g, fmt.Errorf("the grant: %w", err)
	}
	if err := pin.Scope.covers(g.subject()); err != nil {
		return g, fmt.Errorf("key %s: %w", g.Key, err)
	}
	return g, nil
}

// ── the legacy trust public key file (trust.pub) ──
//
// exec.json pins keys with scopes ("keys"); a deployed exec.json with no
// "keys" still loads its trust_pub file as ONE run-only pin (the power
// it had): cmd/trust/exec.go. These read and write that file.

// TrustPubHeader is the first line of a trust.pub file.
const TrustPubHeader = "# trust public key (Ed25519, base64): the legacy pin, loaded by trust exec as runs only\n"

// LastLine is the last line of s that is not empty or a # comment.
func LastLine(s string) string {
	out := ""
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = l
		}
	}
	return out
}

// PubText is pub as a trust.pub file.
func PubText(pub ed25519.PublicKey) string {
	return TrustPubHeader + base64.StdEncoding.EncodeToString(pub) + "\n"
}

// ParsePub reads a trust.pub file (PubText) or a base64 line.
func ParsePub(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(LastLine(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not an Ed25519 public key (base64, 32 bytes)")
	}
	return ed25519.PublicKey(b), nil
}
