package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

// The names iodesystems/trust and secreview-3 listed: every one is refused
// as a run's secret name, exact or by its family's prefix.
var mustReserve = []string{
	"PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "ENV", "IFS", "PS4", "SHELLOPTS", "BASHOPTS", "GLOBIGNORE",
	"CDPATH", "PROMPT_COMMAND", "TMPDIR", "GCONV_PATH", "NLSPATH", "LOCPATH", "HOSTALIASES", "RESOLV_HOST_CONF",
	"MALLOC_CHECK_", "PYTHONPATH", "PYTHONSTARTUP", "PERL5LIB", "PERL5OPT", "RUBYOPT", "RUBYLIB", "NODE_OPTIONS",
	"GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "BASH_ENV", "BASH_FUNC_X", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
	"LC_ALL", "TRUST_GRANT", "TRUST_SOCKET", "WEBSIGN_TOKEN", "SUDO_ASKPASS", "GLIBC_TUNABLES", "DYLD_INSERT_LIBRARIES",
	"PYTHONHOME", "PYTHONINSPECT", "PYTHONUSERBASE", "PYTHONEXECUTABLE", "PERLLIB", "PERL5DB", "RUBYSHELL",
	"PYTHONPLATLIBDIR", "PYTHONPYCACHEPREFIX", "PYTHONBREAKPOINT", "PYTHONWARNINGS", "PERL_USE_UNSAFE_INC", "RUBYPATH",
	// round 3: ruby(1), RubyGems, Bundler (a family), the debug gem
	"RUBYLIB_PREFIX", "RUBY_CRASH_REPORT", "IRBRC", "GEM_HOME", "GEM_PATH", "GEM_SPEC_CACHE", "GEMRC", "RUBYGEMS_GEMDEPS",
	"BUNDLE_GEMFILE", "BUNDLE_PATH", "BUNDLE_BIN_PATH", "BUNDLE_APP_CONFIG", "BUNDLE_LOCAL__RACK", "BUNDLE_MIRROR__RUBYGEMS__ORG",
	"BUNDLE_RUBYGEMS__PKG__GITHUB__COM", "BUNDLER_VERSION", "RUBY_DEBUG_INIT_SCRIPT", "RUBY_DEBUG_OPEN",
}

func TestARunCannotNameALoaderShellOrExecVariableAsASecret(t *testing.T) {
	for _, n := range mustReserve {
		if !ReservedEnvName(n) {
			t.Errorf("%s is not reserved", n)
		}
		if err := CheckRunFields("echo", "h", "u", nil, []string{n}); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("CheckRunFields took secret %s: %v", n, err)
		}
	}
	for _, n := range []string{"TOKEN", "NPM", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "DB_PASSWORD"} {
		if err := CheckRunFields("echo", "h", "u", nil, []string{n}); err != nil {
			t.Errorf("%s refused: %v", n, err)
		}
	}
}

// The interpreters are reserved by their loaders' exact names, not by a
// PYTHON/PERL5/RUBY prefix that took ordinary secret names with them.
func TestASecretNamedLikeAnInterpreterButNotItsLoaderIsAllowed(t *testing.T) {
	for _, n := range []string{"RUBY_TOKEN", "PYTHON_PACKAGE_INDEX_TOKEN", "PERL5_CPAN_TOKEN", "PYTHONISTA_KEY", "RUBYGEMS_API_KEY",
		"GEMFURY_TOKEN", "RUBY_GC_HEAP_INIT_SLOTS", "BUNDLED_TOKEN"} {
		if err := CheckRunFields("echo", "h", "u", nil, []string{n}); err != nil {
			t.Errorf("%s refused: %v", n, err)
		}
	}
}

// A grant another signer made with a reserved name (iodesystems/trust's,
// before it checked) is refused where every target parses it.
func TestAGrantSignedWithBashEnvIsRefusedByTheParser(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := RunGrant{V: 2, Kind: "run", ID: "0123456789abcdef", ScriptSHA256: ScriptSHA256("echo"), Host: "h", RunAs: "u",
		Secrets: []string{"BASH_ENV"}, NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2026-01-01T00:10:00Z", Nonce: randomHex(16)}
	canon, sig, err := SignRunGrant(priv, g)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRunGrant(pinAll(pub), canon, sig); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("a signed grant with secret BASH_ENV parsed: %v", err)
	}
}

// secreview-4 C1: the names that ran code from an approved script through
// a tool's own environment are reserved (the second wall: exec sets a
// secret only as TRUST_SECRET_<NAME>), and ordinary names are not.
func TestToolConfigNamesAreReserved(t *testing.T) {
	for _, n := range []string{"GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_DIR",
		"GIT_WORK_TREE", "GIT_ASKPASS", "GIT_PROXY_COMMAND", "GIT_PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_TRACE",
		"GIT_TRACE_PACKET", "GIT_EXTERNAL_DIFF", "GIT_TEMPLATE_DIR", "XDG_CONFIG_HOME", "MAKEFILES", "MAKEFLAGS", "COMPILER_PATH",
		"GCC_EXEC_PREFIX", "OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES", "GOFLAGS", "GOENV", "GOTOOLCHAIN", "LESSOPEN",
		"LESSKEY", "MANPAGER", "SYSTEMD_PAGER", "SYSTEMD_EDITOR", "FCEDIT", "NPM_CONFIG_SCRIPT_SHELL", "APT_CONFIG", "KRB5_CONFIG",
		"KUBECONFIG", "AWS_CONFIG_FILE", "JDK_JAVA_OPTIONS", "JAVA_TOOL_OPTIONS", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
		"REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "GNUPGHOME", "SSLKEYLOGFILE",
		"TRUST_SECRET_X"} {
		if !ReservedEnvName(n) {
			t.Errorf("%s is not reserved", n)
		}
	}
	for _, n := range []string{"NPM", "NPM_TOKEN", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "PROXY_PASSWORD", "GO_TOKEN"} {
		if ReservedEnvName(n) {
			t.Errorf("%s is reserved", n)
		}
	}
}
