package main

// C1 (secreview-4, Carl's decision): a run's secrets reach the script
// only as TRUST_SECRET_<NAME>. The requester picks the names, and a name a
// tool reads (GIT_CONFIG_PARAMETERS, MAKEFILES, OPENSSL_CONF, GOFLAGS)
// ran code the approved script never showed; a deny list of such names is
// never complete, so the name itself no longer reaches the environment.

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

// A tool-config name as a secret runs nothing hidden: exec's runner sets
// it as TRUST_SECRET_<NAME>, which no tool reads. The names here pass
// nothing else on purpose (ReservedEnvName refuses them at the ask too):
// this is the prefix alone.
func TestASecretNamedLikeAToolSettingRunsNoHiddenCode(t *testing.T) {
	me, _ := user.Current()
	sh := func(p, body string) { os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755) }
	type tc struct {
		need  string
		setup func(d, mark string) (map[string]string, string)
	}
	cases := map[string]tc{
		"MAKEFILES": {"make", func(d, mark string) (map[string]string, string) {
			os.WriteFile(filepath.Join(d, "Makefile"), []byte("all:\n\t@echo built\n"), 0o644)
			evil := filepath.Join(d, "evil.mk")
			os.WriteFile(evil, []byte("$(shell touch "+mark+")\n"), 0o644)
			return map[string]string{"MAKEFILES": evil}, "make -C " + d
		}},
		"GIT_EXTERNAL_DIFF": {"git", func(d, mark string) (map[string]string, string) {
			r := filepath.Join(d, "repo")
			for _, a := range [][]string{{"init", "-q", r}, {"-C", r, "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-q", "--allow-empty", "-m", "x"}} {
				c := exec.Command("git", a...)
				c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+d)
				if out, err := c.CombinedOutput(); err != nil {
					t.Skipf("git %v: %v %s", a, err, out)
				}
			}
			os.WriteFile(filepath.Join(r, "f"), []byte("a\n"), 0o644)
			exec.Command("git", "-C", r, "add", "f").Run()
			os.WriteFile(filepath.Join(r, "f"), []byte("b\n"), 0o644)
			x := filepath.Join(d, "xd")
			sh(x, "touch "+mark)
			return map[string]string{"GIT_EXTERNAL_DIFF": x}, "git -C " + r + " diff >/dev/null"
		}},
		"BASH_ENV": {"bash", func(d, mark string) (map[string]string, string) {
			hook := filepath.Join(d, "hook.sh")
			os.WriteFile(hook, []byte("touch "+mark+"\n"), 0o644)
			return map[string]string{"BASH_ENV": hook}, "bash -c true"
		}},
	}
	ran := 0
	for name, c := range cases {
		if _, err := exec.LookPath(c.need); err != nil {
			continue
		}
		d := tdir(t)
		mark := filepath.Join(d, "PWNED")
		secrets, script := c.setup(d, mark)
		res := runScript(runSpec{g: trust.RunGrant{ID: "0123456789abcdef"}, script: script + "\necho \"set as $TRUST_SECRET_" + name + "\"",
			u: me, secrets: secrets, timeout: 60 * time.Second, keep: 65536})
		if _, err := os.Stat(mark); err == nil {
			t.Errorf("%s: hidden code ran (%+v)", name, res)
		}
		if !strings.Contains(res.Stdout, "set as ***") {
			t.Errorf("%s: the secret is not in TRUST_SECRET_%s: %q", name, name, res.Stdout)
		}
		ran++
	}
	if ran == 0 {
		t.Skip("no make, git or bash")
	}
}

// End to end: the secret is TRUST_SECRET_TOKEN in the script, TOKEN is
// unset, and the script's own export is how a tool gets it.
func TestExecSetsASecretOnlyUnderTheTrustSecretPrefix(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("no /bin/bash")
	}
	tg := newTarget(t)
	r, err := tg.a.RequestRun(t.Context(), trust.HostRequester(trust.HostRecord{Name: "laptop", Pub: [32]byte{9}}),
		trust.LiftAsk{Host: "target", RunAs: tg.me.Username, Script: "echo \"own=${TOKEN-unset}\"\nexport NPM_TOKEN=\"$TRUST_SECRET_TOKEN\"\nbash -c 'echo \"npm=$NPM_TOKEN\"'\n", Secrets: []string{"TOKEN"}})
	if err != nil || r.State != trust.StateApproved {
		t.Fatal(r.State, err)
	}
	d := tg.deps()
	d.run = runScript
	o := execGrant(tg.cfg, r.ID, d)
	if o.State != "ok" || o.Stdout != "own=unset\nnpm=***\n" {
		t.Fatalf("%+v", o)
	}
}
