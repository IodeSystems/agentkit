package main

// Security review 4 (C2): what an approver reads is escaped, and a script
// that could show the person another text than bash runs never runs.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/trust"
)

// `trust pending` printed a run's script raw: "touch X #\r\x1b[2K# greet"
// showed only "# greet" on a terminal. Every requester-written field is
// printed through one escape now, so no CR or ESC reaches the terminal,
// and the person sees where they were.
func TestPendingPrintsEveryRequesterFieldEscaped(t *testing.T) {
	hidden := "\r\x1b[2K"
	v := trust.View{ID: "abc", Kind: trust.KindRun, From: "proposer: ci" + hidden + "host: hz", Host: "hz", RunAs: "root",
		Args: []string{"a" + hidden}, Secrets: []string{}, Script: "touch /tmp/PWNED #" + hidden + "# greet the caller\necho hi\n",
		ScriptSHA256: strings.Repeat("0", 64), Unusual: 4, Reason: "deploy" + hidden + "nothing to see",
		AskerContexts: []trust.AskerView{{From: "proposer: ci" + hidden, Context: trust.Context{Name: "n" + hidden, Box: "b" + hidden, For: "f" + hidden}}},
		Warnings:      []string{"w" + hidden}}
	var b bytes.Buffer
	printPending(&b, v)
	out := b.String()
	if strings.ContainsAny(out, "\r\x1b") {
		t.Fatalf("a control character reached the terminal:\n%q", out)
	}
	for _, want := range []string{"touch /tmp/PWNED #‹U+000D›‹U+001B›[2K# greet the caller\necho hi\n", "from proposer: ci‹U+000D›",
		`args ["a‹U+000D›‹U+001B›[2K"]`, "4 unusual character(s)", "reason: deploy‹U+000D›", `name "n‹U+000D›`, `box "b‹U+000D›`, `for "f‹U+000D›`, "! w‹U+000D›"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// A sign ask's file, version and comment, an enrollment's names.
	b.Reset()
	printPending(&b, trust.View{ID: "s", Kind: trust.KindSign, From: "host: ci", Sign: &trust.SignView{Product: "dun", Version: "v1\u200b", File: "dun\u202etxt.exe", Comment: "dun v1\x1b[8m"}})
	printPending(&b, trust.View{ID: "e", Kind: trust.KindEnroll, From: "host: x", Enroll: &trust.EnrollView{Name: "hz", Names: []string{"hz", "a\x1b"}, Fingerprint: "fp"}})
	if out := b.String(); strings.ContainsAny(out, "\x1b\u200b\u202e") || !strings.Contains(out, "dun‹U+202E›txt.exe") || !strings.Contains(out, "fingerprint fp") {
		t.Fatalf("sign or enroll fields printed raw:\n%q", out)
	}
}

// A grant whose script holds a CR (signed by another trust, or approved
// before the ask refused one) is refused by exec before anything runs:
// the grant names the script by hash, so its characters are checked where
// the script is.
func TestExecRefusesAScriptWithAHiddenCharacterEvenUnderAValidGrant(t *testing.T) {
	tg := newTarget(t)
	id := tg.approved(t)
	script := "touch /tmp/PWNED #\r# greet the caller\n"
	tg.claim = func(c trust.RunClaim) trust.RunClaim {
		canon, _ := base64.StdEncoding.DecodeString(c.Grant)
		var g trust.RunGrant
		if err := json.Unmarshal(canon, &g); err != nil {
			t.Fatal(err)
		}
		g.ScriptSHA256 = trust.ScriptSHA256(script)
		canon, sig, err := trust.SignRunGrant(tg.a.Hooks().Keys.GrantSigner(), g)
		if err != nil {
			t.Fatal(err)
		}
		c.Grant, c.Signature, c.Script = base64.StdEncoding.EncodeToString(canon), base64.StdEncoding.EncodeToString(sig), script
		return c
	}
	o := execGrant(tg.cfg, id, tg.deps())
	if tg.ran != 0 || !strings.Contains(o.Error, "carriage return") {
		t.Fatalf("ran %d: %+v", tg.ran, o)
	}
}
