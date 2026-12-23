package fmtcheck

// The signing manifests beside the release notes are checked here, not by
// hand: a manifest that stops naming the tag's commit, its module-zip h1:
// lines, or the owner's signing and verify commands is a manifest nobody can
// sign from. Each check below is exercised in both directions — the real
// manifests pass, and a planted one missing the very field the check looks
// for is reported — so a green run means "the manifests carry what they must",
// not "the check never looked".

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// manifest is one release tag's manifest and what it has to say.
type manifest struct {
	path     string   // relative to the module root
	tag      string   // the git tag, e.g. v0.51.0-rc.1
	commit   string   // the commit the tag names, full sha
	h1       []string // the module-zip h1: lines (Sum, GoModSum)
	product  string   // the --product the signing request names
	fileName string   // the -m file the signing request names (this manifest)
}

// manifests are the three tags that exist for plan/release-v0.51.md. Their
// h1: lines were measured, not copied: go mod download -json for each
// module@version, run in this checkout on 2026-12-16.
var manifests = []manifest{
	{
		path:     "plan/release-v0.51-manifest-v0.51.0-rc.1.md",
		tag:      "v0.51.0-rc.1",
		commit:   "7802ca126a32877073f1add77b92163954370fb0",
		h1:       []string{"h1:6VTCMu46D5f4W/UWD6aEAaDjEKa951aT/oT0ARZjm6U=", "h1:55NugC69O+Jer+8pMZhpXatYsHTe7YiPJtSqJPczVMM="},
		product:  "agentkit",
		fileName: "plan/release-v0.51-manifest-v0.51.0-rc.1.md",
	},
	{
		path:     "plan/release-v0.51-manifest-v0.51.0.md",
		tag:      "v0.51.0",
		commit:   "7802ca126a32877073f1add77b92163954370fb0",
		h1:       []string{"h1:h3YYQYoLgfzpSbPpUta67PxrubgSJX/0hle8TjDKpOo=", "h1:55NugC69O+Jer+8pMZhpXatYsHTe7YiPJtSqJPczVMM="},
		product:  "agentkit",
		fileName: "plan/release-v0.51-manifest-v0.51.0.md",
	},
	{
		path:     "plan/release-v0.51-manifest-trust-minisign-v0.51.0.md",
		tag:      "trust/minisign/v0.51.0",
		commit:   "305e133a4fcbaddb4b5f7b09852a6fbcf52bf7dd",
		h1:       []string{"h1:mLbwPwAEJL3GD/XYZ4BfKnmvSPeuckGgoDdMxpxL8z8=", "h1:ISLW5Br9vekq+tdzpB7XeqU9tnJMMxHUZ9YDbeVUfks="},
		product:  "agentkit",
		fileName: "plan/release-v0.51-manifest-trust-minisign-v0.51.0.md",
	},
}

// signingKey is the key the owner signs with, as claimed to the agent: the
// fingerprint he must confirm against his own key file, and the path his key
// is expected at. No key material is in this repository.
const (
	signingKeyID  = "3DA91297622A0607"
	signingKeyB64 = "RWQHBipilxKpPZso4UeqaeCVImrvDh1hVAn6Y2D1A4GZhwji05Nv8NvQ"
	signingKeyArg = `"$HOME/.minisign/iode-release-1.pub"` // as the commands quote it
)

// readManifest reads path under root, or reports it missing as a problem.
func readManifest(t *testing.T, root string, m manifest) (string, []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, m.path))
	if err != nil {
		return "", []string{m.path + ": not beside the release notes: " + err.Error()}
	}
	return string(b), nil
}

// manifestProblems returns what m's manifest fails to say. It is the whole
// check: both tests below are it, over the real files and over a planted one.
func manifestProblems(t *testing.T, root string, m manifest) []string {
	t.Helper()
	body, problems := readManifest(t, root, m)
	if problems != nil {
		return problems
	}
	// The tag, and the commit that tag names.
	for _, want := range []string{m.tag, m.commit} {
		if !strings.Contains(body, want) {
			problems = append(problems, m.path+": does not name "+want)
		}
	}
	// Every module-zip h1: line, verbatim.
	for _, h := range m.h1 {
		if !strings.Contains(body, h) {
			problems = append(problems, m.path+": does not name the module-zip h1: line "+h)
		}
	}
	// The owner's signing request: the product, this file, the key, the output.
	for _, want := range []string{"trust-sign request", "--product " + m.product, "-m " + m.fileName,
		"-p " + signingKeyArg, "-x " + m.fileName + ".minisig"} {
		if !strings.Contains(body, want) {
			problems = append(problems, m.path+": the signing command does not name "+want)
		}
	}
	// The verify command, the key path and the fingerprint.
	for _, want := range []string{"trust-sign verify", "-p " + signingKeyArg, "-m " + m.fileName,
		"-x " + m.fileName + ".minisig", signingKeyID, signingKeyB64} {
		if !strings.Contains(body, want) {
			problems = append(problems, m.path+": the verify command or the key does not name "+want)
		}
	}
	// The file is a well-formed markdown file: it ends in a newline.
	if !strings.HasSuffix(body, "\n") {
		problems = append(problems, m.path+": does not end in a newline")
	}
	// Every `go install` the manifest hands the owner names a version that the
	// module holding that package actually has.
	problems = append(problems, installProblems(m, body)...)
	return problems
}

// nestedModule marks a package path as belonging to github.com/iodesystems/agentkit/trust/minisign,
// which is its own module and carries its own tags.
const nestedModule = "/trust/minisign/"

// moduleVersions are the tag versions each module has. Measured 2026-12-16 with
// `go list -m` against proxy.golang.org in this checkout:
//
//	github.com/iodesystems/agentkit/trust/minisign@v0.51.0-rc.1
//	  → 404 Not Found: invalid version: unknown revision trust/minisign/v0.51.0-rc.1
//	github.com/iodesystems/agentkit/trust/minisign@v0.51.0        → resolves
//	github.com/iodesystems/agentkit@v0.51.0-rc.1                 → resolves
//
// The nested module therefore has exactly one version, and the root has two.
func moduleVersions(pkg string) []string {
	if strings.Contains(pkg, nestedModule) {
		return []string{"v0.51.0"}
	}
	return []string{"v0.51.0-rc.1", "v0.51.0"}
}

// installProblems reports every `go install <pkg>@<version>` line whose version the
// package's module does not have. It cannot resolve, and the owner finds out by
// running it: with no nested rc tag, `.../trust/minisign/cmd/trust-sign@v0.51.0-rc.1`
// resolves the version against the ROOT module, which has no such package.
func installProblems(m manifest, body string) []string {
	var problems []string
	for _, line := range strings.Split(body, "\n") {
		i := strings.Index(line, "go install ")
		if i < 0 {
			continue
		}
		spec := strings.TrimSpace(line[i+len("go install "):])
		at := strings.LastIndex(spec, "@")
		if at < 0 {
			problems = append(problems, m.path+": the go install line names no version: "+spec)
			continue
		}
		pkg, version := spec[:at], spec[at+1:]
		// An abbreviated path in prose (".../trust/minisign/cmd/trust-sign@…") is not
		// a command the owner runs; only a full module path is checked.
		if !strings.HasPrefix(pkg, "github.com/") || strings.Contains(pkg, "...") {
			continue
		}
		have := false
		for _, v := range moduleVersions(pkg) {
			if v == version {
				have = true
				break
			}
		}
		if !have {
			problems = append(problems, m.path+": the go install line asks for "+version+" of "+pkg+
				", which that module does not have (it has "+strings.Join(moduleVersions(pkg), ", ")+")")
		}
	}
	return problems
}

// TestReleaseManifestNamesTagCommitAndZipHashes is sp_1m9vpshdnf2dnkrb8mjzjs:
// a manifest sits beside the release notes and names the tag, that tag's
// commit, and the module-zip h1: lines.
func TestReleaseManifestNamesTagCommitAndZipHashes(t *testing.T) {
	root := moduleRoot(t)

	for _, m := range manifests {
		t.Run(m.tag, func(t *testing.T) {
			if problems := manifestProblems(t, root, m); len(problems) > 0 {
				t.Errorf("the manifest for %s is incomplete:\n%s", m.tag, strings.Join(problems, "\n"))
			}
			// The manifest belongs beside the notes it records.
			if !fileExists(filepath.Join(root, "plan", "release-v0.51.md")) {
				t.Errorf("plan/release-v0.51.md is gone: the manifest %s has nothing to sit beside", m.path)
			}
		})
	}

	// The check can fail: a manifest that drops one h1: line is reported, by
	// name, so a green run above is not a check that never looks.
	dir := t.TempDir()
	drop := manifests[1]
	body, _ := readManifest(t, root, drop)
	stripped := strings.Replace(body, drop.h1[0], "", 1)
	if err := os.MkdirAll(filepath.Join(dir, "plan"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, drop.path), []byte(stripped), 0o644); err != nil {
		t.Fatal(err)
	}
	problems := manifestProblems(t, dir, drop)
	if len(problems) != 1 || !strings.Contains(problems[0], drop.h1[0]) {
		t.Errorf("guard cannot fail: stripping %s from %s reported %v, want one problem naming %s",
			drop.h1[0], drop.path, problems, drop.h1[0])
	}

	// And a missing manifest is reported, not skipped.
	if problems := manifestProblems(t, dir, manifests[2]); len(problems) != 1 ||
		!strings.Contains(problems[0], "not beside the release notes") {
		t.Errorf("a manifest that is not there was not reported: %v", problems)
	}
}

// TestReleaseManifestCarriesTheOwnersSigningAndVerifyCommands is
// sp_1m9vpshdncgmh6j7r34am8: reading a manifest, the owner finds the exact
// trust-sign request command, the exact verify command, the key path and the
// key's fingerprint.
func TestReleaseManifestCarriesTheOwnersSigningAndVerifyCommands(t *testing.T) {
	root := moduleRoot(t)

	for _, m := range manifests {
		t.Run(m.tag, func(t *testing.T) {
			if problems := manifestProblems(t, root, m); len(problems) > 0 {
				t.Errorf("the owner cannot sign %s from its manifest:\n%s", m.tag, strings.Join(problems, "\n"))
			}
		})
	}

	// The check can fail on the signing side: a manifest whose request names
	// no product is reported for that, and nothing else.
	dir := t.TempDir()
	m := manifests[0]
	body, _ := readManifest(t, root, m)
	noProduct := strings.ReplaceAll(body, "--product "+m.product, "")
	if err := os.MkdirAll(filepath.Join(dir, "plan"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, m.path), []byte(noProduct), 0o644); err != nil {
		t.Fatal(err)
	}
	problems := manifestProblems(t, dir, m)
	if len(problems) != 1 || !strings.Contains(problems[0], "--product "+m.product) {
		t.Errorf("guard cannot fail: dropping --product %s from %s reported %v, want one problem naming it",
			m.product, m.path, problems)
	}

	// And on the key side: a manifest that names the fingerprint nowhere is
	// reported for the fingerprint.
	noKey := strings.ReplaceAll(body, signingKeyID, "")
	if err := os.WriteFile(filepath.Join(dir, m.path), []byte(noKey), 0o644); err != nil {
		t.Fatal(err)
	}
	problems = manifestProblems(t, dir, m)
	if len(problems) != 1 || !strings.Contains(problems[0], signingKeyID) {
		t.Errorf("guard cannot fail: dropping the fingerprint %s from %s reported %v, want one problem naming it",
			signingKeyID, m.path, problems)
	}
}

// TestReleaseManifestNamesOnlyInstallVersionsTheModuleHas and
// TestReleaseManifestsEndInANewline are the two defects this guard was sent back
// with. Each puts the defect back into a copy of a real manifest and requires it to
// be reported by name, so neither can pass against a guard that never looks.
func TestReleaseManifestNamesOnlyInstallVersionsTheModuleHas(t *testing.T) {
	root := moduleRoot(t)
	m := manifests[0] // the RC manifest: the one that carried the bad line

	// The defect as it stood: the nested module has no v0.51.0-rc.1 tag, so that
	// version resolves against the root module, which has no such package.
	bad := "go install github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign@v0.51.0-rc.1"
	body, _ := readManifest(t, root, m)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "plan"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, m.path), []byte(body+bad+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	problems := manifestProblems(t, dir, m)
	// The report names the version and the module that does not have it, so the
	// owner can see which half of the command is wrong.
	if len(problems) != 1 || !strings.Contains(problems[0], "v0.51.0-rc.1") ||
		!strings.Contains(problems[0], "trust/minisign") {
		t.Errorf("guard cannot fail: putting back %q in %s reported %v, want one problem naming the version and the module",
			bad, m.path, problems)
	}

	// The same version against the ROOT module is a version the root has, and is
	// not reported: the check is about the module holding the package, not the
	// version string alone.
	dir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir2, "plan"), 0o755); err != nil {
		t.Fatal(err)
	}
	good := strings.ReplaceAll(body+bad+"\n",
		"github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign@v0.51.0-rc.1",
		"github.com/iodesystems/agentkit@v0.51.0-rc.1")
	if err := os.WriteFile(filepath.Join(dir2, m.path), []byte(good), 0o644); err != nil {
		t.Fatal(err)
	}
	if problems := manifestProblems(t, dir2, m); len(problems) != 0 {
		t.Errorf("the root module's own v0.51.0-rc.1 was reported: %v", problems)
	}
}

func TestReleaseManifestsEndInANewline(t *testing.T) {
	root := moduleRoot(t)
	m := manifests[1]
	body, _ := readManifest(t, root, m)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "plan"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, m.path), []byte(strings.TrimSuffix(body, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	problems := manifestProblems(t, dir, m)
	if len(problems) != 1 || !strings.Contains(problems[0], "does not end in a newline") {
		t.Errorf("guard cannot fail: dropping the trailing newline from %s reported %v, want the newline problem",
			m.path, problems)
	}
}
