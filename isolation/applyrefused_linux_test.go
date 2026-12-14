//go:build linux

package isolation

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A profiled box's apply refusals (.git entries, links out of the tree)
// were dropped on the host with only a box.apply-refused event: an
// engine's ApplyChangesWith with OnRefused was told nothing, and one
// without it got nil, in-process and over a link alike. They now ride with
// the changes to Apply and land in CleanupReport.Refused, and a remote
// caller sees exactly what an in-process one does.
func TestAProfiledBoxsApplyRefusalsReachTheCallerRemoteAsInProcess(t *testing.T) {
	needSeccomp(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	rh := servedOver(t, h, ownerLink, ServeHostConfig{})
	hosts := map[string]Host{"local": h, "remote": rh}

	type outcome struct {
		told     []string
		reported []string
		where    string
		a        string
		err      error
	}
	run := func(t *testing.T, host Host, onRefused bool) outcome {
		t.Helper()
		work := t.TempDir()
		b, _, err := host.Acquire(WithIdentity(t.Context(), me), Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"},
			Profile: &ProfileSpec{Name: ProfileOpen}, Mounts: []Mount{{Src: work, RW: true}}})
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(work, "tree")
		if err := b.PushTree(t.Context(), dir, tarOf(t, map[string]string{"a": "1"}, nil)); err != nil {
			t.Fatal(err)
		}
		runIn(t, b, "cd "+dir+" && echo x > a && mkdir .git && echo evil > .git/config && ln -s /etc/passwd link")
		dest := t.TempDir()
		var o outcome
		opts := ApplyOptions{}
		if onRefused {
			opts.OnRefused = func(path, why string) { o.told = append(o.told, path) }
		}
		rep, err := host.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{Apply: func(_ TreeRef, r io.Reader, del []string) error {
			return ApplyChangesWith(dest, r, del, opts)
		}})
		o.err = err
		for _, r := range rep.Refused {
			o.reported = append(o.reported, r.Path)
			if r.Where != nil {
				o.where = r.Where.Dir
			}
		}
		if got, _ := os.ReadFile(filepath.Join(dest, "a")); len(got) > 0 {
			o.a = strings.TrimSpace(string(got))
		}
		if err != nil {
			// The refusal kept the box (an Apply error does); drop it.
			if _, derr := host.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{Discard: true}); derr != nil {
				t.Errorf("discard: %v", derr)
			}
		}
		if dir != o.where && o.where != "" {
			t.Errorf("Refused names tree %q, want %q", o.where, dir)
		}
		return o
	}
	names := func(ps []string) []string {
		out := slices.Clone(ps)
		for i, p := range out {
			out[i] = strings.TrimPrefix(p, "./")
		}
		slices.Sort(out)
		return out
	}

	got := map[string]outcome{}
	for name, host := range hosts {
		got[name] = run(t, host, true)
		o := got[name]
		if o.err != nil || o.a != "x" {
			t.Errorf("%s: with OnRefused: err %v, a=%q (the rest must land)", name, o.err, o.a)
		}
		told := names(o.told)
		if !slices.Contains(told, ".git/config") || !slices.Contains(told, "link") {
			t.Errorf("%s: OnRefused was told %v, want .git/config and link", name, told)
		}
		if !slices.Equal(told, names(o.reported)) {
			t.Errorf("%s: CleanupReport.Refused %v, OnRefused %v", name, o.reported, o.told)
		}
	}
	if l, r := names(got["local"].told), names(got["remote"].told); !slices.Equal(l, r) {
		t.Errorf("OnRefused: local %v, remote %v", l, r)
	}

	for name, host := range hosts {
		o := run(t, host, false)
		var re *RefusedChangesError
		if !errors.As(o.err, &re) || !errors.Is(o.err, ErrDenied) {
			t.Fatalf("%s: without OnRefused: %v, want a *RefusedChangesError", name, o.err)
		}
		var ps []string
		for _, r := range re.Refused {
			ps = append(ps, r.Path)
		}
		if !slices.Equal(names(ps), names(got[name].told)) {
			t.Errorf("%s: the error's refusals %v, want %v", name, ps, got[name].told)
		}
	}
}
