package isolation

// The box agent's half of box resources (design §4b): delivering a
// resource's facts into the box, knowing which execs got them, and taking
// them back. The host agent runs the providers; it tells the box agent
// "res.set" (deliver) and "res.unset" (take back) over the link, which
// only it holds (agent.go). A client never reaches these methods: a
// host's handle server (hostwire.go) serves the Box interface, not the box
// agent's own calls.
//
// What a delivery does:
//
//   - every exec started AFTER it gets the facts' Env and Secrets, after
//     the box's env and before the exec's own (ResourceFacts.AppliesTo);
//     jobs already running keep theirs;
//   - every Secrets value joins the box's masker: masked (in the forms
//     mask.go names) in every exec's output from then on, the ones already
//     running included (a job that reads the facts file and prints it),
//     and in the box's record, like ExecSpec.Secrets;
//   - the FACTS FILE: $ISOLATION_RESOURCES (fixed at box start, in every
//     exec's env) is a 0700 directory on the box's tmpfs, and the agent
//     writes <name>.env (Env, KEY=value lines) and <name>.secrets.env (the
//     Secrets, which is refused off a tmpfs, so a value never reaches a
//     disk), each 0600, atomically (a temp file beside it, then a rename),
//     so a running process can pick up a mid-session acquire. Neither
//     file's content is ever recorded, and fs.* refuses the directory
//     (localfs.go), so a client cannot read the secrets file over the link.
//
// In use (aw4): each exec that took a resource's facts is recorded as one
// of its users, jobs and the strays adopted from them included. Taking a
// resource back while one still runs is ErrBusy naming them, unless
// forced: then they are killed and reaped first. An exec started before the
// delivery never took the facts, so it never blocks.
//
// The race closed here: an exec takes its facts and starts under the read
// side of `start`; set and unset take the write side. So no exec is ever
// between "took the facts" and "is running" while a release decides who
// uses the resource, and none takes a resource being removed.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
)

// ResourcesEnv is the variable every exec of a box gets: its facts
// directory.
const ResourcesEnv = "ISOLATION_RESOURCES"

// ResourcesDir is the facts directory in a box: on its own tmpfs (bwrap's
// /run is one), beside SecretDir.
const ResourcesDir = "/run/isolation/resources"

// boxResources is one box agent's delivered resources, shared by the box's
// exec engine and every workspace's.
type boxResources struct {
	start sync.RWMutex // exec: R from taking the facts to starting; set/unset: W

	mu      sync.Mutex
	dir     string // the facts directory in this namespace; "" = none
	sets    map[string]*resSet
	order   []string
	engines []*execEngine
	rec     *record
}

type resSet struct {
	env     []string // KEY=value, sorted
	secrets []string // KEY=value, sorted
	values  []string // the secrets' values, for the maskers
	users   map[*localProc]bool
}

func newBoxResources(rec *record) *boxResources {
	return &boxResources{sets: map[string]*resSet{}, rec: rec}
}

// attach makes e one of the engines whose execs take the box's resources.
func (r *boxResources) attach(e *execEngine) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.engines = append(r.engines, e)
	r.mu.Unlock()
	e.res = r
}

// take is what exec p gets of every delivered resource, in delivery order,
// and marks p a user of each. The caller holds start's read side.
func (r *boxResources) take(p *localProc) (env, secrets, values []string) {
	if r == nil {
		return nil, nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range r.order {
		s := r.sets[n]
		env = append(env, s.env...)
		secrets = append(secrets, s.secrets...)
		values = append(values, s.values...)
		s.users[p] = true
	}
	return env, secrets, values
}

// inherit makes strays users of whatever their exec took: they hold its
// environment.
func (r *boxResources) inherit(from *localProc, strays []*localProc) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sets {
		if s.users[from] {
			for _, sp := range strays {
				s.users[sp] = true
			}
		}
	}
}

// resSetParams is res.set's: the facts as delivered. Secrets travel here,
// on the host agent's own link, and nowhere else.
type resSetParams struct {
	Name    string            `json:"name"`
	Env     map[string]string `json:"env,omitempty"`
	Secrets map[string]string `json:"secrets,omitempty"`
}

type resUnsetParams struct {
	Name  string `json:"name"`
	Force bool   `json:"force,omitempty"`
}

// set delivers a resource (again: a second set replaces the first).
func (r *boxResources) set(in resSetParams) error {
	if err := checkName("resource", in.Name); err != nil {
		return err
	}
	if err := checkFacts(in.Name, ResourceFacts{Env: in.Env, Secrets: in.Secrets}); err != nil {
		return err
	}
	r.start.Lock()
	defer r.start.Unlock()
	r.mu.Lock()
	dir := r.dir
	r.mu.Unlock()
	if dir == "" {
		return fmt.Errorf("isolation: resource %s: the box has no facts directory (%s): it cannot take a resource", in.Name, ResourcesEnv)
	}
	if err := writeFacts(dir, in.Name, in.Env, in.Secrets); err != nil {
		return err
	}
	s := &resSet{env: kvLines(in.Env), secrets: kvLines(in.Secrets), users: map[*localProc]bool{}}
	for _, k := range slices.Sorted(maps.Keys(in.Secrets)) {
		if v := in.Secrets[k]; v != "" {
			s.values = append(s.values, v)
		}
	}
	if r.rec != nil {
		r.rec.mask.Extend(s.values)
	}
	r.mu.Lock()
	if old := r.sets[in.Name]; old != nil {
		maps.Copy(s.users, old.users)
	} else {
		r.order = append(r.order, in.Name)
	}
	r.sets[in.Name] = s
	engines := slices.Clone(r.engines)
	r.mu.Unlock()
	// Execs already running never got the values in their env, but one may
	// read the facts file: from now on its output is masked for them too
	// (their streams follow their engine's masker, the record's in a box).
	for _, e := range engines {
		e.mask.Extend(s.values)
	}
	return nil
}

// unset takes a resource back: refused with ErrBusy while an exec that
// took it runs, unless force, which kills and reaps them first. A name not
// delivered is nothing to take back.
func (r *boxResources) unset(ctx context.Context, in resUnsetParams) error {
	r.start.Lock()
	r.mu.Lock()
	s := r.sets[in.Name]
	if s == nil {
		r.mu.Unlock()
		r.start.Unlock()
		return nil
	}
	running := runningUsers(s)
	if len(running) > 0 && !in.Force {
		r.mu.Unlock()
		r.start.Unlock()
		return fmt.Errorf("isolation: resource %s is in use by %s (started after its acquire): release with Force to kill them, or wait for them to end: %w",
			in.Name, describeUsers(running), ErrBusy)
	}
	delete(r.sets, in.Name)
	r.order = slices.DeleteFunc(r.order, func(n string) bool { return n == in.Name })
	dir := r.dir
	r.mu.Unlock()
	removeFacts(dir, in.Name)
	r.start.Unlock()
	// Killed after the lock: an exec's end may adopt strays (stray.go),
	// which take their exec's place as users; the round repeats until none
	// runs.
	for len(running) > 0 {
		for _, p := range running {
			switch {
			case p.stray != nil:
				_ = p.Signal(syscall.SIGKILL)
			case p.lead != nil:
				_, _ = p.lead.signalGroup(syscall.SIGKILL)
			}
		}
		for _, p := range running {
			select {
			case <-p.done:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		r.mu.Lock()
		running = runningUsers(s)
		r.mu.Unlock()
	}
	return nil
}

func runningUsers(s *resSet) []*localProc {
	var out []*localProc
	for p := range s.users {
		select {
		case <-p.done:
		default:
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

func describeUsers(ps []*localProc) string {
	var parts []string
	for _, p := range ps {
		switch {
		case p.stray != nil:
			parts = append(parts, "job "+p.id+" (adopted from "+p.from+")")
		case p.isBackground():
			parts = append(parts, "job "+p.id)
		default:
			parts = append(parts, "exec "+p.id)
		}
	}
	return strings.Join(parts, ", ")
}

func kvLines(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, k+"="+m[k])
	}
	return out
}

// factsDir makes the box's facts directory: parent's own child when a
// parent is given (a test-proc box, whose /run is the host's), else
// ResourcesDir. "" when it cannot be made: the box then takes no
// resource, and says so at the first.
func factsDir(parent string) string {
	if parent != "" {
		// The parent is the test's, and macOS's /tmp is a link to
		// /private/tmp: resolved here, so writeFacts' check that the
		// directory is not a link sees the real path.
		if p, err := filepath.EvalSymlinks(parent); err == nil {
			parent = p
		}
		d, err := os.MkdirTemp(parent, "res-")
		if err != nil {
			return ""
		}
		return d
	}
	if err := os.MkdirAll(ResourcesDir, 0o700); err != nil {
		return ""
	}
	if err := os.Chmod(ResourcesDir, 0o700); err != nil {
		return ""
	}
	return ResourcesDir
}

// writeFacts writes name's two files into dir, each atomically: a temp
// file (O_EXCL, never through a link), then a rename over the name (which
// replaces a link a box process put there, never follows it).
func writeFacts(dir, name string, env, secrets map[string]string) error {
	if r, err := filepath.EvalSymlinks(dir); err != nil || r != filepath.Clean(dir) {
		return fmt.Errorf("isolation: the facts directory %s is not a plain directory: %w", dir, ErrDenied)
	}
	if len(secrets) > 0 && !isTmpfs(dir) {
		return fmt.Errorf("isolation: resource %s: the facts directory %s is not a tmpfs, and a secret is never written to a disk: %w", name, dir, ErrDenied)
	}
	if err := writeAtomic(dir, name+".env", factsText(env)); err != nil {
		return fmt.Errorf("isolation: resource %s: facts file: %w", name, err)
	}
	if err := writeAtomic(dir, name+".secrets.env", factsText(secrets)); err != nil {
		_ = os.Remove(filepath.Join(dir, name+".env"))
		return fmt.Errorf("isolation: resource %s: secrets file: %w", name, err)
	}
	return nil
}

func factsText(m map[string]string) []byte {
	var b strings.Builder
	for _, kv := range kvLines(m) {
		b.WriteString(kv)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func writeAtomic(dir, name string, data []byte) error {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(dir, "."+name+"."+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, name))
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func removeFacts(dir, name string) {
	if dir == "" {
		return
	}
	_ = os.Remove(filepath.Join(dir, name+".env"))
	_ = os.Remove(filepath.Join(dir, name+".secrets.env"))
}

// resRecordParams is res.record's: a host-side resource event for the
// box's record.
type resRecordParams struct {
	Event Event `json:"event"`
}

// handleRes serves the box agent's res.* methods.
func (r *boxResources) handle(ctx context.Context, method string, raw json.RawMessage) (any, error) {
	switch method {
	case "res.set":
		var in resSetParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return nil, r.set(in)
	case "res.unset":
		var in resUnsetParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return nil, r.unset(ctx, in)
	case "res.record":
		var in resRecordParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if r.rec != nil {
			in.Event.Seq = 0
			r.rec.add(in.Event)
		}
		return nil, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
}

// close removes the facts directory a test-proc box made of its own (a
// real box's /run goes with it).
func (r *boxResources) close() {
	r.mu.Lock()
	dir := r.dir
	r.mu.Unlock()
	if dir != "" && dir != ResourcesDir {
		_ = os.RemoveAll(dir)
	}
}
