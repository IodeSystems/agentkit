package isolation

// The box agent: the first process in a box, serving the box's Scope to
// the host agent over the link (its stdio; Driver.Start). cmd/box-agent is
// a thin main over ServeBoxAgent.
//
// The invariant (dun, 2026-12-12): nothing in a box gets a link to any host
// agent. The link is a pipe pair, so there is nothing to dial; the agent's
// own fds are what a box process could still reach, through
// /proc/<agent>/fd (same uid in the box's user namespace). The agent makes
// itself non-dumpable before it serves, which hands its /proc entries to
// root and refuses ptrace: a box process can neither open the link's pipes
// nor attach to the agent. A process the agent execs is dumpable again (an
// execve resets it), so the agent still reads ITS /proc (Listeners).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// ServeBoxAgent serves a LocalScope on rw until the link closes, then ends
// every process the scope started. Its only caller is the box's host
// agent, which decided already: the scope is served with no Owner.
func ServeBoxAgent(rw io.ReadWriteCloser, cfg LocalConfig) error {
	// The box's filter state, first: it opens the agent's own executable,
	// which every trampoline is started from (seccompagent.go), before
	// anything in the box could have run and replaced it. A box agent
	// filters its execs once the host says so (box.syscalls); the host's
	// own root scope never does.
	sys := newSysAgent()
	if err := undumpable(); err != nil {
		return err
	}
	s := NewLocalScope(cfg)
	s.exec.sys = sys
	defer s.Close()
	wss := newAgentWorkspaces(s, cfg.Scratch)
	defer wss.closeAll()
	p := ServeScope(rw, "box", Identity{}, ServeConfig{Scope: s, Tree: s, Events: s.Record, ws: wss, agent: s,
		Init: func(ctx context.Context, raw json.RawMessage) error {
			var c BoxAgentConfig
			if err := json.Unmarshal(raw, &c); err != nil {
				return err
			}
			if err := s.apply(c); err != nil {
				return err
			}
			wss.setScratch(c.Scratch)
			wss.setMemory(c.ScratchMedium, c.Memory)
			return nil
		}})
	<-p.Done()
	return nil
}

// BoxAgentConfig is what the host agent tells a box agent at start
// (box.init, before the box's first handle is returned): the host's
// settings, so a custom box main need not carry them. Zero fields keep
// the box agent's own.
type BoxAgentConfig struct {
	// RingSize is a background job's kept output (LocalConfig.RingSize).
	RingSize int `json:"ring_size,omitempty"`
	// Provided is what the box is isolated by, stamped on every
	// ExitStatus. Set by the host per box; the host's config leaves it zero.
	Provided Provided `json:"provided,omitzero"`
	// Scratch is the box's PRIVATE scratch directory, in the box's own
	// namespace (bwrap: its /tmp, which is the box's and nobody else's):
	// where its workspaces' tmp and default Dir go. The host sets it from
	// the driver; "" keeps the box agent's own (LocalConfig.Scratch), and
	// with neither a workspace is refused, never put in a shared /tmp.
	Scratch string `json:"scratch,omitempty"`
	// Secrets and SecretFiles are the box's own secrets, for its life
	// (Spec.SecretRefs, resolved by the host at Acquire): Secrets KEY=VALUE
	// on top of the scope's env for every exec, SecretFiles written 0400
	// under SecretDir. Every value is masked in the box's output and
	// record. Set by the host per box; a host's config that sets them puts
	// them in every box.
	Secrets     []string          `json:"secrets,omitempty"`
	SecretFiles map[string]string `json:"secret_files,omitempty"`
	// Resources: the box takes box resources (design §4b): the agent makes
	// its facts directory (ResourcesDir, on the box's tmpfs, 0700) and puts
	// it in every exec's env as ISOLATION_RESOURCES, and serves the host's
	// res.* calls. Set by a LocalHost only for a box that can take one
	// (boxTakesResources: a kind with a facts directory of its own, and a
	// registration or a Spec resource); any other box's env is unchanged.
	Resources bool `json:"resources,omitempty"`
	// ScratchMedium is the medium Scratch is on, and Memory the box's
	// memory dir with its hard size (medium.go), for a workspace's Medium:
	// nil, or Refused set, is a box with none (a memory workspace is then
	// refused, naming why). Set by the host per box.
	ScratchMedium Medium     `json:"scratch_medium,omitempty"`
	Memory        *BoxMemory `json:"memory,omitempty"`
}

// StdioLink is a process's stdin and stdout as one link: a custom box
// main's argument to ServeBoxAgent.
type StdioLink struct{}

func (StdioLink) Read(b []byte) (int, error)  { return os.Stdin.Read(b) }
func (StdioLink) Write(b []byte) (int, error) { return os.Stdout.Write(b) }
func (StdioLink) Close() error {
	os.Stdout.Close()
	return os.Stdin.Close()
}

// BoxAgentMain is a box agent's main: the link is stdio, the scope's env
// and working directory the process's own (the box gave them). A box
// whose agent starts with an environment the Spec did not give (docker:
// the image's ENV, and the PATH, HOSTNAME and HOME docker adds) names the
// keys that are the Spec's in boxEnvKeys; only those are kept, so env.clean
// means the same in every kind.
func BoxAgentMain() error {
	dir, err := os.Getwd()
	if err != nil {
		dir = "/"
	}
	env, err := boxEnv(os.Environ())
	if err != nil {
		return err
	}
	return ServeBoxAgent(StdioLink{}, LocalConfig{Env: env, Dir: dir})
}

// boxEnvKeys is the variable a driver sets on a box agent whose process
// environment is not the Spec's alone: a JSON array of the keys to keep.
// It is never in the box's own environment.
const boxEnvKeys = "AGENTKIT_ISOLATION_ENV_KEYS"

// boxEnv is env as the box's execs get it: all of it without boxEnvKeys,
// else only the keys it names. A value that is not a JSON array of keys
// is an error: an agent that cannot tell which variables are the Spec's
// does not serve with the image's.
func boxEnv(env []string) ([]string, error) {
	var keys []string
	found := false
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, boxEnvKeys+"="); ok {
			found = true
			if err := json.Unmarshal([]byte(v), &keys); err != nil {
				return nil, fmt.Errorf("isolation: %s is not a JSON array of keys: %w", boxEnvKeys, err)
			}
		}
	}
	if !found {
		return env, nil
	}
	out := []string{}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if k != boxEnvKeys && slices.Contains(keys, k) {
			out = append(out, kv)
		}
	}
	return out, nil
}
