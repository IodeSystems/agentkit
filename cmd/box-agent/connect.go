package main

// box-agent connect: a fleet member (design §10a). It dials OUT to the
// manager, so the machine needs no listening port and the manager no route
// to it; everything else is isolation/fleet.Member.
//
// Commands it runs (--evidence-cmd, --preempt-cmd) are split on spaces and
// run with no shell, so a value from a deployment template cannot become a
// pipeline; each has a timeout (the preempt watch excepted: it is meant to
// block until a notice).

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/isolation/fleet"
	"github.com/iodesystems/agentkit/securelink"
)

// connectOptions are `box-agent connect`'s flags.
type connectOptions struct {
	Manager    string // host:port
	ManagerKey []byte
	KeyPath    string
	Pool       string
	Slots      int
	Declared   *isolation.Declaration
	Evidence   []string // argv
	Preempt    []string // argv
}

// parseConnect reads connect's flags. Every one but the optional three is
// required: a member with no pinned key would trust any manager.
func parseConnect(args []string, stderr io.Writer) (connectOptions, error) {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o connectOptions
	var key, declare, evidence, preempt string
	fs.StringVar(&o.Manager, "manager", "", "the manager's host:port")
	fs.StringVar(&key, "manager-key", "", "the manager's static public key, base64 (pinned)")
	fs.StringVar(&o.KeyPath, "key", "", "this member's private key file (base64; made 0600 when missing)")
	fs.StringVar(&o.Pool, "pool", "", "the recorded pool to join")
	fs.IntVar(&o.Slots, "slots", 1, "boxes run at once")
	fs.StringVar(&declare, "declare", "", "a declaration JSON file ({\"guarantees\": [...], \"by\": ...}): the pool must record it")
	fs.StringVar(&evidence, "evidence-cmd", "", "a command whose stdout is this machine's evidence for the pool's Attestor")
	fs.StringVar(&preempt, "preempt-cmd", "", "a command that blocks until an interruption notice, then prints its deadline (RFC 3339)")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	switch {
	case fs.NArg() > 0:
		return o, fmt.Errorf("connect: unexpected arguments %q", fs.Args())
	case o.Manager == "":
		return o, errors.New("connect: --manager is required")
	case key == "":
		return o, errors.New("connect: --manager-key is required: the member pins its manager")
	case o.KeyPath == "":
		return o, errors.New("connect: --key is required")
	case o.Pool == "":
		return o, errors.New("connect: --pool is required")
	case o.Slots < 1:
		return o, errors.New("connect: --slots must be at least 1")
	}
	mk, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(mk) != 32 {
		return o, errors.New("connect: --manager-key is not a base64 32-byte key")
	}
	o.ManagerKey = mk
	if declare != "" {
		b, err := os.ReadFile(declare)
		if err != nil {
			return o, fmt.Errorf("connect: --declare: %w", err)
		}
		var d isolation.Declaration
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&d); err != nil {
			return o, fmt.Errorf("connect: --declare %s: %w", declare, err)
		}
		o.Declared = &d
	}
	o.Evidence, o.Preempt = strings.Fields(evidence), strings.Fields(preempt)
	return o, nil
}

// loadKey reads the member's private key, or makes one (0600, O_EXCL) and
// says its public half, for the person to pair.
func loadKey(path string, stderr io.Writer) (securelink.Keypair, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		kp, err := securelink.GenerateKeypair()
		if err != nil {
			return securelink.Keypair{}, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return securelink.Keypair{}, err
		}
		_, werr := f.WriteString(base64.StdEncoding.EncodeToString(kp.Private) + "\n")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return securelink.Keypair{}, werr
		}
		fmt.Fprintf(stderr, "box-agent: made %s; this member's key is %s\n", path, base64.StdEncoding.EncodeToString(kp.Public))
		return kp, nil
	}
	if err != nil {
		return securelink.Keypair{}, err
	}
	priv, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return securelink.Keypair{}, fmt.Errorf("--key %s: not base64: %w", path, err)
	}
	return securelink.KeypairFromPrivate(priv)
}

// runCmd runs argv with no shell and returns its stdout, bounded by ctx.
func runCmd(ctx context.Context, argv []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.WaitDelay = 5 * time.Second
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", argv[0], err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// memberConfig is o as a fleet.MemberConfig.
func memberConfig(o connectOptions, kp securelink.Keypair, stderr io.Writer) fleet.MemberConfig {
	cfg := fleet.MemberConfig{
		Dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", o.Manager)
		},
		ManagerKey: o.ManagerKey, Key: kp, Pool: o.Pool, Slots: o.Slots, Declared: o.Declared,
		Logf: func(format string, args ...any) { fmt.Fprintf(stderr, "box-agent: "+format+"\n", args...) },
	}
	if len(o.Evidence) > 0 {
		cfg.Evidence = func(ctx context.Context) ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			return runCmd(ctx, o.Evidence)
		}
	}
	if len(o.Preempt) > 0 {
		cfg.Preempt = func(ctx context.Context) (time.Time, error) {
			out, err := runCmd(ctx, o.Preempt)
			if err != nil {
				return time.Time{}, err
			}
			return time.Parse(time.RFC3339, strings.TrimSpace(string(out)))
		}
	}
	return cfg
}

// connect runs a fleet member until a signal, then releases its boxes.
func connect(args []string) error {
	o, err := parseConnect(args, os.Stderr)
	if err != nil {
		return err
	}
	kp, err := loadKey(o.KeyPath, os.Stderr)
	if err != nil {
		return err
	}
	mem, err := fleet.NewMember(memberConfig(o, kp, os.Stderr))
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	h, err := isolation.NewLocalHost(isolation.LocalHostConfig{AgentPath: self, Declared: o.Declared,
		// Every call reaches this host through the manager, which decided it.
		Authorizer: fleet.ManagerDecides, OnEvent: mem.HostEvent})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	rerr := mem.Run(ctx, h)
	if errors.Is(rerr, context.Canceled) {
		rerr = nil
	}
	if cerr := h.Close(); rerr == nil {
		rerr = cerr
	}
	return rerr
}
