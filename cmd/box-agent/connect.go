package main

// box-agent connect: a fleet member (design §10a). It dials OUT to the
// manager, so the machine needs no listening port and the manager no route
// to it; everything else is isolation/fleet.Member.
//
// Commands it runs (--evidence-cmd, --preempt-cmd) are split on spaces and
// run with no shell, so a value from a deployment template cannot become a
// pipeline; each has a timeout (the preempt watch excepted: it is meant to
// block until a notice).
//
// Managers: --manager and --manager-key repeat, paired in order, one link
// each (fleet.ManagerLink). A lone manager is the member's host admin
// (ManagerLink.HostAdmin: the whole machine is its to drain, destroy and
// clear) unless --no-host-admin; with several, only the keys named by
// --admin-key are.
//
// What connect does NOT give its LocalHost (aw4 review, item 12):
//
//   - No TaintStore (LocalHostConfig.Taints): a taint lives as long as the
//     process. The fleet Manager keeps its own record of the member's
//     taints in its Store (MachineRecord.Tainted), so a member that
//     restarts clean is still kept out of placement by the Manager, but
//     the member itself forgets.
//   - No orphan bound (LocalHostConfig.Orphan is 0): a box whose Spec says
//     Orphan 0 lives until Release once its manager's link is gone, and
//     one with a negative Orphan always does. A manager that crashed
//     (no member.bye) leaves such boxes running; they no longer count
//     against a successor's slots (fleet/member.go), but they do use the
//     machine.
//
// Upgrades (design §17): with --upgrade-binary the manager may upgrade
// this member (fleet.UpgradePolicy: a host admin link only, the binary
// swapped at that path, which must be this binary); --release-key
// (repeat: current and next) makes it SIGNED, taking only releases and
// managers a release key signed. Without --upgrade-binary every upgrade
// is refused. connect adopts a keep-boxes handover at start
// (fleet.Resumed), so both modes are taken.
//
// A host that needs either embeds fleet.Member itself instead of running
// connect: it builds its own isolation.LocalHost with Taints (a
// TaintStore it persists) and Orphan (the bound for a box with no handle),
// Authorizer fleet.ManagerDecides and OnEvent Member.HostEvent, and passes
// that host to Member.Run, as connect below does with neither.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/isolation/fleet"
	"github.com/iodesystems/agentkit/securelink"
)

// connectOptions are `box-agent connect`'s flags.
type connectOptions struct {
	Managers []fleet.ManagerLink
	KeyPath  string
	Pool     string
	Slots    int
	Declared *isolation.Declaration
	Evidence []string // argv
	Preempt  []string // argv
	// Upgrade is --upgrade-binary and --release-key's policy; nil: none.
	Upgrade *fleet.UpgradePolicy
}

// parseConnect reads connect's flags. Every one but the optional three is
// required: a member with no pinned key would trust any manager.
func parseConnect(args []string, stderr io.Writer) (connectOptions, error) {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o connectOptions
	var declare, evidence, preempt string
	var addrs, keys, admins, releaseKeys multiFlag
	var noAdmin bool
	var upgradeBin string
	fs.StringVar(&upgradeBin, "upgrade-binary", "", "this member's binary, swapped in place by a manager's upgrade (absolute; its directory not group- or world-writable); default: no upgrade")
	fs.Var(&releaseKeys, "release-key", "an ed25519 release key, base64 (repeat for a rotation): only releases and managers it signed upgrade this member")
	fs.Var(&addrs, "manager", "a manager's host:port (repeat: one link each, paired with --manager-key in order)")
	fs.Var(&keys, "manager-key", "a manager's static public key, base64 (pinned; repeat with --manager)")
	fs.Var(&admins, "admin-key", "a manager key (base64) that is this member's host admin (repeat); default: a lone manager is")
	fs.BoolVar(&noAdmin, "no-host-admin", false, "a lone manager is NOT this member's host admin")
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
	case len(addrs) == 0:
		return o, errors.New("connect: --manager is required")
	case len(keys) == 0:
		return o, errors.New("connect: --manager-key is required: the member pins its manager")
	case len(keys) != len(addrs):
		return o, fmt.Errorf("connect: %d --manager and %d --manager-key: one key per manager, in order", len(addrs), len(keys))
	case o.KeyPath == "":
		return o, errors.New("connect: --key is required")
	case o.Pool == "":
		return o, errors.New("connect: --pool is required")
	case o.Slots < 1:
		return o, errors.New("connect: --slots must be at least 1")
	}
	adminSet := map[string]bool{}
	for _, a := range admins {
		k, err := base64.StdEncoding.DecodeString(a)
		if err != nil || len(k) != 32 {
			return o, errors.New("connect: --admin-key is not a base64 32-byte key")
		}
		adminSet[string(k)] = true
	}
	for i, a := range addrs {
		mk, err := base64.StdEncoding.DecodeString(keys[i])
		if err != nil || len(mk) != 32 {
			return o, errors.New("connect: --manager-key is not a base64 32-byte key")
		}
		admin := adminSet[string(mk)]
		delete(adminSet, string(mk))
		if len(admins) == 0 && len(addrs) == 1 && !noAdmin {
			admin = true
		}
		o.Managers = append(o.Managers, fleet.ManagerLink{Addr: a, Key: mk, HostAdmin: admin})
	}
	if len(adminSet) > 0 {
		return o, errors.New("connect: an --admin-key that is no --manager-key")
	}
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
	if len(releaseKeys) > 0 && upgradeBin == "" {
		return o, errors.New("connect: --release-key without --upgrade-binary")
	}
	if upgradeBin != "" {
		if !filepath.IsAbs(upgradeBin) {
			return o, errors.New("connect: --upgrade-binary must be absolute")
		}
		pol := &fleet.UpgradePolicy{BinaryPath: upgradeBin, KeepBoxes: true}
		for _, k := range releaseKeys {
			b, err := base64.StdEncoding.DecodeString(k)
			if err != nil || len(b) != ed25519.PublicKeySize {
				return o, errors.New("connect: --release-key is not a base64 32-byte ed25519 key")
			}
			pol.ReleaseKeys = append(pol.ReleaseKeys, ed25519.PublicKey(b))
		}
		o.Upgrade = pol
	}
	return o, nil
}

// multiFlag is a repeatable string flag.
type multiFlag []string

func (f *multiFlag) String() string     { return strings.Join(*f, ",") }
func (f *multiFlag) Set(v string) error { *f = append(*f, v); return nil }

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
		Managers: o.Managers, Key: kp, Pool: o.Pool, Slots: o.Slots, Declared: o.Declared, Upgrade: o.Upgrade,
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
	// First: an upgrade's exec handed this process its boxes' descriptors.
	res, err := fleet.Resumed()
	if err != nil {
		return err
	}
	o, err := parseConnect(args, os.Stderr)
	if err != nil {
		return err
	}
	kp, err := loadKey(o.KeyPath, os.Stderr)
	if err != nil {
		return err
	}
	mcfg := memberConfig(o, kp, os.Stderr)
	mcfg.Resume = res
	mem, err := fleet.NewMember(mcfg)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	h, err := res.LocalHost(isolation.LocalHostConfig{AgentPath: self, Declared: o.Declared,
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
