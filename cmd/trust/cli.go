package main

// cli.go: the commands, on the stdlib flag package. iodesystems/trust's
// cli.go is cobra; this keeps its subcommands, flags and exit codes (the
// compat test holds them to it) without the dependency:
//
//   - stdlib flag already takes -name and --name, -name=v and -name v;
//   - flags and arguments may interleave (cobra's way): parseArgs parses up
//     to each argument and goes on after it, and "--" ends the flags;
//   - a repeated flag (--arg, --secret, --link, --context-host) is a list.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

// Exit codes, for request run --wait, status, wait and exec: trust's.
const (
	exitOK       = 0 // ran, exit code 0 (wait --approved: approved)
	exitFailed   = 1 // ran, and the script failed: its own exit code is in the output
	exitError    = 2 // an error: usage, trust unreachable, exec refused the grant
	exitRejected = 3 // the approver rejected it
	exitExpired  = 4 // not approved in time, or approved but not run in time
	exitWaiting  = 5 // still pending, approved or running when the wait ended
	exitResubmit = 6 // denied: refine and resubmit (the reason says what to change)
	// exitWithdrawn: the request was withdrawn (by its requester: this
	// CLI, interrupted while it waited on a request it filed).
	exitWithdrawn = 7
)

const exitCodesHelp = `Exit codes (request run --wait, status, wait, exec):
  0  ran, and the script exited 0 (wait --approved: approved)
  1  ran, and the script failed; its own exit code is in the output (--json: exit_code)
  2  error: usage, trust unreachable, or trust exec refused the grant
     (serve, enroll, sign and the agent's commands exit 1 on an error)
  3  denied (rejected), or its approval revoked before it ran
  4  expired: not approved in time, or approved but not run before the grant expired
  5  still waiting (pending, approved or running) when the wait ended
  6  denied: refine and resubmit; the reason says what to change
     (--resubmit-of ID on the next request shows the approver what changed)
  7  withdrawn by its requester: request run --wait interrupted (Ctrl-C,
     SIGTERM) withdraws the request it filed, if still pending or approved
     and unclaimed (--keep: leave it; then 5). A request it only joined,
     and one waited on with trust wait, are never withdrawn.`

type exitErr struct {
	code int
	msg  string
}

func (e *exitErr) Error() string { return e.msg }

func usage(f string, a ...any) error { return &exitErr{exitError, fmt.Sprintf(f, a...)} }

func stateExit(st trust.State, approvedIsOK bool) int {
	switch st {
	case trust.StateOK:
		return exitOK
	case trust.StateFailed:
		return exitFailed
	case trust.StateError:
		return exitError
	case trust.StateRejected, trust.StateRevoked:
		return exitRejected
	case trust.StateWithdrawn:
		return exitWithdrawn
	case trust.StateResubmit:
		return exitResubmit
	case trust.StateExpired:
		return exitExpired
	case trust.StateApproved, trust.StateRunning:
		if approvedIsOK {
			return exitOK
		}
	}
	return exitWaiting
}

// ── the command table ──

// app is one run of the CLI: its streams, for tests.
type app struct {
	name                string
	stdin               io.Reader
	stdout, stderr      io.Writer
	ctx                 context.Context
	connect             func(o linkOpts) (*trust.Client, error) // nil: dialLink
	execDeps            *execDeps
	interactivePassword bool
	// onWait, for tests, sees the request just before --wait starts
	// waiting on it (a test cancels ctx there: no real signal).
	onWait func(trust.View)
	// onRound, for tests, sees the request before each Wait round of
	// enroll --wait; clock, for tests, is the CLI's now (nil: time.Now).
	onRound func(trust.View)
	clock   func() time.Time
}

func (a *app) now() time.Time {
	if a.clock != nil {
		return a.clock()
	}
	return time.Now()
}

type command struct {
	name  string
	short string
	// flags declares the command's flags on fs and returns its run.
	flags func(a *app, fs *flag.FlagSet) func(args []string) error
	sub   []*command
}

func commands() []*command {
	return []*command{
		serveCmd(), enrollCmd(), signCmd(),
		{name: "request", short: "ask for something that needs your approval", sub: []*command{requestRunCmd()}},
		statusCmd(), waitCmd(), withdrawCmd(), execCmd(), pubkeyCmd(),
		initCmd(), identityCmd(), unlockCmd(), lockCmd(),
		{name: "secret", short: "the vault's secrets (the unlocked agent's owner)", sub: secretCmds()},
		{name: "totp", short: "the second factor", sub: []*command{totpEnrollCmd()}},
		verifyCmd(), decideCmd(), revokeCmd(), extendCmd(), pendingCmd(),
		{name: "keys", short: "key rotation by a signed key list: draft, publish, status (the owner); show (a host)", sub: keysCmds()},
	}
}

// expiresFlag is --expires-in: how long a request may wait for a person
// (trust.ParseExpiresIn: 90m, 36h, 7d). Unset is the kind's default; the
// cap is the server's to check, and an ask past it is refused, not cut.
type expiresFlag time.Duration

func (e *expiresFlag) String() string {
	if *e == 0 {
		return ""
	}
	return time.Duration(*e).String()
}

func (e *expiresFlag) Set(s string) error {
	d, err := trust.ParseExpiresIn(s)
	if err != nil {
		return err
	}
	*e = expiresFlag(d)
	return nil
}

// expiresHelp is --expires-in's usage, for kind's default and cap.
func expiresHelp(def, ceiling string) string {
	return "how long it may wait for approval: 90m, 36h, 7d (default " + def + "; past the cap, " + ceiling + " unless trust says otherwise, it is refused)"
}

// listFlag is a repeatable string flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// parseArgs parses args against fs with flags and arguments interleaved,
// and returns the arguments. "--" ends the flags.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		// flag stops at "--" itself (consumed) or at the first argument;
		// it consumed "--" when the token before rest is "--".
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			return append(pos, rest...), nil
		}
		pos, args = append(pos, rest[0]), rest[1:]
	}
}

// runCLI runs argv (argv[0] the program) and is the exit code.
func runCLI(argv []string, stdin io.Reader, stdout, stderr io.Writer) int {
	a := &app{name: "trust", stdin: stdin, stdout: stdout, stderr: stderr, ctx: context.Background()}
	return a.run(argv[1:])
}

func (a *app) run(args []string) int {
	err := a.dispatch(commands(), []string{a.name}, args)
	if err == nil {
		return 0
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	var ee *exitErr
	if errors.As(err, &ee) {
		if ee.msg != "" {
			fmt.Fprintln(a.stderr, a.name+":", ee.msg)
		}
		return ee.code
	}
	fmt.Fprintln(a.stderr, a.name+":", err)
	return 1
}

func (a *app) dispatch(cmds []*command, path, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		a.help(cmds, path)
		if len(args) == 0 {
			return usage("a command, please")
		}
		return nil
	}
	for _, c := range cmds {
		if c.name != args[0] {
			continue
		}
		path = append(path, c.name)
		if c.sub != nil {
			return a.dispatch(c.sub, path, args[1:])
		}
		fs := flag.NewFlagSet(strings.Join(path, " "), flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		run := c.flags(a, fs)
		pos, err := parseArgs(fs, args[1:])
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return err
			}
			return &exitErr{exitError, ""} // flag printed it
		}
		return run(pos)
	}
	a.help(cmds, path)
	return usage("%s: no command %q", strings.Join(path, " "), args[0])
}

func (a *app) help(cmds []*command, path []string) {
	fmt.Fprintf(a.stderr, "usage: %s COMMAND [flags] [args]\n\n", strings.Join(path, " "))
	for _, c := range cmds {
		fmt.Fprintf(a.stderr, "  %-10s %s\n", c.name, c.short)
	}
	if len(path) == 1 {
		fmt.Fprintf(a.stderr, "\nLong flags take one dash or two. %s -h for its flags.\n\n%s\n", "COMMAND", exitCodesHelp)
	}
}

func nArgs(args []string, n int, what string) error {
	if len(args) != n {
		return usage("want %s, got %d arguments", what, len(args))
	}
	return nil
}

// ── context: what the requester says about itself ──

type ctxOpts struct {
	requester, resubmitOf string
	hosts, links          listFlag
}

func (o *ctxOpts) flags(fs *flag.FlagSet) {
	fs.StringVar(&o.requester, "requester", "", "who is asking, shown to the approver as your claim (default TRUST_REQUEST_NAME)")
	fs.Var(&o.hosts, "context-host", "where the request comes from: [KIND:]NAME[=IP,IP...], repeat outermost first (default TRUST_REQUEST_HOSTS)")
	fs.Var(&o.links, "link", "LABEL=URL, an http(s) page where the approver can look (repeat; default TRUST_REQUEST_LINKS)")
	fs.StringVar(&o.resubmitOf, "resubmit-of", "", "the id of a denied request this one refines")
}

// parseCtxHost: [KIND:]NAME[=IP,IP...]. The kind comes first, so an IPv6
// address's colons are never mistaken for it.
func parseCtxHost(spec string) (trust.HostRef, error) {
	var h trust.HostRef
	left, ips, hasIPs := strings.Cut(strings.TrimSpace(spec), "=")
	if k, n, ok := strings.Cut(left, ":"); ok {
		h.Kind, left = k, n
	}
	h.Name = left
	if hasIPs {
		for _, ip := range strings.Split(ips, ",") {
			if ip = strings.TrimSpace(ip); ip != "" {
				addr, err := parseAddr(ip)
				if err != nil {
					return h, fmt.Errorf("context host %q: %v", spec, err)
				}
				h.IPs = append(h.IPs, addr)
			}
		}
	}
	if h.Name == "" {
		return h, fmt.Errorf("context host %q: [KIND:]NAME[=IP,IP...]", spec)
	}
	return h, nil
}

func (o ctxOpts) build(e env) (trust.Context, error) {
	c := trust.Context{Name: o.requester}
	if c.Name == "" {
		c.Name = e.get("TRUST_REQUEST_NAME")
	}
	hosts := []string(o.hosts)
	if len(hosts) == 0 {
		hosts = strings.Fields(e.get("TRUST_REQUEST_HOSTS"))
	}
	for _, spec := range hosts {
		h, err := parseCtxHost(spec)
		if err != nil {
			return c, err
		}
		c.Hosts = append(c.Hosts, h)
	}
	links := []string(o.links)
	if len(links) == 0 {
		for _, l := range strings.Split(e.get("TRUST_REQUEST_LINKS"), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				links = append(links, l)
			}
		}
	}
	for _, spec := range links {
		label, u, ok := strings.Cut(spec, "=")
		if !ok {
			return c, fmt.Errorf("link %q: LABEL=URL", spec)
		}
		c.Links = append(c.Links, trust.Link{Label: label, URL: strings.TrimSpace(u)})
	}
	return c, nil
}

// ── asking for runs ──

type askOpts struct {
	linkOpts
	json bool
}

func (o *askOpts) flags(fs *flag.FlagSet) {
	o.linkOpts.flags(fs)
	o.linkOpts.envFlag(fs)
	fs.BoolVar(&o.json, "json", false, "print JSON (the request's state and result) on stdout")
}

// waitView asks until the request is final (or approved, with approved),
// or the timeout passes.
func (a *app) waitView(ctx context.Context, c *trust.Client, v trust.View, timeout time.Duration, approved bool) (trust.View, error) {
	deadline := time.Now().Add(timeout)
	for {
		if v.State.Final() || (approved && (v.State == trust.StateApproved || v.State == trust.StateRunning)) || !time.Now().Before(deadline) {
			return v, nil
		}
		nv, err := c.Wait(ctx, v.ID, v.State, min(time.Until(deadline), trust.MaxWait))
		if err != nil {
			return v, err
		}
		v = nv
	}
}

// report prints a request (JSON, or the result as the script printed it,
// then a line on stderr) and is its exit code.
func (a *app) report(v trust.View, asJSON, approvedIsOK bool) error {
	code := stateExit(v.State, approvedIsOK)
	if asJSON {
		b, _ := json.MarshalIndent(v, "", "  ")
		a.stdout.Write(append(b, '\n'))
	} else {
		if v.Kind == trust.KindProposal && v.Proposal != nil {
			// A proposal's result is the requester's plaintext: shown
			// escaped (View.Proposal.Result), never raw.
			if r := v.Proposal.Result; r != nil && r.Output != "" {
				fmt.Fprintln(a.stdout, escText(r.Output))
			}
		} else if v.Result != nil {
			io.WriteString(a.stdout, v.Result.Stdout)
			io.WriteString(a.stderr, v.Result.Stderr)
		}
		line := fmt.Sprintf("%s %s: %s", v.Kind, v.ID, v.State)
		if v.Kind == trust.KindProposal && v.Proposal != nil {
			line = fmt.Sprintf("%s %s (%s): %s", v.Kind, v.ID, esc(v.Proposal.Name), v.State)
			if v.State == trust.StateRunning {
				line += " (claimed, no result yet)"
			}
		}
		if v.Decision != "" && (v.Decision != "approved" || v.DecisionReason != "") {
			line += fmt.Sprintf(" (%s", v.Decision)
			if v.DecisionReason != "" {
				line += ": " + esc(v.DecisionReason)
			}
			line += ")"
		}
		if v.Result != nil && v.Kind == trust.KindProposal {
			if v.Result.Error != "" {
				line += ": " + esc(v.Result.Error)
			}
		} else if v.Result != nil {
			line += fmt.Sprintf(", exit code %d", v.Result.ExitCode)
			if v.Result.Error != "" {
				line += ": " + esc(v.Result.Error)
			}
			if v.Result.Truncated {
				line += " (output cut to its last part)"
			}
		}
		if v.Refusal != "" {
			line += ": " + esc(v.Refusal)
		}
		switch v.State {
		case trust.StatePending:
			line += ": waits for approval (" + v.URL + ")"
		case trust.StateApproved:
			if v.Kind == trust.KindRun {
				line += fmt.Sprintf(": run it on %s with `sudo trust exec %s` before %s", v.Host, v.ID, v.GrantExpires)
			}
		case trust.StateResubmit:
			line += fmt.Sprintf("\n  refine it, then ask again with --resubmit-of %s", v.ID)
		}
		fmt.Fprintln(a.stderr, line)
	}
	if code != 0 {
		return &exitErr{code: code}
	}
	return nil
}

func requestRunCmd() *command {
	return &command{name: "run", short: "ask for a script to be run on a host as a user; prints its id",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o askOpts
			var co ctxOpts
			var in trust.LiftAsk
			var args, secrets listFlag
			var script string
			var wait, keep bool
			var timeout time.Duration
			var expires expiresFlag
			o.flags(fs)
			fs.Var(&expires, "expires-in", expiresHelp("30m", "30m"))
			fs.StringVar(&in.Host, "host", "", "the host it runs on (as its trust exec knows itself: exec-link.json names)")
			fs.StringVar(&in.RunAs, "as", "", "the user it runs as")
			fs.StringVar(&script, "script", "", "the script (bash), shown and run byte for byte")
			fs.Var(&args, "arg", "an argument ($1, $2, ...: repeat, in order)")
			fs.Var(&secrets, "secret", "a secret's name NAME, set in the script's environment on the host as TRUST_SECRET_NAME (repeat; the script exports what a tool needs)")
			fs.StringVar(&in.Reason, "reason", "", "why, in a line: shown to the approver as yours")
			fs.BoolVar(&wait, "wait", false, "wait for the result")
			fs.DurationVar(&timeout, "timeout", 30*time.Minute, "with --wait: how long to wait")
			fs.BoolVar(&keep, "keep", false, "with --wait: an interrupt (Ctrl-C, SIGTERM) leaves the request waiting rather than withdrawing it")
			co.flags(fs)
			return func(pos []string) error {
				if err := nArgs(pos, 0, "no arguments"); err != nil {
					return err
				}
				if in.Host == "" || in.RunAs == "" || script == "" {
					return usage("--host, --as and --script are required")
				}
				b, err := os.ReadFile(script)
				if err != nil {
					return usage("%v", err)
				}
				in.Script, in.Args, in.Secrets = string(b), append([]string{}, args...), append([]string{}, secrets...)
				e := loadEnv(o.env)
				if in.Ctx, err = co.build(e); err != nil {
					return usage("%v", err)
				}
				in.ResubmitOf = co.resubmitOf
				in.ExpiresIn = trust.Seconds(expires)
				c, err := a.link(o.linkOpts)
				if err != nil {
					return usage("%v", err)
				}
				defer c.Close()
				v, err := c.RequestRun(a.ctx, in)
				if err != nil {
					return usage("%v", err)
				}
				if v.ScriptSHA256 != trust.ScriptSHA256(in.Script) {
					return usage("trust holds a script with sha256 %s, not %s's", v.ScriptSHA256, script)
				}
				if !o.json {
					fmt.Fprintln(a.stdout, v.ID)
					fmt.Fprintf(a.stderr, "run %s on %s as %s, script sha256 %s\n  approve: %s (waits until %s)\n", script, v.Host, v.RunAs, v.ScriptSHA256, v.URL, v.Expires)
					if v.Merged {
						// A run is host-wide: every merged asker sees its status
						// and its output (docs/trust.md).
						fmt.Fprintf(a.stderr, "  merged into an identical waiting request; askers: %s\n", esc(strings.Join(v.Askers, ", ")))
					}
				}
				if !wait {
					if o.json {
						return a.report(v, true, false)
					}
					return nil
				}
				// Ctrl-C or SIGTERM while waiting withdraws the request,
				// but only one THIS invocation filed (not one it merged
				// into: other askers wait on that), and only with --wait.
				sctx, stop := signal.NotifyContext(a.ctx, os.Interrupt, syscall.SIGTERM)
				defer stop()
				if a.onWait != nil {
					a.onWait(v)
				}
				nv, err := a.waitView(sctx, c, v, timeout, false)
				if err != nil && sctx.Err() != nil {
					return a.interrupted(c, v, !v.Merged && !keep)
				}
				if err != nil {
					return usage("%v", err)
				}
				return a.report(nv, o.json, false)
			}
		}}
}

// interrupted ends a --wait the user interrupted: the request is
// withdrawn when withdraw (this invocation filed it, and no --keep), on a
// fresh short ctx, since the wait's is canceled.
func (a *app) interrupted(c *trust.Client, v trust.View, withdraw bool) error {
	if !withdraw {
		why := "--keep"
		if v.Merged {
			why = "it was joined, not filed, here"
		}
		fmt.Fprintf(a.stderr, "interrupted: %s %s left waiting (%s)\n", v.Kind, v.ID, why)
		return &exitErr{code: exitWaiting}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(a.ctx), 10*time.Second)
	defer cancel()
	if _, err := c.Withdraw(ctx, v.ID); err != nil {
		fmt.Fprintf(a.stderr, "interrupted: %s %s was NOT withdrawn: %s\n", v.Kind, v.ID, esc(err.Error()))
		return &exitErr{code: exitWaiting}
	}
	fmt.Fprintf(a.stderr, "interrupted: %s %s withdrawn\n", v.Kind, v.ID)
	return &exitErr{code: exitWithdrawn}
}

func withdrawCmd() *command {
	return &command{name: "withdraw", short: "take back your own request ID: pending, or approved and not yet claimed",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o askOpts
			o.flags(fs)
			return func(pos []string) error {
				if err := nArgs(pos, 1, "ID"); err != nil {
					return err
				}
				c, err := a.link(o.linkOpts)
				if err != nil {
					return usage("%v", err)
				}
				defer c.Close()
				v, err := c.Withdraw(a.ctx, pos[0])
				if err != nil {
					return usage("%v", err)
				}
				return a.report(v, o.json, false)
			}
		}}
}

func statusCmd() *command {
	return &command{name: "status", short: "a request's state and result",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o askOpts
			o.flags(fs)
			return func(pos []string) error {
				if err := nArgs(pos, 1, "ID"); err != nil {
					return err
				}
				c, err := a.link(o.linkOpts)
				if err != nil {
					return usage("%v", err)
				}
				defer c.Close()
				v, err := c.Status(a.ctx, pos[0])
				if err != nil {
					return usage("%v", err)
				}
				return a.report(v, o.json, false)
			}
		}}
}

func waitCmd() *command {
	return &command{name: "wait", short: "wait for a request's result",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o askOpts
			var timeout time.Duration
			var approved bool
			o.flags(fs)
			fs.DurationVar(&timeout, "timeout", 30*time.Minute, "how long to wait")
			fs.BoolVar(&approved, "approved", false, "return once it is approved (exit 0), to run trust exec next")
			return func(pos []string) error {
				if err := nArgs(pos, 1, "ID"); err != nil {
					return err
				}
				c, err := a.link(o.linkOpts)
				if err != nil {
					return usage("%v", err)
				}
				defer c.Close()
				v, err := c.Status(a.ctx, pos[0])
				if err != nil {
					return usage("%v", err)
				}
				if v, err = a.waitView(a.ctx, c, v, timeout, approved); err != nil {
					return usage("%v", err)
				}
				return a.report(v, o.json, approved)
			}
		}}
}

func execCmd() *command {
	return &command{name: "exec", short: "on the target, as root: check grant ID and run its script (or each one queued: --drain, --watch)",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var cfgPath, drain, watch string
			var asJSON, initKey bool
			fs.StringVar(&cfgPath, "config", "", "the exec config (not as root; default "+defaultExecConfig+", or TRUST_EXEC_CONFIG)")
			fs.BoolVar(&asJSON, "json", false, "print the outcome as JSON (with --init: the host's identity, one object; with --drain/--watch: one object a line)")
			fs.BoolVar(&initKey, "init", false, "make this host's link key and print it, to enroll with trust")
			fs.StringVar(&drain, "drain", "", "run each grant queued in `DIR` (a file named by its id), then exit; as root, exec-link.json's queue only")
			fs.StringVar(&watch, "watch", "", "as --drain, and again each time `DIR` changes, until stopped")
			return func(pos []string) error {
				modes := 0
				for _, on := range []bool{initKey, drain != "", watch != ""} {
					if on {
						modes++
					}
				}
				switch {
				case modes > 1:
					return usage("one of --init, --drain, --watch")
				case modes == 1:
					if err := nArgs(pos, 0, "no arguments with --init, --drain or --watch"); err != nil {
						return err
					}
				default:
					if err := nArgs(pos, 1, "ID"); err != nil {
						return err
					}
				}
				cfg, err := loadExecConfig(cfgPath)
				if err != nil {
					return usage("exec: %v", err)
				}
				if initKey {
					in, err := initHostKey(cfg)
					if err != nil {
						return usage("exec --init: %v", err)
					}
					return writeInit(a.stdout, a.stderr, in, asJSON)
				}
				d := realDeps()
				if a.execDeps != nil {
					d = *a.execDeps
				}
				if drain != "" || watch != "" {
					return a.execQueue(cfg, drain, watch, d, asJSON)
				}
				o := execGrant(cfg, pos[0], d)
				if asJSON {
					b, _ := json.MarshalIndent(o, "", "  ")
					a.stdout.Write(append(b, '\n'))
				} else {
					io.WriteString(a.stdout, o.Stdout)
					io.WriteString(a.stderr, o.Stderr)
					fmt.Fprintln(a.stderr, outcomeLine(o))
				}
				if code := stateExit(trust.State(o.State), false); code != 0 {
					return &exitErr{code: code}
				}
				return nil
			}
		}}
}

// outcomeLine is exec's one-line summary of an outcome.
func outcomeLine(o execOutcome) string {
	if o.ID == "" { // a refused queue entry: the reason names it
		return "trust exec: " + o.Error
	}
	line := fmt.Sprintf("trust exec %s: %s, exit code %d", o.ID, o.State, o.ExitCode)
	if o.Error != "" {
		line += ": " + o.Error
	}
	return line
}

// execQueue is --drain DIR (one drain) or --watch DIR (drains until a
// signal). Each outcome is one line: the summary on stderr, or with --json
// the outcome as one object on stdout. A script's own output is in its
// outcome (reported to trust, and in --json), not echoed: under a path
// unit stdout is the journal. The exit code is 0 however the runs went
// (each is trust's to report); 2 when the queue itself is refused or the
// watch fails.
func (a *app) execQueue(cfg trust.ExecConfig, drain, watch string, d execDeps, asJSON bool) error {
	report := func(o execOutcome) {
		if asJSON {
			b, _ := json.Marshal(o)
			a.stdout.Write(append(b, '\n'))
			return
		}
		fmt.Fprintln(a.stderr, outcomeLine(o))
	}
	flagName, arg := "--drain", drain
	if watch != "" {
		flagName, arg = "--watch", watch
	}
	dir, err := queueDir(cfg, arg)
	if err != nil {
		return usage("exec %s: %v", flagName, err)
	}
	if drain != "" {
		if err := drainQueue(cfg, dir, d, report); err != nil {
			return usage("exec --drain: %v", err)
		}
		return nil
	}
	events := d.events
	if events == nil {
		events = newQueueEvents
	}
	ev, err := events(dir)
	if err != nil {
		return usage("exec --watch: %v", err)
	}
	ctx, stop := signal.NotifyContext(a.ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := watchQueue(ctx, cfg, dir, d, ev, report); err != nil {
		return usage("exec --watch: %v", err)
	}
	return nil
}

// ── helpers shared by the agent's commands ──

// readLine reads one line from stdin (a passphrase, a code, a value),
// with echo off when stdin is a terminal.
func (a *app) readLine(prompt string, secret bool) (string, error) {
	if f, ok := a.stdin.(*os.File); ok && isTerminal(f) {
		fmt.Fprint(a.stderr, prompt)
		if secret {
			restore := echoOff(f)
			defer func() { restore(); fmt.Fprintln(a.stderr) }()
		}
	}
	var b strings.Builder
	buf := make([]byte, 1)
	for {
		n, err := a.stdin.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				break
			}
			b.WriteByte(buf[0])
		}
		if err != nil {
			if err == io.EOF && b.Len() > 0 {
				break
			}
			return "", fmt.Errorf("reading %s: %w", strings.TrimSuffix(strings.TrimSpace(prompt), ":"), err)
		}
	}
	return strings.TrimRight(b.String(), "\r"), nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func configDir() string {
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "trust")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".config", "trust")
}

func runtimeDir() string {
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "trust")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("trust-%d", os.Getuid()))
}
