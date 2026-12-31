package main

// unreported.go: a run's result is not lost when trust cannot take it.
//
// Before v0.56 exec sent the report once; when that failed (trust
// restarting, the tunnel down, the vault locked) it printed a line on
// stderr and the result was gone: the run sat "running" until its result
// wait ran out, and the person who approved it never learned how it went,
// although the script HAD run. Now:
//
//   - The report is retried on a transient failure (anything that is not
//     a definite answer from trust: a dropped link, an internal error, a
//     locked vault), from 1s doubling to 60s with additive jitter, for a
//     budget of 10 minutes. A definite refusal (a wrong token, a run no
//     longer running, a malformed report: definiteReportErr) is not
//     retried: the same bytes get the same answer.
//   - When the budget runs out, the report is SPOOLED: one file per grant
//     id in a root-only directory (exec-link.json "unreported", default
//     "unreported" beside the used record), 0600, written atomically. The
//     result in it is the one that would have been sent: masked by
//     runScript before it reaches here (and masked again here with the
//     run's values, so no path into the spool skips it).
//   - Every exec start that dials trust (a single id, each --drain, each
//     --watch pass) first resends what is spooled, ONE try each: sent or
//     definitely refused, the file is removed (a refusal logged); a
//     transient failure keeps it for next time. One try, so a trust that
//     is still down does not hold up new runs for minutes.
//
// The spool holds result tokens: a token lets its holder report a result
// for that run, once, while it runs, and nothing else. It is root's, in a
// directory that is root's all the way up (ownedPath's rules), like the
// used record beside it. Its entries are read with the queue's care
// (readEntry): a name that is a grant id, Lstat regular, O_NOFOLLOW, the
// same file by fstat, a size cap. Under systemd the stderr line of each
// retry, spool and resend is in the journal too.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/secretmask"
	"github.com/iodesystems/agentkit/trust"
)

// The report's retry: the first wait, its cap, and the whole budget.
const (
	reportFirstWait = time.Second
	reportMaxWait   = time.Minute
	reportBudget    = 10 * time.Minute
	// reportAttempt bounds one report call, so a link that hangs is a
	// transient failure inside the budget, not a hung exec.
	reportAttempt = time.Minute
)

// spoolEntryMax caps a spool file: a report is one RPC line at most
// (trust.MaxRPCLine), so anything bigger could not have been sent.
const spoolEntryMax = trust.MaxRPCLine

// unreported is a spool file: what ReportRun would have sent.
type unreported struct {
	ID          string           `json:"id"`
	ResultToken string           `json:"result_token"`
	Result      trust.LiftResult `json:"result"`
}

// definiteReportErr is whether err is trust's definite answer to a report,
// one a resend of the same bytes gets again: the token is not the claim's
// or the host not the claimer (ErrForbidden), the run is not running any
// more or was reported already (ErrConflict, ErrGone, ErrExpired,
// ErrClaimed), no such run (ErrNotFound), a malformed report (ErrInvalid),
// the host not enrolled (ErrUnknown), a denial. Anything else (a dropped
// link, an internal error, a locked vault, too many requests) is
// transient.
func definiteReportErr(err error) bool {
	for _, s := range []error{trust.ErrForbidden, trust.ErrConflict, trust.ErrGone, trust.ErrExpired, trust.ErrClaimed,
		trust.ErrNotFound, trust.ErrInvalid, trust.ErrUnknown, trust.ErrDenied} {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

// jitter adds a random [0, d/4) to d: never less, so a retry never comes
// sooner than the backoff asked (llm's jittered, the same reasoning: every
// exec cut off by one trust restart must not reconnect in the same second).
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	return d + time.Duration(rand.Int64N(int64(d)/4+1))
}

// maskResult masks every secret value in res's text fields. runScript
// masked the streams already; this is the second wall, for any path a
// result takes to trust or the spool.
func maskResult(res trust.LiftResult, secrets map[string]string) trust.LiftResult {
	if len(secrets) == 0 {
		return res
	}
	vals := make([]string, 0, len(secrets))
	for _, v := range secrets {
		vals = append(vals, v)
	}
	m := secretmask.New(vals)
	res.Stdout, res.Stderr, res.Error = m.String(res.Stdout), m.String(res.Stderr), m.String(res.Error)
	return res
}

// sendReport reports res for run id, retrying a transient failure inside
// reportBudget (d.now and d.sleep: tests never sleep). It returns nil, a
// definite refusal, or the last transient error once the budget is spent.
func sendReport(ctx context.Context, cl claimer, d execDeps, id, token string, res trust.LiftResult) error {
	start, wait := d.now(), reportFirstWait
	for {
		actx, cancel := context.WithTimeout(ctx, reportAttempt)
		err := cl.ReportRun(actx, id, token, res)
		cancel()
		if err == nil || definiteReportErr(err) {
			return err
		}
		next := jitter(wait)
		if d.now().Add(next).Sub(start) > reportBudget {
			return err
		}
		fmt.Fprintf(execStderr, "trust exec %s: reporting the result to trust: %v (again in %s)\n", id, err, next.Round(time.Millisecond))
		if d.sleep != nil {
			d.sleep(next)
		} else {
			time.Sleep(next)
		}
		wait = min(wait*2, reportMaxWait)
	}
}

// reportOrSpool is execGrant's report: sent (retried), or spooled when
// the budget ran out. A definite refusal is logged and dropped: trust
// will never take it.
func reportOrSpool(ctx context.Context, cfg trust.ExecConfig, cl claimer, d execDeps, id, token string, res trust.LiftResult) {
	err := sendReport(ctx, cl, d, id, token, res)
	switch {
	case err == nil:
		return
	case definiteReportErr(err):
		fmt.Fprintf(execStderr, "trust exec %s: trust refused the result: %v\n", id, err)
		return
	}
	dir := cfg.UnreportedPath()
	if serr := spool(dir, unreported{ID: id, ResultToken: token, Result: res}); serr != nil {
		fmt.Fprintf(execStderr, "trust exec %s: reporting the result to trust: %v; and it could not be kept in %s: %v: the result is lost\n", id, err, dir, serr)
		return
	}
	fmt.Fprintf(execStderr, "trust exec %s: reporting the result to trust: %v; kept in %s, sent at exec's next start\n", id, err, filepath.Join(dir, id))
}

// spoolDir checks (and with create, makes) the spool directory: the
// expected owner's, 0700 (it holds result tokens and output), not a link,
// with every directory above it safe (ancestorsSafe).
func spoolDir(dir string, create bool) error {
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if err := owned(dir, false); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s: not a directory", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s: mode %v: the unreported spool must be 0700", dir, fi.Mode().Perm())
	}
	return ancestorsSafe(filepath.Dir(dir))
}

// beforeSpoolRename runs between the temp file's fsync and its rename
// (tests: a crash there leaves no entry).
var beforeSpoolRename = func(tmp string) {}

// spool writes u as dir/<id>: a temp file in dir, fsync, rename, then the
// directory fsynced, so an entry is whole or absent.
func spool(dir string, u unreported) error {
	if !trust.GrantIDRE.MatchString(u.ID) {
		return fmt.Errorf("%q is not a grant id", u.ID)
	}
	if err := spoolDir(dir, true); err != nil {
		return err
	}
	b, err := json.Marshal(u)
	if err != nil {
		return err
	}
	if len(b) > spoolEntryMax {
		return fmt.Errorf("the report is %d bytes, over %d", len(b), spoolEntryMax)
	}
	f, err := os.CreateTemp(dir, "."+u.ID+".tmp-*") // 0600; a dot name is never an entry
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // a no-op once renamed
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	beforeSpoolRename(tmp)
	if err := os.Rename(tmp, filepath.Join(dir, u.ID)); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// readSpooled checks spool entry name in dir and returns it, with the
// queue's care (readEntry): a grant id for a name, a regular file by Lstat
// and again by fstat of what O_NOFOLLOW opened, at most spoolEntryMax
// bytes, strict JSON naming the same id.
func readSpooled(dir, name string) (unreported, error) {
	var u unreported
	if !trust.GrantIDRE.MatchString(name) {
		return u, errors.New("not a grant id")
	}
	p := filepath.Join(dir, name)
	fi, err := os.Lstat(p)
	if err != nil {
		return u, err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return u, errors.New("a link, not a file")
	case !fi.Mode().IsRegular():
		return u, fmt.Errorf("not a regular file (%v)", fi.Mode().Type())
	case fi.Size() > spoolEntryMax:
		return u, fmt.Errorf("%d bytes: an entry holds at most %d", fi.Size(), spoolEntryMax)
	}
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return u, fmt.Errorf("open: %w", err)
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	ofi, err := f.Stat()
	if err != nil {
		return u, err
	}
	if !ofi.Mode().IsRegular() || !os.SameFile(fi, ofi) {
		return u, errors.New("replaced while it was read")
	}
	b, err := io.ReadAll(io.LimitReader(f, spoolEntryMax+1))
	if err != nil {
		return u, err
	}
	if len(b) > spoolEntryMax {
		return u, fmt.Errorf("over %d bytes", spoolEntryMax)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&u); err != nil {
		return u, fmt.Errorf("not a spooled report: %v", err)
	}
	if u.ID != name || u.ResultToken == "" {
		return u, errors.New("not the spooled report of its own id")
	}
	return u, nil
}

// spooledNames is the grant-id entries in dir, sorted; nil when dir does
// not exist (nothing was ever spooled) or is refused (logged: a spool
// another user could write is not sent from).
func spooledNames(dir string) []string {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := spoolDir(dir, false); err != nil {
		fmt.Fprintf(execStderr, "trust exec: the unreported spool is refused, nothing in it is sent: %v\n", err)
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		fmt.Fprintf(execStderr, "trust exec: the unreported spool %s: %v\n", dir, err)
		return nil
	}
	var names []string
	for _, e := range ents {
		if n := e.Name(); n != "" && n[0] != '.' { // a dot name is a temp file mid-write
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

// resendSpooled sends each spooled report once over cl: sent or
// definitely refused, its file is removed (a refusal, or an entry that is
// not one, logged); a transient failure keeps it for the next start.
func resendSpooled(ctx context.Context, cfg trust.ExecConfig, cl claimer) {
	dir := cfg.UnreportedPath()
	for _, name := range spooledNames(dir) {
		u, err := readSpooled(dir, name)
		if err != nil {
			fmt.Fprintf(execStderr, "trust exec: unreported spool entry %q: refused, left in place: %v\n", name, err)
			continue
		}
		actx, cancel := context.WithTimeout(ctx, reportAttempt)
		err = cl.ReportRun(actx, u.ID, u.ResultToken, u.Result)
		cancel()
		switch {
		case err == nil:
			fmt.Fprintf(execStderr, "trust exec %s: sent the result kept in %s\n", u.ID, dir)
		case definiteReportErr(err):
			fmt.Fprintf(execStderr, "trust exec %s: trust refused the result kept in %s, dropped: %v\n", u.ID, dir, err)
		default:
			fmt.Fprintf(execStderr, "trust exec %s: the result kept in %s is still not sent: %v\n", u.ID, dir, err)
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(execStderr, "trust exec %s: removing %s: %v\n", u.ID, filepath.Join(dir, name), err)
		}
	}
}

// resendBeforeDrain is the queue's resend: a drain (and each --watch pass)
// that finds something spooled dials trust for it first, even when no
// entry is queued, so a result kept while trust was down goes out at the
// next pass, not at the next run.
func resendBeforeDrain(cfg trust.ExecConfig, d execDeps) {
	if len(spooledNames(cfg.UnreportedPath())) == 0 {
		return
	}
	l, err := openLink(cfg, d)
	if err != nil {
		fmt.Fprintf(execStderr, "trust exec: the unreported spool is kept: %v\n", err)
		return
	}
	defer l.close()
	resendSpooled(l.ctx, cfg, l.cl)
}
