package main

// unreported_test.go: the report's retry and the spool. Time is a fake
// clock advanced by the fake sleep: no test sleeps.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// flaky fails every ReportRun with err while fail says so (a count of
// failures left; negative: always), then passes it on.
type flaky struct {
	claimer
	mu    *sync.Mutex
	fail  *int
	err   error
	calls *int
}

func (f flaky) ReportRun(ctx context.Context, id, token string, res trust.LiftResult) error {
	f.mu.Lock()
	*f.calls++
	failing := *f.fail != 0
	if *f.fail > 0 {
		*f.fail--
	}
	f.mu.Unlock()
	if failing {
		return f.err
	}
	return f.claimer.ReportRun(ctx, id, token, res)
}

// fakeTime is a clock the sleep advances; slept records each wait.
type fakeTime struct {
	t     time.Time
	slept []time.Duration
}

func (f *fakeTime) now() time.Time { return f.t }
func (f *fakeTime) sleep(d time.Duration) {
	f.slept = append(f.slept, d)
	f.t = f.t.Add(d)
}

// flakyDeps is tg's deps with reports failing as flaky says, on a fake clock.
func flakyDeps(tg *target, fail *int, err error, calls *int) (execDeps, *fakeTime) {
	d := tg.deps()
	ft := &fakeTime{t: time.Now()}
	inner := d.dial
	mu := &sync.Mutex{}
	d.dial = func(ctx context.Context, cfg trust.ExecConfig, me securelink.Identity, pin trust.TrustKeys) (claimer, error) {
		c, e := inner(ctx, cfg, me, pin)
		return flaky{claimer: c, mu: mu, fail: fail, err: err, calls: calls}, e
	}
	d.sleep = ft.sleep
	// The grant's window is checked against now: keep the real clock for
	// the claim, the fake one only moves while the report waits.
	start := time.Now()
	ft.t = start
	d.now = ft.now
	return d, ft
}

func quiet(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	old := execStderr
	execStderr = &b
	t.Cleanup(func() { execStderr = old })
	return &b
}

func runState(t *testing.T, tg *target, id string) trust.State {
	t.Helper()
	r, err := tg.a.Status(t.Context(), trust.HostRequester(trust.HostRecord{Name: "laptop", Pub: [32]byte{9}}), id)
	if err != nil {
		t.Fatal(err)
	}
	return r.State
}

func spoolOf(tg *target) string { return tg.cfg.UnreportedPath() }

func TestATransientReportFailureIsRetriedWithJitteredDoublingBackoff(t *testing.T) {
	quiet(t)
	tg := newTarget(t)
	id := tg.approved(t)
	fail, calls := 4, 0
	d, ft := flakyDeps(tg, &fail, errors.New("the link dropped"), &calls)
	if o := execGrant(tg.cfg, id, d); o.State != "ok" {
		t.Fatalf("%+v", o)
	}
	if calls != 5 || len(ft.slept) != 4 {
		t.Fatalf("%d calls, slept %v", calls, ft.slept)
	}
	for i, base := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second} {
		if s := ft.slept[i]; s < base || s > base+base/4 {
			t.Fatalf("wait %d is %s, not %s plus at most a quarter (additive jitter)", i, s, base)
		}
	}
	if st := runState(t, tg, id); st != trust.StateOK {
		t.Fatalf("the retried report did not land: %s", st)
	}
	if _, err := os.Lstat(filepath.Join(spoolOf(tg), id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a report that went out was spooled: %v", err)
	}
}

func TestADefiniteRefusalOfTheReportIsNeitherRetriedNorSpooled(t *testing.T) {
	log := quiet(t)
	tg := newTarget(t)
	id := tg.approved(t)
	fail, calls := -1, 0
	d, ft := flakyDeps(tg, &fail, fmt.Errorf("%w: not the result token of run %s's claim", trust.ErrForbidden, id), &calls)
	execGrant(tg.cfg, id, d)
	if calls != 1 || len(ft.slept) != 0 {
		t.Fatalf("a definite refusal was retried: %d calls, slept %v", calls, ft.slept)
	}
	if ents, _ := os.ReadDir(spoolOf(tg)); len(ents) != 0 {
		t.Fatalf("a definite refusal was spooled: %v", ents)
	}
	if !strings.Contains(log.String(), "trust refused the result") {
		t.Fatalf("the refusal is not on stderr: %q", log)
	}
}

func TestAReportTrustNeverTakesIsSpooledAfterTheBudgetAndSentAtTheNextStart(t *testing.T) {
	log := quiet(t)
	tg := newTarget(t)
	id, next := tg.approved(t), tg.approved(t)
	fail, calls := -1, 0
	d, ft := flakyDeps(tg, &fail, errors.New("trust: internal error"), &calls)
	o := execGrant(tg.cfg, id, d)
	if o.State != "ok" {
		t.Fatalf("%+v", o)
	}
	var total time.Duration
	for i, s := range ft.slept {
		total += s
		if s > reportMaxWait+reportMaxWait/4 {
			t.Fatalf("wait %d is %s, over the cap", i, s)
		}
	}
	if total > reportBudget || total < reportBudget-2*reportMaxWait {
		t.Fatalf("the retries took %s of a %s budget", total, reportBudget)
	}
	dir := spoolOf(tg)
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the spool directory: %v %v", fi, err)
	}
	p := filepath.Join(dir, id)
	fi, err = os.Lstat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the spooled report: %v %v", fi, err)
	}
	b, _ := os.ReadFile(p)
	var u unreported
	if err := json.Unmarshal(b, &u); err != nil || u.ID != id || u.ResultToken == "" || u.Result.Stdout != "ran\n" {
		t.Fatalf("the spooled report: %s %v", b, err)
	}
	if !strings.Contains(log.String(), "kept in "+p) {
		t.Fatalf("stderr does not say where it is kept: %q", log)
	}
	if st := runState(t, tg, id); st != trust.StateRunning {
		t.Fatalf("%s", st)
	}

	// trust is back: the next run's exec sends the kept report first.
	fail = 0
	if o := execGrant(tg.cfg, next, d); o.State != "ok" {
		t.Fatalf("%+v", o)
	}
	if st := runState(t, tg, id); st != trust.StateOK {
		t.Fatalf("the kept report was not sent at the next start: %s", st)
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a sent report is still kept: %v", err)
	}
}

// The resend at a start is one try: a trust still down keeps the entry and
// does not delay the new run by a retry budget.
func TestAResendThatFailsAgainKeepsTheEntryAndDoesNotWait(t *testing.T) {
	quiet(t)
	tg := newTarget(t)
	id := tg.approved(t)
	c, err := tg.a.ClaimRun(t.Context(), tg.h, id, trust.ClaimOptions{OpenSealed: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := spool(spoolOf(tg), unreported{ID: id, ResultToken: c.ResultToken, Result: trust.LiftResult{Stdout: "late\n"}}); err != nil {
		t.Fatal(err)
	}
	fail, calls := -1, 0
	d, ft := flakyDeps(tg, &fail, errors.New("the link dropped"), &calls)
	resendBeforeDrain(tg.cfg, d)
	if calls != 1 || len(ft.slept) != 0 {
		t.Fatalf("the resend retried: %d calls, slept %v", calls, ft.slept)
	}
	if _, err := os.Lstat(filepath.Join(spoolOf(tg), id)); err != nil {
		t.Fatalf("a report trust did not take was dropped: %v", err)
	}
}

// A drain with nothing queued still sends what is kept: each --watch pass
// drains, so a result kept while trust was down goes out at the next pass.
func TestADrainWithAnEmptyQueueStillSendsAKeptReport(t *testing.T) {
	quiet(t)
	tg := newTarget(t)
	id := tg.approved(t)
	c, err := tg.a.ClaimRun(t.Context(), tg.h, id, trust.ClaimOptions{OpenSealed: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := spool(spoolOf(tg), unreported{ID: id, ResultToken: c.ResultToken, Result: trust.LiftResult{Stdout: "late\n"}}); err != nil {
		t.Fatal(err)
	}
	q := newQueue(t)
	if out := drainAll(t, tg, q, tg.deps()); len(out) != 0 {
		t.Fatalf("%+v", out)
	}
	if st := runState(t, tg, id); st != trust.StateOK {
		t.Fatalf("the kept report was not sent by the drain: %s", st)
	}
}

// A kept report trust definitely refuses (a wrong token: someone else's
// run, or one that ended) is dropped and logged; it would never land.
func TestAKeptReportTrustRefusesIsDroppedAndLogged(t *testing.T) {
	log := quiet(t)
	tg := newTarget(t)
	id := tg.approved(t)
	if _, err := tg.a.ClaimRun(t.Context(), tg.h, id, trust.ClaimOptions{OpenSealed: true}); err != nil {
		t.Fatal(err)
	}
	if err := spool(spoolOf(tg), unreported{ID: id, ResultToken: "not-the-token"}); err != nil {
		t.Fatal(err)
	}
	resendBeforeDrain(tg.cfg, tg.deps())
	if _, err := os.Lstat(filepath.Join(spoolOf(tg), id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused report is still kept: %v", err)
	}
	if !strings.Contains(log.String(), "trust refused the result kept in") {
		t.Fatalf("%q", log)
	}
}

// The spool holds what a script printed: no secret value reaches it,
// whether runScript masked it (the real path) or a result arrived
// unmasked (the second wall, maskResult).
func TestASpooledReportNeverHoldsASecretValue(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("no /bin/bash")
	}
	const secret = "tok-s3cr3t-value-42" // newTarget's TOKEN
	for _, real := range []bool{true, false} {
		t.Run(fmt.Sprintf("runScript=%v", real), func(t *testing.T) {
			quiet(t)
			tg := newTarget(t)
			tg.run = func(sp runSpec) trust.LiftResult {
				if !real {
					return trust.LiftResult{Stdout: "out " + secret, Stderr: secret, Error: "err " + secret}
				}
				sp.script = "echo \"out $TRUST_SECRET_TOKEN\"; echo \"$TRUST_SECRET_TOKEN\" >&2\n"
				return runScript(sp)
			}
			id := tg.approved(t, "TOKEN")
			fail, calls := -1, 0
			d, _ := flakyDeps(tg, &fail, errors.New("the link dropped"), &calls)
			o := execGrant(tg.cfg, id, d)
			b, err := os.ReadFile(filepath.Join(spoolOf(tg), id))
			if err != nil {
				t.Fatalf("not spooled: %v (%+v)", err, o)
			}
			if bytes.Contains(b, []byte(secret)) || !bytes.Contains(b, []byte("out ***")) {
				t.Fatalf("the spool holds %s", b)
			}
			if strings.Contains(o.Stdout+o.Stderr+o.Error, secret) {
				t.Fatalf("the outcome holds the secret: %+v", o)
			}
		})
	}
}

// Spool entries are read with the queue's care: a link, a name that is
// not an id, an oversize file, or one that names another id is refused
// and left, never sent.
func TestASpoolEntryThatIsNotOneIsRefusedAndNotSent(t *testing.T) {
	log := quiet(t)
	tg := newTarget(t)
	dir := spoolOf(tg)
	if err := spoolDir(dir, true); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(tdir(t), "elsewhere")
	os.WriteFile(other, []byte(`{"id":"aaaaaaaaaaaaaaaa","result_token":"t","result":{"exit_code":0,"stdout":"","stderr":""}}`), 0o600)
	os.Symlink(other, filepath.Join(dir, "aaaaaaaaaaaaaaaa"))
	os.WriteFile(filepath.Join(dir, "bbbbbbbbbbbbbbbb"), []byte(`{"id":"cccccccccccccccc","result_token":"t","result":{"exit_code":0,"stdout":"","stderr":""}}`), 0o600)
	os.WriteFile(filepath.Join(dir, "dddddddddddddddd"), bytes.Repeat([]byte("x"), spoolEntryMax+1), 0o600)
	os.WriteFile(filepath.Join(dir, "eeeeeeeeeeeeeeee"), []byte(`{"id":"eeeeeeeeeeeeeeee","result_token":"t","extra":1}`), 0o600)
	os.WriteFile(filepath.Join(dir, "not-an-id"), []byte(`{}`), 0o600)
	var calls int
	fail := 0
	d, _ := flakyDeps(tg, &fail, nil, &calls)
	resendBeforeDrain(tg.cfg, d)
	if calls != 0 {
		t.Fatalf("a refused entry was sent (%d reports)", calls)
	}
	for _, n := range []string{"aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", "dddddddddddddddd", "eeeeeeeeeeeeeeee", "not-an-id"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); err != nil {
			t.Fatalf("%s was removed: %v", n, err)
		}
		if !strings.Contains(log.String(), fmt.Sprintf("%q: refused", n)) {
			t.Fatalf("%s's refusal is not logged: %q", n, log)
		}
	}
}

// A spool directory another user could read or write is not used: it
// holds result tokens.
func TestASpoolDirectoryOthersCanReachIsRefused(t *testing.T) {
	quiet(t)
	tg := newTarget(t)
	dir := spoolOf(tg)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	if err := spool(dir, unreported{ID: "aaaaaaaaaaaaaaaa", ResultToken: "t"}); err == nil || !strings.Contains(err.Error(), "must be 0700") {
		t.Fatalf("spooled into a readable directory: %v", err)
	}
	if names := spooledNames(dir); names != nil {
		t.Fatalf("%v", names)
	}
}

func TestExecConfigUnreportedIsAbsoluteAndDefaultsBesideTheUsedRecord(t *testing.T) {
	c := trust.ExecConfig{Used: "/var/lib/trust/used"}
	if p := c.UnreportedPath(); p != "/var/lib/trust/unreported" {
		t.Fatal(p)
	}
	if p := (trust.ExecConfig{}).UnreportedPath(); p != "/var/lib/trust/unreported" {
		t.Fatal(p)
	}
	base := trust.ExecConfig{URL: "wss://t/link", TrustLink: strings.Repeat("ab", 32), Names: []string{"h"}, Keys: &trust.Pins{{}}}
	base.Unreported = "spool"
	if err := base.Validate(trust.ExecValidation{}); err == nil || !strings.Contains(err.Error(), "unreported") {
		t.Fatalf("a relative spool: %v", err)
	}
	base.Unreported = "/srv/trust/unreported"
	if err := base.Validate(trust.ExecValidation{}); err != nil {
		t.Fatal(err)
	}
}
