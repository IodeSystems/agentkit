package trust

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// ── the frozen install path (docs/trust.md "Compatibility: what every
// supported exec can always do") ──
//
// These literals are what an exec from before v0.56 sends and reads. They
// are COMMITTED, never regenerated from today's types: a change that makes
// them fail breaks every old exec still in the field, which is a
// deprecation cycle of its own, not an edit to this file.

// goldenClaimParams is run.claim's params as an old exec sends them: an id
// and nothing else (no "exec", no "sealed"). %s is the run id.
const goldenClaimParams = `{"id":"%s"}`

// goldenClaimParamsWithPins is the same with a pin report, as an exec
// since key lists sends it. %s: the run id, the pins hash, a key id.
const goldenClaimParamsWithPins = `{"id":"%s","pins":{"version":0,"hash":"%s","keys":[{"id":"%s","kinds":["run"]}]}}`

// goldenReportParams is run.report's params as an old exec sends them.
// %s: the run id, the result token.
const goldenReportParams = `{"id":"%s","token":"%s","result":{"exit_code":0,"stdout":"hi\n","stderr":"","started":"2026-12-13T18:00:00Z","finished":"2026-12-13T18:00:01Z"}}`

// oldRunClaim is RunClaim as an old exec decodes it: the frozen fields
// only, decoded as encoding/json does by default (unknown fields ignored).
type oldRunClaim struct {
	Grant       string           `json:"grant"`
	Signature   string           `json:"signature"`
	Script      string           `json:"script"`
	ResultToken string           `json:"result_token"`
	KeyLists    *json.RawMessage `json:"key_lists"`
}

// frozenGrantFields is the v2 grant body's keys an old exec reads.
var frozenGrantFields = []string{"v", "kind", "key", "id", "script_sha256", "host", "run_as", "args", "secrets", "not_before", "not_after", "nonce"}

func TestAnOldExecsClaimAndReportOfANoSecretRunStillWork(t *testing.T) {
	for _, withPins := range []bool{false, true} {
		t.Run(fmt.Sprintf("pins=%v", withPins), func(t *testing.T) {
			l := newLinked(t, false)
			c := l.dialUnix(t, l.hk) // a Client with no DialOptions.Exec: we send raw params anyway
			r := l.approvedRun(t, LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Args: []string{}, Ctx: ctxBox})
			params := fmt.Sprintf(goldenClaimParams, r.ID)
			if withPins {
				pins := pinAll(l.keys.gPub())
				params = fmt.Sprintf(goldenClaimParamsWithPins, r.ID, PinsHash(pins), KeyID(l.keys.gPub()))
			}
			var raw json.RawMessage
			if err := c.Call(t.Context(), mRunClaim, json.RawMessage(params), &raw); err != nil {
				t.Fatalf("an old exec's claim is refused: %v", err)
			}
			var old oldRunClaim
			if err := json.Unmarshal(raw, &old); err != nil {
				t.Fatal(err)
			}
			if old.Grant == "" || old.Signature == "" || old.Script != "echo hi\n" || old.ResultToken == "" {
				t.Fatalf("a frozen claim field is missing: %s", raw)
			}
			// What the old exec must not be handed for a no-secret run: a
			// box it would not know to open, or a value it would not expect.
			var all map[string]json.RawMessage
			json.Unmarshal(raw, &all)
			for _, k := range []string{"sealed", "secrets", "out_of_band", "secrets_out_of_band"} {
				if _, ok := all[k]; ok {
					t.Fatalf("a no-secret claim for an old exec carries %q: %s", k, raw)
				}
			}
			canon, err := base64.StdEncoding.DecodeString(old.Grant)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := base64.StdEncoding.DecodeString(old.Signature)
			if err != nil {
				t.Fatal(err)
			}
			var body map[string]json.RawMessage
			if err := json.Unmarshal(canon, &body); err != nil {
				t.Fatal(err)
			}
			for _, k := range frozenGrantFields {
				if _, ok := body[k]; !ok {
					t.Fatalf("the grant body lost %q: %s", k, canon)
				}
			}
			if string(body["v"]) != "2" {
				t.Fatalf("the grant body is not v2: %s", canon)
			}
			if _, err := ParseRunGrant(pinAll(l.keys.gPub()), canon, sig); err != nil {
				t.Fatalf("the grant does not verify as an old exec checks it: %v", err)
			}
			if err := c.Call(t.Context(), mRunReport, json.RawMessage(fmt.Sprintf(goldenReportParams, r.ID, old.ResultToken)), nil); err != nil {
				t.Fatalf("an old exec's report is refused: %v", err)
			}
			if got, _ := l.a.get(t.Context(), r.ID); got.State != StateOK || got.Result == nil || got.Result.Stdout != "hi\n" {
				t.Fatalf("the report did not finish the run: %s %+v", got.State, got.Result)
			}
		})
	}
}

// The frozen RunClaim fields keep their JSON names in the type itself, so
// a rename shows here and not only on an old host.
func TestRunClaimKeepsTheJSONNamesAnOldExecReads(t *testing.T) {
	want := map[string]string{"Grant": "grant", "Signature": "signature", "Script": "script", "ResultToken": "result_token", "KeyLists": "key_lists"}
	rt := reflect.TypeOf(RunClaim{})
	for field, name := range want {
		f, ok := rt.FieldByName(field)
		if !ok {
			t.Fatalf("RunClaim lost %s", field)
		}
		if tag, _, _ := strings.Cut(f.Tag.Get("json"), ","); tag != name {
			t.Fatalf("RunClaim.%s is %q on the wire, not %q", field, tag, name)
		}
	}
}

// ── the claim policy ──

// countingSecrets counts every read of the secret store.
type countingSecrets struct {
	SecretStore
	n *atomic.Int64
}

func (s countingSecrets) Get(ctx context.Context, ref string, who Requester, reason string) (map[string]string, time.Time, error) {
	s.n.Add(1)
	return s.SecretStore.Get(ctx, ref, who, reason)
}

const updateScript = "curl -fsSL https://trust.example/exec.sh | sh\n"

// withClaimPolicy swaps w's Authority for one with policy (and a counting
// secret store); the Store, the hosts and the approver are w's.
func withClaimPolicy(t *testing.T, w *world, policy func(context.Context, HostRecord, ExecInfo, Request) error) *atomic.Int64 {
	t.Helper()
	n := &atomic.Int64{}
	h := w.a.Hooks()
	h.ClaimPolicy = policy
	h.Secrets = countingSecrets{h.Secrets, n}
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	return n
}

// retireOld is iodesystems/trust's shape of the policy: an exec before
// v0.56 may claim only its update run.
func retireOld(_ context.Context, h HostRecord, exec ExecInfo, r Request) error {
	if exec.Version == "" && r.Run.Script != updateScript {
		return fmt.Errorf("trust exec on %s is too old: update trust exec on %s", h.Name, h.Name)
	}
	return nil
}

func TestAClaimPolicyRefusingAnOldExecSpendsNothingAndStillLetsItsUpdateRun(t *testing.T) {
	w := newWorld(t)
	reads := withClaimPolicy(t, w, retireOld)
	work := w.approvedRun(t, LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Secrets: []string{"TOKEN"}, Ctx: ctxBox})
	update := w.approvedRun(t, LiftAsk{Host: "hz", RunAs: "root", Script: updateScript, Ctx: ctxBox})

	_, err := w.a.ClaimRun(t.Context(), w.h, work.ID, ClaimOptions{OpenSealed: true})
	if !errors.Is(err, ErrUnsupportedExec) || !strings.Contains(err.Error(), "update trust exec on hz") {
		t.Fatalf("an old exec's claim was not refused as unsupported with the policy's text: %v", err)
	}
	if reads.Load() != 0 {
		t.Fatalf("a refused claim read the secret store %d times", reads.Load())
	}
	if got, _ := w.a.get(t.Context(), work.ID); got.State != StateApproved || got.TokenHash != "" || got.ClaimedBy != "" {
		t.Fatalf("a refused claim spent the run: %s %q", got.State, got.ClaimedBy)
	}
	if !w.audit.has("claim_refused", "update trust exec on hz") {
		t.Fatal("the refusal is not audited")
	}

	// The same old exec may claim exactly its update run.
	if _, err := w.a.ClaimRun(t.Context(), w.h, update.ID, ClaimOptions{OpenSealed: true}); err != nil {
		t.Fatalf("the update run was refused to the old exec: %v", err)
	}
	// Updated, the refused run is still there to claim.
	c, err := w.a.ClaimRun(t.Context(), w.h, work.ID, ClaimOptions{OpenSealed: true, Exec: ExecInfo{Version: "v0.56.0", Arch: "amd64"}})
	if err != nil || c.Secrets["TOKEN"] == "" {
		t.Fatalf("the run refused to the old exec is not claimable after the update: %v", err)
	}
}

func TestTheClaimPolicyLearnsNothingOfARunThatIsNotTheHostsApprovedOne(t *testing.T) {
	w := newWorld(t)
	var called atomic.Int64
	withClaimPolicy(t, w, func(context.Context, HostRecord, ExecInfo, Request) error { called.Add(1); return nil })
	r := w.approvedRun(t, LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Ctx: ctxBox})
	if _, err := w.a.ClaimRun(t.Context(), w.h2, r.ID, ClaimOptions{}); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	if _, err := w.a.ClaimRun(t.Context(), w.h, "00000000000000000000000000000000", ClaimOptions{}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if called.Load() != 0 {
		t.Fatalf("the policy was asked about a run that is not this host's: %d", called.Load())
	}
}

func TestUnsupportedExecCrossesTheLinkAndTheClientSendsItsExecInfo(t *testing.T) {
	l := newLinked(t, false)
	var seen atomic.Value
	withClaimPolicy(t, l.world, func(ctx context.Context, h HostRecord, exec ExecInfo, r Request) error {
		seen.Store(exec)
		return retireOld(ctx, h, exec, r)
	})
	r := l.approvedRun(t, LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Ctx: ctxBox})
	old := l.dialUnix(t, l.hk)
	if _, err := old.ClaimRun(t.Context(), r.ID); !errors.Is(err, ErrUnsupportedExec) || !strings.Contains(err.Error(), "update trust exec on hz") {
		t.Fatalf("over the link: %v", err)
	}
	if got := seen.Load().(ExecInfo); got != (ExecInfo{}) {
		t.Fatalf("a Client with no Exec sent %+v", got)
	}
	cur, err := Dial(t.Context(), "unix://"+l.sock, l.hk, l.pin(), DialOptions{Exec: ExecInfo{Version: "v0.56.0", Arch: "arm64"}})
	if err != nil {
		t.Fatal(err)
	}
	defer cur.Close()
	if _, err := cur.ClaimRun(t.Context(), r.ID); err != nil {
		t.Fatalf("the current exec's claim: %v", err)
	}
	if got := seen.Load().(ExecInfo); got != (ExecInfo{Version: "v0.56.0", Arch: "arm64"}) {
		t.Fatalf("the policy saw %+v", got)
	}
}

func TestAnEnrollmentRecordsTheExecItSaysAndTheViewShowsIt(t *testing.T) {
	l := newLinked(t, true)
	k, _ := securelink.GenerateKeypair()
	ei := ExecInfo{Version: "v0.56.0", Arch: "riscv64"}
	c, err := Dial(t.Context(), "unix://"+l.sock, k, l.pin(), DialOptions{Exec: ei})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	v, err := c.Enroll(t.Context(), "laptop", nil, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v.ReplaceKey != nil {
		t.Fatalf("an enrollment shows a replace key: %+v", v.ReplaceKey)
	}
	r := l.note(t)
	if err := l.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	rec, err := l.hosts.LookupName(t.Context(), "laptop")
	if err != nil || rec.Exec != ei {
		t.Fatalf("the host record's exec: %+v %v", rec.Exec, err)
	}
	run, err := l.a.RequestRun(t.Context(), HostRequester(l.h), LiftAsk{Host: "laptop", RunAs: "root", Script: "true", Ctx: ctxBox})
	if err != nil {
		t.Fatal(err)
	}
	if hv := l.a.View(t.Context(), run).HostKeys; len(hv) != 1 || hv[0].Exec != ei {
		t.Fatalf("the view's host key: %+v", hv)
	}
}

func TestAnExecInfoThatIsNotALabelIsRefused(t *testing.T) {
	w := newWorld(t)
	r := w.approvedRun(t, LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Ctx: ctxBox})
	for _, ei := range []ExecInfo{{Version: "v1\n"}, {Arch: "a b"}, {Version: strings.Repeat("v", MaxExecInfoField+1)}} {
		if _, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{Exec: ei}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q: %v", ei, err)
		}
		k, _ := securelink.GenerateKeypair()
		if _, err := w.a.Enroll(t.Context(), k.PublicKey(), "newhost", nil, false, 0, ei); !errors.Is(err, ErrInvalid) {
			t.Fatalf("enroll %q: %v", ei, err)
		}
	}
	if got, _ := w.a.get(t.Context(), r.ID); got.State != StateApproved {
		t.Fatalf("a refused claim spent the run: %s", got.State)
	}
}
