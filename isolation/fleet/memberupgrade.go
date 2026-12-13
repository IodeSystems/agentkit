package fleet

// The member's side of an upgrade (design §17): it decides, on its OWN
// config, whether to take a binary a manager sends, stages and checks it,
// swaps it in with the old one kept, restarts into it, and rolls back
// when the new one does not come back.
//
// Taking one (member.upgrade, in this order; any "no" changes nothing):
//
//   - MemberConfig.Upgrade nil: every upgrade is refused.
//   - The link must be the member's host admin (ManagerLink.HostAdmin),
//     in both modes, and the Ceiling is asked (isolation.OpUpgrade).
//   - The binary's os/arch must be this process's (runtime.GOOS/GOARCH).
//   - SIGNED mode (UpgradePolicy.ReleaseKeys set) needs BOTH proofs: the
//     binary proven by a release key (a signature over its release
//     statement, or a signed manifest naming its version and this
//     platform's hash; trust.go), AND the manager certified by a release
//     key: its certificate (member.welcome) names this link's pinned key
//     and has not expired. A dev manager cannot upgrade a prod member,
//     and a stolen release cannot be pushed by an uncertified manager.
//     UNSIGNED mode (no keys: dev, staging) takes the hash on the
//     manager's word. The mode is the member's config, never the
//     manager's say.
//   - Versions are compared as semver: an older one is refused unless
//     AllowDowngrade (recorded). In signed mode a version that is not
//     semver is refused.
//   - BinaryPath must be a regular file in a directory that is neither
//     group- nor world-writable (a rename there is the swap: anyone who
//     could write the directory could swap their own).
//   - keep-boxes needs a host that can hand its boxes over
//     (isolation.HandoverHost), every live box handover-able, no Restart
//     hook, and UpgradePolicy.KeepBoxes (this binary's main adopts a
//     handover: it calls Resumed).
//
// Staging: the bytes go to a temp file BESIDE BinaryPath (same directory,
// so the swap is a rename), hashed as they arrive; size and hash must be
// the release's. It is made 0755 with BinaryPath's owner, fsync'd, and
// run as `<staged> upgrade-check` (version, platform and its own hash
// must be what was checked). The old binary is kept (a hard link beside
// it) until the member came back. The record of the upgrade is written
// beside it (`.<name>.upgrade`), and the watchdog (`<old> upgrade-watch`,
// isolation/upgrade.go) started, before anything is swapped.
//
// Restart: drain first (no Acquire on any session; up to Deadline for
// the boxes to end, then each left is released with its normal report),
// or keep-boxes (isolation.Handover: the boxes are frozen and passed on).
// The sessions close without member.bye. The staged file is renamed over
// BinaryPath, and the process RE-EXECS IN PLACE (syscall.Exec: the same
// pid under systemd, launchd or a bare `box-agent connect`), handing on
// its state through an unlinked file whose descriptor survives the exec
// (AGENTKIT_FLEET_RESUME). With UpgradePolicy.Restart set, the library
// verifies, stages and swaps, then calls it instead of exec'ing (the
// embedder restarts itself its own way); Run then returns
// ErrUpgradeRestart.
//
// Coming back: the new process (Resumed, then NewMember with the Resume)
// reports the outcome in its hello on the upgrading link
// (MemberHello.Upgrade). Once that hello is answered the record, the
// kept old binary and anything staged are removed, and only THEN does the
// manager's Upgrade return: the member says so (member.upgrade-told, or
// the next hello's Told when that call did not get through), so an
// Upgrade that returned finds nothing of it beside the binary and the
// member not busy telling it. A crash after the answer and before the
// removal leaves the record: the next start (resumeFromDisk) owes the
// outcome again, reports it, and removes them then; nothing is left for
// good. If no hello was answered within ComeBack, the
// new process restores the old binary and re-execs it (keep-boxes: with
// the boxes, so they survive a bad upgrade too). If the new binary cannot
// even do that (it hangs or crashes), the watchdog restores the old
// binary at its deadline and kills a hung image, and the supervisor
// starts the old one, which reports the rollback. A failed exec rolls
// back in place: the old binary restored, the boxes thawed.
//
// Box agents inside running boxes are not upgraded: they are the old
// binary's processes (a rename keeps their inode), and the box wire is
// version-tolerant.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

// UpgradePolicy is a member's own rules for its upgrades
// (MemberConfig.Upgrade; nil refuses every upgrade).
type UpgradePolicy struct {
	// BinaryPath is the member's binary, swapped by rename: an absolute
	// path to a regular file in a directory not group- or world-writable.
	BinaryPath string
	// ReleaseKeys are the ed25519 keys whose signatures prove a release
	// and certify a manager (trust.go). Empty: UNSIGNED mode (dev,
	// staging). Several: a rotation (the current and the next key).
	ReleaseKeys []ed25519.PublicKey
	// Restart, when set, is called with BinaryPath once the new binary is
	// verified, staged and swapped in, instead of the exec: the embedder
	// restarts itself its own way (it may not be box-agent, and may do
	// more than serve boxes). A nil return ends Run with
	// ErrUpgradeRestart; an error rolls back (the old binary restored).
	// keep-boxes is refused with it.
	Restart func(staged string) error
	// KeepBoxes says this binary's main adopts a handover at start
	// (Resumed, then Resume.LocalHost and MemberConfig.Resume): only then
	// is an UpgradeKeepBoxes upgrade taken.
	KeepBoxes bool
}

// ErrUpgradeRestart is Run's when an upgrade went through
// UpgradePolicy.Restart: this process should end; the restarted one
// reports the upgrade.
var ErrUpgradeRestart = errors.New("fleet: the member was upgraded through UpgradePolicy.Restart: this process should end, its successor reports the upgrade")

// resumeEnv names the descriptor of an upgrade's handed-on state.
const resumeEnv = "AGENTKIT_FLEET_RESUME"

// upgradeRecord is the upgrade's record file (`.<name>.upgrade` beside
// the binary): the watchdog's fields (isolation.UpgradeWatch) and the
// member's. It holds no secret: it outlives the exec on disk.
type upgradeRecord struct {
	isolation.UpgradeWatch
	ID             string    `json:"id"`
	From           string    `json:"from"`
	To             string    `json:"to"`
	Mode           string    `json:"mode"`
	LinkKey        string    `json:"link_key"`
	Who            string    `json:"who,omitempty"`
	Via            string    `json:"via,omitempty"`
	AllowDowngrade bool      `json:"allow_downgrade,omitempty"`
	Downgrade      bool      `json:"downgrade,omitempty"`
	ComeBackMS     int64     `json:"come_back_ms"`
	ComeBackBy     time.Time `json:"come_back_by,omitempty"`
	// Phase: staged (checked, not swapped), restarting (swapped, the new
	// binary starting), rolling-back (the old binary restored, starting).
	Phase  string `json:"phase"`
	Reason string `json:"reason,omitempty"`
	Staged string `json:"staged,omitempty"`
}

func (r upgradeRecord) comeBack() time.Duration {
	if r.ComeBackMS <= 0 {
		return 60 * time.Second
	}
	return time.Duration(r.ComeBackMS) * time.Millisecond
}

func recordPath(bin string) string {
	return filepath.Join(filepath.Dir(bin), "."+filepath.Base(bin)+".upgrade")
}

func writeRecord(path string, r upgradeRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return isolation.WriteFileAtomic(path, b, 0o600)
}

func readRecord(path string) (upgradeRecord, error) {
	var r upgradeRecord
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, &r)
}

// resumeState is what an exec in place hands on.
type resumeState struct {
	Version  int                 `json:"version"`
	Record   upgradeRecord       `json:"record"`
	Owners   []ownedBox          `json:"owners,omitempty"`
	Pending  []pendingEnds       `json:"pending,omitempty"`
	Ends     []keptEndW          `json:"ends,omitempty"`
	Watchdog int                 `json:"watchdog,omitempty"`
	Host     *isolation.Handover `json:"host,omitempty"`
}

type ownedBox struct {
	Box      string `json:"box"`
	Key      string `json:"key"`
	Instance string `json:"instance"`
}

type pendingEnds struct {
	Key      string     `json:"key"`
	Instance string     `json:"instance"`
	Ends     []boxEnded `json:"ends"`
}

type keptEndW struct {
	Box string   `json:"box"`
	Key string   `json:"key"`
	End boxEnded `json:"end"`
}

// Resume is the state an upgrade's exec in place handed this process
// (Resumed). A nil Resume is a process that was not handed anything.
type Resume struct {
	st resumeState
}

// Resumed reads the state an upgrade's exec handed this process, once
// (the descriptor is closed and the variable unset), or nil when there is
// none. Call it early in main, before anything else starts a process:
// the boxes' descriptors are inherited, and are closed-on-exec only once
// they are adopted (Resume.LocalHost).
func Resumed() (*Resume, error) {
	v, ok := os.LookupEnv(resumeEnv)
	if !ok {
		return nil, nil
	}
	_ = os.Unsetenv(resumeEnv)
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return nil, fmt.Errorf("fleet: %s=%q is not a descriptor", resumeEnv, v)
	}
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "fleet-resume")
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 256<<20))
	if err != nil {
		return nil, fmt.Errorf("fleet: the handed-on state: %w", err)
	}
	var st resumeState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("fleet: the handed-on state: %w", err)
	}
	if st.Version != 1 {
		return nil, fmt.Errorf("fleet: handed-on state version %d, this build reads 1", st.Version)
	}
	return &Resume{st: st}, nil
}

// LocalHost is the member's host after a resume: its boxes adopted
// (isolation.AdoptLocalHost) when the exec handed any on, else a new
// LocalHost. A nil Resume is NewLocalHost.
func (r *Resume) LocalHost(cfg isolation.LocalHostConfig) (*isolation.LocalHost, error) {
	if r == nil || r.st.Host == nil {
		return isolation.NewLocalHost(cfg)
	}
	return isolation.AdoptLocalHost(cfg, r.st.Host)
}

// owedUpgrade is an upgrade's outcome this process owes the upgrading
// link's next hello.
type owedUpgrade struct {
	u      isolation.MemberUpgrade
	key    string // the link (KeyID) it is reported on
	record string // the record file, removed once told
	backup string // the old binary, removed once told (an upgrade that held)
	staged string
	// comeBackBy, when set, is the rollback's deadline (the new binary's
	// ComeBack); rec is the record it rolls back with.
	comeBackBy time.Time
	rec        upgradeRecord
}

// toldAck is an upgrade told and cleaned up, for its link's manager.
type toldAck struct {
	key, id string
}

// upgradeTold is member.upgrade-told's params.
type upgradeTold struct {
	ID string `json:"id"`
}

// acked is a toldAck the manager has.
func (m *Member) acked(a *toldAck) {
	m.mu.Lock()
	if m.toldAck == a {
		m.toldAck = nil
	}
	m.mu.Unlock()
}

// restartReq asks Run to stop the sessions and restart (upgrade.go's
// exec, or a rollback's).
type restartReq struct {
	rollback bool
	rec      upgradeRecord
	// abort: the upgrade stopped before its restart (a handover that could
	// not begin): the sessions are restarted only to report it.
	abort    string
	watchdog *os.Process
}

// version is this member's binary version.
func (m *Member) version() string {
	if m.cfg.Version != "" {
		return m.cfg.Version
	}
	return isolation.AgentVersion()
}

// resume restores what an exec handed on (NewMember).
func (m *Member) resume(r *Resume) {
	st := r.st
	for _, o := range st.Owners {
		m.owners[o.Box] = owner{key: o.Key, instance: o.Instance}
	}
	for _, p := range st.Pending {
		m.pending[owner{key: p.Key, instance: p.Instance}] = p.Ends
	}
	for _, e := range st.Ends {
		m.ends[e.Box] = keptEnd{key: e.Key, end: e.End}
		m.endOrder = append(m.endOrder, e.Box)
	}
	if st.Watchdog > 0 {
		if p, err := os.FindProcess(st.Watchdog); err == nil {
			go func() { _, _ = p.Wait() }() // the predecessor's child: reaped here
		}
	}
	var boxes []string
	if st.Host != nil {
		for _, b := range st.Host.Boxes {
			boxes = append(boxes, b.ID)
		}
	}
	m.owe(recordPath(st.Record.Binary), st.Record, boxes)
}

// resumeFromDisk is a member started with an upgrade's record beside its
// binary and no exec state: a restart by the supervisor (the watchdog's
// fallback) or by UpgradePolicy.Restart.
func (m *Member) resumeFromDisk() {
	p := m.cfg.Upgrade
	if p == nil || p.BinaryPath == "" {
		return
	}
	path := recordPath(p.BinaryPath)
	rec, err := readRecord(path)
	if err != nil {
		return
	}
	if rec.Done {
		_ = os.Remove(path)
		return
	}
	m.owe(path, rec, nil)
}

// owe decides what the record says about THIS process: the new binary
// back (upgraded, if its hello is answered within ComeBack), or the old
// one (rolled back: told at once, and the watchdog stood down).
func (m *Member) owe(path string, rec upgradeRecord, boxes []string) {
	o := &owedUpgrade{key: rec.LinkKey, record: path, staged: rec.Staged, rec: rec,
		u: isolation.MemberUpgrade{ID: rec.ID, From: rec.From, To: rec.To, Mode: rec.Mode, Boxes: boxes}}
	upgraded := rec.Phase == "restarting" && !rec.Restored && m.version() == rec.To
	if upgraded {
		o.u.Outcome, o.backup = string(UpgradeUpgraded), rec.Backup
		o.comeBackBy = rec.ComeBackBy
		if o.comeBackBy.IsZero() {
			o.comeBackBy = time.Now().Add(rec.comeBack())
		}
	} else {
		o.u.Outcome = string(UpgradeRolledBack)
		switch {
		case rec.Reason != "":
			o.u.Reason = rec.Reason
		case rec.Restored:
			o.u.Reason = "the watchdog restored the old binary: the new one did not come back by its deadline"
		case rec.Phase == "staged":
			o.u.Reason = "the member restarted before the swap"
		default:
			o.u.Reason = "the member restarted on the old binary"
		}
		// The old binary runs: the watchdog stands down, and a backup
		// still there (a restart before the swap) is the same file.
		_, _ = isolation.RestoreBackup(rec.Binary, rec.Backup)
		_ = isolation.UpdateRecord(path, func(r map[string]json.RawMessage) error {
			r["done"] = json.RawMessage("true")
			return nil
		})
	}
	m.owed = o
}

// told is the upgrading link's hello answered: the outcome reached the
// manager; the record and what the upgrade kept go.
func (m *Member) told(o *owedUpgrade) {
	m.mu.Lock()
	if m.owed != o {
		m.mu.Unlock()
		return
	}
	m.owed = nil
	m.mu.Unlock()
	if toldHook != nil {
		toldHook()
	}
	if o.backup != "" {
		_ = os.Remove(o.backup)
	}
	if o.staged != "" {
		_ = os.Remove(o.staged)
	}
	if o.record != "" {
		_ = os.Remove(o.record)
	}
	m.mu.Lock()
	m.toldAck = &toldAck{key: o.key, id: o.u.ID}
	m.mu.Unlock()
	m.logf("fleet member: upgrade %s %s -> %s: %s %s", o.u.ID, o.u.From, o.u.To, o.u.Outcome, o.u.Reason)
}

// comebackWatch rolls the new binary back when its hello is not answered
// by o.comeBackBy.
func (m *Member) comebackWatch(ctx context.Context, o *owedUpgrade) {
	t := time.NewTimer(time.Until(o.comeBackBy))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return
	case <-t.C:
	}
	m.mu.Lock()
	still := m.owed == o
	if still {
		m.owed = nil
	}
	m.mu.Unlock()
	if !still {
		return
	}
	rec := o.rec
	why := fmt.Sprintf("the upgraded member did not say hello within ComeBack (%s)", rec.comeBack())
	m.logf("fleet member: upgrade %s: %s: rolling back to %s", rec.ID, why, rec.From)
	if _, err := isolation.RestoreBackup(rec.Binary, rec.Backup); err != nil {
		m.logf("fleet member: upgrade %s: restore the old binary: %v", rec.ID, err)
	}
	rec.Phase, rec.Reason, rec.ComeBackBy = "rolling-back", why, time.Time{}
	rec.Deadline = time.Now().Add(2*rec.comeBack() + 10*time.Second)
	_ = writeRecord(o.record, rec)
	req := &restartReq{rollback: true, rec: rec}
	if hh, ok := m.host.(isolation.HandoverHost); ok {
		bctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		if err := hh.BeginHandover(bctx); err != nil {
			m.logf("fleet member: upgrade %s: the rollback's handover could not begin: %v", rec.ID, err)
		}
		cancel()
	}
	select {
	case m.restartCh <- req:
	case <-ctx.Done():
	}
}

// upgradeCall is member.upgrade.
func (m *Member) upgradeCall(ctx context.Context, ms *msession, raw json.RawMessage) (any, error) {
	var req upgradeReq
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	var st *isolation.Stream
	if req.Stream != 0 {
		st = ms.peer.AcceptStream(req.Stream, false)
		defer st.Close() // unread (a refusal): the manager's copy stops
	}
	ack, err := m.takeUpgrade(ctx, ms, req, st)
	if err != nil {
		m.logf("fleet member: member.upgrade to %s from %s refused: %v", req.Version, ms.l.id.ID, err)
		return nil, err
	}
	return ack, nil
}

func denied(format string, a ...any) error {
	return fmt.Errorf("fleet: member: upgrade refused: %s: %w", fmt.Sprintf(format, a...), isolation.ErrDenied)
}

// upgradeJob is one taken upgrade, from its staging to its restart.
type upgradeJob struct {
	rec      upgradeRecord
	mode     UpgradeMode
	deadline time.Duration
	watchdog *os.Process
}

// takeUpgrade checks, stages and starts one upgrade (the package doc's
// order). It returns once the binary is staged and checked; the restart
// follows the reply.
func (m *Member) takeUpgrade(ctx context.Context, ms *msession, req upgradeReq, st *isolation.Stream) (upgradeAck, error) {
	pol := m.cfg.Upgrade
	if pol == nil {
		return upgradeAck{}, denied("this member takes no upgrade (MemberConfig.Upgrade is nil)")
	}
	if !ms.l.cfg.HostAdmin {
		return upgradeAck{}, denied("%v", errNotAdmin)
	}
	mode, err := parseMode(req.Mode)
	if err != nil {
		return upgradeAck{}, denied("%v", err)
	}
	cur := m.version()
	sh := sessionHost{m: m, ms: ms}
	if err := sh.ceil(ctx, isolation.Access{Op: isolation.OpUpgrade, Target: req.Version, TargetLabels: map[string]string{
		"from": cur, "to": req.Version, "os": req.OS, "arch": req.Arch, "mode": req.Mode,
		"allow_downgrade": strconv.FormatBool(req.AllowDowngrade)}}); err != nil {
		return upgradeAck{}, err
	}
	m.mu.Lock()
	busy := m.upgrading || m.owed != nil
	if !busy {
		m.upgrading = true
	}
	cert, certSig := ms.cert, ms.certSig
	m.mu.Unlock()
	if busy {
		return upgradeAck{}, fmt.Errorf("fleet: member: an upgrade is under way (or its outcome not yet told): %w", isolation.ErrBusy)
	}
	keep := false
	defer func() {
		if !keep {
			m.mu.Lock()
			m.upgrading = false
			m.mu.Unlock()
		}
	}()
	var sum [32]byte
	switch {
	case checkVersion(req.Version) != nil:
		return upgradeAck{}, denied("%v", checkVersion(req.Version))
	case !hexRE.MatchString(req.SHA256):
		return upgradeAck{}, denied("sha256 %q is not 64 lowercase hex", req.SHA256)
	case req.Size <= 0 || req.Size > maxBinary:
		return upgradeAck{}, denied("size %d is not 1..%d", req.Size, int64(maxBinary))
	case st == nil:
		return upgradeAck{}, denied("no binary stream")
	case req.OS != runtime.GOOS || req.Arch != runtime.GOARCH:
		return upgradeAck{}, denied("the binary is %s/%s and this member runs %s/%s", req.OS, req.Arch, runtime.GOOS, runtime.GOARCH)
	}
	_, _ = hex.Decode(sum[:], []byte(req.SHA256))
	if mode == UpgradeKeepBoxes {
		hh, ok := m.host.(isolation.HandoverHost)
		switch {
		case !pol.KeepBoxes:
			return upgradeAck{}, denied("keep-boxes: this binary does not adopt a handover (UpgradePolicy.KeepBoxes)")
		case pol.Restart != nil:
			return upgradeAck{}, denied("keep-boxes: the boxes cannot pass through UpgradePolicy.Restart")
		case !ok:
			return upgradeAck{}, denied("keep-boxes: this member's host cannot hand its boxes over")
		}
		if err := hh.CanHandOver(); err != nil {
			return upgradeAck{}, denied("keep-boxes: %v", err)
		}
	}
	signed := len(pol.ReleaseKeys) > 0
	proof := "unsigned mode: the hash is the manager's word"
	if signed {
		if proof, err = verifyRelease(pol.ReleaseKeys, releaseProof{Version: req.Version, OS: req.OS, Arch: req.Arch, SHA256: sum,
			Sig: req.Sig, Manifest: req.Manifest, ManSig: req.ManifestSig}, runtime.GOOS, runtime.GOARCH); err != nil {
			return upgradeAck{}, denied("signed mode: %v", err)
		}
		if _, err := verifyCert(pol.ReleaseKeys, cert, certSig, ms.l.cfg.Key, time.Now()); err != nil {
			return upgradeAck{}, denied("signed mode: %v", err)
		}
	}
	downgrade := false
	nv, nok := parseSemver(req.Version)
	if signed && !nok {
		return upgradeAck{}, denied("signed mode: version %q is not semver", req.Version)
	}
	if cv, cok := parseSemver(cur); nok && cok && compareSemver(nv, cv) < 0 {
		if !req.AllowDowngrade {
			return upgradeAck{}, denied("%s is older than this member's %s (AllowDowngrade is off)", req.Version, cur)
		}
		downgrade = true
	}
	bin := pol.BinaryPath
	if !filepath.IsAbs(bin) {
		return upgradeAck{}, denied("UpgradePolicy.BinaryPath %q is not absolute", bin)
	}
	dir := filepath.Dir(bin)
	dfi, err := os.Lstat(dir)
	if err != nil || !dfi.IsDir() {
		return upgradeAck{}, denied("BinaryPath's directory %s: not a directory (%v)", dir, err)
	}
	if dfi.Mode().Perm()&0o022 != 0 {
		return upgradeAck{}, denied("BinaryPath's directory %s is group- or world-writable (%v): anyone who can write it can swap the binary", dir, dfi.Mode().Perm())
	}
	bfi, err := os.Lstat(bin)
	if err != nil || !bfi.Mode().IsRegular() {
		return upgradeAck{}, denied("BinaryPath %s is not a regular file (%v)", bin, err)
	}
	if _, err := os.Lstat(recordPath(bin)); err == nil {
		return upgradeAck{}, fmt.Errorf("fleet: member: an upgrade's record %s is still there: %w", recordPath(bin), isolation.ErrBusy)
	}
	staged, err := stage(st, dir, bin, bfi, req.Size, sum)
	if err != nil {
		return upgradeAck{}, denied("%v", err)
	}
	cleanup := []string{staged}
	defer func() {
		if !keep {
			for _, p := range cleanup {
				_ = os.Remove(p)
			}
		}
	}()
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	chk, err := isolation.RunUpgradeCheck(cctx, staged, nil)
	cancel()
	switch {
	case err != nil:
		return upgradeAck{}, denied("the staged binary's self-test: %v", err)
	case chk.Version != req.Version:
		return upgradeAck{}, denied("the staged binary says it is version %q, the release %q", chk.Version, req.Version)
	case chk.OS != runtime.GOOS || chk.Arch != runtime.GOARCH:
		return upgradeAck{}, denied("the staged binary says it is %s/%s", chk.OS, chk.Arch)
	case chk.SHA256 != req.SHA256:
		return upgradeAck{}, denied("the staged binary hashed itself as %s, not %s", chk.SHA256, req.SHA256)
	}
	backup, err := keepOld(dir, bin, bfi)
	if err != nil {
		return upgradeAck{}, denied("keep the old binary: %v", err)
	}
	cleanup = append(cleanup, backup)
	cb := time.Duration(req.ComeBackMS) * time.Millisecond
	if cb <= 0 {
		cb = 60 * time.Second
	}
	deadline := time.Duration(max(req.DeadlineMS, 0)) * time.Millisecond
	rec := upgradeRecord{
		UpgradeWatch: isolation.UpgradeWatch{Pid: os.Getpid(), Binary: bin, Backup: backup,
			Deadline: time.Now().Add(deadline + 2*cb + 30*time.Second)},
		ID: req.ID, From: cur, To: req.Version, Mode: mode.String(), LinkKey: ms.l.key, Who: req.Who, Via: ms.l.id.ID,
		AllowDowngrade: req.AllowDowngrade, Downgrade: downgrade, ComeBackMS: cb.Milliseconds(), Phase: "staged", Staged: staged,
	}
	if err := writeRecord(recordPath(bin), rec); err != nil {
		return upgradeAck{}, denied("write the upgrade's record: %v", err)
	}
	cleanup = append(cleanup, recordPath(bin))
	wd, err := isolation.StartUpgradeWatch(backup, recordPath(bin))
	if err != nil {
		return upgradeAck{}, denied("start the watchdog (%s upgrade-watch): %v", backup, err)
	}
	keep = true
	m.logf("fleet member: upgrade %s taken from %s (who %q): %s -> %s, %s, %s; downgrade %v (AllowDowngrade %v)",
		rec.ID, rec.Via, rec.Who, cur, req.Version, mode, proof, downgrade, req.AllowDowngrade)
	var boxes []string
	if mode == UpgradeKeepBoxes {
		m.mu.Lock()
		for id := range m.owners {
			boxes = append(boxes, id)
		}
		m.mu.Unlock()
		slices.Sort(boxes)
	}
	// The restart closes the link: it starts once the reply is on it.
	job := upgradeJob{rec: rec, mode: mode, deadline: deadline, watchdog: wd}
	if !isolation.AfterReply(ctx, func(bool) { go m.runUpgrade(job) }) {
		go m.runUpgrade(job)
	}
	return upgradeAck{From: cur, Downgrade: downgrade, Boxes: boxes}, nil
}

// stage writes the stream to a temp file beside bin, hashing it, and
// makes it bin's owner, 0755, fsync'd.
func stage(r io.Reader, dir, bin string, bfi os.FileInfo, size int64, sum [32]byte) (string, error) {
	f, err := os.CreateTemp(dir, "."+filepath.Base(bin)+".new-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	fail := func(err error) (string, error) {
		f.Close()
		_ = os.Remove(name)
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, size+1))
	if err != nil {
		return fail(fmt.Errorf("receive the binary: %w", err))
	}
	if n != size {
		return fail(fmt.Errorf("the binary is %d bytes, the release says %d", n, size))
	}
	if got := h.Sum(nil); !slices.Equal(got, sum[:]) {
		return fail(fmt.Errorf("the binary's sha256 is %x, the release says %x", got, sum))
	}
	if uid, gid, ok := fileOwner(bfi); ok && (uid != os.Getuid() || gid != os.Getgid()) {
		if err := f.Chown(uid, gid); err != nil {
			return fail(fmt.Errorf("give the new binary BinaryPath's owner %d:%d: %w", uid, gid, err))
		}
	}
	if err := f.Chmod(0o755); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func fileOwner(fi os.FileInfo) (uid, gid int, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// keepOld keeps the running binary beside bin until the member came back:
// a hard link (the same inode), else a copy with its mode and owner.
func keepOld(dir, bin string, bfi os.FileInfo) (string, error) {
	f, err := os.CreateTemp(dir, "."+filepath.Base(bin)+".old-*")
	if err != nil {
		return "", err
	}
	backup := f.Name()
	f.Close()
	_ = os.Remove(backup)
	if err := os.Link(bin, backup); err == nil {
		return backup, nil
	}
	src, err := os.Open(bin)
	if err != nil {
		return "", err
	}
	defer src.Close()
	dst, err := os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, bfi.Mode().Perm())
	if err != nil {
		return "", err
	}
	_, err = io.Copy(dst, src)
	if err == nil {
		err = dst.Sync()
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(backup)
		return "", err
	}
	if uid, gid, ok := fileOwner(bfi); ok {
		_ = os.Chown(backup, uid, gid)
	}
	return backup, nil
}

// runUpgrade is a taken upgrade after its reply: the drain (or the
// handover's start), then the restart through Run.
func (m *Member) runUpgrade(j upgradeJob) {
	m.mu.Lock()
	ctx := m.runCtx
	m.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	if j.mode == UpgradeDrain {
		m.drainForUpgrade(ctx, j.deadline)
	}
	req := &restartReq{rec: j.rec, watchdog: j.watchdog}
	if hh, ok := m.host.(isolation.HandoverHost); ok {
		bctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		if err := hh.BeginHandover(bctx); err != nil {
			req.abort = "the handover could not begin: " + err.Error()
		}
		cancel()
	}
	select {
	case m.restartCh <- req:
	case <-ctx.Done(): // Run ended: the record and the watchdog restore the old binary
	}
}

// drainForUpgrade takes no box on any session, waits up to deadline for
// the boxes to end, releases the rest (each with its normal report), and
// gives the box ends a moment to reach their managers.
func (m *Member) drainForUpgrade(ctx context.Context, deadline time.Duration) {
	m.mu.Lock()
	m.upDrain = true
	m.mu.Unlock()
	end := time.Now().Add(deadline)
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		m.mu.Lock()
		n := len(m.owners)
		m.mu.Unlock()
		if n == 0 || !time.Now().Before(end) {
			break
		}
		select {
		case <-t.C:
		case <-ctx.Done():
			return
		}
	}
	m.mu.Lock()
	left := map[string]owner{}
	for id, o := range m.owners {
		left[id] = o
	}
	h := m.host
	m.mu.Unlock()
	for id, o := range left {
		var who isolation.Identity
		for _, l := range m.links {
			if l.key == o.key {
				who = l.id
			}
		}
		rctx, cancel := context.WithTimeout(isolation.WithIdentity(context.Background(), who), 2*time.Minute)
		if _, err := h.Release(rctx, id, isolation.ReleaseOptions{Discard: true}); err != nil && !errors.Is(err, isolation.ErrNotFound) {
			m.logf("fleet member: upgrade: release %s at the drain's deadline: %v", id, err)
		}
		cancel()
	}
	// The ends to the managers now; what is left goes on in the state.
	flushBy := time.Now().Add(10 * time.Second)
	for time.Now().Before(flushBy) {
		m.mu.Lock()
		waiting := false
		for _, ms := range m.sessions {
			if len(m.pending[ms.owner()]) > 0 {
				waiting = true
				signal(ms.flush)
			}
		}
		m.mu.Unlock()
		if !waiting {
			break
		}
		<-t.C
	}
}

// stateLocked is what an exec hands on (m.mu held).
func (m *Member) stateLocked(rec upgradeRecord, ho *isolation.Handover, wd *os.Process) resumeState {
	st := resumeState{Version: 1, Record: rec, Host: ho}
	if wd != nil {
		st.Watchdog = wd.Pid
	}
	for id, o := range m.owners {
		st.Owners = append(st.Owners, ownedBox{Box: id, Key: o.key, Instance: o.instance})
	}
	for o, q := range m.pending {
		st.Pending = append(st.Pending, pendingEnds{Key: o.key, Instance: o.instance, Ends: q})
	}
	for _, id := range m.endOrder {
		st.Ends = append(st.Ends, keptEndW{Box: id, Key: m.ends[id].key, End: m.ends[id].end})
	}
	return st
}

// restart is Run's, with every session down: the handover, the swap,
// then the exec in place (or the Restart hook). It returns only when no
// exec happened: nil after a rollback in place (Run serves again),
// ErrUpgradeRestart after the hook, another error when even the
// rollback's exec failed (the old binary is in place: the process should
// end for its supervisor).
func (m *Member) restart(r *restartReq) error {
	pol := m.cfg.Upgrade
	rec := r.rec
	path := recordPath(rec.Binary)
	hh, _ := m.host.(isolation.HandoverHost)
	if r.abort != "" {
		return m.rolledBackInPlace(rec, r.abort)
	}
	var ho *isolation.Handover
	if hh != nil {
		var err error
		hctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		ho, err = hh.Handover(hctx)
		cancel()
		if err != nil {
			hh.EndHandover()
			if r.rollback {
				return fmt.Errorf("fleet: member: the rollback's handover: %w", err)
			}
			_, _ = isolation.RestoreBackup(rec.Binary, rec.Backup)
			return m.rolledBackInPlace(rec, "the handover failed: "+err.Error())
		}
	}
	thaw := func() {
		if hh != nil {
			_ = hh.Thaw(ho)
		}
	}
	now := time.Now()
	if !r.rollback {
		if err := os.Rename(rec.Staged, rec.Binary); err != nil {
			thaw()
			return m.rolledBackInPlace(rec, "the swap: "+err.Error())
		}
		isolation.SyncDir(filepath.Dir(rec.Binary))
		rec.Phase, rec.Staged = "restarting", ""
		rec.ComeBackBy = now.Add(rec.comeBack())
	}
	rec.Pid = os.Getpid()
	rec.Deadline = now.Add(2*rec.comeBack() + 10*time.Second)
	if pol.Restart != nil && !r.rollback {
		rec.Kill = false
		_ = writeRecord(path, rec)
		if err := pol.Restart(rec.Binary); err != nil {
			_, _ = isolation.RestoreBackup(rec.Binary, rec.Backup)
			thaw()
			return m.rolledBackInPlace(rec, "UpgradePolicy.Restart: "+err.Error())
		}
		return ErrUpgradeRestart
	}
	rec.Kill = true
	if err := writeRecord(path, rec); err != nil {
		m.logf("fleet member: upgrade %s: write the record: %v", rec.ID, err)
	}
	execHo := ho
	if execHo == nil {
		execHo = &isolation.Handover{}
	}
	var keepAlive *os.File
	err := execInPlace(execHo, rec.Binary, os.Args, envWithout(os.Environ(), resumeEnv), func(dup func(*os.File) (int, error)) ([]string, error) {
		m.mu.Lock()
		st := m.stateLocked(rec, ho, r.watchdog)
		m.mu.Unlock()
		b, err := json.Marshal(st)
		if err != nil {
			return nil, err
		}
		f, err := os.CreateTemp(filepath.Dir(rec.Binary), ".fleet-resume-*")
		if err != nil {
			return nil, err
		}
		_ = os.Remove(f.Name()) // unlinked: the state is gone with the last descriptor
		keepAlive = f
		if _, err := f.Write(b); err != nil {
			return nil, err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		fd, err := dup(f)
		if err != nil {
			return nil, err
		}
		return []string{resumeEnv + "=" + strconv.Itoa(fd)}, nil
	})
	if keepAlive != nil {
		keepAlive.Close()
	}
	// The exec failed: this process is still the old binary's.
	if r.rollback {
		thaw()
		return fmt.Errorf("fleet: member: the rollback's exec of %s: %w: the old binary is in place; the member should be restarted", rec.Binary, err)
	}
	_, _ = isolation.RestoreBackup(rec.Binary, rec.Backup)
	thaw()
	return m.rolledBackInPlace(rec, "exec "+rec.Binary+": "+err.Error())
}

// rolledBackInPlace is an upgrade that ended in THIS process: the old
// binary in place (the caller restored it), the record gone (the watchdog
// exits), the outcome owed to the upgrading link's next hello.
func (m *Member) rolledBackInPlace(rec upgradeRecord, why string) error {
	if rec.Staged != "" {
		_ = os.Remove(rec.Staged)
	}
	if rec.Backup != "" {
		_ = os.Remove(rec.Backup) // a hard link of the binary in place, or already renamed back
	}
	_ = os.Remove(recordPath(rec.Binary))
	m.mu.Lock()
	m.upgrading, m.upDrain = false, false
	m.owed = &owedUpgrade{key: rec.LinkKey, u: isolation.MemberUpgrade{ID: rec.ID, From: rec.From, To: rec.To, Mode: rec.Mode,
		Outcome: string(UpgradeRolledBack), Reason: why}}
	m.mu.Unlock()
	m.logf("fleet member: upgrade %s rolled back in place: %s", rec.ID, why)
	return nil
}

// toldHook, when set (a test), runs as a told upgrade's cleanup begins.
var toldHook func()

// execInPlace is the exec (isolation.Handover.Exec); a test's fault
// replaces it to make the exec fail.
var execInPlace = (*isolation.Handover).Exec

func envWithout(env []string, key string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return strings.HasPrefix(kv, key+"=") })
}
