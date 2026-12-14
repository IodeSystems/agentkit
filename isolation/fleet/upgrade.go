package fleet

// Manager-driven member upgrade (design §17; Carl, 2026-12-13): the
// Manager supplies a member's new binary and triggers its swap and
// restart; the MEMBER decides whether to take it (memberupgrade.go).
//
// The Manager's part is small on purpose. It gates the act (the fleet's
// owner, or its Authorizer on isolation.OpUpgrade), takes the member out
// of placement, streams the binary over the member's link with the
// release's proofs, and then waits for the member's next hello, which
// reports what happened (MemberHello.Upgrade): upgraded, or rolled back.
// Everything that decides safety is the member's, on the member's own
// config: whether it takes upgrades at all, from which links (HostAdmin
// only), under which keys (signed mode), to which versions (no downgrade
// without AllowDowngrade), into which directory, and how it comes back.
// A Manager's word is never enough: a check here is only an early "no"
// that saves a transfer.
//
// Wire (manager → member, on the member's link):
//
//	member.upgrade  upgradeReq (the binary on the stream it names) →
//	                upgradeAck {"from", "downgrade", "boxes"}: the member
//	                verified and staged it and restarts after the reply;
//	                any refusal is the call's error, and nothing changed.
//
// and member.welcome carries the Manager's certificate (Config.Cert).

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// UpgradeMode is what happens to a member's running boxes.
type UpgradeMode int

const (
	// UpgradeDrain: no new placement; the member waits up to
	// UpgradeOptions.Deadline for its boxes to end, releases the rest
	// (each with its normal release report, never a taint), then
	// re-execs the new binary in place.
	UpgradeDrain UpgradeMode = iota
	// UpgradeKeepBoxes: the member re-execs in place with its boxes,
	// their links and its state handed to the new binary (same pid):
	// jobs and their output rings run on, and each manager's session
	// comes back as after a Detach (a successor adopts at hello).
	UpgradeKeepBoxes
)

func (u UpgradeMode) String() string {
	if u == UpgradeKeepBoxes {
		return "keep-boxes"
	}
	return "drain"
}

func parseMode(s string) (UpgradeMode, error) {
	switch s {
	case "drain":
		return UpgradeDrain, nil
	case "keep-boxes":
		return UpgradeKeepBoxes, nil
	}
	return 0, fmt.Errorf("an upgrade mode %q (drain or keep-boxes)", s)
}

// UpgradeOptions are one upgrade's.
type UpgradeOptions struct {
	Mode UpgradeMode
	// Deadline is a drain's wait for the member's boxes to end before it
	// releases the rest: 0 = 10 min, negative = release them at once.
	Deadline time.Duration
	// ComeBack is how long the upgraded member has to say hello before it
	// is rolled back to the old binary: 0 = 60 s.
	ComeBack time.Duration
	// AllowDowngrade lets the member take an older version (semver). It is
	// recorded (UpgradeReport.Downgrade, the member.upgrade event).
	AllowDowngrade bool
}

func (o UpgradeOptions) comeBack() time.Duration {
	if o.ComeBack <= 0 {
		return 60 * time.Second
	}
	return o.ComeBack
}

func (o UpgradeOptions) deadline() time.Duration {
	switch {
	case o.Mode != UpgradeDrain || o.Deadline < 0:
		return 0
	case o.Deadline == 0:
		return 10 * time.Minute
	}
	return o.Deadline
}

// UpgradeOutcome is how an upgrade ended.
type UpgradeOutcome string

const (
	// UpgradeUpgraded: the member came back on the new binary.
	UpgradeUpgraded UpgradeOutcome = "upgraded"
	// UpgradeRefused: the Manager or the member said no; nothing changed.
	UpgradeRefused UpgradeOutcome = "refused"
	// UpgradeRolledBack: the member is back on the old binary (it did not
	// come back in time, its exec or handover failed, or its watchdog
	// restored the old binary and its supervisor started it); Reason says
	// which.
	UpgradeRolledBack UpgradeOutcome = "rolled-back"
	// UpgradeLost: the member took the upgrade and no hello reported it
	// within the wait: its watchdog restores the old binary, and only a
	// supervisor brings it back.
	UpgradeLost UpgradeOutcome = "lost"
)

// UpgradeReport is one upgrade's record.
type UpgradeReport struct {
	ID           string
	Member, Pool string
	// Who asked (the caller's identity), Via the Manager's link (its
	// key's KeyID, as the member knows it).
	Who, Via string
	From, To string
	Mode     UpgradeMode
	Outcome  UpgradeOutcome
	Reason   string
	// AllowDowngrade was asked; Downgrade is whether the member took an
	// older version under it.
	AllowDowngrade, Downgrade bool
	// Boxes is the boxes the member came back with (keep-boxes).
	Boxes          []string
	Started, Ended time.Time
}

// upgradeBack is a member's hello reporting an upgrade.
type upgradeBack struct {
	member string
	u      isolation.MemberUpgrade
}

// upgradeReq is member.upgrade's params.
type upgradeReq struct {
	ID             string `json:"id"`
	Version        string `json:"version"`
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	Size           int64  `json:"size"`
	SHA256         string `json:"sha256"`
	Sig            []byte `json:"sig,omitempty"`
	Manifest       []byte `json:"manifest,omitempty"`
	ManifestSig    []byte `json:"manifest_sig,omitempty"`
	Mode           string `json:"mode"`
	DeadlineMS     int64  `json:"deadline_ms"`
	ComeBackMS     int64  `json:"come_back_ms"`
	AllowDowngrade bool   `json:"allow_downgrade,omitempty"`
	Who            string `json:"who,omitempty"`
	Stream         uint64 `json:"stream"`
}

// upgradeAck is member.upgrade's answer.
type upgradeAck struct {
	From      string   `json:"from"`
	Downgrade bool     `json:"downgrade,omitempty"`
	Boxes     []string `json:"boxes,omitempty"`
}

// maxBinary bounds a release's size (a member refuses more, too).
const maxBinary = 2 << 30

// Upgrade sends rel to member and waits for it to come back, up to its
// drain Deadline, plus three ComeBacks and 15 s (the new binary's window,
// the old one's after a rollback, the restart), bounded by ctx. The
// report says what happened; the error is non-nil for every outcome but
// UpgradeUpgraded. Gated: the fleet's owner (Identity.Owner) is never
// asked; anyone else needs the Manager's Authorizer to grant OpUpgrade
// (Target the member; nil Authorizer: refused). The member is taken out
// of placement for the upgrade; it comes back as a new session.
func (m *Manager) Upgrade(ctx context.Context, member string, rel Release, o UpgradeOptions) (UpgradeReport, error) {
	who := isolation.IdentityFrom(ctx)
	rep := UpgradeReport{ID: newUpgradeID(), Member: member, Who: who.ID, Via: securelink.KeyID(m.cfg.Key.Public),
		To: rel.Version, Mode: o.Mode, AllowDowngrade: o.AllowDowngrade, Started: clock()}
	refuse := func(err error) (UpgradeReport, error) {
		rep.Outcome, rep.Reason, rep.Ended = UpgradeRefused, err.Error(), clock()
		m.event(Event{Kind: "member.upgraded", Member: member, Reason: rep.Reason, Upgrade: copyReport(rep)})
		return rep, err
	}
	if !who.Owner {
		if err := authorize(ctx, m.cfg.Authorizer, m.cfg.Decisions, isolation.Access{Who: who, Link: isolation.LinkFrom(ctx),
			Op: isolation.OpUpgrade, Target: member, Sideways: true}); err != nil {
			return refuse(err)
		}
	}
	mb := m.member(member)
	if mb == nil {
		return refuse(fmt.Errorf("fleet: upgrade: member %s: %w", member, isolation.ErrNotFound))
	}
	m.mu.Lock()
	rep.Pool, rep.From = mb.pool, mb.hello.Version
	hostAdmin, os_, arch := mb.hostAdmin, mb.hello.OS, mb.hello.Arch
	m.mu.Unlock()
	switch {
	case !hostAdmin:
		return refuse(fmt.Errorf("fleet: upgrade: member %s does not grant this Manager host admin (ManagerLink.HostAdmin): %w", member, isolation.ErrDenied))
	case rel.Binary == nil || rel.Size <= 0 || rel.Size > maxBinary:
		return refuse(fmt.Errorf("fleet: upgrade: a release needs its Binary and a Size of 1..%d", int64(maxBinary)))
	case os_ != "" && arch != "" && (rel.OS != os_ || rel.Arch != arch):
		return refuse(fmt.Errorf("fleet: upgrade: the release is %s/%s and member %s runs %s/%s: %w", rel.OS, rel.Arch, member, os_, arch, isolation.ErrDenied))
	}
	ch := make(chan upgradeBack, 1)
	m.mu.Lock()
	m.upgrades[rep.ID] = ch
	wasDraining := mb.draining
	mb.draining = true // no placement on it while it upgrades
	m.notifyLocked()
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.upgrades, rep.ID)
		m.mu.Unlock()
	}()
	m.event(Event{Kind: "member.upgrade", Pool: rep.Pool, Member: member, Upgrade: copyReport(rep)})
	ack, err := m.sendUpgrade(ctx, mb, rel, o, rep.ID, who.ID)
	if err != nil {
		m.mu.Lock()
		mb.draining = wasDraining
		m.notifyLocked()
		m.mu.Unlock()
		return refuse(fmt.Errorf("fleet: upgrade %s: %w", member, err))
	}
	rep.From, rep.Downgrade = ack.From, ack.Downgrade
	bound := o.deadline() + 3*o.comeBack() + 15*time.Second
	t := time.NewTimer(bound)
	defer t.Stop()
	select {
	case back := <-ch:
		rep.Reason, rep.Boxes = back.u.Reason, back.u.Boxes
		if back.u.Outcome == string(UpgradeUpgraded) {
			rep.Outcome = UpgradeUpgraded
		} else {
			rep.Outcome = UpgradeRolledBack
		}
	case <-t.C:
		rep.Outcome, rep.Reason = UpgradeLost, fmt.Sprintf("no hello reported the upgrade within %s: the member's watchdog restores the old binary, and its supervisor starts it", bound)
	case <-ctx.Done():
		rep.Outcome, rep.Reason = UpgradeLost, "the wait ended: "+ctx.Err().Error()
	}
	rep.Ended = clock()
	m.event(Event{Kind: "member.upgraded", Pool: rep.Pool, Member: member, Reason: rep.Reason, Upgrade: copyReport(rep)})
	if rep.Outcome != UpgradeUpgraded {
		return rep, fmt.Errorf("fleet: upgrade %s to %s: %s: %s", member, rel.Version, rep.Outcome, rep.Reason)
	}
	return rep, nil
}

func copyReport(r UpgradeReport) *UpgradeReport {
	r.Boxes = slices.Clone(r.Boxes)
	return &r
}

func newUpgradeID() string {
	var b [8]byte
	_, _ = crand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// sendUpgrade is member.upgrade on mb's link, the binary on a stream.
func (m *Manager) sendUpgrade(ctx context.Context, mb *member, rel Release, o UpgradeOptions, id, who string) (upgradeAck, error) {
	p := mb.rh.Peer()
	st := p.OpenStream(false)
	defer st.Close()
	go func() {
		_, err := io.Copy(st, io.NewSectionReader(rel.Binary, 0, rel.Size))
		if err != nil {
			_ = st.CloseWithError(err)
			return
		}
		_ = st.CloseWrite()
	}()
	req := upgradeReq{ID: id, Version: rel.Version, OS: rel.OS, Arch: rel.Arch, Size: rel.Size, SHA256: hex.EncodeToString(rel.SHA256[:]),
		Sig: rel.Sig, Manifest: rel.Manifest, ManifestSig: rel.ManifestSig, Mode: o.Mode.String(),
		DeadlineMS: o.deadline().Milliseconds(), ComeBackMS: o.comeBack().Milliseconds(), AllowDowngrade: o.AllowDowngrade,
		Who: who, Stream: st.ID()}
	var ack upgradeAck
	err := p.Call(ctx, "member.upgrade", req, &ack)
	return ack, err
}

// upgradeOutcome is a hello's report of an upgrade, kept until the
// member's cleanup of it ran (upgradeTold). An Upgrade that returned then
// finds nothing of the upgrade left beside the binary, and the member
// takes the next upgrade at once (it is not busy telling this one).
func (m *Manager) upgradeOutcome(mb *member, u isolation.MemberUpgrade) {
	m.mu.Lock()
	mb.upOutcome = &u
	m.mu.Unlock()
}

// upgradeTold is the member's word that upgrade id's cleanup ran: its
// outcome goes to its waiter. A crash of the member between its cleanup
// and this word loses the outcome: the Upgrade ends at its own wait's
// bound, and the member, back, holds no record of the upgrade.
func (m *Manager) upgradeTold(mb *member, id string) {
	m.mu.Lock()
	u := mb.upOutcome
	if u != nil && u.ID == id {
		mb.upOutcome = nil
	} else {
		u = nil
	}
	m.mu.Unlock()
	if u != nil {
		m.upgradeBack(mb, *u)
	}
}

// upgradeBack is a reported upgrade, cleaned up: given to its waiter.
func (m *Manager) upgradeBack(mb *member, u isolation.MemberUpgrade) {
	m.mu.Lock()
	ch := m.upgrades[u.ID]
	m.mu.Unlock()
	if ch == nil {
		m.event(Event{Kind: "member.upgraded", Pool: mb.pool, Member: mb.id, Reason: "a hello reported upgrade " + u.ID + " nobody waits for: " + u.Outcome})
		return
	}
	select {
	case ch <- upgradeBack{member: mb.id, u: u}:
	default:
	}
}

// UpgradeAll upgrades every live member pick gives a Release for, up to
// maxParallel at once (below 1: one), and returns their reports in the
// order Members listed them, with every failure joined.
func (m *Manager) UpgradeAll(ctx context.Context, pick func(MemberInfo) (Release, bool), o UpgradeOptions, maxParallel int) ([]UpgradeReport, error) {
	ms, err := m.Members(ctx)
	if err != nil {
		return nil, err
	}
	type job struct {
		mi  MemberInfo
		rel Release
	}
	var jobs []job
	for _, mi := range ms {
		if rel, ok := pick(mi); ok {
			jobs = append(jobs, job{mi, rel})
		}
	}
	reps := make([]UpgradeReport, len(jobs))
	errs := make([]error, len(jobs))
	sem := make(chan struct{}, max(maxParallel, 1))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				reps[i] = UpgradeReport{Member: j.mi.ID, To: j.rel.Version, Mode: o.Mode, Outcome: UpgradeRefused, Reason: ctx.Err().Error()}
				errs[i] = ctx.Err()
				return
			}
			defer func() { <-sem }()
			reps[i], errs[i] = m.Upgrade(ctx, j.mi.ID, j.rel, o)
		}()
	}
	wg.Wait()
	return reps, errors.Join(errs...)
}
