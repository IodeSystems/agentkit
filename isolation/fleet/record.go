package fleet

// Machine records under more than one Manager (aw4's review, N1).
//
// A daemon handover runs two Managers on one Store for a while: the old
// one serving its boxes, the successor placing new ones on the same
// machines. Each used to load the records once at New and save whole
// records from memory, so each save overwrote the other's: a use and its
// tenant lost (a later Reuse decided against half the history), a taint
// lost (and with it the only reason the machine was out of placement).
//
// Every change is now a merge applied to the record AS STORED, saved by
// compare-and-swap (Store.SaveMachine on Version): a use adds one use and
// its tenant, a taint adds its box, a clear removes the boxes it was asked
// for, a recreate resets the history. On ErrConflict the record is loaded
// again and the same change applied to it. A placement is the one change
// that is not simply re-applied: it was decided on the record (taints,
// tenants, uses), so a conflict reloads the record and sends the
// placement back to be decided again (errRetry): the other Manager may
// have tainted the machine or put another owner on it meanwhile.
//
// What a Manager holds in m.records is a cache: what it last read or
// wrote. Placement reads it; a stale one is caught by the swap.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

// maxSaveTries bounds one change's compare-and-swap retries: past it the
// Store is changing faster than the change can land, which is an error.
const maxSaveTries = 16

// errUnchanged is an op that had nothing to change: nothing is saved.
var errUnchanged = errors.New("fleet: the record has the change already")

// cloneRecord is r with its slices and maps its own.
func cloneRecord(r MachineRecord) MachineRecord {
	r.Tainted = slices.Clone(r.Tainted)
	for i := range r.Tainted {
		r.Tainted[i].Labels = maps.Clone(r.Tainted[i].Labels)
	}
	r.Tenants = cloneTenants(r.Tenants)
	r.GPUTenants = cloneTenants(r.GPUTenants)
	return r
}

func cloneTenants(ts []Tenant) []Tenant {
	ts = slices.Clone(ts)
	for i := range ts {
		ts[i].Labels = maps.Clone(ts[i].Labels)
	}
	return ts
}

// saveLocked is one compare-and-swap of next (next.Version is the version
// it was made from). On success the cache holds it at its new version; on
// a conflict the cache holds the record as stored now and the error is
// ErrConflict's. m.mu is held.
func (m *Manager) saveLocked(ctx context.Context, next MachineRecord) error {
	err := m.cfg.Store.SaveMachine(ctx, next)
	switch {
	case err == nil:
		next.Version++
		m.records[next.Instance] = &next
		return nil
	case errors.Is(err, ErrConflict):
		if rerr := m.reloadLocked(ctx, next.Instance); rerr != nil {
			return rerr // not a conflict: a Store that cannot be read is not retried
		}
		return err
	default:
		return err
	}
}

// reloadLocked replaces the cache of id with the record as stored now.
func (m *Manager) reloadLocked(ctx context.Context, id string) error {
	r, ok, err := m.cfg.Store.LoadMachine(ctx, id)
	if err != nil {
		return fmt.Errorf("fleet: reload machine %s: %w", id, err)
	}
	if !ok {
		delete(m.records, id)
		return nil
	}
	m.records[id] = &r
	return nil
}

// updateLocked applies op to id's record and saves it: op gets a copy of
// the record as this Manager last saw it (the zero record, Instance "",
// when there is none yet) and changes it, or returns errUnchanged when it
// has nothing to change (nothing is saved, and the record is returned) or
// another error (nothing is saved, and the error is returned). A conflict
// reloads the record and applies op to the stored one again. m.mu is held.
func (m *Manager) updateLocked(ctx context.Context, id string, op func(r *MachineRecord) error) (MachineRecord, error) {
	for range maxSaveTries {
		var cur MachineRecord
		if r := m.records[id]; r != nil {
			cur = *r
		}
		next := cloneRecord(cur)
		if err := op(&next); err != nil {
			if errors.Is(err, errUnchanged) {
				return cur, nil
			}
			return MachineRecord{}, err
		}
		next.Instance, next.Version = id, cur.Version
		err := m.saveLocked(ctx, next)
		if err == nil {
			return *m.records[id], nil
		}
		if !errors.Is(err, ErrConflict) {
			return MachineRecord{}, fmt.Errorf("fleet: save machine %s: %w", id, err)
		}
	}
	return MachineRecord{}, fmt.Errorf("fleet: save machine %s: %d conflicts in a row: %w", id, maxSaveTries, ErrConflict)
}

// addTaint is the op that taints a record with t (by box id, once).
func addTaint(t isolation.Taint) func(*MachineRecord) error {
	return func(r *MachineRecord) error {
		if slices.ContainsFunc(r.Tainted, func(x isolation.Taint) bool { return x.Box == t.Box }) {
			return errUnchanged
		}
		t.Labels = maps.Clone(t.Labels)
		r.Tainted = append(r.Tainted, t)
		return nil
	}
}

// removeTaints is the op that clears exactly boxes: a taint another
// Manager added meanwhile, which the clear was not asked about, stays.
func removeTaints(boxes map[string]bool) func(*MachineRecord) error {
	return func(r *MachineRecord) error {
		n := len(r.Tainted)
		r.Tainted = slices.DeleteFunc(r.Tainted, func(t isolation.Taint) bool { return boxes[t.Box] })
		if len(r.Tainted) == n {
			return errUnchanged
		}
		return nil
	}
}

// addTenant adds t to ts once (owner and labels) and reports the result.
func addTenant(ts []Tenant, t Tenant) []Tenant {
	if slices.ContainsFunc(ts, func(x Tenant) bool { return x.Owner == t.Owner && maps.Equal(x.Labels, t.Labels) }) {
		return ts
	}
	return append(ts, Tenant{Owner: t.Owner, Labels: maps.Clone(t.Labels)})
}

// owners is the count of distinct owners in ts.
func owners(ts []Tenant) int {
	seen := map[string]bool{}
	for _, t := range ts {
		seen[t.Owner] = true
	}
	return len(seen)
}

// Taints whose save failed (secreview-2 H5).
//
// A taint is the only thing that keeps a dirty machine out of placement,
// so one the Store refused is not dropped: it is held in m.unsaved, which
// placement reads beside the record (taintsLocked) and which no reload
// touches, because it is not the cache. That cache is replaced by every
// reload (a conflict, a member's enroll, a Clear), and a taint kept only
// in it was forgotten by the first one: a reconnecting member, or a Clear
// that was then denied, put the machine back in placement. The save is
// retried (unsavedSaver) until it lands, when other Managers on the Store
// and this one's successor see it too; until then they cannot, which is
// the one thing a Store that refuses writes costs.

// unsavedRetryMin and unsavedRetryMax bound the retry of an unsaved
// taint's save: doubling from min, never past max.
const (
	unsavedRetryMin = time.Second
	unsavedRetryMax = time.Minute
)

// taintsLocked is every taint id's machine carries here: its record's and
// the unsaved ones. m.mu is held.
func (m *Manager) taintsLocked(id string) []isolation.Taint {
	var out []isolation.Taint
	if r := m.records[id]; r != nil {
		out = slices.Clone(r.Tainted)
	}
	for _, t := range m.unsaved[id] {
		if !slices.ContainsFunc(out, func(x isolation.Taint) bool { return x.Box == t.Box }) {
			out = append(out, t)
		}
	}
	return out
}

// taintLocked saves t on id's record; a save that fails holds t in
// m.unsaved (placement honours it at once) and wakes the retry. The error
// is the save's, for the event. m.mu is held.
func (m *Manager) taintLocked(ctx context.Context, id string, t isolation.Taint) error {
	if _, err := m.updateLocked(ctx, id, addTaint(t)); err != nil {
		if !slices.ContainsFunc(m.unsaved[id], func(x isolation.Taint) bool { return x.Box == t.Box }) {
			t.Labels = maps.Clone(t.Labels)
			m.unsaved[id] = append(m.unsaved[id], t)
		}
		select {
		case m.unsavedKick <- struct{}{}:
		default:
		}
		return err
	}
	return nil
}

// forgetUnsavedLocked drops the unsaved taints of id in boxes (a person
// cleared them) and returns what puts them back, for a clear whose own
// save then fails. m.mu is held.
func (m *Manager) forgetUnsavedLocked(id string, boxes map[string]bool) (restore func()) {
	var gone []isolation.Taint
	keep := m.unsaved[id][:0:0]
	for _, t := range m.unsaved[id] {
		if boxes[t.Box] {
			gone = append(gone, t)
		} else {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(m.unsaved, id)
	} else {
		m.unsaved[id] = keep
	}
	return func() {
		for _, t := range gone {
			if !slices.ContainsFunc(m.unsaved[id], func(x isolation.Taint) bool { return x.Box == t.Box }) {
				m.unsaved[id] = append(m.unsaved[id], t)
			}
		}
	}
}

// unsavedSaver retries the save of every unsaved taint, doubling its wait
// from unsavedRetryMin to unsavedRetryMax while the Store refuses, and
// says member.taint-saved for each that lands.
func (m *Manager) unsavedSaver() {
	defer m.wg.Done()
	delay := unsavedRetryMin
	for {
		m.mu.Lock()
		n := len(m.unsaved)
		m.mu.Unlock()
		if n == 0 {
			delay = unsavedRetryMin
			select {
			case <-m.ctx.Done():
				return
			case <-m.unsavedKick:
			}
		}
		t := time.NewTimer(delay)
		select {
		case <-m.ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		if m.saveUnsaved() {
			delay = min(delay*2, unsavedRetryMax)
		} else {
			delay = unsavedRetryMin
		}
	}
}

// saveUnsaved is one retry of every unsaved taint; it reports whether any
// is still unsaved.
func (m *Manager) saveUnsaved() (left bool) {
	ctx, cancel := context.WithTimeout(m.ctx, time.Minute)
	defer cancel()
	var saved []Event
	m.mu.Lock()
	for _, id := range slices.Sorted(maps.Keys(m.unsaved)) {
		ts := m.unsaved[id]
		if m.records[id] == nil {
			// No record cached: read the Store's, so the save below is
			// made on it (a machine with no record at all keeps waiting
			// for the enroll that makes one).
			if err := m.reloadLocked(ctx, id); err != nil || m.records[id] == nil {
				continue
			}
		}
		_, err := m.updateLocked(ctx, id, func(r *MachineRecord) error {
			changed := false
			for _, t := range ts {
				if addTaint(t)(r) == nil {
					changed = true
				}
			}
			if !changed {
				return errUnchanged
			}
			return nil
		})
		if err != nil {
			continue
		}
		delete(m.unsaved, id)
		pool := m.records[id].Pool
		for _, t := range ts {
			saved = append(saved, Event{Kind: "member.taint-saved", Pool: pool, Member: id, Box: t.Box,
				Reason: "the taint, held here since its save failed, is saved now"})
		}
	}
	left = len(m.unsaved) > 0
	m.mu.Unlock()
	for _, ev := range saved {
		m.event(ev)
	}
	return left
}
