package isolation

// What a cache's kind lets the trimmer delete, and how it measures one
// (design §15). Every walk goes through cachefs.go's fd-relative
// directories, so no symlink in a cache redirects a delete and no file
// system inside one is crossed.
//
// Order is by mtime HOUR, not by a sorted list of every entry: Go
// refreshes a go-build entry's mtime at most once an hour (mtimeInterval
// in cmd/go/internal/cache), so a finer order buys nothing, and a consumer's
// cache was measured at 2.94M entries (408 GB, 17 s for a stat-only walk):
// a slice of 2.94M entries is ~200 MB, a map of hours is a few thousand
// buckets. A measure pass keeps bytes and entries per hour; a trim pass
// deletes every entry in the oldest hours, re-statting each right before
// it goes (skipped when it was refreshed past the cut, or is younger than
// MinAge).
//
// The kinds:
//   - go-build: only "<hash>-a" and "<hash>-d" entries inside the 00..ff
//     directories, Go's own deletable rule (cmd/go/internal/cache trim).
//     A -d entry may be a directory (a cached executable): deleted whole.
//     README, trim.txt, fuzz/ and anything else are never touched, so the
//     layout stays a valid cache. A symlink at a 00..ff position is
//     skipped (never entered); a symlink named like an entry is removed
//     ITSELF (unlinkat never follows it): Go never makes either.
//   - generic-lru: the top-level entries of the root, each with its
//     newest mtime anywhere inside it.
//   - go-mod and pnpm-store: never file by file (a module directory or a
//     store with half its files is corrupt, not smaller). Cleared WHOLE,
//     an instance at a time: renamed aside in one call, then deleted.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"
)

// CacheKind says how a cache may be trimmed (design §15).
type CacheKind string

const (
	// CacheGoBuild is a GOCACHE: trimmed per entry (*-a, *-d in 00..ff),
	// oldest mtime hour first.
	CacheGoBuild CacheKind = "go-build"
	// CacheGoMod is a GOMODCACHE: cleared whole, never file by file, and
	// never while a live box mounts it.
	CacheGoMod CacheKind = "go-mod"
	// CachePnpmStore is a pnpm store: cleared whole, as CacheGoMod.
	CachePnpmStore CacheKind = "pnpm-store"
	// CacheGenericLRU is any directory whose top-level entries may go one
	// at a time, oldest (by the newest mtime inside each) first.
	CacheGenericLRU CacheKind = "generic-lru"
)

// wholeKind is a kind cleared whole, never per entry.
func (k CacheKind) wholeKind() bool { return k == CacheGoMod || k == CachePnpmStore }

// knownKind is one of the four.
func (k CacheKind) known() bool {
	return k == CacheGoBuild || k == CacheGoMod || k == CachePnpmStore || k == CacheGenericLRU
}

// trashPrefix names what a whole clear renamed aside: deleted after, and
// by the next sweep when a crash left it.
const trashPrefix = ".isolation-trash-"

func hourOf(t time.Time) int64 {
	s := t.Unix()
	if s < 0 {
		return (s - 3599) / 3600
	}
	return s / 3600
}

// hourBucket is what one mtime hour holds.
type hourBucket struct {
	bytes   int64
	entries int
}

// isHex2 is a go-build shard name: two lowercase hex digits.
func isHex2(n string) bool {
	return len(n) == 2 && isLowerHex(n[0]) && isLowerHex(n[1])
}

func isLowerHex(c byte) bool { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') }

// isKeyName is a keyed instance's name (keyOf: 64 lowercase hex).
func isKeyName(n string) bool {
	if len(n) != 64 {
		return false
	}
	for i := 0; i < len(n); i++ {
		if !isLowerHex(n[i]) {
			return false
		}
	}
	return true
}

// goBuildEntry is Go's deletable rule: "<hash>-a" or "<hash>-d".
func goBuildEntry(n string) bool {
	return len(n) > 2 && (strings.HasSuffix(n, "-a") || strings.HasSuffix(n, "-d"))
}

// entryVisit is one trimmable entry: its directory, name, whole size and
// newest mtime.
type entryVisit func(d cacheDir, name string, size int64, files int, mtime time.Time) error

// mtimeSkew is how far in the future an mtime may be and still be taken
// as now (a clock a little ahead: NFS, a VM's).
const mtimeSkew = time.Hour

// clampMtime is t as an age decision reads it: a box can set any mtime,
// and one in the future made an entry young for ever, never trimmed by
// age or cap (security review, 2026-12-13). Within mtimeSkew ahead it is
// now (as young as an entry touched now, which a box can do anyway:
// MinAge's own limit, kept only while the box keeps touching it); further
// ahead it is no time at all, the OLDEST: no clock is that wrong, so the
// mtime was written to dodge the trimmer. (Clamping it to now, the first
// fix, left it under MinAge for ever: "now" moves with it.)
func clampMtime(t, now time.Time) time.Time {
	switch {
	case !t.After(now):
		return t
	case t.Sub(now) <= mtimeSkew:
		return now
	default:
		return time.Time{}
	}
}

// eachEntry visits every entry kind lets go, in root (an instance), with
// its newest mtime read by clampMtime. other, when
// set, gets the bytes of everything in root the walk does not visit (a
// go-build root's README, trim.txt and fuzz/, a box's files outside the
// entry pattern, the shard directories themselves): what the instance
// holds is measured whole, even what the kind never deletes. Stat errors
// (an entry deleted under the walk) skip the entry; a stop error from
// visit ends the walk.
func eachEntry(kind CacheKind, root cacheDir, now time.Time, visit entryVisit, other func(int64)) error {
	if other == nil {
		other = func(int64) {}
	}
	rest := func(d cacheDir, n string) {
		s, _, _, _ := treeStat(d, n)
		other(s)
	}
	visitClamped := func(d cacheDir, n string, size int64, files int, newest time.Time) error {
		return visit(d, n, size, files, clampMtime(newest, now))
	}
	switch kind {
	case CacheGoBuild:
		return root.names(func(shard string) error {
			if !isHex2(shard) {
				rest(root, shard) // README, trim.txt, fuzz/, testexpand: never touched
				return nil
			}
			e, err := root.stat(shard)
			if err != nil || !e.isDir() {
				other(e.size) // a link in a shard's place is never entered
				return nil
			}
			c, err := root.child(shard)
			if err != nil {
				other(e.size)
				return nil
			}
			defer c.close()
			other(e.size)
			return c.names(func(n string) error {
				if !goBuildEntry(n) {
					rest(c, n)
					return nil
				}
				size, files, newest, err := treeStat(c, n)
				if err != nil && files == 0 && size == 0 {
					return nil
				}
				return visitClamped(c, n, size, files, newest)
			})
		})
	case CacheGenericLRU:
		return root.names(func(n string) error {
			if strings.HasPrefix(n, trashPrefix) {
				rest(root, n) // emptyTrash's to clear (measure runs it first)
				return nil
			}
			size, files, newest, err := treeStat(root, n)
			if err != nil && files == 0 && size == 0 {
				return nil
			}
			return visitClamped(root, n, size, files, newest)
		})
	}
	return errors.New("isolation: " + string(kind) + " is not trimmed per entry")
}

// entryMeasure is one instance's per-entry measure.
type entryMeasure struct {
	// bytes and entries are the trimmable entries'; hours, theirs per
	// mtime hour.
	bytes   int64
	entries int
	hours   map[int64]hourBucket
	// other is the instance's bytes outside them: counted against the
	// budget, never trimmed.
	other int64
}

// measureEntries walks root once, counting per mtime hour (mtimes read by
// clampMtime). pause, when set, is called before each entry (a test's slow
// walker; the stop check).
func measureEntries(kind CacheKind, root cacheDir, now time.Time, pause func() error) (entryMeasure, error) {
	m := entryMeasure{hours: map[int64]hourBucket{}}
	err := eachEntry(kind, root, now, func(_ cacheDir, _ string, size int64, _ int, mtime time.Time) error {
		if pause != nil {
			if err := pause(); err != nil {
				return err
			}
		}
		h := hourOf(mtime)
		b := m.hours[h]
		b.bytes += size
		b.entries++
		m.hours[h] = b
		m.bytes += size
		m.entries++
		return nil
	}, func(n int64) { m.other += n })
	return m, err
}

// trimResult is what a trim pass did.
type trimResult struct {
	freedBytes   int64
	freedEntries int
	keptYoung    int
	// gone is what left each hour (to update a measure without a walk).
	gone map[int64]hourBucket
	errs []error
}

// trimEntries deletes, in root, every entry whose newest mtime is in an
// hour at or before cutoff, aged at least minAge (and, with olderThan > 0,
// strictly older than it), re-stat'd as the walk reaches it.
func trimEntries(kind CacheKind, root cacheDir, now time.Time, cutoff int64, minAge, olderThan time.Duration, pause func() error) trimResult {
	r := trimResult{gone: map[int64]hourBucket{}}
	err := eachEntry(kind, root, now, func(d cacheDir, name string, _ int64, _ int, mtime time.Time) error {
		if pause != nil {
			if err := pause(); err != nil {
				return err
			}
		}
		h := hourOf(mtime)
		if h > cutoff {
			return nil // refreshed past the cut since the measure, or never in it
		}
		age := now.Sub(mtime)
		if age < minAge {
			r.keptYoung++
			return nil
		}
		if olderThan > 0 && age <= olderThan {
			return nil
		}
		freed, _, err := d.remove(name)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				r.errs = append(r.errs, err)
			}
			if freed == 0 {
				return nil
			}
		}
		r.freedBytes += freed
		r.freedEntries++
		b := r.gone[h]
		b.bytes += freed
		b.entries++
		r.gone[h] = b
		return nil
	}, nil)
	if err != nil {
		r.errs = append(r.errs, err)
	}
	return r
}

// cutoffFor is the newest hour to trim through so that at least need
// bytes go, oldest hours first, from hours; ok is false when need is not
// positive. Every hour together may still be short of need: the cut is
// then the newest hour.
func cutoffFor(hours map[int64]hourBucket, need int64) (int64, bool) {
	if need <= 0 || len(hours) == 0 {
		return 0, false
	}
	keys := make([]int64, 0, len(hours))
	for h := range hours {
		keys = append(keys, h)
	}
	slices.Sort(keys)
	var sum int64
	for _, h := range keys {
		sum += hours[h].bytes
		if sum >= need {
			return h, true
		}
	}
	return keys[len(keys)-1], true
}

// wholeMeasure is an instance's size, files and newest mtime (read by
// clampMtime). Its trash is counted in size and files, never in newest: measure
// empties it first, so what is left is what could not be deleted (or a
// box's file named like it), and bytes on disk count whatever their name.
func wholeMeasure(root cacheDir, now time.Time, pause func() error) (size int64, files int, newest time.Time, err error) {
	err = root.names(func(n string) error {
		if strings.HasPrefix(n, trashPrefix) {
			s, f, _, _ := treeStat(root, n)
			size += s
			files += f
			return nil
		}
		if pause != nil {
			if err := pause(); err != nil {
				return err
			}
		}
		s, f, t, _ := treeStat(root, n)
		size += s
		files += f
		if t.After(newest) {
			newest = t
		}
		return nil
	})
	return size, files, clampMtime(newest, now), err
}

// trashName is a fresh name to rename name aside to.
func trashName(name string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return trashPrefix + hex.EncodeToString(b[:]) + "-" + name
}

// emptyTrash deletes every trash entry in d: a clear's, a crash's, or a
// box's own file named like one (a cache is the box's to write, and a name
// in this prefix is garbage by definition: a per-entry kind never makes
// one, so measure clears them there too, where they had been neither
// counted nor trimmed).
func emptyTrash(d cacheDir) (freed int64, err error) {
	var errs []error
	_ = d.names(func(n string) error {
		if !strings.HasPrefix(n, trashPrefix) {
			return nil
		}
		f, _, err := d.remove(n)
		freed += f
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
		return nil
	})
	return freed, errors.Join(errs...)
}
