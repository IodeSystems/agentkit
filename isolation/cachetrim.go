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

// eachEntry visits every entry kind lets go, in root (an instance). Stat
// errors (an entry deleted under the walk) skip the entry; a stop error
// from visit ends the walk.
func eachEntry(kind CacheKind, root cacheDir, visit entryVisit) error {
	switch kind {
	case CacheGoBuild:
		return root.names(func(shard string) error {
			if !isHex2(shard) {
				return nil // README, trim.txt, fuzz/, testexpand: never touched
			}
			e, err := root.stat(shard)
			if err != nil || !e.isDir() {
				return nil // a link in a shard's place is never entered
			}
			c, err := root.child(shard)
			if err != nil {
				return nil
			}
			defer c.close()
			return c.names(func(n string) error {
				if !goBuildEntry(n) {
					return nil
				}
				size, files, newest, err := treeStat(c, n)
				if err != nil && files == 0 && size == 0 {
					return nil
				}
				return visit(c, n, size, files, newest)
			})
		})
	case CacheGenericLRU:
		return root.names(func(n string) error {
			if strings.HasPrefix(n, trashPrefix) {
				return nil
			}
			size, files, newest, err := treeStat(root, n)
			if err != nil && files == 0 && size == 0 {
				return nil
			}
			return visit(root, n, size, files, newest)
		})
	}
	return errors.New("isolation: " + string(kind) + " is not trimmed per entry")
}

// entryMeasure is one instance's per-entry measure.
type entryMeasure struct {
	bytes   int64
	entries int
	hours   map[int64]hourBucket
}

// measureEntries walks root once, counting per mtime hour. pause, when
// set, is called before each entry (a test's slow walker; the stop check).
func measureEntries(kind CacheKind, root cacheDir, pause func() error) (entryMeasure, error) {
	m := entryMeasure{hours: map[int64]hourBucket{}}
	err := eachEntry(kind, root, func(_ cacheDir, _ string, size int64, _ int, mtime time.Time) error {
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
	})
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
	err := eachEntry(kind, root, func(d cacheDir, name string, _ int64, _ int, mtime time.Time) error {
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
	})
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

// wholeMeasure is an instance's size, files and newest mtime, its own
// trash excluded.
func wholeMeasure(root cacheDir, pause func() error) (size int64, files int, newest time.Time, err error) {
	err = root.names(func(n string) error {
		if strings.HasPrefix(n, trashPrefix) {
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
	return size, files, newest, err
}

// trashName is a fresh name to rename name aside to.
func trashName(name string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return trashPrefix + hex.EncodeToString(b[:]) + "-" + name
}

// emptyTrash deletes every trash entry in d (a clear's, or a crash's).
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
