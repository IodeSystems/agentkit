package isolation

// Docker's disk (design §15): DockerConfig.Prune removes the driver's OWN
// objects, never anything else on the daemon. A rootless daemon is the
// user's: it holds their other containers (45 exited harbor containers on
// the host this was built on) and volumes that must survive. So every list
// is filtered by the driver's label SERVER-side, and every row is checked
// for it again CLIENT-side before anything is removed: a daemon that
// ignored a filter would still never have an unlabeled object removed.
//
// What goes:
//   - a stopped container (exited, created, dead) of a DEAD instance (the
//     reaper's lock rule, instanceDead), whatever its age; an exited one
//     of any instance once older than MinAge. A created container of a
//     live instance is never touched: it is about to start.
//   - a dangling volume labeled as a box's, of a dead instance, or older
//     than MinAge.
//   - an unused image labeled agentkit.isolation.host, older than MaxAge,
//     or oldest first while their total is over MaxBytes; never younger
//     than MinAge. `docker rmi` without -f: an image in use is refused by
//     the daemon itself.
//   - the build cache only with PruneBuildCache: it is everyone's.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

func checkDockerPrune(c DockerConfig) error {
	if c.Prune == nil {
		if c.PruneBuildCache {
			return errors.New("isolation: LocalHostConfig.Docker.PruneBuildCache needs Prune (its MaxAge and MaxBytes bound the build cache)")
		}
		return nil
	}
	b := *c.Prune
	if b.Kind != "" && b.Kind != CacheGenericLRU {
		return fmt.Errorf("isolation: LocalHostConfig.Docker.Prune.Kind %q: docker objects are pruned as generic-lru (or leave it empty)", b.Kind)
	}
	b.Kind = CacheGenericLRU
	if err := checkCacheBudget(b); err != nil {
		return fmt.Errorf("isolation: LocalHostConfig.Docker.Prune: %v", err)
	}
	return nil
}

// labeledRow is one listed object: its id, when it was made, and the
// labels the prune decides on.
type labeledRow struct {
	id      string
	created time.Time
	host    string // agentkit.isolation.host
	lock    string // agentkit.isolation.lock
	box     string // agentkit.isolation.box
	state   string
	size    int64
}

func (r labeledRow) ours() bool { return r.host != "" || r.box != "" }

func (r labeledRow) deadInstance() bool {
	if r.host == "" || r.lock == "" {
		return false
	}
	dead, let := instanceDead(r.host, r.lock)
	if dead && let != nil {
		let()
	}
	return dead
}

// parseDockerTime reads docker's two time formats: RFC 3339 (inspect) and
// "2006-01-02 15:04:05 -0700 MST" (ps, images).
func parseDockerTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	if t, err := time.Parse("2006-01-02 15:04:05 -0700 MST", s); err == nil {
		return t
	}
	return time.Time{}
}

func rowsOf(out []byte, parse func([]string) (labeledRow, bool)) []labeledRow {
	var rows []labeledRow
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if r, ok := parse(strings.Split(sc.Text(), "\t")); ok {
			rows = append(rows, r)
		}
	}
	return rows
}

// prune is one pass of DockerConfig.Prune at now. scope, when set (tests),
// is one more label every listed object must carry.
func (d *dockerDriver) prune(ctx context.Context, now time.Time) (*DiskNotice, error) {
	b := d.cfg.Prune
	if b == nil {
		return nil, nil
	}
	cli, _, err := d.cli()
	if err != nil {
		return nil, err
	}
	self := ""
	d.imu.Lock()
	if d.inst != nil {
		self = d.inst.id
	}
	d.imu.Unlock()
	n := &DiskNotice{Cache: "docker", Reason: "prune"}
	var errs []error
	filters := func(key string) []string {
		f := []string{"--filter", "label=" + key}
		if d.pruneScope != "" {
			f = append(f, "--filter", "label="+d.pruneScope)
		}
		return f
	}
	old := func(t time.Time) bool { return !t.IsZero() && now.Sub(t) >= b.MinAge }

	// Containers.
	args := append([]string{"ps", "-a", "--no-trunc"}, filters(dockerLabelHost)...)
	args = append(args, "--filter", "status=exited", "--filter", "status=created", "--filter", "status=dead",
		"--format", `{{.ID}}	{{.CreatedAt}}	{{.Label "`+dockerLabelHost+`"}}	{{.Label "`+dockerLabelLock+`"}}	{{.State}}`)
	if out, err := cli.run(ctx, nil, args...); err != nil {
		errs = append(errs, err)
	} else {
		for _, r := range rowsOf(out, func(f []string) (labeledRow, bool) {
			if len(f) != 5 {
				return labeledRow{}, false
			}
			return labeledRow{id: f[0], created: parseDockerTime(f[1]), host: f[2], lock: f[3], state: f[4]}, true
		}) {
			if !r.ours() || (self != "" && r.host == self) {
				continue
			}
			switch {
			case r.deadInstance():
			case r.state == "exited" && old(r.created):
			default:
				continue
			}
			// A peer's reaper or prune may be removing it too
			// (dockerremove.go): gone is the outcome either way.
			if err := cli.removeContainers(ctx, removeWait, false, r.id); err != nil {
				errs = append(errs, err)
				continue
			}
			n.Objects = append(n.Objects, "container="+r.id)
		}
	}

	// Volumes: listed by label, then inspected for when and whose.
	args = append([]string{"volume", "ls", "-q"}, filters(dockerLabelBox)...)
	args = append(args, "--filter", "dangling=true")
	if out, err := cli.run(ctx, nil, args...); err != nil {
		errs = append(errs, err)
	} else if names := strings.Fields(string(out)); len(names) > 0 {
		out, err := cli.run(ctx, nil, append([]string{"volume", "inspect", "--format",
			`{{.Name}}	{{.CreatedAt}}	{{index .Labels "` + dockerLabelHost + `"}}	{{index .Labels "` + dockerLabelLock + `"}}	{{index .Labels "` + dockerLabelBox + `"}}`}, names...)...)
		if err != nil {
			errs = append(errs, err)
		}
		for _, r := range rowsOf(out, func(f []string) (labeledRow, bool) {
			if len(f) != 5 {
				return labeledRow{}, false
			}
			return labeledRow{id: f[0], created: parseDockerTime(f[1]), host: f[2], lock: f[3], box: f[4]}, true
		}) {
			if r.box == "" || (r.host != "" && r.host == self) {
				continue
			}
			if !r.deadInstance() && !old(r.created) {
				continue
			}
			if _, err := cli.run(ctx, nil, "volume", "rm", r.id); err != nil && !noSuch(err) {
				errs = append(errs, err)
				continue
			}
			n.Objects = append(n.Objects, "volume="+r.id)
		}
	}

	// Images: labeled, unused (rmi without -f refuses one in use).
	args = append([]string{"images", "-q", "--no-trunc"}, filters(dockerLabelHost)...)
	if out, err := cli.run(ctx, nil, args...); err != nil {
		errs = append(errs, err)
	} else if ids := uniq(strings.Fields(string(out))); len(ids) > 0 {
		out, err := cli.run(ctx, nil, append([]string{"image", "inspect", "--format",
			`{{.Id}}	{{.Created}}	{{.Size}}	{{index .Config.Labels "` + dockerLabelHost + `"}}`}, ids...)...)
		if err != nil {
			errs = append(errs, err)
		}
		rows := rowsOf(out, func(f []string) (labeledRow, bool) {
			if len(f) != 4 {
				return labeledRow{}, false
			}
			sz, _ := strconv.ParseInt(f[2], 10, 64)
			return labeledRow{id: f[0], created: parseDockerTime(f[1]), size: sz, host: f[3]}, true
		})
		rows = slicesFilter(rows, func(r labeledRow) bool { return r.host != "" })
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].created.Before(rows[j].created) })
		var total int64
		for _, r := range rows {
			total += r.size
		}
		for _, r := range rows {
			over := b.MaxBytes > 0 && total > b.MaxBytes
			aged := b.MaxAge > 0 && now.Sub(r.created) > b.MaxAge
			if (!over && !aged) || !old(r.created) {
				continue
			}
			if _, err := cli.run(ctx, nil, "rmi", r.id); err != nil {
				if !noSuch(err) {
					errs = append(errs, err)
				}
				continue
			}
			total -= r.size
			n.FreedBytes += r.size
			n.Objects = append(n.Objects, "image="+r.id)
		}
	}

	if d.cfg.PruneBuildCache {
		args := []string{"builder", "prune", "-f"}
		if b.MaxAge > 0 {
			args = append(args, "--filter", "until="+b.MaxAge.String())
		}
		if b.MaxBytes > 0 {
			args = append(args, "--max-used-space", strconv.FormatInt(b.MaxBytes, 10))
		}
		if _, err := cli.run(ctx, nil, args...); err != nil {
			errs = append(errs, err)
		} else {
			n.Objects = append(n.Objects, "build-cache")
		}
	}
	for _, e := range errs {
		n.Errors = append(n.Errors, e.Error())
	}
	return n, errors.Join(errs...)
}

func uniq(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func slicesFilter[T any](s []T, keep func(T) bool) []T {
	var out []T
	for _, v := range s {
		if keep(v) {
			out = append(out, v)
		}
	}
	return out
}
