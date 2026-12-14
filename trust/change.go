package trust

// Narrowing: an approver may approve less than was asked, never more. The
// package enforces it without knowing what a dimension means (isolation
// maps its profile delta to and from Changes), so each Change says how its
// Ask and Approved compare: its Kind.

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// ChangeKind is how a Change's Approved is compared with its Ask.
type ChangeKind string

// ChangeKinds.
const (
	// Subset: comma-separated sets (domains, mounts); Approved ⊆ Ask.
	Subset ChangeKind = "subset"
	// Duration: Go durations; 0 < Approved <= Ask.
	Duration ChangeKind = "duration"
	// Access: none < ro < rw; Approved <= Ask.
	Access ChangeKind = "access"
	// Prefix: request paths (NormalizePath); Approved is Ask, or, when Ask
	// ends in "/" (a prefix), a normalised path under it.
	Prefix ChangeKind = "prefix"
	// Exact: Approved == Ask; nothing to narrow.
	Exact ChangeKind = "exact"
)

// Change is one dimension of an ask and what was approved of it.
type Change struct {
	Dimension string     `json:"dimension"` // "net.domains", "mount./src", "gpu", "permit.path", "ttl"
	Kind      ChangeKind `json:"kind"`
	Ask       string     `json:"ask"`
	Approved  string     `json:"approved"`
}

func setOf(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

var accessRank = map[string]int{"none": 0, "ro": 1, "rw": 2}

// Within reports whether c.Approved is within c.Ask by c.Kind's rule: a
// widening, or an Approved that does not parse, is ErrWidening.
func (c Change) Within() error {
	bad := func(why string) error {
		return fmt.Errorf("%w: %s: approved %q is not within %q (%s)", ErrWidening, c.Dimension, c.Approved, c.Ask, why)
	}
	switch c.Kind {
	case Subset:
		ask := setOf(c.Ask)
		for _, a := range setOf(c.Approved) {
			if !slices.Contains(ask, a) {
				return bad(a + " was not asked")
			}
		}
	case Duration:
		ask, err1 := time.ParseDuration(c.Ask)
		got, err2 := time.ParseDuration(c.Approved)
		if err1 != nil || err2 != nil || got <= 0 || got > ask {
			return bad("longer, or not a duration")
		}
	case Access:
		ask, ok1 := accessRank[c.Ask]
		got, ok2 := accessRank[c.Approved]
		if !ok1 || !ok2 || got > ask {
			return bad("more access")
		}
	case Prefix:
		if _, err := NormalizePath(c.Approved); err != nil {
			return bad(err.Error())
		}
		if c.Approved == c.Ask {
			return nil
		}
		if !strings.HasSuffix(c.Ask, "/") || !strings.HasPrefix(c.Approved, c.Ask) {
			return bad("outside the asked path")
		}
	case Exact:
		if c.Approved != c.Ask {
			return bad("an exact dimension cannot change")
		}
	default:
		return bad("unknown kind " + string(c.Kind))
	}
	return nil
}

// checkNarrowing checks narrowed against asked: each names an asked
// dimension, keeps its Kind and Ask, and is Within. An empty narrowed is
// "as asked".
func checkNarrowing(asked, narrowed []Change) error {
	seen := map[string]bool{}
	for _, n := range narrowed {
		i := slices.IndexFunc(asked, func(a Change) bool { return a.Dimension == n.Dimension })
		switch {
		case i < 0:
			return fmt.Errorf("%w: %s was not asked", ErrWidening, n.Dimension)
		case seen[n.Dimension]:
			return fmt.Errorf("%w: %s narrowed twice", ErrWidening, n.Dimension)
		case asked[i].Kind != n.Kind || asked[i].Ask != n.Ask:
			return fmt.Errorf("%w: %s: the narrowing restates the ask differently", ErrWidening, n.Dimension)
		}
		seen[n.Dimension] = true
		if err := n.Within(); err != nil {
			return err
		}
	}
	return nil
}

// applyNarrowing is asked with each narrowed dimension's Approved.
func applyNarrowing(asked, narrowed []Change) []Change {
	out := slices.Clone(asked)
	for i := range out {
		if out[i].Approved == "" {
			out[i].Approved = out[i].Ask
		}
		for _, n := range narrowed {
			if n.Dimension == out[i].Dimension {
				out[i].Approved = n.Approved
			}
		}
	}
	return out
}

// asked is what a request asks, as Changes: the dimensions a decision may
// narrow. A run has one, its grant's window ("ttl", from GrantTTL at
// filing; none for a run filed before it had one). A secret and an
// enrollment have none: they are approved as asked or not at all.
func (r Request) asked() []Change {
	switch r.Kind {
	case KindRun:
		if r.TTL > 0 {
			return []Change{{Dimension: "ttl", Kind: Duration, Ask: r.TTL.String()}}
		}
	case KindPermit:
		return []Change{
			{Dimension: "permit.path", Kind: Prefix, Ask: r.Path},
			{Dimension: "ttl", Kind: Duration, Ask: r.TTL.String()},
		}
	case KindGrant:
		out := slices.Clone(r.Diff)
		out = append(out, Change{Dimension: "ttl", Kind: Duration, Ask: r.Expiry.String()})
		return out
	}
	return nil
}
