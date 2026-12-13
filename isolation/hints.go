package isolation

// Hints: what another provider would add, and how to get it, per distro.
// These are DATA (kindCan, installSteps), not strings in code paths: a
// distro or a provider is a table row. The resolver attaches hints to a
// Prefer miss (run, and say it once) and to an unmet Require (refuse, and
// say how to fix it).

import (
	"bufio"
	"os"
	"runtime"
	"slices"
	"strings"
)

// Distro is the host's OS release (os-release ID, ID_LIKE, VERSION_ID; on
// macOS ID "darwin").
type Distro struct {
	ID      string   `json:"id"`
	Like    []string `json:"like,omitempty"`
	Version string   `json:"version,omitempty"`
}

// HostDistro reads this machine's.
func HostDistro() Distro {
	if runtime.GOOS == "darwin" {
		return Distro{ID: "darwin"}
	}
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return Distro{ID: runtime.GOOS}
	}
	defer f.Close()
	var d Distro
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			d.ID = v
		case "ID_LIKE":
			d.Like = strings.Fields(v)
		case "VERSION_ID":
			d.Version = v
		}
	}
	return d
}

// is reports whether d is family or is like it.
func (d Distro) is(family string) bool { return d.ID == family || slices.Contains(d.Like, family) }

// Hint is one provider's offer: the guarantees it would add, and the steps
// to get it here.
type Hint struct {
	Kind Kind        `json:"kind"`
	Adds []Guarantee `json:"adds"`
	// Available is set when the provider is already usable here (it lost on
	// rank or the policy's Providers list): no install, just choose it.
	Available bool     `json:"available,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	Install   []string `json:"install,omitempty"`
	Notes     []string `json:"notes,omitempty"`
	Check     string   `json:"check,omitempty"`
}

func (h Hint) String() string {
	var b strings.Builder
	b.WriteString(string(h.Kind) + " would add " + joinG(h.Adds))
	if h.Available {
		b.WriteString(" (available here: name it in the policy's providers)")
	} else if h.Reason != "" {
		b.WriteString(" (" + h.Reason + ")")
	}
	for _, s := range h.Install {
		b.WriteString("\n  install:  " + s)
	}
	for _, s := range h.Notes {
		b.WriteString("\n  note:     " + s)
	}
	if h.Check != "" {
		b.WriteString("\n  check:    " + h.Check)
	}
	return b.String()
}

// kindCan is what each provider delivers where it runs at its best: what a
// hint may promise. A probe says what it delivers HERE.
var kindCan = map[Kind][]Guarantee{
	KindLandlock: {GFSWriteScoped, GFSGitRO, GCacheNoPoison, GNetTCPPorts, GLimitsCgroup, GEnvClean, GLinuxSame},
	KindBwrap:    {GFSWriteScoped, GFSHideHostData, GFSGitRO, GCacheNoPoison, GProcPidNS, GProcReap, GNetPolicy, GLimitsCgroup, GEnvClean, GLinuxSame},
	KindDocker:   {GFSWriteScoped, GFSHideHostData, GFSGitRO, GCacheNoPoison, GProcPidNS, GProcReap, GNetPolicy, GLimitsCgroup, GEnvClean, GLinuxSame},
	KindLima:     {GFSWriteScoped, GFSHideHostData, GFSGitRO, GCacheNoPoison, GProcPidNS, GProcReap, GNetPolicy, GLimitsCgroup, GEnvClean, GLinuxSame},
	KindSeatbelt: {GFSWriteScoped, GFSGitRO, GCacheNoPoison, GEnvClean},
}

// installStep is one row: for kind on distros matching when, these steps.
type installStep struct {
	kind Kind
	// when matches a distro: a family ("debian", "fedora", "arch",
	// "darwin"), optionally with a minimum version ("ubuntu>=24.04").
	when    string
	install []string
	notes   []string
	check   string
}

var installSteps = []installStep{
	{kind: KindBwrap, when: "debian", install: []string{"sudo apt install bubblewrap passt"}},
	{kind: KindBwrap, when: "ubuntu>=24.04", notes: []string{
		"bwrap needs unprivileged user namespaces: an AppArmor profile for bwrap (recommended),",
		"or sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0"}},
	{kind: KindBwrap, when: "fedora", install: []string{"sudo dnf install bubblewrap passt"}},
	{kind: KindBwrap, when: "arch", install: []string{"sudo pacman -S bubblewrap passt"}},
	{kind: KindLandlock, when: "linux", notes: []string{"Landlock needs Linux 5.13+ with lsm=landlock enabled (net.tcp-ports: 6.7+, ABI 4)"}},
	{kind: KindDocker, when: "linux", install: []string{"dockerd-rootless-setuptool.sh install"},
		notes: []string{"the docker socket must be rootless; never add yourself to the docker group"}},
	{kind: KindLima, when: "darwin", install: []string{"brew install lima && limactl start dun"}},
}

func (s installStep) matches(d Distro) bool {
	fam, min, hasMin := strings.Cut(s.when, ">=")
	if fam == "linux" {
		return d.ID != "darwin"
	}
	if !d.is(fam) {
		return false
	}
	return !hasMin || d.ID == fam && versionAtLeast(d.Version, min)
}

func versionAtLeast(have, want string) bool {
	h, w := strings.Split(have, "."), strings.Split(want, ".")
	for i := range w {
		var hv, wv int
		if i < len(h) {
			hv = atoiSafe(h[i])
		}
		wv = atoiSafe(w[i])
		if hv != wv {
			return hv > wv
		}
	}
	return true
}

func atoiSafe(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// hintsFor is a hint for each provider other than picked that would add
// some of want, the available ones first.
func hintsFor(picked Kind, want []Guarantee, probes []Probe, d Distro) []Hint {
	if len(want) == 0 {
		return nil
	}
	var out []Hint
	for _, p := range probes {
		if p.Kind == picked || p.Kind == KindHost {
			continue
		}
		h := Hint{Kind: p.Kind, Available: p.Available}
		can := kindCan[p.Kind]
		if p.Available {
			can = p.Guarantees
		}
		for _, g := range want {
			if slices.Contains(can, g) {
				h.Adds = append(h.Adds, g)
			}
		}
		if len(h.Adds) == 0 {
			continue
		}
		if !p.Available {
			h.Reason = p.Reason
			for _, s := range installSteps {
				if s.kind == p.Kind && s.matches(d) {
					h.Install = append(h.Install, s.install...)
					h.Notes = append(h.Notes, s.notes...)
					if s.check != "" {
						h.Check = s.check
					}
				}
			}
		}
		out = append(out, h)
	}
	slices.SortStableFunc(out, func(a, b Hint) int {
		if a.Available != b.Available {
			if a.Available {
				return -1
			}
			return 1
		}
		return len(b.Adds) - len(a.Adds)
	})
	return out
}
