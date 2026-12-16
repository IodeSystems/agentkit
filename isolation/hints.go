package isolation

// Hints: what another provider would add, and how to get it, per distro.
// These are DATA (kindCan, InstallSteps), not strings in code paths: a
// distro or a provider is a table row, and an implementor replaces the
// table (ResolveWith) with its own wording or packaging. The library never
// prints or prompts: hints are returned, the implementor shows them. The resolver attaches hints to a
// Prefer miss (run, and say it once) and to an unmet Require (refuse, and
// say how to fix it).

import (
	"bufio"
	"os"
	"regexp"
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

// Hint is one provider's offer: the guarantees it would add, and the facts
// to get it here. It is data only, with no wording of the library's: the
// host words it (dun's doctor, aw4's), from Available, Missing and Distro,
// and may replace Install/Notes/Check with its own table (ResolveWith).
// Only a provider that is built and runs on this OS is hinted.
type Hint struct {
	Kind Kind        `json:"kind"`
	Adds []Guarantee `json:"adds"`
	// Available is set when the provider is already usable here (it lost on
	// rank or the policy's Providers list): no install, just choose it.
	Available bool `json:"available,omitempty"`
	// Missing is the probe's (Probe.Missing): what to install or enable.
	Missing []string `json:"missing,omitempty"`
	// Distro is the host the steps are for.
	Distro Distro `json:"distro"`
	// Reason is the probe's own account, for a log, not a sentence to show.
	Reason  string   `json:"reason,omitempty"`
	Install []string `json:"install,omitempty"`
	Notes   []string `json:"notes,omitempty"`
	Check   string   `json:"check,omitempty"`
}

// kindOS is the OS family each provider runs on: a hint never offers one
// that cannot run here (lima on Linux, bwrap on macOS).
var kindOS = map[Kind]string{
	KindLandlock: "linux", KindBwrap: "linux", KindDocker: "linux",
	KindLima: "darwin", KindSeatbelt: "darwin",
}

// runsOn reports whether k runs on d.
func runsOn(k Kind, d Distro) bool {
	os, ok := kindOS[k]
	if !ok {
		return true
	}
	return (os == "darwin") == (d.ID == "darwin")
}

// kindCan is what each provider delivers where it runs at its best: what a
// hint may promise. A probe says what it delivers HERE.
var kindCan = map[Kind][]Guarantee{
	KindLandlock: {GFSWriteScoped, GFSGitRO, GCacheNoPoison, GNetTCPPorts, GLimitsCgroup, GEnvClean, GLinuxSame},
	KindBwrap:    {GFSWriteScoped, GFSHideHostData, GFSGitRO, GCacheNoPoison, GProcPidNS, GProcReap, GNetPolicy, GNetDomains, GNetBroker, GLimitsCgroup, GEnvClean, GLinuxSame, GDevGPU, GDevGPUScoped, GProcSyscalls},
	KindDocker:   {GFSWriteScoped, GFSHideHostData, GFSGitRO, GCacheNoPoison, GProcPidNS, GProcReap, GNetPolicy, GNetDomains, GNetBroker, GLimitsCgroup, GEnvClean, GLinuxSame, GDevGPU, GDevGPUScoped, GProcSyscalls},
	KindLima:     {GFSWriteScoped, GFSHideHostData, GFSGitRO, GCacheNoPoison, GProcPidNS, GProcReap, GNetPolicy, GNetBroker, GLimitsCgroup, GEnvClean, GLinuxSame, GProcSyscalls},
	KindSeatbelt: {GFSWriteScoped, GFSGitRO, GCacheNoPoison, GEnvClean},
}

// Missing tokens (Probe.Missing, Hint.Missing, InstallStep.Missing). They
// are a compatibility surface: adding a token is additive, renaming one is
// breaking. Every driver's probe uses only these forms:
//
//	bin:<name>             a binary on PATH: bin:bwrap bin:pasta bin:nft
//	                       bin:limactl bin:docker bin:postgres-17
//	dev:<path>             a device: dev:/dev/net/tun
//	sysctl:<key>           a sysctl to change:
//	                       sysctl:kernel.apparmor_restrict_unprivileged_userns
//	kernel:<feature>[>=N]  a kernel feature, optionally at a level:
//	                       kernel:userns kernel:cgroup2 kernel:landlock
//	                       kernel:landlock-abi>=4
//	service:<name>         a running service: service:dockerd-rootless
//	                       service:cgroup-delegation, service:lima (an
//	                       adopted instance, Running), service:lima-guest
//	                       (its guest provisioned: Detail[guest.missing])
//	image:<role>           a pinned image the owner configures: image:nft-helper
//	lib:<soname>           a shared library the host lacks (the NVIDIA
//	                       driver's userspace a docker GPU box binds):
//	                       lib:libcuda.so.1 lib:libnvidia-ml.so.1
var missingToken = regexp.MustCompile(`^(bin:[A-Za-z0-9._+-]+|lib:[A-Za-z0-9._+*-]+|dev:/[A-Za-z0-9._/+-]+|sysctl:[a-z0-9_.]+|kernel:[a-z0-9_-]+(>=[0-9]+)?|service:[a-z0-9._-]+|image:[a-z0-9._-]+)$`)

// ValidMissing reports whether tok is a well-formed Missing token.
func ValidMissing(tok string) bool { return missingToken.MatchString(tok) }

// InstallStep is one row: for Kind on distros matching When, these steps.
type InstallStep struct {
	Kind Kind `json:"kind"`
	// When matches a distro: a family ("debian", "fedora", "arch",
	// "darwin", "linux"), optionally with a minimum version
	// ("ubuntu>=24.04").
	When string `json:"when"`
	// Missing, when set, is the token this row fixes: it is attached only
	// when the probe lists that token. Empty: whenever Kind is hinted.
	Missing string   `json:"missing,omitempty"`
	Install []string `json:"install,omitempty"`
	Notes   []string `json:"notes,omitempty"`
	Check   string   `json:"check,omitempty"`
}

// InstallSteps is the default table: the provider's own install facts,
// with no implementor's command names in it.
var InstallSteps = []InstallStep{
	{Kind: KindBwrap, When: "debian", Install: []string{"sudo apt-get install -y bubblewrap passt"}},
	{Kind: KindBwrap, When: "debian", Missing: "bin:nft", Install: []string{"sudo apt-get install -y nftables"}},
	{Kind: KindBwrap, When: "ubuntu>=24.04", Notes: []string{
		"bwrap needs unprivileged user namespaces: an AppArmor profile for bwrap (recommended),",
		"or sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0"}},
	{Kind: KindBwrap, When: "fedora", Install: []string{"sudo dnf install bubblewrap passt"}},
	{Kind: KindBwrap, When: "fedora", Missing: "bin:nft", Install: []string{"sudo dnf install nftables"}},
	{Kind: KindBwrap, When: "arch", Install: []string{"sudo pacman -S bubblewrap passt"}},
	{Kind: KindBwrap, When: "arch", Missing: "bin:nft", Install: []string{"sudo pacman -S nftables"}},
	{Kind: KindLandlock, When: "linux", Notes: []string{"Landlock needs Linux 5.13+ with lsm=landlock enabled (net.tcp-ports: 6.7+, ABI 4)"}},
	{Kind: KindDocker, When: "debian", Missing: "bin:docker", Install: []string{"sudo apt-get install -y docker.io rootlesskit uidmap"}},
	{Kind: KindDocker, When: "linux", Missing: "service:dockerd-rootless",
		Install: []string{"dockerd-rootless-setuptool.sh install", "systemctl --user enable --now docker"},
		Notes:   []string{"the docker socket must be rootless (the user's own, $XDG_RUNTIME_DIR/docker.sock); never add yourself to the docker group"}},
	{Kind: KindDocker, When: "linux", Missing: "service:cgroup-delegation",
		Install: []string{"sudo mkdir -p /etc/systemd/system/user@.service.d",
			"printf '[Service]\\nDelegate=cpu cpuset io memory pids\\n' | sudo tee /etc/systemd/system/user@.service.d/delegate.conf",
			"sudo systemctl daemon-reload"},
		Notes: []string{"log out and in (or restart user@$(id -u).service) for the delegation to apply"}},
	{Kind: KindDocker, When: "linux", Missing: "image:nft-helper",
		Notes: []string{"set LocalHostConfig.Docker.NetHelper to a pinned image (name@sha256:<digest>) with nft and sleep: NetEgress and net.policy need it"}},
	{Kind: KindLima, When: "darwin", Missing: "bin:limactl", Install: []string{"brew install lima"}},
	{Kind: KindLima, When: "darwin", Missing: "service:lima",
		Notes: []string{"adopt a running lima instance: LocalHostConfig.Lima{Instance, AgentPath} (docs/isolation-lima.md); a Stopped one needs limactl start <instance>, or Lima.Manage"}},
	{Kind: KindLima, When: "darwin", Missing: "service:lima-guest",
		Notes: []string{"provision the guest (bwrap, passt, nft, unprivileged user namespaces, the linux box-agent at Lima.AgentPath): docs/isolation-lima.md; the probe's Detail[guest.missing] names what it lacks"}},
	// GPUs (gpu.go): the driver is the host's, whichever kind binds it.
	{Kind: KindBwrap, When: "linux", Missing: "dev:/dev/nvidiactl", Notes: []string{"dev.gpu needs the NVIDIA kernel driver loaded (the distro's nvidia-driver package)"}},
	{Kind: KindBwrap, When: "linux", Missing: "bin:nvidia-smi", Notes: []string{"dev.gpu needs nvidia-smi (the NVIDIA driver's utilities package): a box's GPU check runs it"}},
	{Kind: KindBwrap, When: "linux", Missing: "dev:/dev/nvidia-uvm", Notes: []string{"CUDA needs nvidia-uvm loaded and its node made: sudo nvidia-modprobe -u -c=0"}},
	{Kind: KindDocker, When: "linux", Missing: "dev:/dev/nvidiactl", Notes: []string{"dev.gpu needs the NVIDIA kernel driver loaded (the distro's nvidia-driver package)"}},
	{Kind: KindDocker, When: "linux", Missing: "bin:nvidia-smi", Notes: []string{"dev.gpu needs nvidia-smi (the NVIDIA driver's utilities package): a box's GPU check runs it"}},
	{Kind: KindDocker, When: "linux", Missing: "lib:libcuda.so.1", Notes: []string{"a docker GPU box binds the host's libcuda: install the driver's CUDA library package"}},
}

func (s InstallStep) matches(d Distro) bool {
	fam, min, hasMin := strings.Cut(s.When, ">=")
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
func hintsFor(picked Kind, want []Guarantee, probes []Probe, d Distro, steps []InstallStep) []Hint {
	if len(want) == 0 {
		return nil
	}
	var out []Hint
	for _, p := range probes {
		if p.Kind == picked || p.Kind == KindHost || !p.Implemented || !runsOn(p.Kind, d) {
			continue
		}
		h := Hint{Kind: p.Kind, Available: p.Available, Distro: d}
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
			h.Missing = slices.Clone(p.Missing)
			for _, s := range steps {
				if s.Kind == p.Kind && s.matches(d) && (s.Missing == "" || slices.Contains(p.Missing, s.Missing)) {
					h.Install = append(h.Install, s.Install...)
					h.Notes = append(h.Notes, s.Notes...)
					if s.Check != "" {
						h.Check = s.Check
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
