package isolation

// The landlock provider: the host's userland, writes scoped by Landlock
// (fs.write-scoped, fs.git-ro by leaving hooks/config/refs out of the write
// set, cache.no-poison by giving writes only to the box's own caches),
// TCP connect/bind confined to named ports on ABI 4+ (net.tcp-ports: not
// net.policy). Reads stay open, there is no pid namespace: it meets fewer
// guarantees, and is used only where a policy's Require allows.
//
// Landlock restricts the calling thread and what it starts, so applying it
// to a child needs code between fork and exec: a helper (the box agent's
// landlock-exec mode). Until that is built the probe reports the kernel's
// ABI and the provider unavailable.

import (
	"context"
	"strconv"
	"syscall"
	"time"
)

// sysLandlockCreateRuleset is the same number on every Linux arch.
const sysLandlockCreateRuleset = 444

// landlockABI is the kernel's Landlock ABI version, 0 without one.
func landlockABI() int {
	const versionFlag = 1 // LANDLOCK_CREATE_RULESET_VERSION
	v, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, versionFlag)
	if errno != 0 {
		return 0
	}
	return int(v)
}

type landlockDriver struct{}

func init() { Register(landlockDriver{}) }

func (landlockDriver) Kind() Kind { return KindLandlock }

func (landlockDriver) Probe() Probe {
	p := Probe{Kind: KindLandlock, StartCost: time.Millisecond}
	abi := landlockABI()
	if abi == 0 {
		p.Reason = "the kernel has no Landlock (5.13+, lsm=landlock)"
		p.Missing = []string{"kernel:landlock"}
		return p
	}
	p.Version = "abi " + strconv.Itoa(abi)
	p.Detail = map[string]string{"abi": strconv.Itoa(abi)}
	// What it will deliver here once built: shown by doctor; Meets is false
	// while it is unavailable.
	if abi < 4 {
		p.Missing = []string{"kernel:landlock-abi>=4"} // net.tcp-ports
	}
	p.Guarantees = landlockGuarantees(abi)
	p.Provenance = probedAll(p.Guarantees)
	p.Reason = "the landlock exec helper is not built yet (kernel ABI " + strconv.Itoa(abi) + " is present)"
	return p
}

// landlockGuarantees is what the provider will deliver at abi.
func landlockGuarantees(abi int) []Guarantee {
	g := []Guarantee{GFSWriteScoped, GFSGitRO, GCacheNoPoison, GLimitsCgroup, GEnvClean, GLinuxSame}
	if abi >= 4 {
		g = append(g, GNetTCPPorts)
	}
	return g
}

func (landlockDriver) Command(context.Context, Spec, ExecSpec) (*OneShot, error) {
	return nil, &UnavailableError{Kind: KindLandlock, Reason: "the landlock exec helper is not built yet"}
}

func (landlockDriver) Start(context.Context, Spec, string) (*Started, error) {
	return nil, &UnavailableError{Kind: KindLandlock, Reason: "the landlock exec helper is not built yet"}
}
