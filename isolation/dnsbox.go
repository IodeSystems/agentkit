package isolation

// The host side of a box's resolver (dnsguard.go): its config, and the
// denial events it reports, as a driver hands them to its host.

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
)

// guardConfig is the resolver's config for a plan.
func guardConfig(dp *domainPlan, upstream, nft, events string) dnsGuardConfig {
	return dnsGuardConfig{
		Listen:       dnsGuardIP + ":53",
		Upstreams:    []string{upstream},
		Nft:          nft,
		Rules:        dp.rules,
		DefaultAllow: dp.defaultAllow,
		Covered:      dp.covered,
		MinTTL:       int(dnsMinTTL / time.Second),
		MaxTTL:       int(dnsMaxTTL / time.Second),
		Events:       events,
	}
}

// writeGuardScratch puts a bwrap box's resolver files in its scratch (which
// the box cannot see): dns.json, the event FIFO, and the resolv.conf the
// box gets, naming the resolver. It returns the FIFO's path.
func writeGuardScratch(scratch string, dp *domainPlan, upstream, nft string) (string, error) {
	fifo := filepath.Join(scratch, "dns-events")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		return "", err
	}
	raw, err := json.Marshal(guardConfig(dp, upstream, nft, fifo))
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(scratch, "dns.json"), raw, 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(scratch, "resolv.conf"), []byte("nameserver "+dnsGuardIP+"\n"), 0o600); err != nil {
		return "", err
	}
	return fifo, nil
}

// netEvents carries a box resolver's events to the host's sink
// (Started.OnNetEvent); before a sink is set they are dropped.
type netEvents struct {
	sink atomic.Pointer[func(Event)]
}

func (n *netEvents) set(f func(Event)) { n.sink.Store(&f) }

// read turns r's lines into net.dns-deny events until r ends. A line that
// is not a denial ("ready", an over-long line) is skipped.
func (n *netEvents) read(r io.Reader) {
	br := bufio.NewReaderSize(r, 4096)
	for {
		line, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			for err == bufio.ErrBufferFull { // skip the rest of it
				_, err = br.ReadSlice('\n')
			}
			continue
		}
		if err != nil {
			return
		}
		var d DNSDenial
		if json.Unmarshal(line, &d) != nil || d.Name == "" && d.Reason == "" {
			continue
		}
		if f := n.sink.Load(); f != nil {
			(*f)(Event{Kind: "net.dns-deny", Time: time.Now(), DNS: &d})
		}
	}
}
