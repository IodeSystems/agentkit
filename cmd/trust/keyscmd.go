package main

// keyscmd.go: `trust keys`, key rotation by a signed key list
// (docs/trust.md "Rotating keys").
//
//	trust keys draft --keys PINS.json [-o DRAFT.json]   the owner: the next list, to sign
//	trust keys publish --draft DRAFT.json [--sig SIG]   the owner: publish it (no --sig: trust signs
//	                   [--override REASON]              with the server-held key it names)
//	trust keys status [--json]                          the owner: the list served, each host's
//	                                                    reported version
//	trust keys show [--config exec-link.json] [--json]       on a host: its effective pins and the
//	                                                    version it accepted
//
// The draft is JSON: {"key","version","domain","list","message"}, list the
// canonical bytes (base64) and message what the key signs (base64 of
// domain‖list). An external ceremony signs message with the key named
// and hands back the Ed25519 signature, base64, one line: --sig's file.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

func keysCmds() []*command {
	return []*command{keysDraftCmd(), keysPublishCmd(), keysStatusCmd(), keysShowCmd()}
}

// keyDraftFile is `trust keys draft`'s output, `trust keys publish`'s input.
type keyDraftFile struct {
	Key     string `json:"key"`
	Version uint64 `json:"version"`
	Domain  string `json:"domain"`
	List    []byte `json:"list"`
	Message []byte `json:"message"`
}

func keysDraftCmd() *command {
	return &command{name: "draft", short: "the owner: the next key list of a pin file's keys, for the keys key to sign",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var keysPath, out string
			fs.StringVar(&keysPath, "keys", "", "the pin file of the new list's keys ({\"keys\":[{\"pub\",\"scope\",\"not_after\"?}]})")
			fs.StringVar(&out, "o", "", "write the draft here (default: stdout)")
			o.flags(fs)
			return func(pos []string) error {
				if err := nArgs(pos, 0, "no arguments"); err != nil {
					return err
				}
				if keysPath == "" {
					return usage("keys draft: --keys PINS.json")
				}
				b, err := os.ReadFile(keysPath)
				if err != nil {
					return err
				}
				pins, err := trust.ParsePins(b)
				if err != nil {
					return fmt.Errorf("%s: %w", keysPath, err)
				}
				c, err := a.link(o)
				if err != nil {
					return err
				}
				defer c.Close()
				d, err := c.KeyListDraft(a.ctx, pins, "")
				if err != nil {
					return err
				}
				l, err := trust.ParseKeyList(d.Canon)
				if err != nil {
					return fmt.Errorf("trust's draft: %w", err)
				}
				f := keyDraftFile{Key: d.Key, Version: l.Version, Domain: d.Domain, List: d.Canon, Message: append([]byte(d.Domain), d.Canon...)}
				j, _ := json.MarshalIndent(f, "", "  ")
				j = append(j, '\n')
				if out != "" {
					if err := os.WriteFile(out, j, 0o644); err != nil {
						return err
					}
				} else {
					a.stdout.Write(j)
				}
				fmt.Fprintf(a.stderr, "key list version %d, to be signed by %s: %s\n", l.Version, d.Key, keysLine(l.Keys))
				return nil
			}
		}}
}

func keysPublishCmd() *command {
	return &command{name: "publish", short: "the owner: publish a drafted key list (with its signature, or signed by trust's server-held keys key)",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var draftPath, sigPath, override, by string
			fs.StringVar(&draftPath, "draft", "", "the draft (trust keys draft)")
			fs.StringVar(&sigPath, "sig", "", "the Ed25519 signature over the draft's message, base64 (none: trust signs, if the key is server-held)")
			fs.StringVar(&override, "override", "", "break-glass: publish though the rotation guard refuses, for this reason (audited)")
			fs.StringVar(&by, "by", "", "who publishes it (recorded in the audit)")
			o.flags(fs)
			return func(pos []string) error {
				if err := nArgs(pos, 0, "no arguments"); err != nil {
					return err
				}
				if draftPath == "" {
					return usage("keys publish: --draft DRAFT.json")
				}
				b, err := os.ReadFile(draftPath)
				if err != nil {
					return err
				}
				var f keyDraftFile
				dec := json.NewDecoder(bytes.NewReader(b))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&f); err != nil {
					return fmt.Errorf("%s: %w", draftPath, err)
				}
				var sig []byte
				if sigPath != "" {
					sb, err := os.ReadFile(sigPath)
					if err != nil {
						return err
					}
					if sig, err = base64.StdEncoding.DecodeString(trust.LastLine(string(sb))); err != nil || len(sig) != ed25519.SignatureSize {
						return fmt.Errorf("%s: not an Ed25519 signature (base64, one line)", sigPath)
					}
				}
				c, err := a.link(o)
				if err != nil {
					return err
				}
				defer c.Close()
				v, err := c.PublishKeyList(a.ctx, f.List, sig, trust.Override{Reason: override, By: by})
				if err != nil {
					return err
				}
				fmt.Fprintf(a.stdout, "published key list version %d: hosts take it at their next claim (trust keys status)\n", v)
				return nil
			}
		}}
}

func keysStatusCmd() *command {
	return &command{name: "status", short: "the owner: the key list trust serves, and each host's reported version",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var o linkOpts
			var asJSON bool
			fs.BoolVar(&asJSON, "json", false, "print the status as JSON")
			o.flags(fs)
			return func(pos []string) error {
				if err := nArgs(pos, 0, "no arguments"); err != nil {
					return err
				}
				c, err := a.link(o)
				if err != nil {
					return err
				}
				defer c.Close()
				st, err := c.KeyStatus(a.ctx)
				if err != nil {
					return err
				}
				if asJSON {
					j, _ := json.MarshalIndent(st, "", "  ")
					a.stdout.Write(append(j, '\n'))
					return nil
				}
				printKeyStatus(a, st)
				return nil
			}
		}}
}

func printKeyStatus(a *app, st trust.KeyStatus) {
	if st.Version == 0 {
		fmt.Fprintln(a.stdout, "no key list published: hosts check by their bootstrap pins")
	} else {
		fmt.Fprintf(a.stdout, "key list version %d %s\n", st.Version, st.Hash)
	}
	fmt.Fprintf(a.stdout, "hosts (recent: claimed within %s; the rotation guard waits for those):\n", st.Window)
	for _, h := range st.Hosts {
		mark := " "
		if h.Recent {
			mark = "*"
		}
		claimed := "never"
		if !h.Claimed.IsZero() {
			claimed = h.Claimed.UTC().Format(time.RFC3339)
		}
		pins := "no pin report (an exec from before key lists: its pins are unknown)"
		if r := h.Report; r != nil {
			var ks []string
			for _, k := range r.Keys {
				ks = append(ks, k.ID+" "+strings.Join(k.Kinds, ","))
			}
			pins = fmt.Sprintf("version %d %s [%s]", r.Version, r.Hash, strings.Join(ks, "; "))
			if h.Current {
				pins += " (current)"
			}
		}
		fmt.Fprintf(a.stdout, "%s %s claimed %s: %s\n", mark, esc(h.Host), claimed, pins)
	}
}

func keysShowCmd() *command {
	return &command{name: "show", short: "on a host: the pins trust exec checks by, and the key list version it accepted",
		flags: func(a *app, fs *flag.FlagSet) func([]string) error {
			var cfgPath string
			var asJSON bool
			fs.StringVar(&cfgPath, "config", "", "the exec config (not as root; default "+defaultExecConfig+", or TRUST_EXEC_CONFIG)")
			fs.BoolVar(&asJSON, "json", false, "print the pins as a pin file, with the version")
			return func(pos []string) error {
				if err := nArgs(pos, 0, "no arguments"); err != nil {
					return err
				}
				cfg, err := loadExecConfig(cfgPath)
				if err != nil {
					return usage("keys show: %v", err)
				}
				boot, legacy, err := execPins(cfg)
				if err != nil {
					return err
				}
				ring, err := loadRing(cfg, boot)
				if err != nil {
					return err
				}
				now := time.Now()
				eff := ring.Pins(now)
				if asJSON {
					j, _ := json.MarshalIndent(struct {
						Version uint64     `json:"version"`
						Hash    string     `json:"hash"`
						Keys    trust.Pins `json:"keys"`
					}{ring.Version(), trust.PinsHash(eff), eff}, "", "  ")
					a.stdout.Write(append(j, '\n'))
					return nil
				}
				_, l, ok := ring.List()
				switch {
				case ok:
					fmt.Fprintf(a.stdout, "key list version %d (accepted, %s; issued %s, signed by %s)\n", l.Version, cfg.KeyListPath(),
						l.IssuedAt.UTC().Format(time.RFC3339), l.Key)
				case legacy:
					fmt.Fprintln(a.stdout, "no key list: the bootstrap pin (the legacy trust_pub: one key, runs only)")
				default:
					fmt.Fprintln(a.stdout, "no key list: the bootstrap pins (exec-link.json keys)")
				}
				fmt.Fprintf(a.stdout, "effective pins %s:\n", trust.PinsHash(eff))
				for _, p := range eff {
					exp := ""
					if !p.NotAfter.IsZero() {
						exp = " until " + p.NotAfter.UTC().Format(time.RFC3339)
					}
					fmt.Fprintf(a.stdout, "key %s %s %s%s\n", trust.KeyID(p.Pub), base64.StdEncoding.EncodeToString(p.Pub), p.Scope, exp)
				}
				if all := allPins(ring, boot); len(all) > len(eff) {
					for _, p := range all {
						if !p.NotAfter.IsZero() && !now.Before(p.NotAfter) {
							fmt.Fprintf(a.stdout, "expired %s at %s (not honoured)\n", trust.KeyID(p.Pub), p.NotAfter.UTC().Format(time.RFC3339))
						}
					}
				}
				return nil
			}
		}}
}

// allPins is the ring's pins with the expired ones too.
func allPins(r *trust.KeyRing, boot trust.Pins) trust.Pins {
	if _, l, ok := r.List(); ok {
		return l.Keys
	}
	return boot
}

func keysLine(p trust.Pins) string {
	var out []string
	for _, k := range p {
		out = append(out, trust.KeyID(k.Pub)+" "+strings.Join(k.Scope.Kinds(), ","))
	}
	return strings.Join(out, "; ")
}
