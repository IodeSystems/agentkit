package keypart

import "time"

// C0 stubs, filled in by C1..C7.

func (p Public) check() error                                   { return errUnimplemented }
func (p *Part) check(Public) error                              { return errUnimplemented }
func acceptHostPart(Public, []byte) (*HostPart, error)          { return nil, errUnimplemented }
func canonicalScalar([]byte) bool                               { return false }
func deal([]byte, [8]byte) (Public, *HostPart, [2]*Part, error) { return Public{}, nil, [2]*Part{}, errUnimplemented }
func importTrustSplit([]byte, string, string) (HostKey, error)  { return HostKey{}, errUnimplemented }
func challenge(BeginOut) []byte                                 { return nil }

// SignRound is the DEVICE's half of one round, in Go (the production
// device is the host app's JS client; this is the same protocol, for Go
// clients, the CLI and tests): fresh nonces, the commitment list with the
// host's commitment host, and p's signature share of msg. The nonces are
// used once and dropped. p is Checked against pub first.
func (p *Part) SignRound(pub Public, host Commitment, msg []byte) (mine Commitment, share []byte, err error) {
	return Commitment{}, nil, errUnimplemented
}

func prfSalt() []byte { return nil }
func seal(string, *Part, string, string, SealKeys, time.Time) (DeviceRecord, error) {
	return DeviceRecord{}, errUnimplemented
}
func open(DeviceRecord, SealKeys) (*Part, error) { return nil, errUnimplemented }

type state struct{}

func newState() *state { return &state{} }
