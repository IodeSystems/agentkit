package keypart

import "time"

// C0 stubs, filled in by C1..C7.

func importTrustSplit([]byte, string, string) (HostKey, error) { return HostKey{}, errUnimplemented }
func challenge(BeginOut) []byte                                { return nil }

func prfSalt() []byte { return nil }
func seal(string, *Part, string, string, SealKeys, time.Time) (DeviceRecord, error) {
	return DeviceRecord{}, errUnimplemented
}
func open(DeviceRecord, SealKeys) (*Part, error) { return nil, errUnimplemented }

type state struct{}

func newState() *state { return &state{} }
