package isolation

// A profile stamp checked against this release (dun, 2026-12-16: a stamp
// saved by a session, a setting or another release is read back and must
// mean the same tables here, or it means nothing).
//
// A stamp is name, revision and hash (profile.go). The hash is 16 hex
// digits of sha256 over the canonical JSON of the revision's content:
// {"revision", "profile" (the profileDef's tables), "syscalls" (the
// syscall preset of the same name), and from v0.51 "items" (the
// revision's item vocabulary)} (profileHash). So a stamp is verified by
// looking up its name at its revision HERE and comparing the hash, never
// by trusting the hash it carries: a stamp from a release whose tables
// differ (a revision edited in place, which TestProfileRevisionHashesAreStable
// exists to stop, or a stamp somebody wrote by hand) is refused, never
// read as its name alone.
//
// Each refusal is typed, so a host can tell "this release does not know
// that revision" (an older agentkit, upgrade it) from "the stamp is not
// the revision it names" (refuse it):
//
//	*ProfileRefError   ErrUnknownProfile, ErrUnknownProfileRevision
//	*ProfileHashError  ErrProfileHashMismatch

import (
	"errors"
	"fmt"
	"strings"
)

// The refusals of a profile ref or stamp.
var (
	// ErrUnknownProfile: the name is not one of ProfileNames.
	ErrUnknownProfile = errors.New("isolation: not a profile")
	// ErrUnknownProfileRevision: this release has no such revision
	// (ProfileRevisions).
	ErrUnknownProfileRevision = errors.New("isolation: not a profile revision here")
	// ErrProfileHashMismatch: a stamp's hash is not its revision's here.
	ErrProfileHashMismatch = errors.New("isolation: profile hash mismatch")
)

// ProfileRefError is a ref (or a stamp's Ref) naming a profile or a
// revision this release does not have. Err is ErrUnknownProfile or
// ErrUnknownProfileRevision.
type ProfileRefError struct {
	Ref      string
	Name     string
	Revision string
	Err      error
}

func (e *ProfileRefError) Error() string {
	if errors.Is(e.Err, ErrUnknownProfileRevision) {
		return fmt.Sprintf("isolation: profile %q: no revision %s here (%s)", e.Ref, e.Revision, strings.Join(ProfileRevisions(), ", "))
	}
	return fmt.Sprintf("isolation: profile %q: %q is not a profile (%s)", e.Ref, e.Name, strings.Join(ProfileNames, ", "))
}

func (e *ProfileRefError) Unwrap() error { return e.Err }

// ProfileHashError is a stamp whose hash is not the hash of the revision it
// names, as this release computes it (Want).
type ProfileHashError struct {
	Stamp ProfileStamp
	Want  string
}

func (e *ProfileHashError) Error() string {
	got := e.Stamp.Hash
	if got == "" {
		got = "(none)"
	}
	return fmt.Sprintf("isolation: profile stamp %s: hash %s, but %s here is sha256:%s", e.Stamp.Ref(), got, e.Stamp.Ref(), e.Want)
}

func (e *ProfileHashError) Unwrap() error { return ErrProfileHashMismatch }

// VerifyStamp checks s against this release: its name and revision exist
// (a stamp always names its revision: an empty one is refused, not read as
// this release's) and its hash is that revision's. *ProfileRefError or
// *ProfileHashError otherwise.
func VerifyStamp(s ProfileStamp) error {
	if s.Revision == "" {
		return &ProfileRefError{Ref: s.Ref(), Name: s.Name, Revision: s.Revision, Err: ErrUnknownProfileRevision}
	}
	want, err := LookupProfile(s.Ref())
	if err != nil {
		return err
	}
	if want.Hash != s.Hash {
		return &ProfileHashError{Stamp: s, Want: want.Hash}
	}
	return nil
}
