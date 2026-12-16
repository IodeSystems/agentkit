package isolation

// A stamp read back (profilestamp.go): its ref round-trips, a stamp whose
// hash is not its revision's here is refused, and each refusal is typed.

import (
	"errors"
	"testing"
)

func TestAStampsRefRoundTripsAndABareNameIsThisReleasesRevision(t *testing.T) {
	for _, rev := range ProfileRevisions() {
		for _, name := range ProfileNames {
			st, err := LookupProfile(name + "@" + rev)
			if err != nil {
				t.Fatal(err)
			}
			if st.Ref() != name+"@"+rev {
				t.Errorf("Ref %q", st.Ref())
			}
			n, r, err := ParseProfileRef(st.Ref())
			if err != nil || n != name || r != rev {
				t.Errorf("ParseProfileRef(%q) = %s %s %v", st.Ref(), n, r, err)
			}
			if err := VerifyStamp(st); err != nil {
				t.Errorf("%s: %v", st, err)
			}
		}
	}
	n, r, err := ParseProfileRef(ProfileBalanced)
	if err != nil || n != ProfileBalanced || r != ProfileRevision {
		t.Errorf("a bare name: %s %s %v", n, r, err)
	}
}

func TestAStampWhoseHashIsNotItsRevisionsIsRefusedTyped(t *testing.T) {
	// v0.50's balanced hash under v0.51's name: the tables are the same,
	// the vocabulary is not, so the stamp is not v0.51's.
	forged := ProfileStamp{Name: ProfileBalanced, Revision: "v0.51", Hash: v050Hashes[ProfileBalanced]}
	err := VerifyStamp(forged)
	var he *ProfileHashError
	if !errors.As(err, &he) || !errors.Is(err, ErrProfileHashMismatch) || he.Want != v051Hashes[ProfileBalanced] {
		t.Fatalf("a v0.50 hash stamped v0.51: %v", err)
	}
	if err := VerifyStamp(ProfileStamp{Name: ProfileBalanced, Revision: "v0.51"}); !errors.Is(err, ErrProfileHashMismatch) {
		t.Errorf("a stamp with no hash: %v", err)
	}
}

func TestAnUnknownNameOrRevisionIsATypedRefusal(t *testing.T) {
	for _, c := range []struct {
		st   ProfileStamp
		want error
	}{
		{ProfileStamp{Name: "lax", Revision: ProfileRevision, Hash: "00"}, ErrUnknownProfile},
		{ProfileStamp{Name: ProfileBalanced, Revision: "v0.1", Hash: "00"}, ErrUnknownProfileRevision},
		// A stamp names its revision: none is not read as this release's.
		{ProfileStamp{Name: ProfileBalanced, Hash: v051Hashes[ProfileBalanced]}, ErrUnknownProfileRevision},
	} {
		err := VerifyStamp(c.st)
		var re *ProfileRefError
		if !errors.As(err, &re) || !errors.Is(err, c.want) {
			t.Errorf("%+v: %v, want %v", c.st, err, c.want)
		}
	}
	for ref, want := range map[string]error{"lax": ErrUnknownProfile, "balanced@v0.1": ErrUnknownProfileRevision, "@v0.51": ErrUnknownProfile} {
		if _, _, err := ParseProfileRef(ref); !errors.Is(err, want) {
			t.Errorf("ParseProfileRef(%q): %v, want %v", ref, err, want)
		}
		if _, err := LookupProfile(ref); !errors.Is(err, want) {
			t.Errorf("LookupProfile(%q): %v, want %v", ref, err, want)
		}
	}
}
