package isolation

import (
	"context"
	"strings"
	"testing"
)

// healthHost is a Host whose Health names the owner's disk paths, a cache
// and a warning.
type healthHost struct{ Host }

func (healthHost) Health(context.Context) (Health, error) {
	return Health{Boxes: 2, Disk: []DiskUsage{{Path: "/home/owner/secret-project", Free: 10, Total: 20,
		Caches: []CacheUsage{{Name: "acme-npm", Reason: "busy: mounted by box-acme"}}}},
		Warnings: []string{"/home/owner/secret-project has no Cache budget"}}, nil
}

// host.health went to every link verbatim: another session read the
// owner's disk paths, cache names and warnings. A non-owner now gets the
// numbers only.
func TestHealthToALinkThatIsNotTheOwnerKeepsTheNumbersNotThePaths(t *testing.T) {
	h := healthHost{}
	other, err := servedOver(t, h, otherLink, ServeHostConfig{}).Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(other.Disk) != 1 || other.Disk[0].Free != 10 || other.Disk[0].Total != 20 || other.Boxes != 2 {
		t.Fatalf("the numbers went too: %+v", other)
	}
	if other.Disk[0].Path != "" || other.Disk[0].Caches != nil || other.Warnings != nil {
		t.Errorf("a non-owner read %+v", other)
	}
	own, err := servedOver(t, h, ownerLink, ServeHostConfig{}).Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(own.Disk) != 1 || !strings.Contains(own.Disk[0].Path, "secret") || len(own.Warnings) != 1 || len(own.Disk[0].Caches) != 1 {
		t.Errorf("the owner's Health was redacted: %+v", own)
	}
}
