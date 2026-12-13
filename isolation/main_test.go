package isolation

import (
	"fmt"
	"os"
	"testing"
)

// TestMain lets the test binary be the box agent: Driver.Start runs
// `<agent> box`, and the tests pass os.Args[0] as the agent, so no binary
// is built.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "box" {
		if err := BoxAgentMain(); err != nil {
			fmt.Fprintln(os.Stderr, "box agent:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
