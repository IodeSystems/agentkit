package isolation

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestMain lets the test binary be the box agent: Driver.Start runs
// `<agent> box`, and the tests pass os.Args[0] as the agent, so no binary
// is built.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "box" {
		var err error
		if sc := os.Getenv(testScratchEnv); sc != "" {
			// A test-proc box (workspaces_test.go): the agent's private
			// scratch comes from its driver, as bwrap's /tmp does.
			dir, _ := os.Getwd()
			var env []string
			for _, kv := range os.Environ() {
				if !strings.HasPrefix(kv, testScratchEnv+"=") {
					env = append(env, kv)
				}
			}
			err = ServeBoxAgent(StdioLink{}, LocalConfig{Env: env, Dir: dir, Scratch: sc})
		} else {
			err = BoxAgentMain()
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "box agent:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
