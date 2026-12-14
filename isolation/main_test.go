package isolation

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
)

// testScratchRootEnv hands the run's scratch root to its children.
const testScratchRootEnv = "ISOLATION_TEST_SCRATCH_ROOT"

// TestMain lets the test binary be the box agent: Driver.Start runs
// `<agent> box`, and the tests pass os.Args[0] as the agent, so no binary
// is built.
func TestMain(m *testing.M) {
	maybeSeccompMode(os.Args) // an exec's filter trampoline, the canary
	if r := os.Getenv(testScratchRootEnv); r != "" {
		// A child of this run (a lima guest's box-agent mode) keeps the
		// run's scratch root: no real one is ever made.
		defaultScratchRoot = func() string { return r }
	}
	if dir := os.Getenv(fakeSMIEnv); dir != "" {
		// nvidia-smi, faked (gpu_test.go): queries answered from dir.
		os.Exit(fakeSMI(dir, os.Args[1:]))
	}
	if sc := os.Getenv(fakeDockerEnv); sc != "" {
		// The docker CLI, faked (docker_test.go): a scenario's daemon.
		os.Exit(fakeDocker(sc, os.Args[1:]))
	}
	if sc := os.Getenv(fakeLimaEnv); sc != "" {
		// limactl, faked (lima_test.go): a scenario's instance.
		os.Exit(fakeLima(sc, os.Args[1:]))
	}
	if len(os.Args) == 2 && (os.Args[1] == "probe" || os.Args[1] == "run") {
		// The guest's box-agent modes (lima_test.go: the fake's shell runs
		// them here).
		var err error
		if os.Args[1] == "probe" {
			err = LimaGuestProbe(os.Stdout)
		} else {
			err = limaGuestTestMode()
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "box-agent:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) == 2 && os.Args[1] == "listen" {
		// A leftover for the cleanup tests: listen on loopback, say the
		// port, live until stdin closes (the test, or the test binary,
		// ending): it never outlives the run.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintln(os.Stderr, "listen:", err)
			os.Exit(1)
		}
		fmt.Println(ln.Addr().(*net.TCPAddr).Port)
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	if spec := os.Getenv(slotHoldEnv); spec != "" {
		// A second process holding a slot (slots_test.go).
		os.Exit(slotHoldMain(spec))
	}
	if len(os.Args) == 3 && os.Args[1] == "dnsask" {
		// A box process asking its resolver (handover_drivers_test.go).
		os.Exit(dnsAsk(os.Args[2]))
	}
	if len(os.Args) == 3 && os.Args[1] == handoverChildArg {
		// A LocalHost process a keep-boxes test execs in place
		// (handover_exec_test.go).
		os.Exit(handoverChild(os.Args[2]))
	}
	if len(os.Args) >= 2 && os.Args[1] == "dns" {
		DNSGuardMain(os.Args[2:]) // the box resolver (dnsguard.go)
	}
	if os.Getenv(maybeServeEnv) != "" {
		// The exported entry point itself (boxagent.go): serve and exit,
		// or return, which exits 3.
		MaybeServeBoxAgent()
		os.Exit(3)
	}
	if IsBoxAgent() {
		var err error
		if sc := os.Getenv(testScratchEnv); sc != "" {
			// A test-proc box (workspaces_test.go): the agent's private
			// scratch comes from its driver, as bwrap's /tmp does.
			dir, _ := os.Getwd()
			var env []string
			for _, kv := range os.Environ() {
				if !strings.HasPrefix(kv, testScratchEnv+"=") && !strings.HasPrefix(kv, testSecretDirEnv+"=") && !strings.HasPrefix(kv, testResourcesDirEnv+"=") {
					env = append(env, kv)
				}
			}
			// Its SecretDir too: a test-proc box has no /run of its own,
			// so the test hands it a tmpfs dir (secret_test.go).
			// And where it makes its facts directory (resource_test.go).
			err = ServeBoxAgent(StdioLink{}, LocalConfig{Env: env, Dir: dir, Scratch: sc, secretDir: os.Getenv(testSecretDirEnv),
				resourcesParent: os.Getenv(testResourcesDirEnv)})
		} else {
			err = BoxAgentMain()
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "box agent:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// No test makes, reaps or measures a real scratch dir: every box's
	// scratch, and every LocalHost's default ScratchDir, is under this
	// run's own temp dir (scratch.go).
	scratchRoot, err := os.MkdirTemp("", "isolation-test-scratch-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "scratch root:", err)
		os.Exit(1)
	}
	defaultScratchRoot = func() string { return scratchRoot }
	os.Setenv(testScratchRootEnv, scratchRoot)
	code := m.Run()
	_ = removeScratch(scratchRoot)
	dockerTestCleanup() // the images and files the docker tests made
	os.Exit(code)
}
