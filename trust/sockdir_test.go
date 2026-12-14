package trust

import (
	"os"
	"runtime"
	"testing"
)

// sockDir is a short, fresh 0700 directory for a test's unix sockets. A
// socket path is at most 103 bytes on macOS (sun_path is 104), and there
// t.TempDir() under TMPDIR (/var/folders/... or /private/tmp/...) plus a
// long test name is already past it: bind fails with EINVAL. So on darwin
// the base is /tmp; elsewhere os.TempDir(). MkdirTemp makes it 0700, the
// mode Listen's directory checks want of a socket's parent.
func sockDir(t *testing.T) string {
	t.Helper()
	base := os.TempDir()
	if runtime.GOOS == "darwin" {
		base = "/tmp"
	}
	d, err := os.MkdirTemp(base, "ak")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}
