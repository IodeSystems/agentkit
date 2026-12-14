//go:build darwin

package isolation

import "os"

// removeTree on macOS, which runs no box (boxes are Linux; rmtree_linux.go
// says why the Linux one walks by fd): os.RemoveAll, nothing made writable
// by path.
func removeTree(path string, chmod bool) error { return os.RemoveAll(path) }
