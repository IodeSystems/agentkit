package trust

// The local agent's socket directory is the trust anchor of the local
// tier: the CLI pins the agent by the key in <socket>.pub, which lives in
// it. A directory another user made (the /tmp/trust-UID fallback when
// XDG_RUNTIME_DIR is unset: anyone can create that name first), or one
// others can write, lets them swap the socket and its .pub for their own
// and read the passphrase and TOTP code the next `trust unlock` sends. So
// both ends refuse a directory that is not exactly this user's private
// one: a real directory (Lstat: no symlink, which another user could
// point anywhere), owned by this uid, mode 0700 (no group or other bits).
// Listen creates it only through this check; the CLI checks it again
// before it reads the pin, and checks the server's uid on the connection
// (DialOptions.PeerUID).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrUnsafeDir is a socket directory that is not this user's private one.
var ErrUnsafeDir = errors.New("trust: the socket directory is not private")

// CheckPrivateDir refuses dir unless it is a directory (not a symlink),
// owned by the current uid, with mode 0700.
func CheckPrivateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%w: %s is a symlink", ErrUnsafeDir, dir)
	case !fi.IsDir():
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeDir, dir)
	case fi.Mode().Perm() != 0o700:
		return fmt.Errorf("%w: %s has mode %v, not 0700", ErrUnsafeDir, dir, fi.Mode().Perm())
	}
	uid, err := fileUID(fi)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrUnsafeDir, dir, err)
	}
	if uid != os.Getuid() {
		return fmt.Errorf("%w: %s is owned by uid %d, not %d", ErrUnsafeDir, dir, uid, os.Getuid())
	}
	return nil
}

// MakePrivateDir creates dir 0700 when it is missing (its parent must
// exist: a missing $XDG_RUNTIME_DIR is not invented), then checks it with
// CheckPrivateDir whether it was made now or found: a directory someone
// else made first is refused, never adopted.
func MakePrivateDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("trust: %s: its parent %s does not exist", dir, filepath.Dir(dir))
		}
		return err
	}
	return CheckPrivateDir(dir)
}

// The shared directory: the agent as a user of its own (Agent.
// RequesterUIDs) serves requesters of other uids, which must reach the
// socket and read its .pub. What made a private directory safe still
// holds with group and other READ added: only the agent's user can write
// it, so nobody else can swap the socket or the pin. Who may connect is
// the peer-uid check's, not the mode's.

// CheckSharedDir refuses dir unless it is a directory (not a symlink),
// owned by uid owner, and writable by nobody else (no group or other
// write bit). The CLI checks the agent's directory this way, with owner
// the agent's configured uid; with owner its own uid, CheckPrivateDir.
func CheckSharedDir(dir string, owner int) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%w: %s is a symlink", ErrUnsafeDir, dir)
	case !fi.IsDir():
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeDir, dir)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%w: %s has mode %v: writable by others", ErrUnsafeDir, dir, fi.Mode().Perm())
	}
	uid, err := fileUID(fi)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrUnsafeDir, dir, err)
	}
	if uid != owner {
		return fmt.Errorf("%w: %s is owned by uid %d, not the agent's %d", ErrUnsafeDir, dir, uid, owner)
	}
	return nil
}

// MakeSharedDir creates dir 0755 when it is missing, sets a found one
// this user owns to 0755 (a systemd RuntimeDirectory= starts 0755, a
// hand-made one may be 0700), then checks it with CheckSharedDir: one
// another user owns is refused, never adopted.
func MakeSharedDir(dir string) error {
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("trust: %s: its parent %s does not exist", dir, filepath.Dir(dir))
		}
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 {
		if uid, err := fileUID(fi); err == nil && uid == os.Getuid() && fi.Mode().Perm() != 0o755 {
			if err := os.Chmod(dir, 0o755); err != nil {
				return err
			}
		}
	}
	return CheckSharedDir(dir, os.Getuid())
}
