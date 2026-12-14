package secretstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

// Env resolves "env:NAME" from this process's environment. An unset
// variable is an error, never an empty secret: an empty value delivered as
// if it were the secret is a failure nobody sees.
func Env() isolation.SecretResolver { return envResolver{} }

type envResolver struct{}

func (envResolver) Resolve(ctx context.Context, ref string) (map[string]string, error) {
	name, ok := strings.CutPrefix(ref, "env:")
	if !ok || name == "" || strings.ContainsAny(name, "=\x00") {
		return nil, fmt.Errorf("secretstore: %q is not env:NAME", ref)
	}
	v, ok := os.LookupEnv(name)
	if !ok {
		return nil, fmt.Errorf("secretstore: %s: not set", ref)
	}
	return map[string]string{name: v}, nil
}

// File resolves "file:<path>" for a path inside dir: relative to dir, or
// absolute and under it. The file is read through an os.Root on dir, so
// neither ".." nor a symlink carries the read out of it.
//
// The value is the file's bytes less ONE trailing newline ("\n" or
// "\r\n"), as `op read --no-newline` gives a 1Password field: a secret
// written with `echo tok > f` is "tok", not "tok\n", so the variable a
// command sees is the token it expects and the form a masker matches is
// the one $(cat f) prints. A second newline is the value's own.
//
// Refused, before a byte is read: dir writable by group or others (anyone
// who can write there can swap a secret for one of their own, or a FIFO),
// and any file that is not a regular one. A FIFO is refused at its open
// (O_NONBLOCK, then a stat of what was opened), so a writer that never
// comes cannot hang the resolver; ctx is checked before the read.
func File(dir string) isolation.SecretResolver { return fileResolver{dir: dir} }

type fileResolver struct{ dir string }

// maxSecretFile bounds what one file secret may be: it goes into an env
// or a tmpfs, and a mistaken ref to a big file should fail, not fill one.
const maxSecretFile = 1 << 20

func (f fileResolver) Resolve(ctx context.Context, ref string) (map[string]string, error) {
	p, ok := strings.CutPrefix(ref, "file:")
	if !ok || p == "" {
		return nil, fmt.Errorf("secretstore: %q is not file:<path>", ref)
	}
	if f.dir == "" {
		return nil, fmt.Errorf("secretstore: %s: File has no directory", ref)
	}
	rel := p
	if filepath.IsAbs(p) {
		r, err := filepath.Rel(filepath.Clean(f.dir), filepath.Clean(p))
		if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("secretstore: %s: outside %s", ref, f.dir)
		}
		rel = r
	}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		return nil, fmt.Errorf("secretstore: %s: %w", ref, err)
	}
	defer root.Close()
	if di, err := root.Stat("."); err != nil {
		return nil, fmt.Errorf("secretstore: %s: %w", ref, err)
	} else if di.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("secretstore: %s: %s is writable by group or others (%v): refused", ref, f.dir, di.Mode().Perm())
	}
	if li, err := root.Lstat(rel); err == nil && !li.Mode().IsRegular() && li.Mode()&os.ModeSymlink == 0 {
		return nil, fmt.Errorf("secretstore: %s: not a regular file", ref)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("secretstore: %s: %w", ref, err)
	}
	// O_NONBLOCK: an open of a FIFO that the Lstat above did not see (a
	// swap between the two) returns at once instead of waiting for a
	// writer; the Stat below then refuses it.
	fh, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("secretstore: %s: %w", ref, err)
	}
	defer fh.Close()
	fi, err := fh.Stat()
	if err != nil {
		return nil, fmt.Errorf("secretstore: %s: %w", ref, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("secretstore: %s: not a regular file", ref)
	}
	b, err := io.ReadAll(io.LimitReader(fh, maxSecretFile+1))
	if err != nil {
		return nil, fmt.Errorf("secretstore: %s: %w", ref, err)
	}
	if len(b) > maxSecretFile {
		return nil, fmt.Errorf("secretstore: %s: over %d bytes", ref, maxSecretFile)
	}
	v := string(b)
	if t, ok := strings.CutSuffix(v, "\n"); ok {
		v = strings.TrimSuffix(t, "\r")
	}
	return map[string]string{filepath.Base(rel): v}, nil
}

// OpTimeout bounds one `op read`: op may prompt (a biometric unlock) and
// a host agent must not hang on it.
const OpTimeout = 30 * time.Second

// opBinary is the CLI run; a test points it at its own binary.
var opBinary = "op"

// OnePassword resolves "op://vault/item/field" with `op read` under
// account ("" = op's default account).
func OnePassword(account string) isolation.SecretResolver { return opResolver{account: account} }

type opResolver struct{ account string }

func (o opResolver) Resolve(ctx context.Context, ref string) (map[string]string, error) {
	rest, ok := strings.CutPrefix(ref, "op://")
	if !ok || strings.Count(rest, "/") < 2 || strings.HasPrefix(ref, "op://-") {
		return nil, fmt.Errorf("secretstore: %q is not op://vault/item/field", ref)
	}
	bin, err := exec.LookPath(opBinary)
	if err != nil {
		return nil, fmt.Errorf("secretstore: %s: the 1Password CLI (op) is not on PATH: %w", ref, err)
	}
	ctx, cancel := context.WithTimeout(ctx, OpTimeout)
	defer cancel()
	argv := []string{"read", "--no-newline"}
	if o.account != "" {
		argv = append(argv, "--account", o.account)
	}
	argv = append(argv, "--", ref)
	cmd := exec.CommandContext(ctx, bin, argv...)
	cmd.WaitDelay = time.Second
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("secretstore: %s: op read took longer than %s", ref, OpTimeout)
		}
		return nil, fmt.Errorf("secretstore: %s: op read: %v: %s", ref, err, cut(stderr.String()))
	}
	return map[string]string{path.Base(rest): out.String()}, nil
}

// cut is op's stderr as an explanation: one line, bounded.
func cut(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
