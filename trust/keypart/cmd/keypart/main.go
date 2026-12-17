// Command keypart is the operator's tool for a keypart store file
// (keypart.FileStore): the things done by hand, with the server stopped
// (the store is one process's: a second opener gets ErrStoreBusy).
//
//	keypart deal     -store F -out DIR [-product P]   split a new key here (offline; see below)
//	keypart import   -store F -state FILE -split NAME -minisign-id ID [-product P]
//	                                                  move iodesystems/trust's part 1, unchanged
//	keypart keys     -store F                         the split keys held
//	keypart part check -store F FILE|-                which part a part file is, and of which key
//	keypart wraps list    -store F -sub S
//	keypart wraps forget  -store F -sub S -key ID     a forgotten wrap makes the device's sealed copy unreadable
//	keypart passkeys list   -store F -sub S
//	keypart passkeys remove -store F -sub S -name N
//	keypart enroll   -store F -sub S [-ttl 1h]        a one-time code that adds a person's passkey
//	keypart delete   -store F -key KEYID              remove a key (its parts sign nothing here then)
//
// deal is for a test bed or an air-gapped machine: this process sees all
// three parts. The normal path is a split dealt on the person's device
// (POST /split), where the host only ever sees part 1. deal writes parts 2
// and 3 to DIR as trust-part-v1 text files (0600, never overwritten), to
// move to the device and the backup; it never prints a part.
//
// Exit codes: 0 done, 1 refused or failed, 2 usage.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/iodesystems/agentkit/trust/keypart"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, time.Now))
}

var errUsage = errors.New("usage")

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, now func() time.Time) int {
	err := dispatch(args, stdin, stdout, stderr, now)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage), errors.Is(err, flag.ErrHelp):
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "keypart:", err)
		}
		return 2
	default:
		fmt.Fprintln(stderr, "keypart:", err)
		return 1
	}
}

func dispatch(args []string, stdin io.Reader, stdout, stderr io.Writer, now func() time.Time) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: keypart deal|import|keys|part check|wraps list|wraps forget|passkeys list|passkeys remove|enroll|delete", errUsage)
	}
	cmd, rest := args[0], args[1:]
	if (cmd == "part" || cmd == "wraps" || cmd == "passkeys") && len(rest) > 0 {
		cmd, rest = cmd+" "+rest[0], rest[1:]
	}
	fs := flag.NewFlagSet("keypart "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	store := fs.String("store", "", "the store file")
	var (
		out, product, state, split, mid, sub, key, name *string
		ttl                                             *time.Duration
	)
	switch cmd {
	case "deal":
		out, product = fs.String("out", "", "directory for parts 2 and 3"), fs.String("product", "", "the product it signs releases of")
	case "import":
		state, split = fs.String("state", "", "iodesystems/trust's state file"), fs.String("split", "", "the entry under splits")
		mid, product = fs.String("minisign-id", "", "the key's minisign ID"), fs.String("product", "", "the product it signs releases of")
	case "keys", "part check":
	case "wraps list", "passkeys list":
		sub = fs.String("sub", "", "the person")
	case "wraps forget":
		sub, key = fs.String("sub", "", "the person"), fs.String("key", "", "the key's minisign ID")
	case "passkeys remove":
		sub, name = fs.String("sub", "", "the person"), fs.String("name", "", "the passkey's name")
	case "enroll":
		sub, ttl = fs.String("sub", "", "the person"), fs.Duration("ttl", time.Hour, "how long the code is good (at most 24h)")
	case "delete":
		key = fs.String("key", "", "the key's trust key ID (ed25519:...)")
	default:
		return fmt.Errorf("%w: no command %q", errUsage, cmd)
	}
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if *store == "" {
		return fmt.Errorf("%w: -store is required", errUsage)
	}
	for f, v := range map[string]*string{"out": out, "state": state, "split": split, "minisign-id": mid, "sub": sub, "key": key, "name": name} {
		if v != nil && *v == "" {
			return fmt.Errorf("%w: -%s is required", errUsage, f)
		}
	}
	if product != nil && *product != "" && !keypart.ProductName(*product) {
		return fmt.Errorf("%w: -product %q: lowercase letters, digits and dashes, 1..40", errUsage, *product)
	}
	if (cmd == "part check") != (fs.NArg() == 1) || (cmd != "part check" && fs.NArg() != 0) {
		return fmt.Errorf("%w: unexpected arguments %q", errUsage, fs.Args())
	}
	s, err := keypart.NewFileStore(*store)
	if err != nil {
		return err
	}
	defer s.Close()
	ctx := context.Background()
	switch cmd {
	case "deal":
		return deal(ctx, s, *out, *product, now(), stdout)
	case "import":
		b, err := os.ReadFile(*state)
		if err != nil {
			return err
		}
		var st struct {
			Splits map[string]json.RawMessage `json:"splits"`
		}
		if err := json.Unmarshal(b, &st); err != nil {
			return fmt.Errorf("%s: %v", *state, err)
		}
		e, ok := st.Splits[*split]
		if !ok {
			return fmt.Errorf("%s has no split %q", *state, *split)
		}
		h, err := keypart.ImportTrustSplit(e, *mid, *product)
		if err != nil {
			return err
		}
		keys, err := s.Keys(ctx)
		if err != nil {
			return err
		}
		// An import never replaces a held key's part 1 silently: the same
		// key again is refused (delete it first, on purpose).
		for _, o := range keys {
			if o.KeyID() == h.KeyID() {
				return fmt.Errorf("key %s is held already (%s): delete it first to import its part 1 again", h.KeyID(), map[bool]string{true: "active", false: "pending"}[o.Active])
			}
		}
		if err := keypart.CanAdd(keys, h); err != nil {
			return err
		}
		if err := s.PutKey(ctx, h); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "imported %s (minisign %s)\n", h.KeyID(), h.Public.MinisignIDString())
		return nil
	case "keys":
		keys, err := s.Keys(ctx)
		if err != nil {
			return err
		}
		for _, h := range keys {
			state := "active"
			if !h.Active {
				state = "pending"
			}
			fmt.Fprintf(stdout, "%s\tminisign %s\t%s\t%s\tproduct %q\n", h.KeyID(), h.Public.MinisignIDString(), state, h.Mode, h.Product)
		}
		return nil
	case "part check":
		return partCheck(ctx, s, fs.Arg(0), stdin, stdout)
	case "wraps list":
		ws, err := s.Wraps(ctx, *sub)
		if err != nil {
			return err
		}
		for _, w := range ws {
			fmt.Fprintf(stdout, "%s\t%s\n", w.MinisignID, w.Created.Format(time.RFC3339))
		}
		return nil
	case "wraps forget":
		return s.ForgetWrap(ctx, *sub, *key)
	case "passkeys list":
		ps, err := s.Passkeys(ctx, *sub)
		if err != nil {
			return err
		}
		for _, p := range ps {
			fmt.Fprintf(stdout, "%s\tcreated %s\n", p.Name, p.Created.Format(time.RFC3339))
		}
		return nil
	case "passkeys remove":
		return s.RemovePasskey(ctx, *sub, *name)
	case "enroll":
		code, err := keypart.NewEnrollCode(ctx, s, *sub, *ttl, now())
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, code)
		return nil
	case "delete":
		return s.DeleteKey(ctx, *key)
	}
	return nil
}

func deal(ctx context.Context, s *keypart.FileStore, dir, product string, now time.Time, stdout io.Writer) error {
	pub, host, parts, err := keypart.Deal(nil, [8]byte{})
	if err != nil {
		return err
	}
	id := pub.MinisignIDString()
	h := keypart.HostKey{Public: pub, Part: host, Product: product, Mode: keypart.ModeDeal, Created: now, Active: true}
	keys, err := s.Keys(ctx)
	if err != nil {
		return err
	}
	if err := keypart.CanAdd(keys, h); err != nil {
		return err
	}
	var written []string
	for _, p := range parts {
		path := filepath.Join(dir, fmt.Sprintf("part%d-%s.txt", p.Number(), id))
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			err = keypart.WritePart(f, p)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			for _, w := range written {
				os.Remove(w)
			}
			return err
		}
		written = append(written, path)
		p.Zero()
	}
	if err := s.PutKey(ctx, h); err != nil {
		for _, w := range written {
			os.Remove(w)
		}
		return err
	}
	fmt.Fprintf(stdout, "dealt %s (minisign %s): part 1 is in the store; part 2 (the device's): %s; part 3 (the backup): %s\n", h.KeyID(), id, written[0], written[1])
	return nil
}

func partCheck(ctx context.Context, s *keypart.FileStore, path string, stdin io.Reader, stdout io.Writer) error {
	r := stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	p, err := keypart.ReadPart(r)
	if err != nil {
		return err
	}
	defer p.Zero()
	keys, err := s.Keys(ctx)
	if err != nil {
		return err
	}
	for _, h := range keys {
		if h.Public.MinisignIDString() == p.MinisignID() {
			if err := p.Check(h.Public); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "part %d of key %s (%s): it matches the key held here\n", p.Number(), p.MinisignID(), h.KeyID())
			return nil
		}
	}
	return fmt.Errorf("part %d of key %s: no such key is held here", p.Number(), p.MinisignID())
}
