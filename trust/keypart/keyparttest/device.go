package keyparttest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/iodesystems/agentkit/trust/keypart"
)

// Transport is how a device reaches the host: the two calls after Begin.
type Transport interface {
	Unlock(keypart.UnlockIn) (keypart.UnlockOut, error)
	Round(keypart.RoundIn) (keypart.RoundOut, error)
}

// Direct is a Transport over a Keypart's Go methods, as person who.
func Direct(ctx context.Context, kp *keypart.Keypart, who keypart.Person) Transport {
	return direct{ctx, kp, who}
}

type direct struct {
	ctx context.Context
	kp  *keypart.Keypart
	who keypart.Person
}

func (d direct) Unlock(in keypart.UnlockIn) (keypart.UnlockOut, error) {
	return d.kp.Unlock(d.ctx, d.who, in)
}
func (d direct) Round(in keypart.RoundIn) (keypart.RoundOut, error) {
	return d.kp.Round(d.ctx, d.who, in)
}

// Device is a person's device, in Go: its passkey (Auth) and its part,
// either in the clear (Part: filled from the password manager) or sealed
// (Record, opened with the passkey's PRF output and the host's wrap, as
// a browser client does).
type Device struct {
	Auth   *Authenticator
	Part   *keypart.Part
	Record *keypart.DeviceRecord
	// Remember: after the tap, seal the part (mode prf) into Record with
	// the wrap the tap released (ask for it with BeginIn.Wrap).
	Remember bool
	// Look, set, is the person's look at what is signed: it sees every
	// BeginOut before the tap, and an error refuses to tap.
	Look func(keypart.BeginOut) error
}

// ErrChallenge is Finish's refusal of a BeginOut whose assertion
// challenge is not Challenge(out): the host asked for a tap over other
// bytes than it showed.
var ErrChallenge = errors.New("keyparttest: the assertion's challenge does not bind what is shown: not tapped")

// Finish runs the device's half of ceremony out: check what is signed
// (the challenge binds it), tap, open the part if sealed, sign each round
// (verifying round 1's signature itself before round 2), and return the
// last answer.
func (d *Device) Finish(t Transport, out keypart.BeginOut) (keypart.RoundOut, error) {
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(out.Assertion, &opts); err != nil {
		return keypart.RoundOut{}, err
	}
	ch, err := base64.RawURLEncoding.DecodeString(opts.PublicKey.Challenge)
	if err != nil || !bytes.Equal(ch, keypart.Challenge(out)) {
		return keypart.RoundOut{}, ErrChallenge
	}
	if d.Look != nil {
		if err := d.Look(out); err != nil {
			return keypart.RoundOut{}, err
		}
	}
	assertion, err := d.Auth.Assert(out.Assertion)
	if err != nil {
		return keypart.RoundOut{}, err
	}
	u, err := t.Unlock(keypart.UnlockIn{Ceremony: out.Ceremony, Assertion: assertion})
	if err != nil {
		return keypart.RoundOut{}, err
	}
	part := d.Part
	if part == nil && d.Record != nil {
		prf, err := d.Auth.PRF(keypart.PRFSalt())
		if err != nil {
			return keypart.RoundOut{}, err
		}
		if part, err = keypart.Open(*d.Record, keypart.SealKeys{PRF: prf, Wrap: u.Wrap}); err != nil {
			return keypart.RoundOut{}, err
		}
		defer part.Zero()
	}
	if part == nil {
		return keypart.RoundOut{}, errors.New("keyparttest: the device holds no part")
	}
	if d.Remember {
		prf, err := d.Auth.PRF(keypart.PRFSalt())
		if err != nil {
			return keypart.RoundOut{}, err
		}
		r, err := keypart.Seal(keypart.ModePRF, part, d.Auth.CredentialID(), "", keypart.SealKeys{PRF: prf, Wrap: u.Wrap}, time.Now())
		if err != nil {
			return keypart.RoundOut{}, err
		}
		d.Record = &r
	}
	msg, host := out.Message, out.Commitment
	var ro keypart.RoundOut
	for round := 1; round <= out.Rounds; round++ {
		mine, share, err := part.SignRound(out.Public, host, msg)
		if err != nil {
			return keypart.RoundOut{}, err
		}
		if ro, err = t.Round(keypart.RoundIn{Ceremony: out.Ceremony, Commitment: mine, Share: share}); err != nil {
			return keypart.RoundOut{}, err
		}
		if ro.State != keypart.StateNext {
			break
		}
		if !ed25519.Verify(out.Public.Group, msg, ro.Signature) || ro.Commitment == nil {
			return keypart.RoundOut{}, fmt.Errorf("keyparttest: round %d's combined signature does not verify", round)
		}
		msg, host = append(bytes.Clone(ro.Signature), out.Comment...), *ro.Commitment
	}
	return ro, nil
}

// HTTP is a client of a mounted keypart.Handler at base (the mount's
// URL, no trailing slash), sending header as the person's session (what
// the host's Config.Auth reads). It is the JS client's wire, in Go.
type HTTP struct {
	Base   string
	Client *http.Client
	Header http.Header
}

// Begin posts /begin.
func (h HTTP) Begin(in keypart.BeginIn) (keypart.BeginOut, error) {
	var out keypart.BeginOut
	return out, h.Post("/begin", in, &out)
}

// Unlock posts /unlock.
func (h HTTP) Unlock(in keypart.UnlockIn) (keypart.UnlockOut, error) {
	var out keypart.UnlockOut
	return out, h.Post("/unlock", in, &out)
}

// Round posts /round.
func (h HTTP) Round(in keypart.RoundIn) (keypart.RoundOut, error) {
	var out keypart.RoundOut
	return out, h.Post("/round", in, &out)
}

// Error is a refusal over the wire: the status and keypart's ErrorOut.
type Error struct {
	Status int
	keypart.ErrorOut
}

func (e *Error) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.ErrorOut.Error) }

// Post sends in to path and decodes the answer into out; a refusal is
// *Error.
func (h HTTP) Post(path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, h.Base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	for k, v := range h.Header {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", "application/json")
	c := h.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		e := &Error{Status: resp.StatusCode}
		json.Unmarshal(body, &e.ErrorOut)
		return e
	}
	return json.Unmarshal(body, out)
}
