package keypart

// Passkeys: WebAuthn over github.com/go-webauthn/webauthn, ported from
// iodesystems/trust's passkeys.go. A passkey belongs to a person (Sub),
// registered for the host app's RP ID, and stored (public halves only)
// in the PasskeyStore. User verification (Face ID, a fingerprint, the
// device PIN) is required at registration and at every tap: a tap that
// only shows presence approves nothing.
//
// What differs from trust's: the assertion's challenge is not random
// but Challenge(BeginOut), bound to the exact bytes being signed; the
// counter going back (a cloned authenticator) is refused, not logged;
// who may add a passkey is the host's word (Person.MayAddPasskey) or a
// one-time enrollment code, where trust required a recent tap or a
// product key's proof (the host app decides that now, keypart enforces
// what it is told).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type relyingParty struct{ wa *webauthn.WebAuthn }

func newRelyingParty(rp RP) (*relyingParty, error) {
	wa, err := webauthn.New(&webauthn.Config{RPID: rp.ID, RPDisplayName: rp.Name, RPOrigins: rp.Origins})
	if err != nil {
		return nil, fmt.Errorf("%w: keypart.New: RP: %v", ErrInvalid, err)
	}
	return &relyingParty{wa: wa}, nil
}

// waUser is a person as go-webauthn sees one.
type waUser struct {
	who  Person
	keys []Passkey
}

func (u waUser) WebAuthnID() []byte          { return []byte(u.who.Sub) }
func (u waUser) WebAuthnName() string        { return u.name() }
func (u waUser) WebAuthnDisplayName() string { return u.name() }
func (u waUser) name() string {
	if u.who.Name != "" {
		return u.who.Name
	}
	return u.who.Sub
}
func (u waUser) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, len(u.keys))
	for i, k := range u.keys {
		out[i] = k.Credential
	}
	return out
}

func (k *Keypart) user(ctx context.Context, who Person) (waUser, error) {
	if who.Sub == "" {
		return waUser{}, fmt.Errorf("%w: no person (Person.Sub)", ErrForbidden)
	}
	ps, err := k.cfg.Passkeys.Passkeys(ctx, who.Sub)
	if err != nil {
		return waUser{}, err
	}
	return waUser{who: who, keys: ps}, nil
}

// beginAssertion is the assertion options for who's tap with challenge
// ch: their passkeys allowed, user verification required, and (prf) the
// PRF evaluated on PRFSalt, so a client passes the options through as
// they are and only strips the PRF result from what it sends back.
func (k *Keypart) beginAssertion(ctx context.Context, who Person, ch []byte, prf bool) (json.RawMessage, *webauthn.SessionData, error) {
	u, err := k.user(ctx, who)
	if err != nil {
		return nil, nil, err
	}
	if len(u.keys) == 0 {
		return nil, nil, fmt.Errorf("%w: %s has no passkey yet: add one first", ErrConflict, u.name())
	}
	opts := []webauthn.LoginOption{webauthn.WithChallenge(ch), webauthn.WithUserVerification(protocol.VerificationRequired)}
	if prf {
		opts = append(opts, webauthn.WithAssertionExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: PRFSalt()})))
	}
	a, sd, err := k.rp.wa.BeginLogin(u, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("keypart: begin assertion: %w", err)
	}
	b, err := json.Marshal(a)
	return b, sd, err
}

// finishAssertion verifies who's assertion against sd: the challenge
// (go-webauthn compares it with sd's), the origin and RP ID, user
// verification, a passkey of who's, its signature, and the counter. The
// passkey's count and last use are stored. Any failure is
// ErrUnauthorized (the detail is for the host's log: Event).
func (k *Keypart) finishAssertion(ctx context.Context, who Person, sd *webauthn.SessionData, raw []byte) (Passkey, error) {
	fail := func(why string, a ...any) (Passkey, error) {
		return Passkey{}, fmt.Errorf("%w: %s", ErrUnauthorized, fmt.Sprintf(why, a...))
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return fail("not a passkey assertion: %v", err)
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return fail("the passkey did not verify you (Face ID, fingerprint or PIN): user verification is required")
	}
	u, err := k.user(ctx, who)
	if err != nil {
		return Passkey{}, err
	}
	cred, err := k.rp.wa.ValidateLogin(u, *sd, parsed)
	if err != nil {
		return fail("the passkey check failed: %v", err)
	}
	var used *Passkey
	for i := range u.keys {
		if bytes.Equal(u.keys[i].Credential.ID, cred.ID) {
			used = &u.keys[i]
		}
	}
	if used == nil {
		return fail("not one of %s's passkeys", u.name())
	}
	if cred.Authenticator.CloneWarning {
		return fail("passkey %q's counter went back (%d after %d): a copied authenticator? refused", used.Name, parsed.Response.AuthenticatorData.Counter, used.Credential.Authenticator.SignCount)
	}
	used.Credential.Authenticator.SignCount = cred.Authenticator.SignCount
	used.LastUsed = k.cfg.Now()
	if err := k.cfg.Passkeys.PutPasskey(ctx, who.Sub, *used); err != nil {
		return Passkey{}, err
	}
	return *used, nil
}

// RegisterBegin starts adding a passkey for who: allowed when
// who.MayAddPasskey (the host's word) or with a one-time enrollment code
// (in.Code, NewEnrollCode), which this call spends. The options require
// user verification, prefer a discoverable credential, exclude who's
// passkeys, and ask whether the authenticator has PRF (prf: {}).
func (k *Keypart) RegisterBegin(ctx context.Context, who Person, in RegisterBeginIn) (RegisterBeginOut, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 60 || !printableLine(name) {
		return RegisterBeginOut{}, invalid("name the passkey (where it lives: \"phone\", \"1Password\"): one line, 1..60 bytes")
	}
	if err := RefusePart("passkey name", name); err != nil {
		return RegisterBeginOut{}, err
	}
	u, err := k.user(ctx, who)
	if err != nil {
		return RegisterBeginOut{}, err
	}
	for _, p := range u.keys {
		if p.Name == name {
			return RegisterBeginOut{}, fmt.Errorf("%w: there is a passkey named %q already", ErrConflict, name)
		}
	}
	if len(u.keys) >= MaxPasskeys {
		return RegisterBeginOut{}, fmt.Errorf("%w: %d passkeys already: remove one first", ErrConflict, MaxPasskeys)
	}
	if !who.MayAddPasskey {
		if in.Code == "" || k.cfg.Enroll == nil {
			return RegisterBeginOut{}, fmt.Errorf("%w: adding a passkey needs the host's leave (a recent tap of another passkey) or an enrollment code", ErrForbidden)
		}
		ok, err := k.cfg.Enroll.TakeEnrollCode(ctx, who.Sub, sha256Sum(in.Code), k.cfg.Now())
		if err != nil {
			return RegisterBeginOut{}, err
		}
		if !ok {
			return RegisterBeginOut{}, fmt.Errorf("%w: that enrollment code is not this person's, was used, or expired: ask for a new one", ErrForbidden)
		}
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(u.keys))
	for _, p := range u.keys {
		exclude = append(exclude, p.Credential.Descriptor())
	}
	cc, sd, err := k.rp.wa.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementPreferred, UserVerification: protocol.VerificationRequired}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(exclude),
		webauthn.WithExtensions(webauthn.WithExtensionPRFSupport()))
	if err != nil {
		return RegisterBeginOut{}, fmt.Errorf("keypart: begin registration: %w", err)
	}
	b, err := json.Marshal(cc)
	if err != nil {
		return RegisterBeginOut{}, err
	}
	c, err := k.newCeremony(ceremony{kind: kindRegister, sub: who.Sub, regName: name, session: sd})
	if err != nil {
		return RegisterBeginOut{}, err
	}
	return RegisterBeginOut{Ceremony: c.id, Options: b}, nil
}

// RegisterFinish verifies the new credential (user verification, the
// challenge, the origin) and stores it as who's passkey.
func (k *Keypart) RegisterFinish(ctx context.Context, who Person, in RegisterFinishIn) (StateOut, error) {
	c, err := k.take(in.Ceremony, who, kindRegister)
	if err != nil {
		return StateOut{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(in.Credential)
	if err != nil {
		return StateOut{}, invalid("not a passkey credential: %v", err)
	}
	if !parsed.Response.AttestationObject.AuthData.Flags.HasUserVerified() {
		return StateOut{}, fmt.Errorf("%w: the passkey did not verify you (Face ID, fingerprint or PIN): not added", ErrUnauthorized)
	}
	u, err := k.user(ctx, who)
	if err != nil {
		return StateOut{}, err
	}
	cred, err := k.rp.wa.CreateCredential(u, *c.session, parsed)
	if err != nil {
		return StateOut{}, fmt.Errorf("%w: the passkey could not be added: %v", ErrUnauthorized, err)
	}
	now := k.cfg.Now()
	if err := k.cfg.Passkeys.PutPasskey(ctx, who.Sub, Passkey{Name: c.regName, Created: now, LastUsed: now, Credential: *cred}); err != nil {
		return StateOut{}, err
	}
	k.emit(Event{Kind: "passkey.added", Sub: who.Sub, Name: who.Name, Detail: c.regName})
	return StateOut{State: "added", Passkey: c.regName}, nil
}

// ListPasskeys is who's passkeys.
func (k *Keypart) ListPasskeys(ctx context.Context, who Person) (PasskeysOut, error) {
	u, err := k.user(ctx, who)
	if err != nil {
		return PasskeysOut{}, err
	}
	out := PasskeysOut{Passkeys: []PasskeyView{}}
	for _, p := range u.keys {
		out.Passkeys = append(out.Passkeys, PasskeyView{Name: p.Name, CredentialID: p.Credential.ID, Created: p.Created, LastUsed: p.LastUsed})
	}
	return out, nil
}

// RemovePasskey removes one of who's passkeys: needs who.Recent, so an
// unattended session cannot strip a person of their passkeys.
func (k *Keypart) RemovePasskey(ctx context.Context, who Person, in PasskeyRemoveIn) (StateOut, error) {
	if who.Sub == "" || !who.Recent {
		return StateOut{}, fmt.Errorf("%w: removing a passkey needs a recent proof of the person (the host's Person.Recent)", ErrForbidden)
	}
	if err := k.cfg.Passkeys.RemovePasskey(ctx, who.Sub, in.Name); err != nil {
		return StateOut{}, err
	}
	k.emit(Event{Kind: "passkey.removed", Sub: who.Sub, Name: who.Name, Detail: in.Name})
	return StateOut{State: "removed", Passkey: in.Name}, nil
}

// ListWraps is who's wraps' records (never the secrets): a client tells
// from it whether its sealed copy can still open.
func (k *Keypart) ListWraps(ctx context.Context, who Person) (WrapsOut, error) {
	if who.Sub == "" {
		return WrapsOut{}, fmt.Errorf("%w: no person", ErrForbidden)
	}
	ws, err := k.cfg.Wraps.Wraps(ctx, who.Sub)
	if err != nil {
		return WrapsOut{}, err
	}
	if ws == nil {
		ws = []WrapInfo{}
	}
	return WrapsOut{Wraps: ws}, nil
}

// ForgetWrap forgets one of who's wraps (who.Recent): every sealed copy
// of that key's part under it, on every device, stops opening.
func (k *Keypart) ForgetWrap(ctx context.Context, who Person, in WrapForgetIn) (StateOut, error) {
	if who.Sub == "" || !who.Recent {
		return StateOut{}, fmt.Errorf("%w: forgetting a wrap needs a recent proof of the person (the host's Person.Recent)", ErrForbidden)
	}
	if _, err := ParseMinisignID(in.MinisignID); err != nil {
		return StateOut{}, err
	}
	if err := k.cfg.Wraps.ForgetWrap(ctx, who.Sub, in.MinisignID); err != nil {
		return StateOut{}, err
	}
	k.emit(Event{Kind: "wrap.forgotten", Sub: who.Sub, Name: who.Name, Detail: in.MinisignID})
	return StateOut{State: "forgotten"}, nil
}

func printableLine(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return true
}
