package keypart

// Passkeys: WebAuthn over github.com/go-webauthn/webauthn, ported from
// iodesystems/trust's passkeys.go. A passkey belongs to a person (Sub),
// registered for one of the host app's RP IDs. keypart READS passkeys
// from a PasskeySource and records each tap's counter there (Used); it
// adds and removes them only through an optional PasskeyRegistry. User
// verification (Face ID, a fingerprint, the device PIN) is required at
// registration and at every tap: a tap that only shows presence approves
// nothing.
//
// What differs from trust's: the assertion's challenge is not random
// but Challenge(BeginOut), bound to the exact bytes being signed; the
// counter going back (a cloned authenticator) is refused, not logged;
// who may add a passkey is the host's word (Person.MayAddPasskey) or a
// one-time enrollment code; an assertion that carries PRF RESULTS is
// refused (the PRF output is the device's secret: a client must strip it
// before sending the assertion).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// relyingParty is Config.RP resolved: which RP ID an origin's page uses.
type relyingParty struct {
	name  string
	check func(origin string) (string, error)
	id    string   // the simple form's, else ""
	all   []string // the simple form's origins, else nil
}

func newRelyingParty(rp RP) (*relyingParty, error) {
	r := &relyingParty{name: rp.Name}
	if rp.Check != nil {
		if rp.ID != "" || len(rp.Origins) > 0 {
			return nil, fmt.Errorf("%w: keypart.New: RP: set Check, or ID and Origins, not both", ErrInvalid)
		}
		r.check = rp.Check
		return r, nil
	}
	if rp.ID == "" {
		return nil, fmt.Errorf("%w: keypart.New: Config.RP.ID is required (the WebAuthn relying party: your page's domain), or RP.Check", ErrInvalid)
	}
	if len(rp.Origins) == 0 {
		return nil, fmt.Errorf("%w: keypart.New: Config.RP.Origins is required (your page's origins: https://...), or RP.Check", ErrInvalid)
	}
	for _, o := range rp.Origins {
		if err := CheckOrigin(o); err != nil {
			return nil, fmt.Errorf("%w: keypart.New: RP.Origins: %v", ErrInvalid, err)
		}
	}
	r.id, r.all = rp.ID, slices.Clone(rp.Origins)
	r.check = func(origin string) (string, error) {
		if slices.Contains(r.all, origin) {
			return r.id, nil
		}
		return "", fmt.Errorf("origin %q is not one of RP.Origins", origin)
	}
	if r.name == "" {
		r.name = rp.ID
	}
	if _, err := r.wa(r.id, r.all); err != nil {
		return nil, err
	}
	return r, nil
}

// CheckOrigin is the simple form's rule for an origin: https://host[:port],
// or http on localhost or a *.localhost name (which browsers treat as a
// secure context: development, one-machine setups). RP.Check, when a host
// sets it, may use it for its own origins.
func CheckOrigin(o string) error {
	u, err := url.Parse(o)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return fmt.Errorf("%q is not an origin (scheme://host[:port])", o)
	}
	h := u.Hostname()
	local := h == "localhost" || strings.HasSuffix(h, ".localhost")
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return fmt.Errorf("%q: https, or http only on localhost or *.localhost", o)
	}
	return nil
}

// forBegin is the RP ID and accepted origins for a ceremony begun by a
// page at origin ("": the simple form's every origin).
func (r *relyingParty) forBegin(origin string) (string, []string, error) {
	if origin == "" {
		if r.id == "" {
			return "", nil, invalid("no page origin (Person.Origin): RP.Check needs it to choose the RP ID")
		}
		return r.id, r.all, nil
	}
	id, err := r.check(origin)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	if id == "" {
		return "", nil, fmt.Errorf("%w: RP.Check gave origin %q no RP ID", ErrForbidden, origin)
	}
	return id, []string{origin}, nil
}

func (r *relyingParty) wa(rpID string, origins []string) (*webauthn.WebAuthn, error) {
	wa, err := webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: r.name, RPOrigins: origins})
	if err != nil {
		return nil, fmt.Errorf("%w: RP %s: %v", ErrInvalid, rpID, err)
	}
	return wa, nil
}

// forFinish is the WebAuthn instance that verifies a response from
// origin for a ceremony begun with sd: the origin must still map to the
// RP ID the ceremony was begun with.
func (r *relyingParty) forFinish(sd *webauthn.SessionData, origin string) (*webauthn.WebAuthn, error) {
	id, err := r.check(origin)
	if err != nil || id == "" || id != sd.RelyingPartyID {
		return nil, fmt.Errorf("%w: the tap came from origin %q, which is not this ceremony's (RP ID %s)", ErrUnauthorized, origin, sd.RelyingPartyID)
	}
	return r.wa(id, []string{origin})
}

// MaxUserID is the longest Person.Sub used as the WebAuthn user ID as it
// is; a longer one is its SHA-256 (WebAuthn's user handle is at most 64
// bytes).
const MaxUserID = 64

// UserID is the WebAuthn user ID (user handle) keypart registers sub's
// passkeys with: sub itself up to MaxUserID bytes, else SHA-256(sub).
func UserID(sub string) []byte {
	if len(sub) <= MaxUserID {
		return []byte(sub)
	}
	h := sha256.Sum256([]byte(sub))
	return h[:]
}

// waUser is a person as go-webauthn sees one.
type waUser struct {
	who   Person
	keys  []Passkey
	creds []webauthn.Credential
	id    []byte // the user handle to check against; nil: UserID(who.Sub)
}

func (u waUser) WebAuthnID() []byte {
	if len(u.id) > 0 {
		return u.id
	}
	return UserID(u.who.Sub)
}
func (u waUser) WebAuthnName() string        { return u.name() }
func (u waUser) WebAuthnDisplayName() string { return u.name() }
func (u waUser) name() string {
	if u.who.Name != "" {
		return u.who.Name
	}
	return u.who.Sub
}
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (k *Keypart) user(ctx context.Context, who Person) (waUser, error) {
	if who.Sub == "" {
		return waUser{}, fmt.Errorf("%w: no person (Person.Sub)", ErrForbidden)
	}
	ps, err := k.passkeys.Passkeys(ctx, who.Sub)
	if err != nil {
		return waUser{}, err
	}
	u := waUser{who: who, keys: ps}
	for _, p := range ps {
		cose := p.PublicKey
		if len(cose) == 0 {
			if cose, err = coseKey(p.Key); err != nil {
				return waUser{}, fmt.Errorf("passkey %q of %s: %w", p.Name, who.Sub, err)
			}
		}
		c := webauthn.Credential{ID: bytes.Clone(p.CredentialID), PublicKey: cose, Authenticator: webauthn.Authenticator{SignCount: p.SignCount}}
		c.Flags.UserVerified = true
		u.creds = append(u.creds, c)
	}
	return u, nil
}

// refusePRFResults refuses a WebAuthn response (an assertion or a new
// credential) that carries the PRF extension's RESULTS: they are the
// secret the device's sealed part opens with, and must never leave the
// device. go-webauthn accepts them when the PRF was asked for; keypart
// does not, so a client that forgot to strip them learns at once.
func refusePRFResults(raw []byte) error {
	var r struct {
		Ext struct {
			PRF *struct {
				Results json.RawMessage `json:"results"`
			} `json:"prf"`
		} `json:"clientExtensionResults"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return invalid("not a passkey response: %v", err)
	}
	if r.Ext.PRF != nil && len(r.Ext.PRF.Results) > 0 && string(r.Ext.PRF.Results) != "null" {
		return invalid("the passkey response carries the PRF results: strip the prf results (clientExtensionResults.prf.results) before sending it; they are the device's secret")
	}
	return nil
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
	rpID, origins, err := k.rp.forBegin(who.Origin)
	if err != nil {
		return nil, nil, err
	}
	wa, err := k.rp.wa(rpID, origins)
	if err != nil {
		return nil, nil, err
	}
	opts := []webauthn.LoginOption{webauthn.WithChallenge(ch), webauthn.WithUserVerification(protocol.VerificationRequired)}
	if prf {
		opts = append(opts, webauthn.WithAssertionExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: PRFSalt()})))
	}
	a, sd, err := wa.BeginLogin(u, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("keypart: begin assertion: %w", err)
	}
	sd.RelyingPartyID = rpID
	b, err := json.Marshal(a)
	return b, sd, err
}

// finishAssertion verifies who's assertion against sd: no PRF results,
// the challenge (go-webauthn compares it with sd's), the origin (mapped
// to the ceremony's RP ID) and RP ID, user verification, a passkey of
// who's, its signature, and the counter, which is recorded with
// PasskeySource.Used (a compare-and-swap: a concurrent or replayed
// counter is refused there). Any failure is ErrUnauthorized, but PRF
// results, which are ErrInvalid (the client's to fix).
func (k *Keypart) finishAssertion(ctx context.Context, who Person, sd *webauthn.SessionData, raw []byte) (Passkey, error) {
	fail := func(why string, a ...any) (Passkey, error) {
		return Passkey{}, fmt.Errorf("%w: %s", ErrUnauthorized, fmt.Sprintf(why, a...))
	}
	if err := refusePRFResults(raw); err != nil {
		return Passkey{}, err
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
	be := parsed.Response.AuthenticatorData.Flags.HasBackupEligible()
	var used *Passkey
	for i := range u.keys {
		if bytes.Equal(u.keys[i].CredentialID, parsed.RawID) {
			used = &u.keys[i]
			// go-webauthn checks BE against the record; a source that never
			// recorded it (nil) is taken at the tap's word.
			u.creds[i].Flags.BackupEligible = be
			if used.BackupEligible != nil {
				u.creds[i].Flags.BackupEligible = *used.BackupEligible
			}
		}
	}
	if used == nil {
		return fail("not one of %s's passkeys", u.name())
	}
	wa, err := k.rp.forFinish(sd, parsed.Response.CollectedClientData.Origin)
	if err != nil {
		return Passkey{}, err
	}
	// The user handle is checked against the TAPPED credential's own
	// (Passkey.UserID, else UserID(sub)): a host may have registered its
	// passkeys with its own IDs, one per credential. The credential is
	// already one of who's (Passkeys(sub), above); the session is ours,
	// so its UserID is set to the same handle for go-webauthn's check.
	u.id = used.UserID
	vs := *sd
	vs.UserID = u.WebAuthnID()
	cred, err := wa.ValidateLogin(u, vs, parsed)
	if err != nil {
		return fail("%v", err)
	}
	if cred.Authenticator.CloneWarning {
		return fail("passkey %q's counter went back (%d after %d): a copied authenticator? refused", used.Name, parsed.Response.AuthenticatorData.Counter, used.SignCount)
	}
	now := k.cfg.Now()
	if err := k.passkeys.Used(ctx, who.Sub, used.CredentialID, cred.Authenticator.SignCount, now); err != nil {
		return fail("passkey %q: %v", used.Name, err)
	}
	used.SignCount, used.LastUsed = cred.Authenticator.SignCount, now
	return *used, nil
}

// errNoRegistry is the register and remove routes' answer with no
// PasskeyRegistry: the host adds passkeys its own way.
var errNoRegistry = fmt.Errorf("%w: passkeys are not added or removed here (no PasskeyRegistry)", ErrNotFound)

// RegisterBegin starts adding a passkey for who: allowed when
// who.MayAddPasskey (the host's word) or with a one-time enrollment code
// (in.Code, NewEnrollCode), checked here and spent by RegisterFinish
// (a registration that fails does not burn it). The options require user
// verification, prefer a discoverable credential, exclude who's
// passkeys, and ask whether the authenticator has PRF (prf: {}). With no
// PasskeyRegistry: ErrNotFound.
func (k *Keypart) RegisterBegin(ctx context.Context, who Person, in RegisterBeginIn) (RegisterBeginOut, error) {
	if k.registry == nil {
		return RegisterBeginOut{}, errNoRegistry
	}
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
	var code [32]byte
	if !who.MayAddPasskey {
		if in.Code == "" || k.enroll == nil {
			return RegisterBeginOut{}, fmt.Errorf("%w: adding a passkey needs the host's leave (a recent tap of another passkey) or an enrollment code", ErrForbidden)
		}
		code = sha256Sum(in.Code)
		ok, err := k.enroll.EnrollCodeValid(ctx, who.Sub, code, k.cfg.Now())
		if err != nil {
			return RegisterBeginOut{}, err
		}
		if !ok {
			return RegisterBeginOut{}, fmt.Errorf("%w: that enrollment code is not this person's, was used, or expired: ask for a new one", ErrForbidden)
		}
	}
	rpID, origins, err := k.rp.forBegin(who.Origin)
	if err != nil {
		return RegisterBeginOut{}, err
	}
	wa, err := k.rp.wa(rpID, origins)
	if err != nil {
		return RegisterBeginOut{}, err
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for _, c := range u.creds {
		exclude = append(exclude, c.Descriptor())
	}
	cc, sd, err := wa.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementPreferred, UserVerification: protocol.VerificationRequired}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(exclude),
		webauthn.WithExtensions(webauthn.WithExtensionPRFSupport()))
	if err != nil {
		return RegisterBeginOut{}, fmt.Errorf("keypart: begin registration: %w", err)
	}
	sd.RelyingPartyID = rpID
	b, err := json.Marshal(cc)
	if err != nil {
		return RegisterBeginOut{}, err
	}
	c, err := k.newCeremony(ceremony{kind: kindRegister, sub: who.Sub, regName: name, session: sd, enrollCode: code, enroll: !who.MayAddPasskey})
	if err != nil {
		return RegisterBeginOut{}, err
	}
	return RegisterBeginOut{Ceremony: c.id, Options: b}, nil
}

// RegisterFinish verifies the new credential (no PRF results, user
// verification, the challenge, the origin), spends the enrollment code
// if one let it begin, and adds it through the PasskeyRegistry.
func (k *Keypart) RegisterFinish(ctx context.Context, who Person, in RegisterFinishIn) (StateOut, error) {
	if k.registry == nil {
		return StateOut{}, errNoRegistry
	}
	c, err := k.take(in.Ceremony, who, kindRegister)
	if err != nil {
		return StateOut{}, err
	}
	if err := refusePRFResults(in.Credential); err != nil {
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
	wa, err := k.rp.forFinish(c.session, parsed.Response.CollectedClientData.Origin)
	if err != nil {
		return StateOut{}, err
	}
	cred, err := wa.CreateCredential(u, *c.session, parsed)
	if err != nil {
		return StateOut{}, fmt.Errorf("%w: the passkey could not be added: %v", ErrUnauthorized, err)
	}
	if c.enroll {
		ok, err := k.enroll.TakeEnrollCode(ctx, who.Sub, c.enrollCode, k.cfg.Now())
		if err != nil {
			return StateOut{}, err
		}
		if !ok {
			return StateOut{}, fmt.Errorf("%w: that enrollment code was used or expired meanwhile: ask for a new one", ErrForbidden)
		}
	}
	now := k.cfg.Now()
	be := cred.Flags.BackupEligible
	p := Passkey{Name: c.regName, CredentialID: cred.ID, PublicKey: cred.PublicKey, SignCount: cred.Authenticator.SignCount,
		BackupEligible: &be, Created: now, LastUsed: now}
	if err := k.registry.AddPasskey(ctx, who.Sub, p); err != nil {
		return StateOut{}, err
	}
	k.emit(Event{Kind: EventPasskeyAdded, Sub: who.Sub, Name: who.Name, Detail: c.regName})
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
		out.Passkeys = append(out.Passkeys, PasskeyView{Name: p.Name, CredentialID: p.CredentialID, Created: p.Created, LastUsed: p.LastUsed})
	}
	return out, nil
}

// RemovePasskey removes one of who's passkeys: needs who.Recent, so an
// unattended session cannot strip a person of their passkeys. With no
// PasskeyRegistry: ErrNotFound.
func (k *Keypart) RemovePasskey(ctx context.Context, who Person, in PasskeyRemoveIn) (StateOut, error) {
	if k.registry == nil {
		return StateOut{}, errNoRegistry
	}
	if who.Sub == "" || !who.Recent {
		return StateOut{}, fmt.Errorf("%w: removing a passkey needs a recent proof of the person (the host's Person.Recent)", ErrForbidden)
	}
	if err := k.registry.RemovePasskey(ctx, who.Sub, in.Name); err != nil {
		return StateOut{}, err
	}
	k.emit(Event{Kind: EventPasskeyRemoved, Sub: who.Sub, Name: who.Name, Detail: in.Name})
	return StateOut{State: "removed", Passkey: in.Name}, nil
}

// ListWraps is who's wraps' records (never the secrets): a client tells
// from it whether its sealed copy can still open.
func (k *Keypart) ListWraps(ctx context.Context, who Person) (WrapsOut, error) {
	if who.Sub == "" {
		return WrapsOut{}, fmt.Errorf("%w: no person", ErrForbidden)
	}
	ws, err := k.wraps.Wraps(ctx, who.Sub)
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
	if err := k.wraps.ForgetWrap(ctx, who.Sub, in.MinisignID); err != nil {
		return StateOut{}, err
	}
	k.emit(Event{Kind: EventWrapForgotten, Sub: who.Sub, Name: who.Name, Detail: in.MinisignID})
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
