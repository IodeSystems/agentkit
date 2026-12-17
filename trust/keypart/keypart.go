package keypart

// The entry point: New(Config) and the Keypart it returns. A host app
// supplies the hooks (Config's named fields), gets back the trust signing
// keys to build its Authority with (SigningKeys, Products), attaches that
// Authority (Attach), and mounts one http.Handler (Handler). The order is
// forced by the two halves needing each other: trust's key list must
// name the split keys, and the ceremony must call trust.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// Defaults.
const (
	DefaultTTL           = 5 * time.Minute // a ceremony's life: under trust's GrantTTL (10m), so a draft outlives it
	DefaultMaxCeremonies = 16              // in progress, everyone's
	DefaultMaxPerPerson  = 4               // in progress, one person's
)

// RP is the WebAuthn relying party: who the passkeys belong to. Passkeys
// are bound to the RP ID by the authenticator, so it must be the domain
// (or a registrable suffix of it) the host app's page is served from,
// and it cannot change without every passkey being registered again.
//
// The simple form is ID and Origins. A host with several RP IDs, or
// origins known only at run time, sets Check instead.
type RP struct {
	ID      string   // "approve.example.com": a domain, no scheme or port
	Name    string   // shown by the authenticator (default: ID)
	Origins []string // every origin the page runs at: https://host[:port], or http on localhost / *.localhost (CheckOrigin)
	// Check, instead of ID and Origins, maps a page's origin to the RP ID
	// its passkeys use, or refuses it. It is called with Person.Origin at
	// every Begin and register/begin (the RP ID the options name), and
	// again with the origin the browser put in the response, which must
	// map to the same RP ID. It must be a pure function of the origin
	// (no I/O that can fail open) and refuse every origin it does not
	// serve. CheckOrigin is the simple form's rule, for reuse.
	Check func(origin string) (rpID string, err error)
}

// Person is who is asking, as the host app's own authentication knows
// them: keypart has no login of its own. Config.Auth returns it for each
// HTTP request (Handler); a host serving keypart its own way passes it
// to Serve or to the Go methods.
type Person struct {
	// Sub is the stable id of the person (an OIDC subject, a user id,
	// a device's key id): passkeys, wraps and ceremonies are keyed by it.
	// Required. Up to MaxUserID bytes it is the WebAuthn user ID; longer,
	// its SHA-256 is.
	Sub string
	// Name is how decisions record them (trust.Decision.By).
	Name string
	// Owner: may make the owner's calls (split a key, sign a key list).
	Owner bool
	// MayApprove: the host's word that this person may approve requests
	// (runs, proposals, product signatures, drafts) with a split key.
	// Without it, and with no Config.Approve, every approval is refused:
	// holding a key part is not authority, the host's word is.
	MayApprove bool
	// MayAddPasskey: the host's word that this session may register a
	// passkey (it holds one tapped recently, or proved itself another
	// way). Without it a passkey is added only with an enrollment code.
	MayAddPasskey bool
	// Recent: the host's word that this session proved the person
	// recently (a tap, a TOTP code): needed to remove a passkey or forget
	// a wrap, which an unattended session must not be able to do.
	Recent bool
	// Origin is the page's origin (https://approve.example.com), which
	// RP.Check maps to an RP ID. Handler fills it from the request's
	// Origin header when Auth leaves it empty; with the simple RP form it
	// may stay empty.
	Origin string
}

// The kinds of Event.
const (
	EventBegun          = "ceremony.begun"    // Begin, BeginKeys, BeginDraft, Split: Detail is the kind
	EventUnlocked       = "ceremony.unlocked" // a verified tap: Detail is the passkey's name
	EventFailed         = "ceremony.failed"   // a ceremony ended on an error: Detail is the error
	EventApproved       = "request.approved"  // a run or proposal approved in trust
	EventSigned         = "product.signed"    // a product signature recorded in trust
	EventPublished      = "keys.published"    // a key list published in trust
	EventDraftSigned    = "draft.signed"      // a draft's signature returned to the host
	EventKeyPending     = "key.pending"       // a split registered, waiting for its proof
	EventKeySplit       = "key.split"         // a split proven: active; Detail is its product
	EventReloadFailed   = "key.reload_failed" // trust refused the new key list (after a proof, or Reload): Detail is why
	EventPasskeyAdded   = "passkey.added"     // Detail is its name
	EventPasskeyRemoved = "passkey.removed"   // Detail is its name
	EventWrapMade       = "wrap.made"         // Detail is the key's minisign ID
	EventWrapForgotten  = "wrap.forgotten"    // Detail is the key's minisign ID
	EventInternal       = "internal.error"    // a store or hook failed (Serve answered 500 without its text): Detail is the error
)

// Event is something that happened, for the host's log, metrics or
// notifications (Config.Notify). It never carries a secret. keypart
// keeps no history: a host that wants one (a "trust activity" page)
// persists what Notify hands it; its JSON form (snake_case, empty
// fields left out) is stable and meant to be stored verbatim. Requests
// waiting for approval are not keypart's events: trust's Approver and
// Audit hooks announce those.
type Event struct {
	Kind     string    `json:"kind"`               // one of the Event* constants
	At       time.Time `json:"at"`                 // Config.Now's
	Ceremony string    `json:"ceremony,omitempty"` // the ceremony it belongs to
	Sub      string    `json:"sub,omitempty"`      // the person (Person.Sub); "" for the host's own (Reload)
	Name     string    `json:"name,omitempty"`     // the person's Name
	KeyID    string    `json:"key_id,omitempty"`   // the split key's trust key ID
	Request  string    `json:"request,omitempty"`  // trust's request ID
	Detail   string    `json:"detail,omitempty"`   // per kind (the constants say)
}

// Approval is what Config.Approve is shown: a ceremony whose tap just
// verified, before anything is recorded or signed.
type Approval struct {
	Kind     string // KindRun, KindProposal, KindSign, KindKeys, KindDraft, KindProof
	Ceremony string
	Request  string // trust's request ID (run, proposal, sign); "" otherwise
	KeyID    string // the split key that will sign
	Domain   string // what the signature is under (run, proposal, keys, draft)
	Canon    []byte // the bytes after Domain (run, proposal, keys, draft)
	Message  []byte // round 1's message (BeginOut.Message)
	Comment  string // a product signature's trusted comment
	Ref      string // the Begin's Ref: the caller's own record (ref.go); bound into Challenge
	// Challenge is the WebAuthn challenge the tap signed: Challenge(the
	// BeginOut), bound to everything above. A host's own log can verify
	// Assertion over it and keep both as its proof of the person.
	Challenge []byte
	// Assertion is the verified assertion, as the client sent it (PRF
	// results refused: none), and Passkey the credential that made it.
	Assertion    json.RawMessage
	Passkey      string
	CredentialID []byte
}

// Config is what a host app gives New. Store (or every per-store field
// it would fill) and RP are required, and New names a missing one; the
// rest has defaults.
type Config struct {
	// Store is every store at once: NewFileStore or NewMemStore. Each
	// field below, when set, overrides Store for that store.
	Store Store
	// Keys holds the split keys and part 1 (default: Store).
	Keys KeyStore
	// Passkeys is where each person's passkeys are read and their taps
	// recorded (default: Store).
	Passkeys PasskeySource
	// Registry adds and removes passkeys (default: Store, but only when
	// Passkeys is Store's too; nil: the register and remove routes answer
	// 404, and the host registers passkeys its own way).
	Registry PasskeyRegistry
	// Wraps holds the wrap secrets (default: Store).
	Wraps WrapStore
	// Enroll holds one-time enrollment codes (NewEnrollCode) (default:
	// Store). nil: a passkey is added only when Person.MayAddPasskey.
	Enroll EnrollStore
	// RP is the WebAuthn relying party: ID and Origins, or Check.
	RP RP
	// Auth is who an HTTP request is from: Handler calls it for every
	// request, before reading the body; an error (or an empty Sub)
	// answers 401 "unauthenticated", without its text. Needed by Handler
	// only (Handler panics without it): a host that serves keypart over
	// its own transport calls Serve with the Person it authenticated.
	Auth func(r *http.Request) (Person, error)
	// Approve, set, is the host's approval gate and log: called once per
	// ceremony, after the tap's assertion verified and before anything is
	// released, signed or recorded, with what is about to be signed and
	// the verified assertion (one tap for both the host's own record and
	// the signature). An error ends the ceremony (its text reaches the
	// person). Unset, only a Person with MayApprove approves (runs,
	// proposals, product signatures, drafts); Owner calls (keys, proof)
	// still need Owner either way.
	Approve func(ctx context.Context, who Person, a Approval) error
	// Now is the clock (default time.Now): ceremony expiry and every
	// recorded time. Tests inject one.
	Now func() time.Time
	// Notify, set, is called after each Event, synchronously, outside
	// keypart's locks. It must not block for long.
	Notify func(Event)
	// Host names this host in GET /keys (KeyView.Host): a client that
	// talks to several hosts routes a ceremony to the one that holds the
	// key's part 1. Optional.
	Host string
	// TTL is a ceremony's life (default DefaultTTL).
	TTL time.Duration
	// MaxCeremonies bounds the ceremonies in progress (default
	// DefaultMaxCeremonies), and MaxPerPerson one person's (default
	// DefaultMaxPerPerson): a session spamming Begin cannot fill memory,
	// nor lock others out. Both are checked before trust drafts anything.
	MaxCeremonies int
	MaxPerPerson  int
}

// Keypart is a running keypart: its ceremonies in memory, its hooks.
type Keypart struct {
	cfg      Config
	keys     KeyStore
	passkeys PasskeySource
	registry PasskeyRegistry
	wraps    WrapStore
	enroll   EnrollStore
	auth     atomic.Pointer[trust.Authority]
	rp       *relyingParty

	mu   sync.Mutex
	cers map[string]*ceremony
}

// New checks cfg and returns a Keypart. A missing required hook is an
// error naming the field.
func New(cfg Config) (*Keypart, error) {
	missing := func(f string) error { return fmt.Errorf("%w: keypart.New: Config.%s is required", ErrInvalid, f) }
	k := &Keypart{cfg: cfg, cers: map[string]*ceremony{}}
	k.keys, k.passkeys, k.registry, k.wraps, k.enroll = cfg.Keys, cfg.Passkeys, cfg.Registry, cfg.Wraps, cfg.Enroll
	if cfg.Store != nil {
		if k.keys == nil {
			k.keys = cfg.Store
		}
		if k.passkeys == nil {
			k.passkeys = cfg.Store
			if k.registry == nil {
				k.registry = cfg.Store
			}
		}
		if k.wraps == nil {
			k.wraps = cfg.Store
		}
		if k.enroll == nil {
			k.enroll = cfg.Store
		}
	}
	switch {
	case k.keys == nil:
		return nil, missing("Store (NewFileStore or NewMemStore), or Config.Keys (a KeyStore)")
	case k.passkeys == nil:
		return nil, missing("Store (NewFileStore or NewMemStore), or Config.Passkeys (a PasskeySource)")
	case k.wraps == nil:
		return nil, missing("Store (NewFileStore or NewMemStore), or Config.Wraps (a WrapStore)")
	}
	if cfg.Now == nil {
		k.cfg.Now = time.Now
	}
	if cfg.TTL <= 0 {
		k.cfg.TTL = DefaultTTL
	}
	if cfg.MaxCeremonies <= 0 {
		k.cfg.MaxCeremonies = DefaultMaxCeremonies
	}
	if cfg.MaxPerPerson <= 0 {
		k.cfg.MaxPerPerson = DefaultMaxPerPerson
	}
	rp, err := newRelyingParty(cfg.RP)
	if err != nil {
		return nil, err
	}
	k.rp = rp
	return k, nil
}

// Attach gives the Keypart the trust.Authority its ceremonies record
// approvals in: the one built with SigningKeys and Products. Until then
// every ceremony answers ErrNotAttached. Attaching again replaces it (a
// host that rebuilds its Authority after a split).
func (k *Keypart) Attach(a *trust.Authority) { k.auth.Store(a) }

// Reload is the call a host makes after changing its keys itself (a key
// added to the base list kp.Keys wraps, a split key imported or deleted
// in the store, a rotation): it asks the attached Authority to re-read
// them (trust.Authority.ReloadKeys) and, if trust refuses the new list,
// emits EventReloadFailed through Notify (Detail: why) exactly as
// keypart does after a proof, and returns the error. The Authority keeps
// signing with its last list. ErrNotAttached before Attach.
func (k *Keypart) Reload(ctx context.Context) error {
	a, err := k.authority()
	if err != nil {
		return err
	}
	return k.reload(ctx, a, Event{})
}

// reload is Reload's work, e carrying who and which key caused it.
func (k *Keypart) reload(ctx context.Context, a *trust.Authority, e Event) error {
	if err := a.ReloadKeys(ctx); err != nil {
		e.Kind, e.Detail = EventReloadFailed, err.Error()
		k.emit(e)
		return err
	}
	return nil
}

func (k *Keypart) authority() (*trust.Authority, error) {
	a := k.auth.Load()
	if a == nil {
		return nil, ErrNotAttached
	}
	return a, nil
}

// SigningKeys is every ACTIVE split key as a trust.SigningKey, to list in
// the Authority's Keys (trust.StaticKeys(link, append(own,
// kp.SigningKeys(...)...)...)). scopeFor says what each signs (false:
// leave it out); nil is DefaultScope for every key with no Product, and
// leaves product-only keys out (they sign releases through Products, not
// trust objects).
func (k *Keypart) SigningKeys(ctx context.Context, scopeFor func(HostKey) (trust.Scope, bool)) ([]trust.SigningKey, error) {
	keys, err := k.keys.Keys(ctx)
	if err != nil {
		return nil, err
	}
	if scopeFor == nil {
		scopeFor = func(h HostKey) (trust.Scope, bool) { return DefaultScope(), h.Product == "" }
	}
	var out []trust.SigningKey
	for _, h := range keys {
		if !h.Active {
			continue
		}
		if s, ok := scopeFor(h); ok {
			out = append(out, h.SigningKey(s))
		}
	}
	return out, nil
}

// Keys is a trust.Keys for the Authority's Hooks.Keys: base's link key,
// and base's signing keys followed by every active split key's
// (SigningKeys with scopeFor, nil: DefaultScope for keys with no
// Product), read again at each Signing() call. trust reads Signing() at
// NewAuthority and at Authority.ReloadKeys, which keypart calls on the
// attached Authority when a split is proven: a split takes effect with no
// rebuild. A store error answers the last list read (never a list with a
// key silently dropped).
func (k *Keypart) Keys(base trust.Keys, scopeFor func(HostKey) (trust.Scope, bool)) trust.Keys {
	return &keysAdapter{k: k, base: base, scope: scopeFor}
}

type keysAdapter struct {
	k     *Keypart
	base  trust.Keys
	scope func(HostKey) (trust.Scope, bool)
	mu    sync.Mutex
	last  []trust.SigningKey
}

func (a *keysAdapter) X25519() securelink.Identity { return a.base.X25519() }

func (a *keysAdapter) Signing() []trust.SigningKey {
	a.mu.Lock()
	defer a.mu.Unlock()
	split, err := a.k.SigningKeys(context.Background(), a.scope)
	if err != nil && a.last != nil {
		return slices.Clone(a.last)
	}
	a.last = append(slices.Clone(a.base.Signing()), split...)
	return slices.Clone(a.last)
}

// ListKeys is every split key held, as anyone may see it (GET /keys).
func (k *Keypart) ListKeys(ctx context.Context) (KeysOut, error) {
	keys, err := k.keys.Keys(ctx)
	if err != nil {
		return KeysOut{}, err
	}
	out := KeysOut{Keys: []KeyView{}}
	for _, h := range keys {
		v := viewOf(h)
		v.Host = k.cfg.Host
		out.Keys = append(out.Keys, v)
	}
	sort.Slice(out.Keys, func(i, j int) bool { return out.Keys[i].KeyID < out.Keys[j].KeyID })
	return out, nil
}

func viewOf(h HostKey) KeyView {
	return KeyView{KeyID: h.KeyID(), MinisignID: h.Public.MinisignIDString(), Product: h.Product, Public: h.Public,
		Active: h.Active, Mode: h.Mode, Created: h.Created, By: h.By}
}

// NewEnrollCode makes a one-time enrollment code for sub, good for ttl
// (at most a day): RegisterBeginIn.Code with it adds one passkey for that
// person, once. It is how a person with no passkey yet gets their first
// (the host hands the code over a channel it trusts: the CLI prints it to
// the operator). Needs Config.Enroll. Only the code's SHA-256 is stored.
func (k *Keypart) NewEnrollCode(ctx context.Context, sub string, ttl time.Duration) (string, error) {
	if k.enroll == nil {
		return "", fmt.Errorf("%w: enrollment codes need Config.Enroll", ErrConflict)
	}
	return NewEnrollCode(ctx, k.enroll, sub, ttl, k.cfg.Now())
}

// NewEnrollCode is Keypart.NewEnrollCode on a store directly, issued at
// now: for a tool that holds the store while the server is stopped (the
// keypart CLI's enroll).
func NewEnrollCode(ctx context.Context, store EnrollStore, sub string, ttl time.Duration, now time.Time) (string, error) {
	if sub == "" || ttl <= 0 || ttl > 24*time.Hour {
		return "", invalid("an enrollment code needs a person (sub) and a life of up to 24h")
	}
	var b [20]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	code := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])
	if err := store.PutEnrollCode(ctx, sub, sha256.Sum256([]byte(code)), now.Add(ttl)); err != nil {
		return "", err
	}
	return code, nil
}

func (k *Keypart) emit(e Event) {
	if k.cfg.Notify == nil {
		return
	}
	e.At = k.cfg.Now()
	k.cfg.Notify(e)
}
