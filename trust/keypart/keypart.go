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

	"fmt"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

// Defaults.
const (
	DefaultTTL           = 5 * time.Minute // a ceremony's life: under trust's GrantTTL (10m), so a draft outlives it
	DefaultMaxCeremonies = 16
)

// RP is the WebAuthn relying party: who the passkeys belong to. Passkeys
// are bound to the RP ID by the authenticator, so it must be the domain
// (or a registrable suffix of it) the host app's page is served from,
// and it cannot change without every passkey being registered again.
type RP struct {
	ID      string   // "approve.example.com": a domain, no scheme or port
	Name    string   // shown by the authenticator (default: ID)
	Origins []string // every origin the page runs at: "https://approve.example.com" (https, or http://localhost for development)
}

// Person is who is asking, as the host app's own authentication knows
// them: keypart has no login of its own. Config.Auth returns it for each
// HTTP request; the Go methods take it as an argument.
type Person struct {
	// Sub is the stable id of the person (an OIDC subject, a user id):
	// passkeys and wraps are keyed by it. Required.
	Sub string
	// Name is how decisions record them (trust.Decision.By).
	Name string
	// Owner: may make the owner's calls (split a key, sign a key list).
	Owner bool
	// MayAddPasskey: the host's word that this session may register a
	// passkey (it holds one tapped recently, or proved itself another
	// way). Without it a passkey is added only with an enrollment code.
	MayAddPasskey bool
	// Recent: the host's word that this session proved the person
	// recently (a tap, a TOTP code): needed to remove a passkey or forget
	// a wrap, which an unattended session must not be able to do.
	Recent bool
}

// Event is something that happened, for the host's log, metrics or
// notifications (Config.OnEvent). It never carries a secret.
type Event struct {
	Kind     string    // begin, unlocked, approved, signed, published, tested, failed, passkey.added, passkey.removed, wrap.made, wrap.forgotten, key.split
	At       time.Time // Config.Now's
	Ceremony string    `json:",omitempty"`
	Sub      string
	Name     string
	KeyID    string `json:",omitempty"`
	Request  string `json:",omitempty"`
	Detail   string `json:",omitempty"` // a failure's error, a passkey's name
}

// Config is what a host app gives New. The four stores, RP and Auth are
// required (New names a missing one); the rest has defaults.
type Config struct {
	// Keys holds the split keys and part 1. Required.
	Keys KeyStore
	// Passkeys holds each person's passkeys. Required.
	Passkeys PasskeyStore
	// Wraps holds the wrap secrets. Required.
	Wraps WrapStore
	// Enroll holds one-time enrollment codes (NewEnrollCode). Optional:
	// nil, and a passkey is added only when Person.MayAddPasskey.
	Enroll EnrollStore
	// RP is the WebAuthn relying party. Required: ID and at least one
	// origin.
	RP RP
	// Auth is who an HTTP request is from (Handler calls it for every
	// request, before reading the body). An error answers 401 with its
	// text. Required: keypart never guesses a person.
	Auth func(r *http.Request) (Person, error)
	// Now is the clock (default time.Now): ceremony expiry and every
	// recorded time. Tests inject one.
	Now func() time.Time
	// OnEvent, set, is called after each change, synchronously, outside
	// keypart's locks. It must not block for long.
	OnEvent func(Event)
	// TTL is a ceremony's life (default DefaultTTL).
	TTL time.Duration
	// MaxCeremonies bounds the ceremonies in progress (default
	// DefaultMaxCeremonies): a session spamming Begin cannot fill memory.
	MaxCeremonies int
}

// Keypart is a running keypart: its ceremonies in memory, its hooks.
type Keypart struct {
	cfg  Config
	auth atomic.Pointer[trust.Authority]
	rp   *relyingParty

	mu   sync.Mutex
	cers map[string]*ceremony
}

// New checks cfg and returns a Keypart. A missing required hook is an
// error naming the field.
func New(cfg Config) (*Keypart, error) {
	missing := func(f string) error { return fmt.Errorf("%w: keypart.New: Config.%s is required", ErrInvalid, f) }
	switch {
	case cfg.Keys == nil:
		return nil, missing("Keys (a KeyStore: NewFileStore or NewMemStore is one)")
	case cfg.Passkeys == nil:
		return nil, missing("Passkeys (a PasskeyStore: NewFileStore or NewMemStore is one)")
	case cfg.Wraps == nil:
		return nil, missing("Wraps (a WrapStore: NewFileStore or NewMemStore is one)")
	case cfg.RP.ID == "":
		return nil, missing("RP.ID (the WebAuthn relying party: your page's domain)")
	case len(cfg.RP.Origins) == 0:
		return nil, missing("RP.Origins (your page's origins: https://...)")
	case cfg.Auth == nil:
		return nil, missing("Auth (who an HTTP request is from: your session)")
	}
	for _, o := range cfg.RP.Origins {
		u, err := url.Parse(o)
		if err != nil || u.Host == "" || u.Path != "" || (u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "localhost")) {
			return nil, fmt.Errorf("%w: keypart.New: RP.Origins: %q is not an origin (https://host[:port], or http://localhost for development)", ErrInvalid, o)
		}
	}
	if cfg.RP.Name == "" {
		cfg.RP.Name = cfg.RP.ID
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.MaxCeremonies <= 0 {
		cfg.MaxCeremonies = DefaultMaxCeremonies
	}
	rp, err := newRelyingParty(cfg.RP)
	if err != nil {
		return nil, err
	}
	return &Keypart{cfg: cfg, rp: rp, cers: map[string]*ceremony{}}, nil
}

// Attach gives the Keypart the trust.Authority its ceremonies record
// approvals in: the one built with SigningKeys and Products. Until then
// every ceremony answers ErrNotAttached. Attaching again replaces it (a
// host that rebuilds its Authority after a split).
func (k *Keypart) Attach(a *trust.Authority) { k.auth.Store(a) }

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
	keys, err := k.cfg.Keys.Keys(ctx)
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

// ListKeys is every split key held, as anyone may see it (GET /keys).
func (k *Keypart) ListKeys(ctx context.Context) (KeysOut, error) {
	keys, err := k.cfg.Keys.Keys(ctx)
	if err != nil {
		return KeysOut{}, err
	}
	out := KeysOut{Keys: []KeyView{}}
	for _, h := range keys {
		out.Keys = append(out.Keys, viewOf(h))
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
	if k.cfg.Enroll == nil {
		return "", fmt.Errorf("%w: enrollment codes need Config.Enroll", ErrConflict)
	}
	return NewEnrollCode(ctx, k.cfg.Enroll, sub, ttl, k.cfg.Now())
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
	if k.cfg.OnEvent == nil {
		return
	}
	e.At = k.cfg.Now()
	k.cfg.OnEvent(e)
}
