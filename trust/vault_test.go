package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testIter = 1000 // the KDF's cost is not under test

func newVault(t *testing.T) (*Vault, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "vault")
	v, err := CreateVault(p, []byte("correct horse"), testIter, true)
	if err != nil {
		t.Fatal(err)
	}
	return v, p
}

func TestAVaultRoundTripsItsKeysSecretsTOTPAndHosts(t *testing.T) {
	v, p := newVault(t)
	seed := NewTOTPSeed()
	if err := v.Update(func(d *VaultData) error {
		d.Secrets["GITHUB"] = VaultSecret{Values: map[string]string{"token": "ghp-x"}}
		d.TOTP = &TOTPState{Seed: seed, LastStep: 7}
		d.Hosts = append(d.Hosts, HostRecord{Name: "hz", Pub: [32]byte{1}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	pub, lk := vSigning(v).Public(), v.LinkKey().PublicKey()
	v.Close()
	w, err := OpenVault(p, []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	d := w.Data()
	if d.Secrets["GITHUB"].Values["token"] != "ghp-x" || !bytes.Equal(d.TOTP.Seed, seed) || d.TOTP.LastStep != 7 || d.Hosts[0].Name != "hz" {
		t.Fatalf("%+v", d)
	}
	if !vSigning(w).Public().(ed25519.PublicKey).Equal(pub) || w.LinkKey().PublicKey() != lk {
		t.Fatal("the keys changed across a reopen")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestAVaultIsNeverOverwrittenByACreate(t *testing.T) {
	_, p := newVault(t)
	if _, err := CreateVault(p, []byte("other passphrase"), testIter, true); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if _, err := OpenVault(p, []byte("correct horse")); err != nil {
		t.Fatal("the first vault was damaged:", err)
	}
}

func TestAWeakKDFOrPassphraseIsRefusedOutsideTests(t *testing.T) {
	dir := t.TempDir()
	if _, err := CreateVault(filepath.Join(dir, "a"), []byte("correct horse"), MinIterations-1, false); err == nil {
		t.Fatal("under MinIterations")
	}
	if _, err := CreateVault(filepath.Join(dir, "b"), []byte("short"), MinIterations, false); err == nil {
		t.Fatal("a 5-character passphrase")
	}
}

func TestTheWrongPassphraseOpensNothing(t *testing.T) {
	_, p := newVault(t)
	if _, err := OpenVault(p, []byte("wrong horse")); !errors.Is(err, ErrBadPassphrase) {
		t.Fatal(err)
	}
}

func TestAVaultOthersCanReadIsRefusedBeforeThePassphraseIsTried(t *testing.T) {
	_, p := newVault(t)
	os.Chmod(p, 0o640)
	if _, err := OpenVault(p, []byte("correct horse")); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatal(err)
	}
	os.Chmod(p, 0o600)
	link := p + ".link"
	os.Symlink(p, link)
	if _, err := OpenVault(link, []byte("correct horse")); err == nil {
		t.Fatal("a symlink to the vault")
	}
}

// The header is bound as AAD: lowering the stored iteration count (to
// make a stolen file cheaper to attack, or to downgrade the next save)
// makes the file not decrypt at all.
func TestAnEditedHeaderMakesTheVaultNotDecrypt(t *testing.T) {
	_, p := newVault(t)
	b, _ := os.ReadFile(p)
	var f vaultFile
	json.Unmarshal(b, &f)
	for name, edit := range map[string]func(*vaultFile){
		"iterations": func(f *vaultFile) { f.Iter++ },
		"salt":       func(f *vaultFile) { f.Salt[0] ^= 1 },
		"ciphertext": func(f *vaultFile) { f.CT[0] ^= 1 },
	} {
		g := f
		g.Salt, g.CT = bytes.Clone(f.Salt), bytes.Clone(f.CT)
		edit(&g)
		out, _ := json.Marshal(g)
		q := filepath.Join(t.TempDir(), "v")
		os.WriteFile(q, out, 0o600)
		if _, err := OpenVault(q, []byte("correct horse")); err == nil {
			t.Errorf("%s edited: opened", name)
		}
	}
}

func TestAFailedUpdateChangesNeitherMemoryNorFile(t *testing.T) {
	v, p := newVault(t)
	before, _ := os.ReadFile(p)
	err := v.Update(func(d *VaultData) error {
		d.Secrets["X"] = VaultSecret{Values: map[string]string{"value": "x"}}
		return errors.New("no")
	})
	if err == nil || len(v.Data().Secrets) != 0 {
		t.Fatal("a refused update changed the vault")
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("a refused update rewrote the file")
	}
}

// RFC 6238 appendix B, SHA-1, cut to 6 digits.
func TestTOTPMatchesTheRFC6238Vectors(t *testing.T) {
	seed := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"} {
		if got := TOTPCode(seed, time.Unix(unix, 0)); got != want {
			t.Errorf("T=%d: %s, want %s", unix, got, want)
		}
	}
	u := OTPAuthURI(seed, "carl@hz")
	if !strings.HasPrefix(u, "otpauth://totp/trust:carl@hz?") || !strings.Contains(u, "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") || !strings.Contains(u, "period=30") {
		t.Fatal(u)
	}
}

func TestATOTPCodeIsAcceptedOncePerStep(t *testing.T) {
	st := &TOTPState{Seed: NewTOTPSeed()}
	now := time.Unix(1_800_000_000, 0)
	code := TOTPCode(st.Seed, now)
	if err := VerifyTOTP(st, code, now); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTOTP(st, code, now.Add(10*time.Second)); !errors.Is(err, ErrCodeReplayed) {
		t.Fatalf("the same code within 30s: %v", err)
	}
	// The previous step's code (still in the ±1 window) is older than the
	// accepted one: replayed too.
	if err := VerifyTOTP(st, TOTPCode(st.Seed, now.Add(-TOTPStep)), now); !errors.Is(err, ErrCodeReplayed) {
		t.Fatalf("an older step's code: %v", err)
	}
	if err := VerifyTOTP(st, TOTPCode(st.Seed, now.Add(TOTPStep)), now.Add(TOTPStep)); err != nil {
		t.Fatalf("the next step's code: %v", err)
	}
	if err := VerifyTOTP(st, TOTPCode(st.Seed, now.Add(-10*TOTPStep)), now.Add(10*TOTPStep)); !errors.Is(err, ErrBadCode) {
		t.Fatalf("a code from minutes ago: %v", err)
	}
}

func TestTheLimiterLocksOutAfterFailuresAndReopensAfterTheLockout(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	l := &Limiter{Max: 3, Window: time.Minute, Lockout: 10 * time.Minute, Now: c.now}
	fail := func() {
		t.Helper()
		a, err := l.Allow()
		if err != nil {
			t.Fatal(err)
		}
		a.Fail()
	}
	fail()
	fail()
	c.add(2 * time.Minute) // both out of the window
	fail()
	if a, err := l.Allow(); err != nil {
		t.Fatal("failures outside the window counted:", err)
	} else {
		a.Release()
	}
	fail()
	fail()
	if _, err := l.Allow(); !errors.Is(err, ErrLockedOut) {
		t.Fatal(err)
	}
	c.add(9 * time.Minute)
	if _, err := l.Allow(); !errors.Is(err, ErrLockedOut) {
		t.Fatal("reopened early")
	}
	c.add(2 * time.Minute)
	if _, err := l.Allow(); err != nil {
		t.Fatal(err)
	}
}

func TestAnAttemptInFlightCountsAsAFailureSoConcurrentGuessesCannotOutrunTheLockout(t *testing.T) {
	l := &Limiter{Max: 5}
	var held []*Attempt
	for range 5 {
		a, err := l.Allow()
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, a)
	}
	if _, err := l.Allow(); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("a 6th attempt while 5 are in flight: %v", err)
	}
	held[0].Release()
	held[0].Fail() // settled already: no effect
	a, err := l.Allow()
	if err != nil {
		t.Fatal("a released slot was not freed:", err)
	}
	a.Release()
	for _, a := range held[1:] {
		a.Release()
	}
}

// 200 concurrent wrong passphrases: at most Max reach the KDF. Before the
// reservation every one of them did (secreview-3 H2).
func TestTwoHundredConcurrentUnlocksReachTheKDFAtMostLimitTimes(t *testing.T) {
	vp := filepath.Join(t.TempDir(), "vault")
	v, err := CreateVault(vp, []byte("correct horse"), testIter, true)
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	ag := &Agent{VaultPath: vp}
	var guesses, other atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			switch err := ag.Unlock([]byte("wrong guess"), "", [32]byte{1}); {
			case errors.Is(err, ErrBadPassphrase):
				guesses.Add(1)
			case errors.Is(err, ErrLockedOut):
			default:
				other.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if g := guesses.Load(); g > 5 || g == 0 {
		t.Fatalf("%d passphrase guesses reached the KDF (limit 5)", g)
	}
	if other.Load() != 0 {
		t.Fatalf("%d unexpected errors", other.Load())
	}
	if err := ag.Unlock([]byte("correct horse"), "", [32]byte{1}); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("after the lockout, the right passphrase: %v", err)
	}
}

// The same for approval codes: 200 concurrent codes, at most Max checked.
func TestTwoHundredConcurrentApprovalCodesAreCheckedAtMostLimitTimes(t *testing.T) {
	vp := filepath.Join(t.TempDir(), "vault")
	v, err := CreateVault(vp, []byte("correct horse"), testIter, true)
	if err != nil {
		t.Fatal(err)
	}
	seed := NewTOTPSeed()
	v.Update(func(d *VaultData) error { d.TOTP = &TOTPState{Seed: seed}; return nil })
	v.Close()
	ag := &Agent{VaultPath: vp}
	if err := ag.Unlock([]byte("correct horse"), TOTPCode(seed, time.Now()), [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	good := TOTPCode(seed, time.Now())
	bad := "000000"
	if bad == good {
		bad = "000001"
	}
	var checked atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := ag.fresh(bad); errors.Is(err, ErrBadCode) || errors.Is(err, ErrCodeReplayed) {
				checked.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if c := checked.Load(); c > 5 || c == 0 {
		t.Fatalf("%d codes checked against the seed (limit 5)", c)
	}
}

func TestAPolicyFileNeverStandsForEnrollmentAndRefusesFirst(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "p.json")
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	if _, err := LoadPolicy(write(`{"standing":[{"kind":"enroll"}]}`)); err == nil {
		t.Fatal("a standing enrollment rule loaded")
	}
	if _, err := LoadPolicy(write(`{"standing":[{"ref":"X"}]}`)); err == nil {
		t.Fatal("a standing rule with no kind loaded")
	}
	if _, err := LoadPolicy(write(`{"standin":[]}`)); err == nil {
		t.Fatal("a misspelled field loaded")
	}
	p, err := LoadPolicy(write(`{"standing":[{"kind":"secret","ref":"GITHUB*","host":"hz"}],"refuse":[{"kind":"run","run_as":"root","reason":"not here"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	hz := HostRequester(HostRecord{Name: "hz"})
	if _, ok := p.Standing(t.Context(), Request{Kind: KindSecret, Ref: "GITHUB/token", Requester: hz}); !ok {
		t.Fatal("the standing rule did not match")
	}
	if _, ok := p.Standing(t.Context(), Request{Kind: KindSecret, Ref: "GITHUB/token", Requester: tokenReq(t, ViaProposer, "1", "hz")}); ok {
		t.Fatal("a token named hz matched a host rule")
	}
	if err := p.Askable(t.Context(), Request{Kind: KindRun, Run: &RunSpec{RunAs: "root"}}); err == nil || err.Error() != "not here" {
		t.Fatal(err)
	}
	if !p.NeedsFresh(t.Context(), Request{Kind: KindSecret}) {
		t.Fatal("a policy with no fresh block approved a secret with no code")
	}
}

func TestAVaultHasADistinctGrantKeyAndAPreSplitVaultGainsOneOnOpen(t *testing.T) {
	v, p := newVault(t)
	sk, gk := vSigning(v), vGrant(v)
	if sk.Public().(ed25519.PublicKey).Equal(gk.Public()) {
		t.Fatal("a new vault's grant key is its permit key")
	}
	// A vault from before the split: no grant seed.
	if err := v.Update(func(d *VaultData) error { d.GrantSeed = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	v.Close()
	w, err := OpenVault(p, []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	g1 := vGrant(w).Public().(ed25519.PublicKey)
	if g1.Equal(sk.Public()) || !bytes.Equal(w.Data().GrantSeed, grantSeedFor(sk.Seed())) {
		t.Fatal("the migration's grant key is not the derived one, or is the permit key")
	}
	w.Close()
	x, err := OpenVault(p, []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	if !vGrant(x).Public().(ed25519.PublicKey).Equal(g1) {
		t.Fatal("the migrated grant key moved across a reopen")
	}
}

func vSigning(v *Vault) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(v.Data().SigningSeed) }
func vGrant(v *Vault) ed25519.PrivateKey   { return ed25519.NewKeyFromSeed(v.Data().GrantSeed) }

func TestTheVaultsDefaultKeysSignWhatTheyDidBeforeScopes(t *testing.T) {
	v, _ := newVault(t)
	ks := v.SigningKeys()
	if len(ks) != 2 || !ks[0].Signer.Public().(ed25519.PublicKey).Equal(vGrant(v).Public()) ||
		!ks[1].Signer.Public().(ed25519.PublicKey).Equal(vSigning(v).Public()) {
		t.Fatal("the vault's keys")
	}
	if ks[0].Scope.String() != `{"allow":[{"kind":"run"}]}` ||
		ks[1].Scope.String() != `{"allow":[{"kind":"permit"},{"kind":"profile"},{"kind":"proposal"}]}` {
		t.Fatalf("%s %s", ks[0].Scope, ks[1].Scope)
	}
	// The domains match the scopes: the run key signs no permit body.
	if _, err := ks[0].Signer.Sign(nil, []byte(DomainPermit+"{}"), nil); err == nil {
		t.Fatal("the run key signed a permit's domain")
	}
}
