# agentkit v0.55.0: release notes (DRAFT, 2026-12-27)

Started after v0.54.0 (not tagged when this was started). Items are added as work lands on `dev`.

## 0. Call-outs: what a consumer must act on

1. **A request waits per kind, as the requester asks, up to a cap** (trust, docs/trust.md "How long a request
   waits"; asked by iodesystems/trust, approved by Carl). *Behaviour change:* with no hook set, a sign request now
   waits 7 days (cap 30), an enrollment or replacement 24 hours (cap 7 days), every other kind 30 minutes as before
   (cap 30 minutes). *Breaking:* `Hooks.PendingTTL` is gone; `Hooks.PendingTTLFor func(k Kind) (def, ceiling
   time.Duration)` replaces it (nil, or a 0: the package's table, `DefaultPendingTTL`; a negative or a default past
   its cap is refused by `NewAuthority`). Every ask struct has `ExpiresIn trust.Seconds` (wire `expires_in`, whole
   seconds); `Authority.Enroll` and `Client.Enroll` take a trailing `expiresIn time.Duration`. An ask past the cap
   is refused with `ErrExpiryTooLong` (also `ErrInvalid`; wire kind `expiry_too_long`, 400), never cut. *Do:*
   replace `PendingTTL: d` with `PendingTTLFor` (`func(Kind) (time.Duration, time.Duration) { return d, d }` keeps
   one wait for every kind, as before; return both values: a 0 is the PACKAGE's value for that one, so `return 5 *
   time.Minute, 0` for a run is a 5m default with the package's 30m cap, and a requester may ask for six times
   what the embedder probably meant); add `, 0` to `Enroll` calls; show `ErrExpiryTooLong` to a requester as "ask
   for less". *Who:* iodesystems/trust (sets `PendingTTL: s.ttl`, "runs and signing requests alike": now per kind),
   dun (`internal/hosttrust` sets `PendingTTL: 30m`: drop it to take the new defaults, or keep 30m everywhere as
   above).
2. **A `Trust.Sign` with no ctx deadline may now block for 7 days** (trust, `loop.go` `askLoop`). *Behaviour
   change:* the loop has no bound of its own; it waits while the request waits, and a sign request's default wait
   went from 30m to 7 days. *Do:* put a deadline on the ctx of every `Sign` (embedded `Authority.Host`, `Client.Sign`),
   or file and fetch (`Client.AskSign`, then `ClaimSign`). *Who:* dun, iodesystems/trust, any `Sign` caller.
3. **An agent older than v0.55 ignores `expires_in` without a word** (trust). Its decode accepts unknown fields, so
   a new client asking `--expires-in 7d` (or `trust-sign request --no-wait`, then `--fetch` days later) against an
   old agent gets the old 30 minutes, no error, and the fetch finds it expired. *Do:* upgrade the agent (or the
   embedding trust) before relying on long waits. *Who:* anyone running new clients against an old `trust serve`
   or iodesystems/trust.
4. **An enrollment name can be squatted for 24 hours by default, up to 7 days** (was 30 minutes). *Behaviour
   change:* this follows from Carl's decision on enrollment waits (24h default, 7d cap, entry 1): an unenrolled
   key on a link with `AllowEnroll` holds a name, and one of the `MaxPendingEnrolls` slots, for that long. A
   squatter gains nothing by holding it: approval is by key fingerprint (`View.Enroll`, `trust pending`), and the
   squatter's is not the host's; deny it to free the name. *Do:* nothing, or set a shorter enroll wait with
   `PendingTTLFor` where the link is open to many. *Who:* embedders with `AllowEnroll` (iodesystems/trust).
5. **`Authority.Extend(ctx, id, d, by)`: an approver gives a waiting request longer** (additive). Until now+d, at
   most the kind's cap from the filing; one CAS `Store.Update` that settles the deadline first (an expired request
   is not revived: `ErrExpired`); a decided one `ErrConflict`, a final one `ErrGone`; audited `extend` with the new
   `Event.Expires` (also set on `asked`). Local agent: `request.extend` (`ExtendParams{ID, ExpiresIn}`), owner only;
   `trust extend ID DURATION`. *Do:* an approval page offers it beside Approve/Deny (iodesystems/trust's planned
   Extend button). *Who:* iodesystems/trust.
6. **`Hooks.URL` is told the kind** (trust). *Breaking:* `URL func(id string) string` is now `URL func(id string,
   k Kind) string`. *Do:* add the parameter; an embedder whose page shows an enrollment at `?host=ID` and a run at
   `?run=ID` switches on it. *Who:* iodesystems/trust (`URL: func(id string) string { return s.link("run", id) }`).
7. **File a sign request and exit, fetch it later** (trust-sign, nested module `trust/minisign`; additive).
   `trust-sign request --no-wait` prints the id on stdout and exits 0; `--fetch ID` claims once without waiting:
   0 written, **5 still waiting** (new for trust-sign, the same code as `trust`'s), 3/6 denied, 4 expired;
   `--expires-in D` (90m, 36h, 7d: `trust.ParseExpiresIn`). `Client.AskSign` is the one-round ask behind it.
   `trust request run` and `trust enroll` take `--expires-in`; both already filed and exited (`trust status ID`
   fetches). *Do:* a release job that waited in `trust-sign request` can file with `--no-wait` and fetch in a later
   step. *Who:* iodesystems/trust (`trust sign --no-wait` / `--fetch`, until agentkit's client replaces trust's),
   release scripts.

8. **`llm.RepetitionGuard` also cuts by elapsed time: on by default** (aw4, d81f6c9 / 72aaa11 / e30dd17, landed on
   `main` 12-25 and merged into `dev` after v0.54.0). A periodic suffix (MinReps and MinPeriod still apply) that
   persists for `RepetitionGuard.MaxElapsed` (default 60s) is cut without waiting for `MinSpan` bytes; the clock is
   per channel and resets when the period changes or the suffix stops being periodic. Measured motive: a slow
   stream repeating a 64-byte unit ran 20m41s (277,622 characters) before the volume bound. New fields
   `MaxElapsed`, `Clock` (tests). *Behaviour change:* a slow model that emits a legitimately periodic tail for a
   minute (a long table of near-identical rows below `MinSpan`) is now cut and re-prompted. *Do:* set a larger
   `MaxElapsed` if a host streams slow periodic output on purpose. *Who:* every `llm` streaming caller (dun, aw4).

9. **Every approval a person makes needs a fresh TOTP code AND the request's fingerprint, by default** (trust, Carl
   2026-12-27: safe defaults, each one switchable; docs/trust.md "The safe setup"). *Behaviour change, and it
   REFUSES:* a local agent with no policy file, or one without `require_totp`, approved anything its owner key asked;
   now `agent.decide`, `sign.signed` and `request.approve_signed` refuse an Approve with no code (`ErrNeedFresh`),
   with a code but not the fingerprint (`ErrFingerprint`, wire `bad_fingerprint`), and, **on a vault with no TOTP
   seed, every one of them** (`ErrNoTOTP`, wire `no_totp`, naming `trust totp enroll` and the opt-out). Classes:
   `root_run`, `run`, `grant`, `permit`, `sign`, `enroll`, `replace`, `proposal`, `secret`; standing rules still
   approve with no code. *Breaking:* `PolicyFile.RequireTOTP` / `"require_totp"` are gone (a policy file that sets
   it no longer loads: unknown field); the policy is `"fresh": {"no_code": [CLASS...], "code_only": false}`.
   `totp.enroll` needs `Passphrase` (the first seed too); `secret.get` needs `Passphrase` while secrets need a code
   (`ErrNeedPassphrase`, wire `need_passphrase`). For an embedder: a fresh approval through ANY Policy must now carry
   `Decision.Fingerprint` (the request's: `Request.Fingerprint`, also on `Pending`, `View`, `Event`) unless the
   Policy implements `CodeOnlyPolicy`; `View.Fresh` says what an approval needs. *Do:* enroll a seed (`trust totp
   enroll`) before upgrading an agent, or opt classes out in the policy (`"no_code": [...]`, with what that gives
   up); script `trust decide` with `"CODE FINGERPRINT"` on stdin; replace `require_totp` (true: delete it, it is
   the default now; false: `"no_code"` listing every class you approve without a code); an approval UI shows
   `View.Fingerprint` beside the request and passes it back as `Decision.Fingerprint`. *Who:* every local-agent
   user; dun (`internal/hosttrust`: `NeedsFresh` true and `Decision{Fresh: true}` with no Fingerprint is now
   `ErrFingerprint`: pass the request's, or implement `CodeOnly` for its passkey ceremony); iodesystems/trust's
   pages; keypart (done here: the ceremony passes the request's).
10. **The local agent can run as a user of its own** (trust, additive). `Agent.RequesterUIDs` / agent.json
   `requester_uids` admit those uids through SO_PEERCRED; the socket is then 0666 in a 0755 directory only the
   agent's user writes (`MakeSharedDir`, `CheckSharedDir`). The CLI's `--agent-user` / `TRUST_AGENT_USER` names the
   agent's user (it then checks that user's directory and uid). `trust serve` warns once at startup when it serves
   its own uid (`same_user_ok` / `--same-user-ok` silences it). On Linux the agent is non-dumpable from `Listen`
   (`PR_SET_DUMPABLE` 0), always. *Do:* nothing; the separate-user setup is in docs/trust.md. *Who:* local-agent
   users with an AI agent on the machine.

11. **`Authority.View` takes a ctx; `Authority.FreshNeed(ctx, r)`; `ErrFingerprint` is short** (trust, rc.2, dun's
   findings on rc.1). *Breaking:* `View(r)` is `View(ctx, r)`: the Policy (`NeedsFresh`, `CodeOnly`) and
   `Hosts.LookupName` now run under the caller's ctx, not `context.Background()`. `FreshNeed(ctx, r)` returns what
   `View.Fresh` would (`""`, `FreshCodeOnly`, `FreshCodeAndFingerprint`) from the Policy alone, with no host
   lookup. `ErrFingerprint`'s text is now "trust: the fingerprint does not match this request"; the `trust decide`
   CLI adds what to paste (`123456 FINGERPRINT`), so an embedder words its own. *Do:* pass a ctx to `View`; use
   `FreshNeed` to label an approval prompt. *Who:* dun, iodesystems/trust.
   **keypart reads the fingerprint from the request itself** (`trust/keypart` ceremony `Begin`): the one place an
   approver does what call-out 9 tells an embedder not to. It is sound only because keypart's approval is bound by
   construction: the challenge the person's device signs commits to the bytes drafted for that request (keypart
   checks the signature before it decides), so no proof can be redirected to another request. An embedder without such a binding must
   pass the fingerprint the PERSON gave, never `Request.Fingerprint`.

## Also in this release (no action)

- `trust pending` and the `request run` / `enroll` lines print each request's deadline ("waits until ...");
  `trust enroll --wait` waits until the request's own deadline, not a fixed 30 minutes.
- `trust pending` leads each request with `[FINGERPRINT]`; `trust decide ID approve` prints the request before it
  asks for the code; the agent's notice line carries the fingerprint; `trust unlock` says when no seed is enrolled.
