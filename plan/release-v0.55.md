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

## Also in this release (no action)

- `trust pending` and the `request run` / `enroll` lines print each request's deadline ("waits until ...");
  `trust enroll --wait` waits until the request's own deadline, not a fixed 30 minutes.
