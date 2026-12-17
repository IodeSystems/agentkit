# agentkit v0.53.0: release notes (DRAFT, 2026-12-16)

Started after v0.52.0 (b27060b). Items are added as work lands on `dev`.

## 0. Call-outs: what a consumer must act on

Entries below are from branch `trust-gaps-lib` (phase A of the keypart design: dun's trust gaps A1, A2, A3, A6).
Each is self-contained; another branch's entries may be merged beside them.

1. **A decision reason that looks like a key is refused: `trust.LooksSecret`, `CheckDecisionReason`,
   `ErrReasonSecret`** (A1). A decision's reason reaches the requester word for word, so a reason holding
   `trust-part-v1.`, `minisign secret key` / `minisign encrypted secret key`, or a 40+ character base64 run mixing
   upper and lower case is refused before anything is recorded, in `Decide`, `Signed`, `Draft`, `ApproveSigned`,
   and the agent's `agent.decide` / `sign.signed` / `request.approve_signed` (before the TOTP code is spent). The
   error is `ErrInvalid` too (wire kind `reason_secret`, 400) and does not repeat the text. Rules and shared vectors
   (`trust/testdata/looks-secret-vectors.json`) are iodesystems/trust's. Ask reasons are NOT checked (they go to
   the approver, not out). *Behaviour change:* a reason with a long mixed-case token (a JWT quoted as an example)
   is now refused; the error says to rephrase. *Who:* dun's desk, iodesystems/trust (can call `trust.LooksSecret`
   instead of its own copy), any page that posts decisions: show `reason_secret` as "this looks like a key".
2. **`Decision.Key` chooses the signing key; `KeyListDraft` takes a signer** (A2). `Decision.Key` (a key id)
   names the key that signs an approval of a run or a proposal: exactly that key, or `ErrNoKey` (not trust's, its
   scope does not cover the ask, not pinned in force by the published key list, external for a server-only kind);
   never a fallback. Empty is today's pick. The canon names the key, so `ApproveSigned` must get the same `Key` as
   the `Draft` (else `ErrDraftStale`). A proposal's key is fixed at the ask: another `Key` is `ErrInvalid`; a `Key`
   on a Deny, a Resubmit or any other kind is `ErrInvalid`. **Breaking (signature):**
   `Authority.KeyListDraft(ctx, keys, signer string)` and `Client.KeyListDraft(ctx, keys, signer string)` (pass
   `""` for the old behaviour). Wire: `DraftParams.Key`, `ApproveSignedParams.Key`, `DecideParams.Key`,
   `trust.keylist.draft {keys, key?}`. *Who:* dun (`internal/hosttrust/service.go` Draft call: pass the device's key
   id on the Decision, and the SAME Decision to ApproveSigned), cmd/trust callers of `KeyListDraft`.
3. **`trust.NewFileStore(path)` and `trust.NewFileRotation(path)`: durable stores on one file** (A3). `MemStore`'s
   semantics (a conformance suite runs both), every change saved before it returns (JSON, 0600, atomic write), a
   failed save changes nothing. One process per file: an exclusive flock on `path.lock` held until `Close`; a second
   opener is `ErrStoreBusy` (refused, not queued). A damaged file is refused at open and left as it is; a missing one
   is created empty. Unix only. *Internal change:* `MemStore` and the in-memory rotation store now apply each change
   through one `commit` (no behaviour change; the conformance suite guards it). *Who:* dun (replace its own store
   with `NewFileStore`, and set `Hooks.Rotation` to `NewFileRotation` if it publishes key lists).
   **Migration and inspection** (branch `trust-gaps-lib-2`, after dun's check): `MemStore.Import(ctx, []Request)`
   (so `FileStore.Import`) seeds an EMPTY store, all or nothing, in one save, keeping each `Version`. It is
   idempotent (branch `trust-import-idem`): a store already holding EXACTLY those requests (same ids, same JSON as
   Import stores them, Version normalised) answers nil and writes nothing, so a crash between Import and removing
   the old file is safe to retry; any other non-empty store, a request decided since the import included, is
   `ErrConflict`, never overwritten; a dangling `resubmit_of` / missing or repeated id `ErrInvalid`. Rotation state needs no
   import (dun's was in memory; trust re-records its pins at start). `OpenFileStoreReadOnly(path)` reads the file
   with NO lock while the owner holds its own (writeAtomic renames, so a read sees a whole save); each `Get`/`List`
   reads the file again (no snapshot); every change is `ErrReadOnly` (also `ErrForbidden`). *Do (dun):* open with
   `NewFileStore`, `Import` the old `internal/hosttrust` file's requests (a JSON array of `trust.Request`), then
   remove that file; use `OpenFileStoreReadOnly` in inspection commands.
4. **`DialOptions.Conn`: Dial over any transport** (A6; reshaped on branch `trust-gaps-lib-2` after dun's check).
   `Conn func(ctx) (securelink.Conn, error)`, set, is the transport, called again for every reconnect. It is
   message-framed, the shape `Server.ServeConn` takes: a message transport (dun's relay) is passed as it is; a byte
   stream is wrapped by the caller with `securelink.FrameConn`. The handshake still pins trust's key. `rawURL` only
   names trust in errors and may be `""` with `Conn` (without it, `""` is now refused up front). `PeerUID` with
   `Conn` is `ErrInvalid` at Dial (no socket to ask; check your own before returning the Conn). *Who:* dun (its
   relay channel, with no listener of trust's own).
- **`trust.ExecConfig`: exec-link.json is a type in package trust** (branch `trust-gaps-exec`; dun gap 3).
  `ExecConfig` and `ExecAllow` moved from cmd/trust into trust/execconfig.go, with `trust.ParseExecConfig(b)`
  (strict, `DisallowUnknownFields`, one JSON value, no defaults), `(*ExecConfig).Defaults(hostname)` (the same
  defaults exec fills; reads nothing of the machine, names from the hostname given) and
  `(ExecConfig).Validate(trust.ExecValidation{Hostname, RequireQueue})` (url, trust_link a 32-byte hex key, the
  pin shape, timeout, names, queue, allow). Validate checks a COPY with `Defaults(Hostname)` applied and never
  changes the config, so a writer validates the file it writes with the defaults left out, before or after
  Defaults alike. `RequireQueue: true` refuses a config with no `queue` (for a host driven by `--drain`/`--watch`,
  which refuse one as root); the zero value accepts it (sudo-only).
  `ExecAllow.Validate`/`Check`, `ExecConfig.PinsShape`/`KeyListPath` and the `ExecDefault*` constants are exported.
  The JSON is unchanged. *Behaviour change:* exec now refuses AT LOAD a `trust_link` that is not 64 hex characters
  and a `timeout` that is not a positive duration (before, the config loaded and the first grant failed), and
  that includes `trust exec --init`. *Do (dun):* replace `hosttrust.ExecLink` with `trust.ExecConfig`, and check
  the file it writes with `ParseExecConfig` + `Validate(trust.ExecValidation{Hostname: host, RequireQueue: true})`
  before root installs it (no Defaults call needed; keep the defaults out of the file). *Who:* dun;
  anyone that writes exec-link.json.
- **`trust exec --init --json`** (dun gap 4). Prints one `trust.ExecInit` object on one line:
  `{"host_key","host","names","link_key","fingerprint","queue"}` (`host_key` is the key file's path; `queue`
  omitted when exec-link.json names none). The text form on stdout is unchanged; with no queue, either form adds
  one notice line on stderr (exit 0). *Do (dun):* parse the object instead of "host …, link key …". *Who:* dun's setup.
- **`trust exec --drain DIR` and `--watch DIR`: a root-side claimer with no sudo caller** (dun gap 5).
  An entry is a file in DIR named by the grant id (`[0-9a-f]{16,64}`), empty or holding that id, at most 128
  bytes; dun's gateway already writes that. exec checks each (Lstat regular, `O_NOFOLLOW|O_NONBLOCK`, fstat the
  same file, the cap), REMOVES it, then runs it through the same execGrant as `sudo trust exec ID`; refused
  entries are removed as well (a non-empty directory is left). `--drain` exits after a pass that removes
  nothing; `--watch` loops (inotify on Linux, a 2s poll elsewhere) until SIGTERM. Exit 0 however the runs went,
  2 when the queue is refused; `--json` prints one outcome object a line. New exec-link.json field **`queue`**
  (absolute path): as root, DIR must be it (sudo's caller cannot point exec at /etc); DIR must be root's, not a
  link, not world-writable, root's all the way up (dun's `root:USER 1730` passes). *Do (dun):* add `"queue"` to
  the exec-link.json the setup writes, and set the path unit's service to `ExecStart=/usr/local/bin/trust exec
  --drain QUEUE` (or a long-running `--watch QUEUE` service), dropping trust-drain.sh. The drain script's checks
  are a subset of exec's. *Who:* dun. `--serve` is deferred (plan/plan.md).
- **`ProfileStamp.Ref()`, `VerifyStamp`, typed ref refusals** (branch `isolation-profile-gaps`; dun profile gap 2).
  `Ref()` is `name@revision` (what `ParseProfileRef`/`LookupProfile` read back). `VerifyStamp(s)` recomputes the
  hash of `s.Name` at `s.Revision` here (16 hex of sha256 over the revision's canonical JSON: its tables, the
  syscall preset of the same name, and from v0.51 its item vocabulary) and refuses a mismatch
  (`*ProfileHashError{Stamp, Want}`, `ErrProfileHashMismatch`); an empty revision is refused, not read as this
  release's. *Behaviour change:* `ParseProfileRef` and `LookupProfile` now return `*ProfileRefError` matching
  `ErrUnknownProfile` or `ErrUnknownProfileRevision` (same text as before); both cross a host link typed. *Do
  (dun):* replace `isoprofile.Verify` and `Ref` with `VerifyStamp` and `Stamp.Ref()`. *Who:* dun.
- **`isolation.CompareProfiles(a, b) (ProfileComparison, error)`** (branch `isolation-profile-gaps`; dun profile gap
  1). Per dimension (`Dimensions`, in `ProfileDimensions` order): `Direction` (`DirectionLoosen`,
  `DirectionTighten`, `DirectionSame`, the strings the update labels already use), `Loosened`/`Tightened` items;
  `Loosens`/`Tightens` overall; `Dimension(name)`, `LoosenedDimensions()`. By content, not the ladder:
  `balanced@v0.50 -> balanced@v0.51` is `same` everywhere. Symmetric by construction. The zero `ProfileStamp` is
  no profile, the loosest (what a Spec with no Profile resolves to; there is no host default): it allows every
  item and lacks the never-negotiable rules, so moving to it loosens every dimension the old profile denies
  something in plus filesystem, syscalls and secrets (from open: only those three), and moving from it loosens
  nothing. Any other stamp is verified first (an unknown name, revision or hash, or a partly set stamp, is the
  error above). *Internal change:* the per-item loop is now one
  (`itemChanges`, used by the update's labels too), and `syscallChanges` also marks a differing filter default as
  the item `default` (a live update never changes it, so no label changes). *Do (dun):* replace
  `isoprofile.Direction`'s rule "two revisions of one name count as a loosening" with `CompareProfiles(...).Loosens`,
  and drop the special case for None (pass `isoprofile.None`, the zero stamp, as is). *Who:* dun.
- **`HostPolicy.MinimumProfiles []string`: the host's floors** (branches `isolation-profile-gaps` and `-2`; dun
  profile gap 3). Refs (`"balanced"`, `"balanced@v0.50"`), checked at `NewLocalHost` (`*ProfileRefError` otherwise,
  naming the index). A box must be at least as tight as EVERY entry: two minimums (a system's and a host's) need
  not be ordered, so the list is not reduced to one. Every box's whole resolution (all layers, the Spec's reasons,
  its filter's preset and mode) is compared with each entry's tables (`CompareProfiles`' logic): looser than any is
  `*ProfileFloorError{Profile, Breaches []ProfileFloorBreach{Minimum, Dimensions}, Where}` (`ErrDenied`; crosses a
  link typed; `Minimums()`, `LoosenedDimensions()`), at Acquire/Resolve (so a `MoveWorkspace`'s new box, the old
  box running on, and a fleet member's boxes), at `UpdateProfile` (after `box.profile`, before any loosening op,
  and again on an approver's `Decision.Layers`), and at `UpdateSyscalls` (a call a minimum denies beyond what the
  box's profile runs, or observe; on the asked and on the stored policy). The host owner's own update, an honoured
  trust grant and a fleet approver's Allow are refused alike: trust is never asked. *Behaviour change (only when
  set):* a Spec with no profile is refused (it is the loosest, and breaks every entry); a host layer
  (`HostPolicy.Profiles`) that loosens a profile below a minimum makes that profile's boxes refused. Empty is no
  floor. A box adopted by a handover successor is not re-judged. *Do (dun):* set `MinimumProfiles` to the system's
  and the host's minimums (both, not the stricter: there may be none) instead of checking them in dun; show each
  breach's minimum and dimensions. *Who:* dun, aw4 (opt-in), any host that wants a floor.
