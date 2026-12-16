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
4. **`DialOptions.Conn`: Dial over any byte stream** (A6). `Conn func(ctx) (io.ReadWriteCloser, error)`, set, is
   the transport, called again for every reconnect; the stream is framed by `securelink.FrameConn` (server side:
   `Server.ServeConn(ctx, securelink.FrameConn(stream), nil)`), and the handshake still pins trust's key. `rawURL`
   only names trust in errors and may be `""` with `Conn` (without it, `""` is now refused up front). `PeerUID`
   refuses a stream that is not a credential-carrying socket. *Who:* dun (a relay channel or a pipe instead of a
   listener).
