# agentkit v0.56: release notes (DRAFT, 2026-12-31)

## 0. Call-outs: what a consumer must act on

1. **exec-link.json `connect_to`: dial a tunnel, keep trust's name** (`trust.ExecConfig.ConnectTo`, cmd/trust
   `execDialOptions`; for Redline's production host, which reaches trust only through an agent's `ssh -R`).
   `"connect_to": "127.0.0.1:18443"` changes only the TCP address exec dials (first dial and every reconnect),
   like curl `--connect-to`. The url still names trust for SNI, the certificate check and the Host header. The
   host must be a literal IP or `localhost`, beside a `ws(s)://` url; `Validate` refuses anything else.
   *Behaviour change:* none without the field; it is a new field, so an older exec refuses a file that has it
   (`DisallowUnknownFields`). *Do:* nothing unless a host needs a tunnel; then update exec before the file.
   *Who:* `trust exec` hosts, and anyone writing exec-link.json with `trust.ExecConfig` (dun's setup).
   docs/trust.md "Reaching trust through a tunnel".

2. **Sealed run secrets** (trust/sealed.go; for iodesystems/trust, whose approver page seals each run
   secret to the target host's link key). `trust.SealSecret`/`OpenSecret` (HPKE X25519/HKDF-SHA256/AES-256-GCM,
   info = aad binding key id, name and version; `trust/testdata/sealed-vectors.json` is the JS side's contract).
   An optional `trust.SealedSecretStore` on `Hooks.Secrets` hands ClaimRun a box per run secret
   (`RunClaim.Sealed`, checked to name the claiming host's key); `ErrSecretNotSealed` falls back to plaintext
   `Get`; `*SealedToOldKeyError` and any other error fail the claim, the grant stays approved. exec opens every box
   with its host key before the used record, sets it as `TRUST_SECRET_<NAME>` (masked), and reports
   `LiftResult.SecretVersions`, which the Authority checks (run's names, <= 64 bytes) and records in the
   `finished` event (`Event.SecretVersions`). `View` gains `host_keys` for a run and `replace_key` for a
   replacement, plus a warning per run secret with no box for the target; `HostRecord.PreviousKeyID` is set by a
   replacement's Enroll. *Behaviour change:* none unless the embedder's SecretStore implements `GetSealed`; with it,
   runs carry boxes instead of values. A report with `secret_versions` naming a secret the run lacks is now
   refused (`ErrInvalid`). *Older exec: fails closed.* The new exec says on its claim that it opens boxes (wire `run.claim`
   `"sealed": true`, `trust.ClaimOptions{OpenSealed}`); a claim without it is never handed a box, and a run with a
   sealed secret is refused (`ErrConflict`, "update trust exec on HOST"), nothing spent, the run still claimable.
   Without this, an exec before v0.56 handed only boxes would take the claim for the old valueless one and run
   with whatever `secrets_dir` held, unversioned, reporting success. *API change:* `Authority.ClaimRun` takes a
   `ClaimOptions` (pass `{OpenSealed: true}` only for a claimer that opens boxes); `Client.ClaimRun` sends it.
   Update exec on a host before
   sealing secrets for it. *Who:* `trust exec` hosts, embedders of the Authority (iodesystems/trust,
   dun), any page reading `View`. docs/trust.md "Sealed run secrets".

3. **Exec versions and a claim policy** (trust/version.go; for iodesystems/trust, whose policy lets an
   unsupported exec claim exactly its update run). `trust.ExecVersion` ("v0.56.0-dev"; the exact tag on a tagged
   commit, `<tag>-dev` after; cmd/trust's `version`, overridable by `-ldflags "-X main.version=..."`, never
   ReadBuildInfo). `trust.ExecInfo{Version, Arch}` rides on wire `run.claim` and `host.enroll` as `"exec"`
   (`DialOptions.Exec`, which exec and `trust enroll` set; absent = an exec before v0.56 = `ExecInfo{}`).
   `HostRecord.Exec` (`json:"exec,omitzero"`) is set by Enroll; `HostKeyView.Exec` shows it.
   `Hooks.ClaimPolicy(ctx, host, exec, run) error` runs after the run is checked to be the host's and approved,
   before any secret read or state change; its error is the new sentinel `ErrUnsupportedExec` (wire
   `unsupported_exec`, 426) with the hook's text, audited `claim_refused`, nothing spent, the run still
   claimable. Not called for `ClaimRunVouched`. docs/trust.md "Exec versions and the claim policy" and
   "Compatibility: what every supported exec can always do" (the frozen no-secret install path, golden-tested).
   *Behaviour change:* none by default: the hook is opt-in (nil allows every exec), the wire fields are
   additive and optional, an ExecInfo that is not a short printable label is refused (`ErrInvalid`).
   *API change:* `Authority.Enroll` takes an `ExecInfo` last (pass `ExecInfo{}` for a caller that is no exec);
   `ClaimOptions` gains `Exec`. *Who:* embedders of the Authority (iodesystems/trust, dun): an embedder
   persisting `HostRecord` keeps the new `exec` field; any page reading `View` sees `host_keys[].exec`.
   `trust exec` hosts: nothing to do.
