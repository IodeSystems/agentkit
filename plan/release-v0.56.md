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
