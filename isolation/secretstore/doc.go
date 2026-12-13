// Package secretstore is isolation.SecretResolver backends (design §9),
// stdlib only: Env (env:NAME), File (file:<path> under a directory) and
// OnePassword (op://…, through the `op read` CLI: no shell, a timeout).
// AWS Secrets Manager lives in isolation-provider-aws; Vault and 1Password
// Connect over HTTP come later.
//
// Each resolver has the method set of both isolation.SecretResolver and
// mcpmgr.SecretResolver, so one value serves both.
//
// Wave 1 is types only: every Resolve is ErrNotImplemented.
package secretstore
