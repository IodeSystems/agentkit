// Package secretstore is isolation.SecretResolver backends (design §9),
// stdlib only:
//
//   - Env resolves "env:NAME" from the host agent's own environment.
//   - File(dir) resolves "file:<path>", a path inside dir (relative to it,
//     or absolute under it), never through a link that leaves it.
//   - OnePassword(account) resolves "op://vault/item/field" through the
//     1Password CLI: `op read --no-newline --account <account> <ref>`,
//     argv only (no shell), under a timeout, with the host agent's
//     environment (op's own session or OP_SERVICE_ACCOUNT_TOKEN).
//
// Each returns one entry, keyed by the variable's name, the file's base
// name or the item's field, so a SecretRef with no Key takes it. AWS
// Secrets Manager lives in isolation-provider-aws; Vault and 1Password
// Connect over HTTP come later.
//
// Each resolver has the method set of both isolation.SecretResolver and
// mcpmgr.SecretResolver, so one value serves both. No error ever carries a
// value: a resolver's error names the ref, and op's stderr is cut short
// and kept only as op's explanation.
package secretstore
