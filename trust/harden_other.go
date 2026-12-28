//go:build !linux

package trust

// hardenProcess does nothing off Linux: macOS has no PR_SET_DUMPABLE
// (PT_DENY_ATTACH is a debugging deterrent, not a boundary). There, the
// agent as a user of its own (docs/trust.md "The safe setup") is what
// keeps a same-uid process out of its memory.
func hardenProcess() error { return nil }
