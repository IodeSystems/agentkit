// Package trust is agentkit's consent protocol and its flows: what a host
// agent may ask a person for (a secret, a single-use permit for an
// upstream request, a run of a script on a host, a profile grant), and
// everything between the ask and the answer that must not be left to each
// embedder to get right. It is stdlib only and imports only securelink;
// isolation does not import it (Resolver has isolation's SecretResolver
// method set, so nothing imports anything new).
//
// One interface, three tiers (docs/trust.md):
//
//   - Embedded: NewAuthority(Hooks). The host supplies EVERY hook (keys,
//     hosts, store, policy, approver, secrets, runner, audit) and the
//     package runs every flow. NewAuthority refuses a nil hook: there is no
//     half-configured authority that silently allows.
//   - Local (the default): `trust unlock`, an ssh-agent-like daemon on a
//     0600 unix socket that holds an unlocked Vault and serves an Authority
//     over securelink (Agent, agent.go).
//   - Delegated: Dial, a client to a trust server over securelink (wss://
//     or unix://), such as iodesystems/trust, which embeds an Authority and
//     puts passkeys and its pages behind Approver and Keys.
//
// All three satisfy Trust. A consumer (isolation's resolver, a broker, a
// lift) never knows which it has.
//
// What the package owns, so no embedder re-derives it:
//
//   - dedupe and limits (wire §9): an identical waiting run is merged
//     across askers (the effect is host-wide; every asker is listed);
//     secrets and permits merge only when host, box, for and every field
//     match; at most MaxWaitingPerHost waiting requests per host;
//   - pending, wait and re-claim: an ask that needs a person returns a
//     request id (OnPending), the caller waits, then claims again with the
//     SAME ask plus the id, and anything that differs is ErrConflict (the
//     409): an approval for one secret never claims another;
//   - narrowing per ChangeKind: an approver may approve less than was
//     asked, never more (Change.Within);
//   - Resubmit needs a reason (the asker must know what to fix);
//   - expiry of every state that waits;
//   - claim-once, decide-once and finish-once, each one Store.Update (a
//     compare-and-swap), never Get-then-Put (a product signature, being
//     public and the outcome itself, is claimable again: ClaimSign);
//   - an Audit event for every step, which never carries a value.
//
// The transport is securelink (Noise IK, both ends pinned): wire.md's §6
// request MACs and §7 per-message seal are dropped (Carl, 2026-12-13);
// grants and permits stay signed with Ed25519 through crypto.Signer, so a
// key can stay in whatever holds it. Each signing key has a scope, and
// every verifier checks a signature by its OWN pin of that key and scope
// (scope.go, keys.go).
package trust
