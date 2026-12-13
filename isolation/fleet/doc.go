// Package fleet is a set of machines behind one isolation.Host (design
// §10b): members dial in over securelink, are enrolled into a recorded
// Pool only when that pool's Attestor verifies them (no trust on first
// use), and the Manager places each box on a member, scaling each pool
// between the person's Min and Max.
//
// The Manager is an isolation.Host, so an engine drives a fleet exactly as
// it drives one machine. Scheduling stays above it (aw4): a Spec.Target of
// "pool:<name>" or "member:<id>" skips Config.Place (the choice among
// members), never the rules: taint, slots, pool limits, reuse and the
// after-policy still apply to the target, and one that fails them is an
// error. Members and Pools are the inventory a scheduler reads.
//
// Placement applies the Spec's Reuse and After (isolation's reuse.go)
// against each member's MachineHistory, kept in the host's Store so it
// survives restarts and daemon handovers; a Pool's own limits win when
// stricter. The defaults are the safe ones: a fresh machine, destroyed
// after. A dirty cleanup report taints the member until a person Clears
// it.
//
// Cloud providers live outside the root module (isolation-provider-aws, a
// nested module with its own go.mod), so this package stays stdlib and
// agentkit's own packages.
//
// The agent end is Member (member.go, `box-agent connect`): it dials OUT,
// so a machine needs no open port. The interfaces a cloud's nested module
// implements are Provider and Attestor; the member side of its evidence is
// a command (MemberConfig.Evidence, --evidence-cmd), so no cloud format is
// parsed here.
//
// One member serves several managers (a daemon handover): a session per
// (manager key, Manager instance), each seeing only its own boxes
// (member.go). Manager.Handover closes the listener and asks every member
// to dial a successor on the same address.
//
// Files: manager.go (enrollment, the member links, inventory, taints),
// place.go (placement, reuse, after-policy, scaling), liveness.go
// (fan-out bounds, member.ping, the reconcile sweep, Handover), box.go (a
// placed box as handed out), member.go (the agent end), static.go
// (Static, Paired).
package fleet
