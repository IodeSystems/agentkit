// Package resources is agentkit/isolation's built-in LeaseProviders:
// ordinary code that turns a workspace's lease into config, so aw4 and dun
// can add their own beside them. Planned (isolation model order step 2 and
// 3):
//
//   - worktree: exclusive (the checkout itself, one writer), shared (a
//     read-only view), fork (git worktree add at a ref → a path and branch).
//   - ports: a block (exclusive) → PORT, PORT_RANGE, named ports for
//     Workspace.Port.
//   - lock: a named mutex (exclusive) or counting semaphore (shared), with a
//     FIFO wait and a timeout, holders visible. A DEFAULT queue: a host whose
//     leases live elsewhere (aw4's event log) supplies its own provider.
//   - endpoint: a named endpoint (isolation's endpoint.go) leased shared
//     (connect), exclusive (a migration lock) or fork (a database fork on
//     the reaching host's server); config is the address the box sees
//     (the real one when placed near, a leased loopback port when
//     ferried). Nothing reaching it, or a ferry not allowed: the acquire
//     fails naming who reaches it.
//   - dir: a directory of the workspace's own under the host's state (an
//     in-box agent's home and transcript), kept or removed on release.
//
// Databases are not lease providers here. A per-box database is a box
// resource (isolation's resource.go: a ResourceProvider with acquire,
// check, clean, release, destroy and usage), and Postgres in particular is
// an examples catalog of manifests (examples/resources/postgres/, design
// §4c), each passing isolation/resourcetest, not a provider this module
// ships.
package resources
