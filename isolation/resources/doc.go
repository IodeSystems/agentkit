// Package resources is agentkit/isolation's built-in ResourceProviders:
// ordinary code that turns a lease into config, so aw4 and dun can add
// their own beside them. Planned (isolation model order step 2 and 3):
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
//   - postgres-server: a server for tests that create and migrate their own
//     databases (aw4's per-test schemas, e2e_<nanos>, leak-checked against
//     the server's database list). Exclusive: a sidecar (tmpfs, fsync off).
//     Shared: a role with CREATEDB under a name prefix on a shared test
//     server.
//   - postgres-fork: CREATE DATABASE <ws> TEMPLATE <fork_of> →
//     DATABASE_URL, dropped on release. Its params carry "source" (the
//     project's live dev db, or a snapshot the provider keeps fresh): a
//     seam, open with Carl.
package resources
