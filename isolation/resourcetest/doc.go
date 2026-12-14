// Package resourcetest is the conformance suite every isolation
// ResourceProvider and manifest runs (design §4b), with stdlib testing
// only:
//
//   - every verb twice (idempotent);
//   - Destroy on a half-made state (Acquire killed midway), and on an
//     already-destroyed one;
//   - Check after Clean is ready;
//   - usage counters never go backwards across samples;
//   - a metric marked measured moves under load (Suite.Load);
//   - Usage on a half-made resource returns, NotMeasured where it must,
//     and does not fail;
//   - Hostile: every verb with hostile params (quotes, ";", NUL, "..",
//     values of 1 MiB), asserting that nothing outside the handle changed
//     (Suite.Snapshot: the provider's view of its shared service before and
//     after), and that box A's credentials cannot reach box B's resource,
//     including one B made itself.
//
// Wave 1 is types only: Run FAILS the test (a suite that passed while
// checking nothing would certify any provider).
package resourcetest
