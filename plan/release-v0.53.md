# agentkit v0.53.0: release notes (DRAFT, 2026-12-16)

Started after v0.52.0 (b27060b). Items are added as work lands on `dev`.

## 0. Call-outs: what a consumer must act on

- **`trust.ExecConfig`: exec-link.json is a type in package trust** (branch `trust-gaps-exec`; dun gap 3).
  `ExecConfig` and `ExecAllow` moved from cmd/trust into trust/execconfig.go, with `trust.ParseExecConfig(b)`
  (strict, `DisallowUnknownFields`, one JSON value, no defaults), `(*ExecConfig).Defaults(hostname)` (the same
  defaults exec fills; reads nothing of the machine, names from the hostname given) and `(ExecConfig).Validate()`
  (after Defaults: url, trust_link a 32-byte hex key, the pin shape, timeout, names, queue, allow).
  `ExecAllow.Validate`/`Check`, `ExecConfig.PinsShape`/`KeyListPath` and the `ExecDefault*` constants are exported.
  The JSON is unchanged. *Behaviour change:* exec now refuses AT LOAD a `trust_link` that is not 64 hex characters
  and a `timeout` that is not a positive duration (before, the config loaded and the first grant failed), and
  that includes `trust exec --init`. *Do (dun):* replace `hosttrust.ExecLink` with `trust.ExecConfig`, and check
  the file it writes with `ParseExecConfig` + `Defaults(host)` + `Validate` before root installs it. *Who:* dun;
  anyone that writes exec-link.json.
- **`trust exec --init --json`** (dun gap 4). Prints one `trust.ExecInit` object on one line:
  `{"host_key","host","names","link_key","fingerprint"}` (`host_key` is the key file's path). The text form is
  unchanged. *Do (dun):* parse the object instead of "host …, link key …". *Who:* dun's setup.
- **`trust exec --drain DIR` and `--watch DIR`: a root-side claimer with no sudo caller** (dun gap 5).
  An entry is a file in DIR named by the grant id (`[0-9a-f]{16,64}`), empty or holding that id, at most 128
  bytes; dun's gateway already writes that. exec checks each (Lstat regular, `O_NOFOLLOW|O_NONBLOCK`, fstat the
  same file, the cap), REMOVES it, then runs it through the same execGrant as `sudo trust exec ID`; refused
  entries are removed as well (a non-empty directory is left). `--drain` exits after a pass that removes
  nothing; `--watch` loops (inotify on Linux, a 2s poll elsewhere) until SIGTERM. Exit 0 however the runs went,
  2 when the queue is refused; `--json` prints one outcome object a line. New exec-link.json field **`queue`**
  (absolute path): as root, DIR must be it (sudo's caller cannot point exec at /etc); DIR must be root's, not a
  link, not world-writable, root's all the way up (dun's `root:USER 1730` passes). *Do (dun):* add `"queue"` to
  the exec-link.json the setup writes, and set the path unit's service to `ExecStart=/usr/local/bin/trust exec
  --drain QUEUE` (or a long-running `--watch QUEUE` service), dropping trust-drain.sh. The drain script's checks
  are a subset of exec's. *Who:* dun. `--serve` is deferred (plan/plan.md).
