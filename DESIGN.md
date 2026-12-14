# culprit: design notes

A retrospective design doc. `README.md` is already thorough about what
each feature does and its honest limits — this doc focuses on why the
architecture is shaped the way it is, what alternatives were on the table,
and what the commit history (`890edf7` through `e8110ac`) shows about how
the scope actually grew.

## Problem statement

The goal was a single-binary tool that answers a specific, narrow
question well — "which process is actually responsible for my system
being slow right now" — using only unprivileged `/proc` reads, rather
than a general-purpose monitoring agent. The git history shows this
started genuinely narrow (`890edf7` "Scaffold project and /proc
text-format parsers", `42cf890` "Add process struct, /proc enumeration,
and the CPU/IO rate collector") and grew feature-by-feature, each one
landing as its own commit with its own honest limits documented in the
same commit or the following one (`b18bfc8`/`25940ee` for history and
hidden-process detection, `f22c55d` for daemon alerting, `f317af8` for
persistence audit, `4c37c33` for baseline/anomaly detection, `224e7a6` for
Prometheus export, `0d73d04` for the native GUI). The project's defining
constraint, stated directly in the README, is "no root required for any
Linux feature" — everything is built around what's readable from
world-readable `/proc` content, which shapes essentially every other
decision below.

## Key design decisions and alternatives considered

### Four interfaces sharing one core library, not four separate implementations

`culprit` ships a TUI (default), a scriptable CLI (`--oneshot`/`--json`),
a background daemon (`--daemon`), and a native GUI (`--gui`), and the
README is explicit that the GUI "is not a rewrite or a parallel
implementation" — it calls `collector`/`rank`/`suspicious`/`evasion`/
`hidden`/`persistence`/`report`/`baseline` directly, the same functions
`--oneshot`'s JSON rendering calls. The alternative — a separate,
simpler GUI that reimplements its own sampling/ranking logic — was
avoided because it would have meant two codepaths that could silently
drift apart in behavior (the GUI's Ranking tab showing different numbers
than the CLI for the same machine at the same moment would be a real,
confusing bug class). `src/gui/view.rs`'s `draw_ui` being a free function
rather than inlined into `eframe::App::update` is the concrete mechanism
that makes this shared-core claim independently testable — it's exercised
headlessly via `egui::Context::run` with zero window/GPU/winit
involvement, proving the UI-drawing logic itself doesn't panic, without
needing a real display.

### A `ProcessSource` trait for Windows, added without touching the Linux collector

When Windows support was added (`0d73d04`), the alternative was porting
the Linux `/proc`-based `collector::Sampler` logic to the Windows API
directly, or building a from-scratch `WindowsProcessSource` using raw
WinAPI calls. Both were rejected in favor of `src/process_source.rs`'s
`ProcessSource` trait: `LinuxProcessSource` wraps the existing,
fully-tested `collector::Sampler` completely unmodified (zero regression
risk to the Linux test suite), and `WindowsProcessSource` uses the
`sysinfo` crate rather than hand-rolled WinAPI, for a reason stated
directly in the module doc comment — "this crate's author/CI cannot run
or debug raw Windows syscall code locally." That's an honest, scope-aware
choice: writing untested low-level Windows syscall code with no way to
debug it locally would have been worse than depending on a well-maintained
crate that already gets this right. The `PlatformCapabilities` struct
(`has_blocked_state`, `has_suspicious_heuristics`, etc.) is the mechanism
that lets the GUI ask what's actually available per-platform rather than
silently rendering an empty tab that could be misread as "checked, found
nothing" — this distinction (not implemented vs. checked-and-clean) matters
a lot for a security-adjacent tool, where a false "clean" reading is worse
than an honest "not available here."

### "Possible", never "Detected" — heuristic scoring instead of a verdict

The suspicious-process heuristics (`src/suspicious.rs`) combine several
weak signals (deleted-but-running executables, name/path masquerading,
suspicious exec locations, known miner names, sustained high CPU,
mining-port connections) into a severity score, and the README's
signal table documents a benign explanation for every single one. The
alternative — a binary "malicious/clean" verdict, or a hardcoded
blocklist of "bad" process names — was rejected because every one of
these signals, alone, has routine explanations (a package upgrade
replacing a running binary looks identical to a deleted-exe evasion
trick at this level of inspection). Choosing to *always* phrase findings
as "Possible: ..." rather than "Detected" is a correctness-communication
decision as much as a code one: a tool that confidently over-claims in a
security-adjacent space is actively harmful (false confidence leads to
either dangerous inaction on a real miss or wasted incident response on a
false positive), so the scoring exists specifically to avoid ever
producing a false sense of certainty.

### Daemon-backed history for monitor-evasion detection, not on-demand-only

`src/evasion.rs`'s correlation detector requires continuous background
sampling (`culprit --daemon`) rather than working from a single snapshot.
This is a hard constraint, not a design preference — stated directly in
the module doc comment: "a single on-demand snapshot cannot catch an
adversary that hides specifically during on-demand snapshots, by
definition." The only real alternative (continuous sampling vs. none) was
no alternative at all given the problem being solved; what *was* a real
design choice is the threshold tuning in `EvasionParams`
(`min_episodes: 3`, `min_gap: 0.4`, etc.) — set deliberately conservative
specifically to guard against flagging a process whose activity happens
to coincidentally dip once around when a monitor opened, rather than
tuning for maximum sensitivity.

### A hand-rolled `std::net::TcpListener` HTTP server for Prometheus export, not a web framework

`src/promexport.rs`/`src/serve.rs` implements just enough HTTP (parse a
GET request, respond to `/metrics`) using plain `std::net`, rather than
pulling in `axum`/`warp`/`actix-web`. The README states the reasoning
directly: single-threaded and blocking is a deliberate fit for a
Prometheus scrape every 15–60 seconds, which has no need for concurrent
connection handling — every scrape triggers exactly one fresh sample, so
rates are naturally "since the last scrape" with no background thread or
shared state required. Pulling in a full async web framework for a
single-endpoint, low-frequency, single-consumer server would have added a
real dependency-weight and attack-surface cost for no corresponding
benefit.

## Tradeoffs explicitly accepted

- **Hidden-process check (`--check-hidden`, `src/hidden.rs`) is
  explicitly not a rootkit scanner.** It cross-references exactly two
  views (`/proc` directory listing vs. direct `kill(pid, 0)` probing) —
  catching only a rootkit that hooks the directory-enumeration codepath
  and nothing else. Two further cross-check views from the original
  design (`/proc/sched_debug` parsing, suspicious-kernel-module
  heuristics) were scoped out. The orphan-socket check (`src/rootkit.rs`,
  README's "View D") has the identical limit for a different data source
  — it only catches hiding tricks that fail to also hide the socket's fd
  association. This buys a userspace-only, no-kernel-module, no-root
  implementation at the direct cost of the honesty disclaimer the README
  repeats multiple times: "clean" from these checks means exactly "these
  specific views agree," never "no rootkit present."
- **GTK3 is a hard link-time dependency for every mode, not just `--gui`.**
  Because dynamic library loading happens once at process startup, the
  system-tray feature's GTK3 dependency means `--oneshot`/`--daemon`/the
  TUI all fail to start on a minimal/headless image missing GTK3, even
  though those modes have nothing to do with the GUI. This was accepted
  rather than solved (e.g. via a separate build without GTK3, or lazy
  dynamic loading) — the README documents the exact install commands
  needed rather than claiming this doesn't affect non-GUI use.
- **CPU% semantics differ between platforms and are not reconciled.**
  Linux reports percent of total system CPU capacity; `sysinfo` on
  Windows reports percent of one core (matching Task Manager's own
  convention). The GUI labels both identically in `explain.rs`. This is a
  known, accepted cosmetic inaccuracy rather than a second
  platform-aware label — reasonable for a v1 Windows port, but a real
  "the number on screen means two different things depending on OS"
  tradeoff that a user switching between platforms could get
  genuinely confused by.
- **`--report`'s IO/CPU totals are estimated from average inter-sample
  gaps, not exact accounting.** A daemon restart or a suspended machine
  during the reporting window skews the number. Good enough for "which
  process hogged the most IO this week," explicitly not good enough for
  anything billing-grade — accepted because the use case this feature
  targets is operational triage, not accounting.

## What would change at 10x/100x scale

This is explicitly a single-machine tool — `src/daemon.rs`'s history
logger writes to one local file (`~/.local/share/culprit/history.log`),
and every feature (evasion correlation, trend reporting, baseline
detection) reads that one machine's local history. At 10x scale — say,
ten machines someone wants visibility into instead of one — the honest
answer is that `culprit` as designed here does not extend: there is no
remote query interface, no central aggregation point, and the
`--serve-metrics` Prometheus exporter, while real and scrapeable, only
ever reports the one machine it's running on; wiring ten of them into one
Grafana dashboard works today exactly as well as wiring up any ten
independent `node_exporter`-style processes would — which is to say,
fine for metrics, but none of the richer local-history features
(evasion correlation, persistence audits, baseline/anomaly detection)
aggregate or correlate across machines at all.

At real fleet scale (dozens to hundreds of machines), this stops being a
"culprit could grow into this" question and becomes a different
architecture entirely — centralized collection, a control plane that
aggregates findings across hosts, cross-host correlation (the same
process name showing up with new-binary/suspicious flags on several
machines at once is a much stronger signal than any single machine's
local baseline check can produce), and a shared dashboard. This is
exactly the reason `culprit-fleet` exists as a separate project rather
than as a `culprit --remote` flag bolted onto this one — per its own
repository description, it's a Raft-backed HA control plane aggregating
`culprit` agents across a fleet, with a live dashboard and Prometheus
metrics. `culprit-fleet`'s agent (`agent/Cargo.toml`) depends on this crate
straight from the `main` branch on GitHub and calls the library directly:
`process_source::make_default_process_source`,
`process::read_tcp_sockets`, `suspicious::evaluate`,
`persistence::collect_real_entries`/`audit`, and `rank::top_by_*`. That
makes those functions a public API with a real downstream consumer, which
is why the performance fix described below added `evaluate_all` alongside
`evaluate` instead of changing `evaluate`'s signature. The architectural
boundary itself was the right one to draw: single-machine procfs polling
with local heuristics is a fundamentally different problem from
fleet-wide aggregation and correlation, and trying to grow this codebase
in that direction in place (rather than as a separate consumer of
`culprit`'s existing `--serve-metrics`/history-log output) would have
muddied a tool that's currently honest and sharply scoped.

## What I'd do differently now

The most concrete lesson in this project's history is the Windows CI
failure fixed in `6dc3505`. The commit message is directly honest about
what happened: the `windows-latest` CI job added in the prior commit
(`0d73d04`) failed to compile with three real API-mismatch errors —
`sysinfo::ProcessesToUpdate` doesn't exist in the resolved `0.30.13`
version (that selective-refresh API landed in `0.31+`),
`refresh_processes()` takes zero arguments in `0.30.x`, and
`Process::name()` returns `&str` directly rather than `&OsStr`. The root
cause, stated in the commit message itself: "the code was written against
a newer API that was never actually what got built" — `Cargo.toml`'s
`"0.30"` requirement correctly resolved to `0.30.13` per `Cargo.lock`, but
the code was written as if a newer `sysinfo` API were in play, and this
could not be caught locally because the sandbox this project was built in
had no Windows target available at all. That's the real signal here: a
dependency's API surface was trusted from memory/documentation rather
than checked against what `Cargo.lock` actually resolved, for a platform
that couldn't be built or tested locally at all. The fix itself (checking
the Cargo.lock-resolved version directly, not the version range in
Cargo.toml) is now the right habit, but the fact that it took a CI failure
rather than a local check to catch it is the honest gap: for any
dependency on a platform the author/sandbox genuinely cannot build
locally, the only reliable verification is CI itself, and that CI job
needs to exist and run *before* claiming the feature works — which,
to the project's credit, is exactly the order these two commits landed in
(the CI job first, catching the real bug immediately, not the other way
around).

The same lesson applied to the toolchain. `Cargo.toml` declared
`rust-version = "1.75"`, but the committed lockfile's dependencies need
1.89 (several no longer build on anything older, and `cargo` 1.75 cannot
even parse some of their manifests). Nothing checked the claim, so it
drifted as soon as dependencies were updated. It is now 1.89 and a CI job
builds with exactly that toolchain, so the number cannot drift silently
again.

## Robustness against the processes being inspected

Everything `culprit` reads is partly controlled by the thing it is
watching. A process picks its own `comm` (up to 15 bytes, almost any
bytes) and command line, and the history log and persistence files are
ordinary user-writable files. A monitoring tool has two obligations here
that a generic system utility does not: it must not crash on hostile
input (a crash blinds it), and it must not quietly skip anything it cannot
parse (skipping is exactly what an evader wants).

Writing property-based tests for this found four real defects:

- **Non-UTF-8 process names made a process invisible.** The kernel does
  not require `comm` to be UTF-8. `read_process` read `/proc/[pid]/stat`
  with `fs::read_to_string`, which fails on invalid UTF-8, and treated the
  failure as "process exited". One `printf '\xff' > /proc/self/comm`
  removed a process from ranking, the suspicious-process heuristics,
  history, the GUI and Prometheus. The persistence audit had the same
  flaw: one stray byte in a unit file, crontab or rc file dropped the whole
  file. All of these reads now go through `proc::read_lossy`, which
  replaces invalid bytes with U+FFFD. `tests/non_utf8_process_names.rs`
  spawns a real child that renames itself this way and busy-loops, and
  checks that it is still ranked in the top 5 by CPU.
- **NaN panicked the ranking and report sorts**, which used
  `partial_cmp(..).unwrap()`. They now use `f64::total_cmp`.
- **The history parser accepted `NaN` and `inf`**, because
  `f64::from_str` does. The daemon never writes those, so such a line is
  now dropped as corrupt.
- **Summing `/proc/stat` counters could overflow** and panic in debug
  builds. The sum now saturates.

The general rule the codebase now follows: read with `read_lossy`, never
`read_to_string`, for anything a process or user can write; compare floats
with `total_cmp`; and treat "could not parse" as "show it degraded", not
"skip it", wherever skipping would hide the subject.

## Testing strategy

Four layers, each catching something the others cannot:

1. **Unit tests next to each module** (about 150) run the parsers and
   heuristics against fixture strings captured from real `/proc` files,
   including the edge cases that are easy to get wrong: PID reuse between
   samples, permission-denied `io` files, processes exiting mid-sample,
   and both sides of the evasion correlation.
2. **Property-based tests** (`tests/properties.rs`, proptest) generate
   500 to 2,000 inputs per property. They check that no parser panics on
   arbitrary text, that `/proc/[pid]/stat` parsing round-trips for any
   name the kernel would accept, that a process name cannot inject a line,
   label or value into the Prometheus output, that history records
   round-trip, and that the indexed heuristic pass matches a naive
   reference implementation.
3. **Real-process integration tests** (`tests/integration_*.rs`,
   `tests/non_utf8_process_names.rs`) spawn real children (`yes`, `dd`, a
   renamed `bash` loop) and check that the real sampling pipeline over the
   real `/proc` ranks them. Sampling windows are seconds long, not
   milliseconds, to keep them reliable on loaded CI runners.
4. **CI on two operating systems plus the declared MSRV.** Linux runs
   fmt, clippy with `-D warnings`, rustdoc with `-D warnings`, and the full
   suite. Windows builds every target and runs the tests that mean
   something there. A separate job builds with the `rust-version` from
   `Cargo.toml` against the committed lockfile.

What is not tested automatically: the GUI is only exercised headlessly
(`egui::Context::run` with no window), and the daemon's long-running
behaviour (retention pruning over days, alert de-duplication across
restarts) is covered by unit tests of its pieces, not by a soak test.

## Performance

`benches/hot_paths.rs` (criterion) covers the per-tick work: the `/proc`
parsers, ranking, the suspicious-process pass, Prometheus rendering, and
one real `Sampler::tick`. Results and method are in
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

On the benchmark VM a full tick over about 90 real processes takes
2.4 ms, which is about 26 µs per process, almost all of it filesystem
reads (four `/proc` files, the `exe` symlink, and an `fd` directory listing per process). Parsing is
about 1 µs of that.

The benchmarks found one scaling bug. The mining-port heuristic scanned the
whole `/proc/net/tcp` table once per process, so the heuristic pass was
O(processes × sockets): 63 ms per tick at 5,000 processes and 10,000
sockets. Indexing the table by inode once per tick brought that to 2.1 ms
(31x), and the gap widens with machine size.

## Failure modes

- **GTK3 missing on a headless/server install.** Every mode of the binary
  — not just `--gui` — fails to start with a "cannot open shared object
  file" error, because dynamic linking is resolved once at process
  startup. In production terms, this means a `--daemon` deployment on a
  minimal container image or a stripped-down server distribution fails
  completely and immediately, not gracefully, unless the operator has
  already installed the GTK3 runtime package — a real operational gotcha
  for exactly the headless/server use case the daemon mode is otherwise
  well-suited for.
- **Daemon history log grows without an operator noticing retention
  isn't configured as expected.** `--retention-hours` (default 72)
  prunes old records, but if a deployment relies on `--check-new`'s
  baseline (which needs the daemon to have been running for
  `--min-history`, default 24h) and the daemon has been restarted
  recently, every executable path looks "new" — not a crash, but a
  silent false-positive storm that could train an operator to ignore
  `--check-new` output entirely, which is a worse outcome than the tool
  simply refusing to report anything with too little history.
- **A process genuinely evading detection by deliberately avoiding every
  single heuristic signal** (not unlinking its binary, not renaming to a
  mimic a system daemon, not running from `/tmp`, throttling CPU below
  the sustained-high-CPU threshold, avoiding well-known mining ports).
  The README is explicit this is possible and not a bug to fix — a
  sufficiently careful adversary defeats every userspace heuristic here
  by construction, and the honest failure mode in this case is silence:
  no alert, no flag, nothing wrong-looking in any of the TUI/CLI/GUI
  views, which is indistinguishable from a genuinely clean machine from
  the tool's own output.
- **`--daemon --alert=desktop` with no D-Bus session** (a server, a
  container, a headless CI runner — exactly the environment this was
  developed in). This degrades to a log line rather than erroring, by
  design — but an operator who configured desktop alerting and expects a
  popup, in an environment where none can ever appear, has a monitoring
  setup that is silently producing no visible alerts at all unless they
  also check the log — a config footgun the tool documents but cannot
  prevent.
- **A rootkit sophisticated enough to hook every codepath `--check-hidden`
  and the orphan-socket check (`src/rootkit.rs`) rely on.** Both checks
  finding nothing is, by design, reported honestly as "these two specific
  views agree," but an operator under real pressure during an incident
  can still misread a clean result as "confirmed no rootkit" if they
  haven't internalized the README's repeated caveat — the tool's output
  is correct, but the failure mode here is a human misinterpreting a
  narrowly-scoped negative result as a broad guarantee the tool never
  claims to provide.
