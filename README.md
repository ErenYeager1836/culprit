# culprit

A single-binary Linux CLI/TUI that answers "which process is actually
responsible for my system being slow right now" -- ranking processes by
CPU, disk I/O, and memory from `/proc`, calling out blocked (D-state)
processes, and flagging processes that are behaving suspiciously (deleted
executables, name/path masquerading, crypto-miner-like patterns). Every
top offender gets a short plain-English sentence instead of a column of
numbers you have to interpret yourself.

**Linux only. No root required for any core feature.** Everything reads
from `/proc`, which is world-readable for the data this tool needs. See
[What's NOT included](#whats-deliberately-not-included) for the honest
list of things this deliberately does not try to do.

## What it does

- **Resource ranking**: top CPU, top disk I/O (read+write bytes/sec), top
  memory, refreshed about once a second, computed from real two-sample
  deltas against `/proc/[pid]/stat`, `/proc/[pid]/io`, and
  `/proc/[pid]/status` -- not raw cumulative counters.
- **Blocked-process callout**: processes in D-state (uninterruptible
  sleep, almost always disk/NFS/device wait) get their own section, since
  that's often the actual answer to "why does my system feel completely
  frozen" even when every CPU% reading looks idle.
- **Suspicious-process heuristics**: deleted-but-running executables,
  comm/exe masquerading, execution from classic malware staging
  directories, and crypto-miner patterns (sustained high CPU + known
  names + mining-pool-typical ports), combined into a severity score.
  Always phrased as "Possible: ..." -- this is pattern matching over
  `/proc`, not malware detection.
- **Best-effort hidden-process cross-check** (`--check-hidden`): compares
  the normal `/proc` directory listing against a direct per-pid existence
  probe. See [What this cannot do](#what-this-cannot-do) before reading
  anything into a clean result.
- **Monitor-evasion correlation** (`--daemon` + `--analyze-evasion`):
  detects processes that go quiet specifically while a monitoring tool is
  running and resume after it closes. Requires a continuously-running
  background logger; see [Monitor-evasion detection](#monitor-evasion-detection).

## Example output

```
$ culprit --oneshot --top 3
=== Top CPU ===
node (pid 4021): 94% of total system CPU (sustained for 32s), running 28s
pacman (pid 33987): 12% of total system CPU, running 1h27m
firefox (pid 2104): 8% of total system CPU, running 1h00m

=== Top Disk I/O ===
pacman (pid 33987): writing 12.0 MB/s to disk, has been running 1h27m

=== Top Memory ===
firefox (pid 2104): using 1.3 GB of resident memory
node (pid 4021): using 793 MB of resident memory
pacman (pid 33987): using 44 MB of resident memory

=== Blocked Processes (D state / disk-wait) ===
nfsd (pid 7): blocked in uninterruptible sleep (D state) -- likely waiting on disk or a device

=== Suspicious Processes (heuristic, not a verdict) ===
Possible (High suspicion): kworker/2:1 (pid 5190) -- claims to be 'kworker/2:1' but actually runs from /tmp/.hidden/kworker; runs from /tmp/.hidden/kworker, a common malware staging location

=== Possible Monitor-Evasion (requires daemon history) ===
Possible: 'shadowsrv' was active 91% of the time outside monitor windows but only 4% while a monitor was running (5 episodes observed) -- correlation, not proof; investigate further.
```

CPU% is **percent of total system CPU capacity**, not per-core like
`top`'s default column -- a single-threaded process pegging one core on
an 8-core machine reports ~12%, not ~100%. That's deliberate: the point
of this tool is "how much of the machine's slowness is this one thing
responsible for", which is a different question from "how busy is this
process relative to one core".

This example was generated with culprit's real rendering code against
constructed sample data chosen to show every section at once (CPU, disk
I/O, D-state, a masquerading kernel-thread name, and an evasion finding)
-- a normal idle desktop will usually show empty "Blocked"/"Suspicious"/
"Monitor-Evasion" sections most of the time, which is the expected, boring
(and good) result.

## Install

Not yet published to crates.io. Build from source:

```
git clone https://github.com/ErenYeager1836/culprit.git
cd culprit
cargo install --path .
```

or just build and run the binary directly:

```
cargo build --release
./target/release/culprit
```

Once published: `cargo install culprit`.

## Usage

```
culprit                        # live TUI (default)
culprit --oneshot               # one plain-text snapshot, then exit
culprit --oneshot --json        # same, as JSON (for scripting)
culprit --watch-for 10          # sample across a 10s window, print one report, exit
culprit --top 10                # show 10 entries per ranked section (default 5)

culprit --daemon                 # run forever, logging history (see below)
culprit --analyze-evasion        # read the daemon's history, report evasion findings
culprit --analyze-evasion --since 6h

culprit --check-hidden           # opt-in, slow: brute-force hidden-process cross-check
```

| Flag | Meaning |
|---|---|
| `--oneshot` | Print one snapshot as plain text and exit |
| `--json` | With `--oneshot`, print JSON instead |
| `--watch-for SECONDS` | Sample across a longer window, then print and exit (cron/scripting) |
| `--top N` | Entries per ranked section (default 5) |
| `--daemon` | Run forever as a background history logger |
| `--analyze-evasion` | Report monitor-evasion correlation findings from history |
| `--since DURATION` | Time window for `--analyze-evasion`, e.g. `24h`, `90m`, `2d` |
| `--check-hidden` | Opt-in brute-force hidden-process cross-check (not rootkit detection) |
| `--history-path PATH` | Override the daemon history log location |
| `--daemon-interval-ms MS` | Daemon sampling interval (default 2000) |
| `--retention-hours H` | How long the daemon keeps history before pruning (default 72) |

## Suspicious-process heuristics: what they catch and what they don't

Every signal below has a documented, completely benign explanation in
some circumstances. None of them is proof by itself; the tool combines
them into a severity score and always says "Possible", never "Detected".

| Signal | What it means | Why it's not proof alone |
|---|---|---|
| Deleted executable | `/proc/[pid]/exe` readlink ends in ` (deleted)` | A routine package upgrade replacing a running binary looks identical at this level |
| Name/path masquerade | `comm` claims to be a kernel thread or system daemon, but the real executable contradicts that | Strong signal, but still just a `/proc` string comparison |
| Suspicious exec location | Runs from `/tmp`, `/dev/shm`, `/var/tmp`, or a non-mainstream hidden dot-dir under `$HOME` | Common app-install dirs (`~/.cache`, `~/.config`, `~/.cargo`, etc.) are explicitly allowlisted to avoid flagging ordinary desktop software |
| Known miner name | Binary/comm matches a short list (`xmrig`, `cpuminer`, etc.) | Trivially evaded by renaming; weakest signal in the tool |
| Sustained high CPU | Pegged near-100% of one core continuously for minutes, not seconds | Video export/compiling/etc. also do this; only "minutes continuously" is scored |
| Mining-port connection | Established connection to a stratum-protocol-typical port (3333/4444/5555/7777/8080/9999/14444) while socket-inode-matched to the process | 8080 especially is far more often plain HTTP; this is only ever combined with sustained CPU for a meaningful score, never scored meaningfully alone |

File-level checks (deleted-exe, masquerade, exec location) require read
access to `/proc/[pid]/exe`, which the kernel restricts to processes you
have ptrace permission over -- in practice, your own processes. Running
as a normal user, these checks are strongest against software running as
you; they will generally not see into other users' processes on a
multi-user machine.

## What this cannot do

**This is a heuristic, userspace-only tool, not an EDR product or an
antivirus replacement.** Be clear-eyed about these limits:

- The suspicious-process signals are pattern matching over `/proc`
  content. A sufficiently careful piece of malware can avoid every single
  one of them (don't unlink your binary, don't rename to a system daemon,
  don't run from `/tmp`, throttle CPU, don't use a well-known port).
- `--check-hidden` cross-references exactly two views: the plain `/proc`
  directory listing, and a direct `kill(pid, 0)` existence probe for pids
  that didn't show up there. This catches a rootkit that hooks only the
  directory-enumeration codepath and nothing else -- which some simple
  ones do. It is **not** a rootkit scanner. A sufficiently thorough
  rootkit hooks every codepath checked here too, in which case
  `--check-hidden` finding nothing means exactly that: *these two specific
  views agree*, never "clean" and never "no rootkit present". Two further
  cross-check views from the original design -- `/proc/sched_debug`
  parsing and suspicious-kernel-module heuristics -- are **not
  implemented** in this version; see [Non-goals](#whats-deliberately-not-included).
- If you genuinely suspect a kernel-level rootkit, the right tool is
  offline memory forensics (e.g. [Volatility](https://github.com/volatilityfoundation/volatility3))
  against a memory image, or reinstalling from trusted media. `culprit`
  cannot give you that guarantee from userspace while the machine is
  running, and no tool honestly can.
- Monitor-evasion detection is **correlational**, not causal, and needs
  several observed monitor-open/close cycles before it will flag anything
  at all. A process that happens to go idle around when you happened to
  open `htop` a couple of times is not evidence of anything; the detector
  requires a minimum of 3 observed episodes specifically to guard against
  that, but with few data points, treat any finding as "worth a closer
  look", not "confirmed".

## Monitor-evasion detection

Some rootkits/miners/cheats specifically watch for monitoring tools
(`top`, `htop`, `ps`, Task Manager) and go quiet while one is running,
then resume once it closes. A single on-demand snapshot **cannot** catch
this by definition -- if culprit only samples when you manually run it,
an evader just hides during exactly that window, the same way it evades
`top`. The only real fix is continuous background history collected
*before* the evasive behavior happens, plus after-the-fact correlation.

1. Run the daemon continuously (a sample systemd user service is included
   at `packaging/culprit-daemon.service`):
   ```
   mkdir -p ~/.config/systemd/user
   cp packaging/culprit-daemon.service ~/.config/systemd/user/
   systemctl --user enable --now culprit-daemon.service
   ```
   It samples every 2 seconds by default and appends compact records to
   `~/.local/share/culprit/history.log` (or `$XDG_DATA_HOME/culprit/history.log`),
   pruning anything older than 72 hours (both configurable).
2. Later, run `culprit --analyze-evasion` (or let the TUI/`--oneshot`
   output's "Possible Monitor-Evasion" section do it automatically). It
   groups history by process name, and flags one whose activity is high
   outside monitor-present windows but near-zero during them, across at
   least 3 observed monitor episodes.

**Honesty, specifically about this feature**: it requires the daemon to
have *already* been running before the evasive behavior occurred -- it
cannot retroactively detect anything from before you started it, and it
cannot defeat an adversary sophisticated enough to specifically detect
`culprit`'s own daemon process (though since `culprit` is a new, uncommon
binary name, it's less likely to already be on a hardcoded evasion
blocklist the way `top`/`htop`/`ps`/Task Manager are -- a practical, not
permanent, advantage). Correlation is not causation.

## What's deliberately NOT included

Documented honestly as non-goals, not silently omitted:

- **No Windows/macOS support.** Linux-only, by design -- `/proc` is a
  Linux-specific interface and that's the whole basis of this tool.
- **No per-process network bandwidth breakdown.** Knowing *that* a
  process holds a connection to a given port (used for the mining-port
  heuristic) is very different from measuring *how much traffic* it's
  pushing per-process, which Linux doesn't expose cheaply without eBPF
  or netfilter accounting hooks -- out of scope for the "no special
  privileges" design goal.
- **No historical/logging mode for the resource-ranking data.** The only
  history culprit keeps is the minimal (comm, cpu%, monitor-presence)
  log used specifically for evasion correlation -- there's no general
  "show me a graph of this process's CPU usage over the last week"
  feature.
- **`/proc/sched_debug` and kernel-module heuristics (Views C and E)**
  from the original hidden-process cross-check design are not
  implemented. Only View A (directory listing) vs View B (brute-force
  `kill(pid,0)` probing) is.
- **No kernel module, no `/dev/kmem`/`/dev/mem` reads, no syscall-table
  inspection.** Detecting or defeating syscall-hooking rootkits from
  userspace isn't reliably possible, and writing an untested kernel
  module is exactly the kind of thing a security-adjacent tool should
  not attempt casually -- the risk of crashing someone's machine outweighs
  the benefit.
- **No cross-container/cross-namespace visibility beyond what the host's
  own `/proc` already shows** -- no attempt to reach into other PID
  namespaces.
- **No eBPF, no capabilities, no sudo for the default mode.** Broad
  compatibility (works everywhere a stock `/proc` does) was prioritized
  over any fancier signal that would require elevated privileges.

## Development

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The test suite includes synthetic-fixture unit tests for every `/proc`
parser and heuristic (PID reuse, permission-denied, process-vanished-
mid-sample, the evasion correlation true-positive/true-negative cases,
etc.), plus integration tests under `tests/` that spawn real child
processes (`yes`, `dd`) and verify culprit's actual sampling pipeline
ranks them correctly -- not mocked, run against the real `/proc` of
whatever machine/CI runner executes them.

CI (`.github/workflows/ci.yml`) runs `cargo fmt --check`, `cargo clippy
--all-targets -- -D warnings`, and `cargo test` on every push/PR.

## License

MIT. See [LICENSE](LICENSE).
