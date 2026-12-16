# culprit

[![CI](https://github.com/ErenYeager1836/culprit/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/culprit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![MSRV 1.89](https://img.shields.io/badge/MSRV-1.89-orange.svg)

A single-binary tool that answers "which process is actually responsible
for my system being slow right now" -- ranking processes by CPU, disk
I/O, and memory, calling out blocked (D-state) processes, and flagging
processes that are behaving suspiciously (deleted executables, name/path
masquerading, crypto-miner-like patterns). Every top offender gets a
short plain-English sentence instead of a column of numbers you have to
interpret yourself. Four interfaces share one core library: a native
desktop GUI (`--gui`), a terminal TUI (the default), a scriptable CLI
(`--oneshot`/`--json`), and a background daemon (`--daemon`).

**Full feature set is Linux-only; core CPU/memory/IO ranking also runs on
Windows via the native GUI.** No root required for any Linux feature --
everything reads from `/proc`, which is world-readable for the data this
tool needs. See [Windows support](#windows-support) for exactly what
that platform does and doesn't get, and
[What's NOT included](#whats-deliberately-not-included) for the rest of
the honest list of things this deliberately does not try to do.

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
- **Persistence-mechanism audit** (`--check-persistence`): for every
  currently-flagged suspicious process, checks whether its executable path
  is wired into systemd units, cron, XDG autostart, or shell rc files --
  closing the loop from "this is running" to "this is how it would survive
  a reboot".
- **Push alerting** (`--daemon --alert`): the background logger can
  actively notify on new HIGH-severity findings instead of only being
  queryable by hand -- always via syslog/journald (works headless), and
  optionally via a desktop notification.
- **Historical trend reporting** (`--report [--since 24h] [--json]`):
  summarizes the daemon's history retrospectively -- top average CPU/
  total disk IO by process, a CPU-utilization sparkline, and (the real
  value-add) suspicious findings for processes that have *already exited*
  by the time you go looking.
- **Baseline/anomaly detection** (`--check-new`): flags currently-running
  processes whose executable path has never appeared in recorded history
  before, especially when also independently flagged suspicious --
  generalizes past any hardcoded name list.
- **Native desktop GUI** (`--gui`): a window with live ranking, plus tabs
  for every feature above, a system tray icon, and desktop notifications
  -- see [Native GUI](#native-gui) below.
- **Prometheus metrics export** (`--serve-metrics [addr]`): a minimal,
  hand-rolled HTTP server (plain `std::net`, no web framework at all)
  exposing current per-process CPU/memory/IO/blocked-state as Prometheus
  text-format metrics, so an existing monitoring stack can scrape
  `culprit` like anything else -- this is what makes it usable as real
  ops tooling, not just a personal CLI.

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

### `--report`: retrospective trend summary

This one **is** a real capture (against a quiet, nothing-suspicious
development machine, with `--daemon` run briefly beforehand to seed the
log) -- the point was to show genuinely boring, real output, not a
constructed worst case:

```
$ culprit --report --since 1h --top 3
=== Trend Report (last 1h, 4485 records across 8 ticks) ===
Overall system CPU utilization: ▂▅▁▂▂▂▂▂

--- Top average CPU% ---
culprit: averaged 1% of total system CPU
claude: averaged 1% of total system CPU
kwin_wayland: averaged 1% of total system CPU

--- Top total disk I/O (approximate) ---
brave: approx 273 KB total over the window
Discord: approx 81 KB total over the window
electron: approx 22 KB total over the window

--- Suspicious findings during this window ---
(none)
```

### `--check-persistence` and `--check-new`: representative output shape

Neither of these has anything to show on a clean machine (the whole point
-- a result like this is the common, good case), so the shapes below are
constructed to show what a hit looks like, built directly from the same
format strings the real code prints:

```
$ culprit --check-persistence
Cross-referencing currently-suspicious processes against autostart mechanisms...

evil (pid 5190) -- /tmp/.hidden/evil
  -> wired into autostart via systemd (user unit) (~/.config/systemd/user/evil.service)
  -> wired into autostart via cron (/etc/cron.d/weird)

$ culprit --check-new
Executable paths never seen before in recorded history:

  evil (pid 5190): /tmp/.hidden/evil [ALSO independently flagged as suspicious -- strong combined signal]
  update-helper (pid 6002): /opt/vendor/update-helper
```

## Install

### Download a prebuilt binary (recommended)

Grab the latest release from the
[Releases page](https://github.com/ErenYeager1836/culprit/releases) --
no Rust toolchain required:

- **Linux**: `culprit-linux-x86_64.tar.gz` -- contains the `culprit`
  binary, a `.desktop` file, and the app icon (see
  [Linux desktop integration](#linux-desktop-integration) below to wire
  those into your application menu).
- **Windows**: `culprit-windows-x86_64.zip` -- contains `culprit.exe`.

A `.sha256` checksum file ships alongside each archive.

**Linux runtime requirement, read before downloading**: the binary links
against GTK3 (used for the system tray icon) regardless of which mode
you run -- this applies even to `--oneshot`/`--daemon`/the terminal TUI,
which have nothing to do with the GUI, because dynamic library loading
happens once at process startup, not per-feature. Most desktop Linux
installs already have GTK3; a minimal/headless/server image likely
doesn't and the binary will fail to start with a "cannot open shared
object file" error until you install it:

```
sudo apt install libgtk-3-0        # Debian/Ubuntu
sudo pacman -S gtk3                # Arch
sudo dnf install gtk3              # Fedora
```

The tray icon itself additionally soft-depends on
`libayatana-appindicator` (or `libappindicator`) -- that one degrades
gracefully if it's missing (no tray icon, everything else still works);
GTK3 itself does not.

### Build from source

```
git clone https://github.com/ErenYeager1836/culprit.git
cd culprit
cargo install --locked --path .   # --locked: use the tested Cargo.lock (needs Rust 1.89+)
```

or just build and run the binary directly:

```
cargo build --release
./target/release/culprit
```

Not yet published to crates.io; once it is: `cargo install culprit`.

### Linux desktop integration

A `.desktop` file and icon theme entry are included for a proper
application-menu entry:

```
mkdir -p ~/.local/share/applications ~/.local/share/icons/hicolor/scalable/apps
cp packaging/culprit.desktop ~/.local/share/applications/
cp assets/icons/hicolor/scalable/apps/culprit.svg ~/.local/share/icons/hicolor/scalable/apps/
update-desktop-database ~/.local/share/applications 2>/dev/null || true
```

**AppImage packaging is a documented TODO, not a built/verified
artifact.** AppImage tooling (`linuxdeploy`/`appimagetool`) was not
available in the sandbox this project was built in, so rather than claim
a packaging step that was never actually run, here's what building one
would look like once you have that tooling:

```
cargo build --release
linuxdeploy --appdir AppDir -e target/release/culprit \
  -d packaging/culprit.desktop \
  -i assets/icons/hicolor/scalable/apps/culprit.svg \
  --output appimage
```

What *was* verified: the plain release binary runs correctly under a
real (if headless, via `Xvfb`) X11 session in this sandbox -- see
[Native GUI](#native-gui) for what that confirmed and didn't.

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

culprit --daemon --alert                 # also alert via syslog/journald on new HIGH findings
culprit --daemon --alert=desktop         # ...and a desktop notification (needs a D-Bus session)

culprit --check-persistence      # cross-reference flagged suspicious paths against autostart
culprit --report --since 6h      # retrospective trend summary from daemon history
culprit --report --since 6h --json
culprit --check-new              # flag never-before-seen executable paths (needs daemon history)

culprit --serve-metrics                      # Prometheus exporter on 127.0.0.1:9898/metrics
culprit --serve-metrics=0.0.0.0:9898          # ...on a specific address/port

culprit --gui                     # native desktop GUI instead of the terminal TUI
```

| Flag | Meaning |
|---|---|
| `--oneshot` | Print one snapshot as plain text and exit |
| `--json` | With `--oneshot`/`--report`, print JSON instead |
| `--watch-for SECONDS` | Sample across a longer window, then print and exit (cron/scripting) |
| `--top N` | Entries per ranked section (default 5) |
| `--daemon` | Run forever as a background history logger |
| `--alert[=MODE]` | With `--daemon`: opt-in alerting. Bare flag = syslog only; `desktop`/`both` add a desktop notification |
| `--analyze-evasion` | Report monitor-evasion correlation findings from history |
| `--since DURATION` | Time window for `--analyze-evasion`/`--report`, e.g. `24h`, `90m`, `2d` |
| `--check-hidden` | Opt-in brute-force hidden-process cross-check (not rootkit detection) |
| `--check-persistence` | Cross-reference currently-suspicious processes against autostart mechanisms |
| `--report` | Retrospective summary of daemon history (top CPU/IO, suspicious findings, CPU sparkline) |
| `--check-new` | Flag running processes whose exe path has never appeared in daemon history |
| `--min-history DURATION` | Minimum history span required before `--check-new` will claim anything (default 24h) |
| `--history-path PATH` | Override the daemon history log location |
| `--daemon-interval-ms MS` | Daemon sampling interval (default 2000) |
| `--retention-hours H` | How long the daemon keeps history before pruning (default 72) |
| `--serve-metrics[=ADDR]` | Serve Prometheus text-format metrics over HTTP and run forever (default `127.0.0.1:9898`) |
| `--gui` | Launch the native desktop GUI instead of the terminal TUI |

## Native GUI

`culprit --gui` opens a native window (built with [`egui`](https://github.com/emilk/egui)/
[`eframe`](https://github.com/emilk/egui) -- pure Rust, no Electron/web-tech,
still one single executable) that's a **fourth consumer of the same core
library** the CLI/TUI/`--oneshot`/`--json` already share: the GUI calls
`collector`/`rank`/`suspicious`/`evasion`/`hidden`/`persistence`/`report`/
`baseline` directly, the same way `--oneshot`'s JSON rendering does. It
is not a rewrite or a parallel implementation.

Rough layout (an ASCII mockup -- this environment has no way to take a
real screenshot of a native window, so this describes the actual
`egui` widget tree in `src/gui/view.rs` rather than claiming an image
that doesn't exist):

```
+--------------------------------------------------------------------+
| [Ranking] [Suspicious] [Monitor-Evasion] [Hidden-Process Check]    |
| [Persistence Audit] [Trend Report] [Settings]        ● normal      |
+--------------------------------------------------------------------+
|  Top CPU            |  Top Disk I/O         |  Top Memory          |
|  node: 94% ...       |  pacman: writing...   |  firefox: 1.3 GB     |
|  pacman: 12% ...      |  ...                  |  ...                 |
|----------------------------------------------------------------------|
|  Blocked Processes (D state / disk-wait)                            |
|  nfsd (pid 7): blocked in uninterruptible sleep ...                  |
+--------------------------------------------------------------------+
```

Tabs:

- **Ranking** -- the main view, auto-refreshing (~1s by default,
  adjustable in Settings): top CPU/disk-IO/memory columns plus the
  blocked-process callout, exactly the same `rank.rs`/`explain.rs`
  output `--oneshot` prints, rendered as labels instead of lines of text.
- **Suspicious** -- live suspicious-process findings, color-coded by
  severity.
- **Monitor-Evasion** -- reads the daemon's history log on demand
  ("Refresh from history" button) and shows evasion correlation findings.
- **Hidden-Process Check** -- on demand only (it's the same multi-second
  brute-force PID scan `--check-hidden` runs), executed on a background
  thread so the window never freezes while it runs; shows a spinner
  meanwhile.
- **Persistence Audit** -- on demand ("Audit now"), cross-references
  current suspicious findings against autostart mechanisms.
- **Trend Report** -- window-selectable (1h/6h/24h/7d) retrospective
  summary from daemon history, reusing `report::render_text` verbatim in
  a monospace block.
- **Settings** -- start/stop the background daemon and toggle/choose
  alerting *from the GUI*, instead of requiring CLI flags; also controls
  refresh interval and entries-per-section.

**System tray**: a tray icon (via the [`tray-icon`](https://github.com/tauri-apps/tray-icon)
crate) lets the GUI run minimized/in the background, with a right-click
menu (Show Window / Toggle Daemon / Quit) and an icon badge that tints
amber/red when a Warning/HIGH suspicious finding is present (the same
severity logic driving the in-window status dot shown above). Two
distinct things to keep straight here: the GTK3 *library* is a hard link
-time dependency of the binary itself (see [Install](#install) -- if
it's not installed at all, the whole binary fails to start, in every
mode, not just `--gui`); a running StatusNotifierWatcher/panel to
actually *dock the tray icon into* is a separate, runtime-only concern,
and GTK3 being present but no panel being available (headless, some
window managers, this project's own CI) is exactly the case that's
designed to degrade gracefully -- no tray icon, main window keeps working
regardless. See `src/gui/tray.rs`'s doc comment for the full honesty note
on what was and wasn't visually verified in the sandbox this was built in
(no real desktop panel was available to confirm click-through behavior;
the degrade-gracefully path *was* exercised for real).

**Main window rendering -- also not visually confirmed pixel-for-pixel
in this sandbox**, in the same spirit as the tray honesty note above:
the compiled binary was run under a real (if headless) `Xvfb` X11
server here, and stayed alive and responsive (no crash, no hang, CPU
usage consistent with a live redraw loop) for as long as it was left
running -- a real process-level liveness check, not a guess. A pixel
screenshot taken against that same `Xvfb` session came back blank,
which is a known category of gotcha with GLX direct-rendering content
under Xvfb and plain X screenshot tools (the rendered frame can bypass
the X server's own framebuffer entirely depending on the GL driver
path) rather than a confirmed rendering bug -- but since it couldn't be
conclusively distinguished from one in the time available, it's
reported here as "ran without crashing, pixel content unconfirmed"
rather than "verified working". The `egui::Context::run`-based headless
test is what actually proves the UI-drawing logic itself is sound
(every widget call for every tab executes without panicking); it just
can't prove what ends up on screen.

**Alerting**: the GUI fires through the exact same `alert::send_syslog`/
`alert::send_desktop_notification` functions and `AlertTracker` dedup
logic `--daemon --alert` uses -- not a second alerting implementation.
Toggle it in Settings.

**Icon**: a small procedurally-generated magnifying-glass-over-a-dot
motif (`src/icon.rs`, drawn as raw pixels at runtime -- no image-decoding
dependency, no risk of a missing asset file), matched by a hand-written
scalable SVG (`assets/icons/hicolor/scalable/apps/culprit.svg`) installed
for the Linux desktop icon theme.

**Testing**: GUI code is hard to meaningfully unit-test headlessly, and
this project didn't try to force it. What *is* tested: `gui/state.rs`'s
glue logic (tray severity computation, tab labels, the daemon start/stop
round trip, refresh-rate-limiting) has direct unit tests, same as every
other module in this codebase. More importantly, `gui/view.rs`'s actual
UI-drawing code (`draw_ui`) is a free function, not inlined into
`eframe::App::update`, specifically so it can be exercised headlessly via
`egui::Context::run` -- real `egui` immediate-mode execution, zero
window/GPU/eframe/winit involved -- for one full frame across every tab.
See `src/gui/mod.rs`'s `draw_ui_runs_one_full_frame_for_every_tab_without_panicking`
test.

## GitHub Action

Check a CI runner for the signs of a compromised build: cryptominers, processes running from a deleted
binary, names that masquerade as system processes, and the usual resource hogs. Linux runners only.

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: make build          # your build and test steps
      - uses: ErenYeager1836/culprit@action-v1
        with:
          fail-on: high          # low, medium, high or none
```

The action downloads the prebuilt `culprit` release, **verifies its SHA-256** (pinned for the default
version, and cross-checked against the published checksum file), then takes one snapshot.

| Input | Default | Purpose |
|---|---|---|
| `version` | `v0.1.0` | Release to download; must look like `vX.Y.Z` |
| `sha256` | | Expected archive checksum; empty uses the pin for the default version |
| `fail-on` | `high` | Fail the job at or above this suspicion level (`none` never fails) |
| `top` | `5` | Entries per ranked section |

Outputs: `report-file` (JSON), `suspicious-count` and `highest-level`. A heuristic tool is not an EDR:
a clean result does not prove a runner is clean.

## Windows support

**Core CPU/memory/disk-IO ranking works on Windows, via the GUI, using
the `sysinfo` crate. Everything else in this README is Linux-only.**
This is a deliberate, honestly-scoped v1, not a silent partial port:

- A platform-neutral `ProcessSource` trait (`src/process_source.rs`)
  abstracts "get a fresh snapshot of every visible process". The
  existing, fully-tested Linux implementation (`LinuxProcessSource`)
  wraps `collector::Sampler` *unmodified* -- this was added without
  touching a single line of the existing Linux collector or risking any
  of its tests. `WindowsProcessSource` (behind `#[cfg(target_os =
  "windows")]`) is additive, using `sysinfo` rather than hand-rolled
  WinAPI calls (faster to get correct, and this project's author/CI
  cannot run or debug raw Windows syscall code without a Windows
  machine anyway).
- Both return the same `ProcessMetrics` struct, so the GUI's Ranking tab
  (top CPU/memory/disk-IO) works **completely unmodified** on both
  platforms -- the Windows source just leaves the Linux-only fields
  (`exe_link`, `socket_inodes`, `cmdline` beyond the process name,
  high-CPU streak) empty/`None`.
- **D-state has no Windows equivalent and is not approximated.** Windows
  processes report a sentinel state that always reads as "not blocked" --
  deliberately, rather than mapping onto something like "not responding"
  (a GUI message-pump concept, not a scheduler state) that would imply a
  false equivalence.
- **CPU% semantics differ and are not reconciled.** Linux reports percent
  of *total system* CPU capacity (see `collector.rs`); `sysinfo` on
  Windows reports percent of *one core*, matching Task Manager's own
  convention. The GUI currently labels both the same way in `explain.rs`
  -- a known, documented cosmetic inaccuracy on Windows, left as-is
  rather than building a second platform-aware label just for this.
- **Explicitly NOT ported in this pass** (the GUI shows "Not available
  on Windows yet" in each of these tabs rather than silently looking
  empty/broken):
  - Suspicious-process/miner heuristics -- built entirely on `/proc`
    (`exe` readlink, `fd` socket inodes), no Windows equivalent reachable
    without a real Windows-specific implementation.
  - Persistence audit -- Windows' real mechanisms (Registry `Run` keys,
    the Startup folder, Scheduled Tasks, Services) are different enough
    to be a real future project, not a quick port of the Linux one.
  - The monitor-evasion daemon -- besides depending on the Linux
    collector, the monitor-name list (`top`/`htop`/`ps`) would need a
    Windows-specific list (`Taskmgr.exe`/`procexp.exe`/`ProcessHacker.exe`)
    that hasn't been built or tested.
  - Kernel-hiding cross-view check (`--check-hidden`) -- built on
    `kill(pid, 0)`, which has no Windows equivalent used here.
  - Syslog alerting -- Windows Event Log would be the real channel;
    deferred. Desktop notifications (`notify-rust`) still work, since
    that crate is genuinely cross-platform.
  - Prometheus export's per-process labels could plausibly work against
    `WindowsProcessSource` with modest effort, but wasn't wired up or
    tested in this pass -- left as a documented TODO rather than an
    untested claim.
- **Verification**: a `windows-latest` job in CI (`.github/workflows/ci.yml`)
  builds the *entire* crate -- lib, binary (GUI included), and every test
  target -- for Windows, then runs a real integration test
  (`tests/windows_process_source.rs`) that constructs
  `WindowsProcessSource`, takes two real samples, and asserts it finds
  the test process itself with a plausible (non-negative, finite) CPU%
  reading and a genuinely nonzero memory reading. This is what makes the
  Windows claim in this README real rather than "it compiled, probably
  fine" -- none of this was hand-verified on an actual Windows machine by
  the author, since none was available; CI is the actual proof.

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
- `--check-persistence` only checks systemd units, cron, XDG autostart,
  and shell rc files -- it does **not** cover every Linux autostart
  mechanism on every distro (init.d/rc.local scripts, udev rules,
  binfmt_misc, LD_PRELOAD tricks, polkit/D-Bus activation, container
  entrypoints, etc). A "no persistence mechanism found" result means
  exactly that: not found by *these specific checks*, not "this process
  can't survive a reboot".
- `--daemon --alert` can only notify you about findings that occur
  *after* alerting was turned on -- same fundamental limit as evasion
  detection. It also cannot alert on anything if the daemon itself isn't
  running, and desktop notifications silently degrade to a log line with
  no D-Bus session (by design, not a bug) -- `--alert` (syslog) is the
  channel that actually works unattended/headless/over SSH.
- `--report`'s "approximate total IO/CPU" figures are estimated from the
  *average* observed gap between recorded samples, not an exact
  accounting -- a daemon restart or a suspended/hibernated machine during
  the window will skew this. Good for "which process hogged the most IO
  this week", not for anything billing-grade.
- `--check-new`'s baseline is exactly as good as the daemon's uptime: if
  the daemon has only been running for a day, a once-a-month cron job's
  binary will look "new" the first time it runs even though it's
  completely routine. The minimum-history gate (default 24h) reduces but
  does not eliminate this; a new path alone is always low-priority
  information, and only the combination with an independent suspicious
  finding is meant to be read as a strong signal.
- The GUI's system tray integration was **not visually verified** in the
  environment this was built in -- there was no running desktop
  panel/StatusNotifierHost even under the `Xvfb` instance used to
  confirm the main window renders. The degrade-gracefully behavior (no
  panel -> tray silently absent, main window unaffected) was verified
  for real; a real panel showing the icon and responding to clicks was
  not. Treat the tray as "built against the real API, fails safe", not
  "seen working".
- On Windows, this is core-ranking-only (see
  [Windows support](#windows-support)) -- everything in the rest of this
  section (suspicious heuristics, `--check-hidden`, persistence,
  evasion) simply doesn't run there at all, and the GUI says so directly
  rather than showing an empty tab that could be misread as "checked,
  found nothing".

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

## Push alerting

`culprit --daemon --alert` turns the background logger from passive to
active:

- **syslog/journald** (always on once `--alert` is passed at all, in any
  mode): `journalctl -t culprit` will show new HIGH-severity findings as
  they're first seen. This is the channel that works on a headless server
  over SSH with no desktop session at all.
- **Desktop notification** (`--alert=desktop` or `--alert=both`, via
  standard D-Bus `notify-rust`): an actual popup, for interactive desktop
  use. If there's no D-Bus session (common on servers/containers/this
  very sandbox), it degrades to a log line instead of erroring.

Alerts are deduplicated per process *instance* (pid + start time, so a
later unrelated process reusing the same pid is never silenced by an
earlier instance's alert) -- you're notified once when a new HIGH finding
first appears, not every daemon tick for as long as it stays flagged.

## Prometheus metrics export

`culprit --serve-metrics` is a genuine (if deliberately tiny) HTTP
server -- not a mock, not a wrapper around a web framework, just
`std::net::TcpListener` parsing enough of an HTTP GET request to respond
to `/metrics`. It's single-threaded and blocking by design: a Prometheus
scrape every 15-60 seconds has no need for concurrent connection
handling, and every scrape triggers exactly one fresh sample, so the
rates reported are the deltas *since the last scrape* -- a natural fit
for Prometheus's pull model that needs no background thread or shared
state at all.

Real captured output (`curl http://127.0.0.1:9898/metrics` against a
quiet dev machine, second scrape so cpu% has a delta to report):

```
# HELP culprit_process_cpu_percent Percent of total system CPU capacity used by this process (not per-core).
# TYPE culprit_process_cpu_percent gauge
culprit_process_cpu_percent{pid="1",comm="systemd"} 0.0000
culprit_process_cpu_percent{pid="2",comm="kthreadd"} 0.0000
...
# HELP culprit_process_rss_bytes Resident memory in bytes.
# TYPE culprit_process_rss_bytes gauge
culprit_process_rss_bytes{pid="702",comm="Sonarr"} 104837120
...
# HELP culprit_process_blocked 1 if this process is currently in D-state (uninterruptible sleep), else 0.
# TYPE culprit_process_blocked gauge
culprit_process_blocked{pid="1",comm="systemd"} 0
```

Metric families: `culprit_process_cpu_percent`, `culprit_process_rss_bytes`,
`culprit_process_read_bytes_per_second`, `culprit_process_write_bytes_per_second`,
`culprit_process_blocked` -- each labeled `pid` and `comm`. The
suspicious-process/evasion/persistence findings are **not** exported as
metrics in this version; `/metrics` only covers the core resource
rankings. No TLS, no authentication -- bind it to `127.0.0.1` unless
you've put it behind something that provides both; the default address
already does this.

## Persistence-mechanism audit

`culprit --check-persistence` takes whatever the suspicious-process
heuristics already flagged *right now* and asks "how would this survive
a reboot": it parses `ExecStart=` out of systemd user/system unit files
(following `*.wants`/`*.requires` enablement symlinks), the time-field-
stripped command out of `/etc/crontab`/`/etc/cron.d/*`/`crontab -l`,
`Exec=` out of `~/.config/autostart/*.desktop`, and -- only ever as a
targeted substring search against a path *already* flagged, never
generically -- lines in `~/.bashrc`/`~/.profile`/`~/.zshrc` that
reference it. A suspicious binary wired into one of these is a much
higher priority than one that isn't (which likely just dies if killed).

## What's deliberately NOT included

Documented honestly as non-goals, not silently omitted:

- **No macOS support, and Windows is core-ranking-only.** `/proc` is a
  Linux-specific interface and is the whole basis of most of this tool's
  features. Windows gets core CPU/memory/disk-IO ranking through the GUI
  via a separate `sysinfo`-based implementation (see
  [Windows support](#windows-support)); macOS has no implementation at
  all in this version -- it wasn't requested and `sysinfo` would need a
  third `ProcessSource` impl to even attempt it.
- **No AppImage build artifact in this repository.** The packaging step
  is documented (see [Linux desktop integration](#linux-desktop-integration))
  but was never run, since `linuxdeploy`/`appimagetool` weren't available
  in the sandbox this was built in -- rather than claim a built,
  untested artifact, it's left as a documented command to run yourself.
- **No per-process network bandwidth breakdown.** Knowing *that* a
  process holds a connection to a given port (used for the mining-port
  heuristic) is very different from measuring *how much traffic* it's
  pushing per-process, which Linux doesn't expose cheaply without eBPF
  or netfilter accounting hooks -- out of scope for the "no special
  privileges" design goal.
- **No long-term historical graphing/dashboarding.** `--report` gives a
  retrospective text/JSON summary (top CPU/IO, suspicious findings, a
  sparkline) over whatever window the daemon's retention keeps (default
  72h) -- it is deliberately not a Grafana-style time-series database,
  there's no per-second graph of one process's CPU over a month, and
  retention is capped specifically so the log stays small and fast to
  parse, not to preserve months of history.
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
cargo test --all-targets
cargo bench --bench hot_paths   # optional, timed; see docs/BENCHMARKS.md
```

Building needs Rust 1.89 or newer (the `rust-version` in `Cargo.toml`,
checked in CI) and, on Linux, the GTK3/X11/Wayland development headers
listed in `.github/workflows/ci.yml`.

The test suite has four layers:

- **Unit tests** for every `/proc` parser and heuristic, using fixture
  strings captured from real `/proc` files (PID reuse, permission-denied,
  process-vanished-mid-sample, the evasion correlation true-positive and
  true-negative cases, and so on).
- **Property-based tests** (`tests/properties.rs`, proptest): no parser
  panics on arbitrary input, `/proc/[pid]/stat` parsing round-trips for
  any name a process can give itself, a process name cannot inject lines
  or labels into the Prometheus output, and history records round-trip.
- **Real-process integration tests** under `tests/` that spawn real child
  processes (`yes`, `dd`, and a `bash` loop that renames itself to a
  non-UTF-8 name) and check that culprit's actual sampling pipeline ranks
  them, against the real `/proc` of whatever machine runs them.
- **Benchmarks** (`benches/hot_paths.rs`, criterion) for the per-tick
  work, run once in test mode by `cargo test --all-targets` so they can't
  silently rot.

CI (`.github/workflows/ci.yml`) runs on every push and PR: `cargo fmt
--check`, `cargo clippy --all-targets -- -D warnings`, `cargo doc` with
warnings denied, the full test suite on Linux, a build of every target
plus the platform-relevant tests on Windows, and a build on the minimum
supported Rust version.

[DESIGN.md](DESIGN.md) explains the architecture and the tradeoffs behind
it, including bugs the property tests and benchmarks found.
[docs/BENCHMARKS.md](docs/BENCHMARKS.md) has measured per-tick costs and
how to reproduce them.

## License

MIT. See [LICENSE](LICENSE).
