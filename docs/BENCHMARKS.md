# Benchmarks

`benches/hot_paths.rs` measures the work `culprit` does on every sampling
tick. The daemon and TUI sample once per second indefinitely, so the
question is the per-tick cost and how it grows with the number of
processes and sockets on a machine.

```sh
cargo bench --bench hot_paths
```

CI does not run timed benchmarks (shared runners are too noisy for the
numbers to mean anything). It does run every benchmark once in test mode
via `cargo test --all-targets`, so a benchmark that stops compiling or
panics fails the build.

## Recorded results

One run on one machine, for orientation only. Re-run on your own hardware
before relying on any number here.

- Machine: cloud VM, 4 vCPU, Intel Xeon @ 2.10 GHz, Linux
- Toolchain: rustc 1.97.0, `cargo bench` (release profile, LTO on)
- Date: 2026-12-12
- Values are criterion's median estimate. Between two back-to-back runs of
  unchanged code, some groups moved by up to about 15%, so treat small
  differences as noise.

| Benchmark | Input | Time |
| --- | --- | --- |
| `parse/proc_pid_stat` | one realistic line | 0.71 µs |
| `parse/proc_pid_status_vmrss` | one realistic file | 0.23 µs |
| `parse/proc_pid_io` | one realistic file | 0.11 µs |
| `parse/proc_net_tcp` | 1,000 rows | 0.32 ms |
| `parse/proc_net_tcp` | 10,000 rows | 2.9 ms |
| `rank/top5_cpu_mem_io` | 1,000 processes | 51 µs |
| `rank/top5_cpu_mem_io` | 10,000 processes | 1.3 ms |
| `suspicious_evaluate_all` | 1,000 processes, 2,000 sockets | 0.33 ms |
| `suspicious_evaluate_all` | 5,000 processes, 10,000 sockets | 2.1 ms |
| `render_prometheus` | 1,000 processes | 1.9 ms |
| `sampler_tick_real_proc` | real `/proc`, 90 processes | 2.4 ms |

The real-`/proc` tick is dominated by filesystem reads (four `/proc` files, the `exe` symlink, and an
`fd` directory listing per process), not parsing: the parsers together
account for about 1 µs of the roughly 26 µs spent per process.

## The quadratic heuristic pass

The first run of these benchmarks showed the suspicious-process pass
growing much faster than linearly:

| Processes / sockets | Before | After | Speed-up |
| --- | --- | --- | --- |
| 200 / 400 | 172 µs | 64 µs | 2.7x |
| 1,000 / 2,000 | 2.86 ms | 0.33 ms | 8.6x |
| 5,000 / 10,000 | 63.2 ms | 2.06 ms | 31x |

Each `suspicious::evaluate` call scanned the entire `/proc/net/tcp` table
to find the process's mining-port connections, so a tick cost
O(processes × sockets). At 5,000 processes that was 6% of a one-second
tick on this machine, spent on one heuristic, and it would keep growing
with the square of the box's size.

`suspicious::evaluate_all` now builds a `MiningSocketIndex` (established
mining-port sockets keyed by inode) once per tick, so each process costs
O(its own socket count). The single-process `evaluate` keeps its
signature for library users such as `culprit-fleet`'s agent. A property
test in `tests/properties.rs` checks that `evaluate_all` returns exactly
what per-process `evaluate` and the old linear scan return, including
which port is reported when a process has several matching sockets.
