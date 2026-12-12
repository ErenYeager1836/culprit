//! Benchmarks for the work `culprit` does on every sampling tick.
//!
//! The tool samples once per second, forever, as a daemon. What matters is
//! the per-tick cost and how it scales with the number of processes and
//! sockets on the box, so the synthetic benchmarks are parameterised by
//! size. `sampler_tick_real_proc` measures the real end-to-end cost
//! against whatever `/proc` the benchmark runs on.
//!
//! Run with `cargo bench --bench hot_paths`. Results from one machine are
//! recorded in `docs/BENCHMARKS.md`.

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use culprit::metrics::ProcessMetrics;
use culprit::proc::net::{TcpSocket, TCP_STATE_ESTABLISHED};
use culprit::proc::{io, net, stat, status};
use culprit::{promexport, rank, suspicious};

const STAT_LINE: &str = "33987 (pacman) R 1 33987 33987 0 -1 4194304 1234 0 12 0 450 120 0 0 20 0 1 0 998877 123456789 4567 18446744073709551615 94834239488 94834256789 140737488343296 0 0 0 0 4096 0 0 0 17 3 0 0 0 0 0 94834258880 94834259904 94834999296 140737488347334 140737488347354 140737488347354 140737488348663 0\n";

const STATUS: &str = "Name:\tpacman\nUmask:\t0022\nState:\tR (running)\nTgid:\t33987\nNgid:\t0\nPid:\t33987\nPPid:\t1\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nFDSize:\t64\nGroups:\t1000\nVmPeak:\t  123456 kB\nVmSize:\t  120000 kB\nVmLck:\t       0 kB\nVmPin:\t       0 kB\nVmHWM:\t   45678 kB\nVmRSS:\t   45678 kB\nRssAnon:\t   30000 kB\nRssFile:\t   15678 kB\nVmData:\t   90000 kB\nThreads:\t4\n";

const IO: &str = "rchar: 102400\nwchar: 51200\nsyscr: 20\nsyscw: 10\nread_bytes: 4096\nwrite_bytes: 12582912\ncancelled_write_bytes: 0\n";

fn tcp_table(rows: usize) -> String {
    let mut s = String::from("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n");
    for i in 0..rows {
        s.push_str(&format!(
            "{i:4}: 0100007F:1F90 0200A8C0:{:04X} 01 00000000:00000000 00:00000000 00000000  1000        0 {} 1 0000000000000000 20 4 30 10 -1\n",
            1024 + (i % 60000),
            100_000 + i
        ));
    }
    s
}

/// `n` processes, each owning `socks_per_proc` socket inodes, with CPU,
/// memory and I/O values spread out so rankings do real work.
fn synthetic_metrics(n: usize, socks_per_proc: usize) -> Vec<ProcessMetrics> {
    (0..n)
        .map(|i| ProcessMetrics {
            pid: i as i32 + 1,
            comm: format!("proc{i}"),
            state: if i % 97 == 0 { 'D' } else { 'S' },
            ppid: 1,
            starttime: i as u64,
            cmdline: vec![format!("/usr/bin/proc{i}"), "--flag".into()],
            exe_link: Some(format!("/usr/bin/proc{i}")),
            vm_rss_kb: Some((i as u64 * 7919) % 4_000_000),
            socket_inodes: (0..socks_per_proc)
                .map(|s| 100_000 + (i * socks_per_proc + s) as u64)
                .collect(),
            cpu_percent: Some(((i * 37) % 1000) as f64 / 10.0),
            read_bytes_per_sec: Some(((i * 13) % 5000) as f64),
            write_bytes_per_sec: Some(((i * 17) % 5000) as f64),
            high_cpu_streak: None,
            process_age: None,
        })
        .collect()
}

fn synthetic_sockets(n: usize) -> Vec<TcpSocket> {
    (0..n)
        .map(|i| TcpSocket {
            inode: 100_000 + i as u64,
            remote_port: 1024 + (i % 60000) as u16,
            state: TCP_STATE_ESTABLISHED,
        })
        .collect()
}

fn parsers(c: &mut Criterion) {
    let mut g = c.benchmark_group("parse");
    g.bench_function("proc_pid_stat", |b| {
        b.iter(|| stat::parse_stat(black_box(STAT_LINE)))
    });
    g.bench_function("proc_pid_status_vmrss", |b| {
        b.iter(|| status::parse_vm_rss_kb(black_box(STATUS)))
    });
    g.bench_function("proc_pid_io", |b| b.iter(|| io::parse_io(black_box(IO))));
    for rows in [100usize, 1_000, 10_000] {
        let table = tcp_table(rows);
        g.throughput(Throughput::Elements(rows as u64));
        g.bench_with_input(BenchmarkId::new("proc_net_tcp", rows), &table, |b, t| {
            b.iter(|| net::parse_tcp_table(black_box(t)))
        });
    }
    g.finish();
}

fn ranking(c: &mut Criterion) {
    let mut g = c.benchmark_group("rank");
    for n in [100usize, 1_000, 10_000] {
        let procs = synthetic_metrics(n, 0);
        g.throughput(Throughput::Elements(n as u64));
        g.bench_with_input(BenchmarkId::new("top5_cpu_mem_io", n), &procs, |b, p| {
            b.iter(|| {
                (
                    rank::top_by_cpu(black_box(p), 5).len(),
                    rank::top_by_mem(black_box(p), 5).len(),
                    rank::top_by_io(black_box(p), 5).len(),
                )
            })
        });
    }
    g.finish();
}

/// `suspicious::evaluate` runs once per process per tick and, for the
/// mining-port check, scans the system-wide socket table for each process's
/// socket inodes. This measures the full per-tick heuristic pass and how it
/// scales when processes and sockets grow together.
fn heuristics(c: &mut Criterion) {
    let mut g = c.benchmark_group("suspicious_evaluate_all");
    g.sample_size(30);
    for (procs, socks_per_proc) in [(200usize, 2usize), (1_000, 2), (5_000, 2)] {
        let metrics = synthetic_metrics(procs, socks_per_proc);
        let sockets = synthetic_sockets(procs * socks_per_proc);
        g.throughput(Throughput::Elements(procs as u64));
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("{procs}p_{}s", procs * socks_per_proc)),
            &(metrics, sockets),
            |b, (m, s)| {
                b.iter(|| {
                    suspicious::evaluate_all(black_box(m), black_box(s), Some("/home/bench")).len()
                })
            },
        );
    }
    g.finish();
}

fn prometheus(c: &mut Criterion) {
    let mut g = c.benchmark_group("render_prometheus");
    for n in [100usize, 1_000] {
        let procs = synthetic_metrics(n, 0);
        g.throughput(Throughput::Elements(n as u64));
        g.bench_with_input(BenchmarkId::from_parameter(n), &procs, |b, p| {
            b.iter(|| promexport::render_prometheus(black_box(p)).len())
        });
    }
    g.finish();
}

/// End-to-end: one real `Sampler::tick` over the live `/proc` (enumerate,
/// read stat/cmdline/exe/status/io/fd for every pid, diff against the
/// previous tick). Depends entirely on the machine and how many processes
/// it is running, so the result is only comparable on the same box.
#[cfg(target_os = "linux")]
fn sampler_tick_real_proc(c: &mut Criterion) {
    let mut sampler = culprit::collector::Sampler::default();
    sampler.tick();
    let n = sampler.tick().len();
    let mut g = c.benchmark_group("sampler_tick_real_proc");
    g.sample_size(30);
    g.throughput(Throughput::Elements(n as u64));
    g.bench_function(BenchmarkId::from_parameter(format!("{n}_pids")), |b| {
        b.iter(|| sampler.tick().len())
    });
    g.finish();
}

#[cfg(not(target_os = "linux"))]
fn sampler_tick_real_proc(_: &mut Criterion) {}

criterion_group!(
    benches,
    parsers,
    ranking,
    heuristics,
    prometheus,
    sampler_tick_real_proc
);
criterion_main!(benches);
