//! Property-based tests for every parser that consumes text a hostile
//! process can influence.
//!
//! `culprit` is a security-adjacent tool: the processes it inspects choose
//! their own names (`comm`, up to 15 bytes of almost anything) and command
//! lines, and the history log it reads back is a plain file in the user's
//! home directory. The example-based unit tests next to each parser cover
//! the known shapes; these tests generate thousands of inputs per run to
//! check the two properties that matter for a monitor:
//!
//! 1. **Never panic.** A panic in a parser takes down the TUI, the daemon,
//!    or the metrics server -- which is a way to blind the tool.
//! 2. **Round-trip.** Whatever a process names itself, the fields we
//!    extract are the fields the kernel wrote, and whatever we emit
//!    (Prometheus text, history lines) parses back to what we meant.

use culprit::history::{parse_record, serialize_record, HistoryRecord};
use culprit::metrics::ProcessMetrics;
use culprit::proc::{io, net, stat, status, sysstat, uptime};
use culprit::promexport::render_prometheus;
use culprit::rank;
use culprit::suspicious;
use proptest::prelude::*;

// ---------------------------------------------------------------------------
// Generators
// ---------------------------------------------------------------------------

/// A `comm` the kernel would accept: up to 15 bytes, no NUL. Built from
/// characters that are hostile to naive parsers (parens, whitespace,
/// newlines, quotes, backslashes) mixed with arbitrary Unicode, then
/// truncated on a char boundary to the kernel's 15-byte limit.
fn kernel_comm() -> impl Strategy<Value = String> {
    let hostile = prop::sample::select(vec![
        '(', ')', ' ', '\t', '\n', '"', '\\', ':', '}', '{', '=', ',',
    ]);
    let any_char = any::<char>().prop_filter("no NUL", |c| *c != '\0');
    prop::collection::vec(prop_oneof![hostile, any_char], 0..16).prop_map(|chars| {
        let mut s = String::new();
        for c in chars {
            if s.len() + c.len_utf8() > 15 {
                break;
            }
            s.push(c);
        }
        s
    })
}

fn proc_state() -> impl Strategy<Value = char> {
    prop::sample::select(vec!['R', 'S', 'D', 'Z', 'T', 't', 'X', 'I', 'P'])
}

fn metrics_with(comm: String, cpu: Option<f64>, rss: Option<u64>, state: char) -> ProcessMetrics {
    ProcessMetrics {
        pid: 1,
        comm,
        state,
        ppid: 0,
        starttime: 0,
        cmdline: vec![],
        exe_link: None,
        vm_rss_kb: rss,
        socket_inodes: vec![],
        cpu_percent: cpu,
        read_bytes_per_sec: None,
        write_bytes_per_sec: None,
        high_cpu_streak: None,
        process_age: None,
    }
}

// ---------------------------------------------------------------------------
// /proc/[pid]/stat
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn stat_parser_never_panics(input in ".*") {
        let _ = stat::parse_stat(&input);
    }

    /// The core claim of the stat parser's "scan for the last `)`" design:
    /// no matter what a process renames itself to, the numeric fields after
    /// comm are read correctly and comm comes back byte-for-byte.
    #[test]
    fn stat_round_trips_any_kernel_comm(
        pid in 1i32..=4_194_304,
        comm in kernel_comm(),
        state in proc_state(),
        ppid in 0i32..=4_194_304,
        utime in any::<u64>(),
        stime in any::<u64>(),
        starttime in any::<u64>(),
    ) {
        // Fields 1..=22 laid out exactly as the kernel's proc_pid_stat()
        // prints them, followed by the remaining fields we ignore.
        let line = format!(
            "{pid} ({comm}) {state} {ppid} {pid} {pid} 0 -1 4194304 0 0 0 0 \
             {utime} {stime} 0 0 20 0 1 0 {starttime} 123456 789 \
             18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0\n"
        );
        let parsed = stat::parse_stat(&line).expect("well-formed line must parse");
        prop_assert_eq!(parsed.pid, pid);
        prop_assert_eq!(parsed.comm, comm);
        prop_assert_eq!(parsed.state, state);
        prop_assert_eq!(parsed.ppid, ppid);
        prop_assert_eq!(parsed.utime, utime);
        prop_assert_eq!(parsed.stime, stime);
        prop_assert_eq!(parsed.starttime, starttime);
    }
}

// ---------------------------------------------------------------------------
// Other /proc parsers: total, never panic
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn small_parsers_never_panic(input in ".*") {
        let _ = status::parse_vm_rss_kb(&input);
        let _ = io::parse_io(&input);
        let _ = net::parse_tcp_table(&input);
        let _ = sysstat::parse_total_cpu_ticks(&input);
        let _ = sysstat::parse_cpu_count(&input);
        let _ = uptime::parse_uptime_seconds(&input);
    }

    /// Same, but with inputs shaped like the real files so the generator
    /// actually reaches the numeric-parsing branches instead of bailing on
    /// the first prefix check.
    #[test]
    fn sysstat_never_panics_on_huge_counters(fields in prop::collection::vec(any::<u64>(), 0..12)) {
        let line = format!(
            "cpu  {}\ncpu0 1 2 3\n",
            fields.iter().map(u64::to_string).collect::<Vec<_>>().join(" ")
        );
        let total = sysstat::parse_total_cpu_ticks(&line).unwrap();
        let exact: u128 = fields.iter().map(|&f| f as u128).sum();
        prop_assert_eq!(total as u128, exact.min(u64::MAX as u128));
    }

    #[test]
    fn tcp_table_round_trips_generated_rows(
        rows in prop::collection::vec((any::<u16>(), any::<u8>(), any::<u64>()), 0..50)
    ) {
        let mut text = String::from(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
        );
        for (i, (port, st, inode)) in rows.iter().enumerate() {
            text.push_str(&format!(
                "{i:4}: 0100007F:1F90 0200A8C0:{port:04X} {st:02X} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0000000000000000 20 4 30 10 -1\n"
            ));
        }
        let parsed = net::parse_tcp_table(&text);
        prop_assert_eq!(parsed.len(), rows.len());
        for (sock, (port, st, inode)) in parsed.iter().zip(rows.iter()) {
            prop_assert_eq!(sock.remote_port, *port);
            prop_assert_eq!(sock.state, *st);
            prop_assert_eq!(sock.inode, *inode);
        }
    }

    #[test]
    fn io_round_trips(read in any::<u64>(), write in any::<u64>()) {
        let text = format!(
            "rchar: 1\nwchar: 2\nsyscr: 3\nsyscw: 4\nread_bytes: {read}\nwrite_bytes: {write}\ncancelled_write_bytes: 0\n"
        );
        let parsed = io::parse_io(&text);
        prop_assert_eq!(parsed.read_bytes, read);
        prop_assert_eq!(parsed.write_bytes, write);
    }
}

// ---------------------------------------------------------------------------
// Prometheus export: a process name must never inject series or lines
// ---------------------------------------------------------------------------

/// Undo Prometheus label-value escaping (`\\`, `\"`, `\n`).
fn unescape_label(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Byte range of the raw (still-escaped) `comm` label value in one sample
/// line, honouring escapes so a `"` inside the value doesn't end it.
fn raw_comm_label(line: &str) -> Option<std::ops::Range<usize>> {
    let start = line.find("comm=\"")? + "comm=\"".len();
    let bytes = line.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(start..i),
            _ => i += 1,
        }
    }
    None
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    #[test]
    fn prometheus_comm_cannot_inject_lines_or_labels(
        comm in kernel_comm(),
        cpu in 0.0f64..1000.0,
        rss in 0u64..(1 << 40),
        state in proc_state(),
    ) {
        let m = metrics_with(comm.clone(), Some(cpu), Some(rss), state);
        let text = render_prometheus(std::slice::from_ref(&m));

        // 5 families x (HELP + TYPE) + cpu + rss + blocked samples. A comm
        // containing '\n' that escaped unescaped would add lines here.
        prop_assert_eq!(text.lines().count(), 13);

        let samples: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        prop_assert_eq!(samples.len(), 3);
        for line in samples {
            let range = raw_comm_label(line).expect("every sample has a comm label");
            prop_assert_eq!(unescape_label(&line[range.clone()]), comm.clone());
            // After the closing quote there must be exactly `} <value>`:
            // nothing the process controls can add a label or a second value.
            let after = &line[range.end..];
            prop_assert!(after.starts_with("\"} "), "label value not terminated cleanly: {line:?}");
            prop_assert_eq!(after[3..].split(' ').count(), 1);
        }
    }
}

// ---------------------------------------------------------------------------
// History log: daemon writes, --report/--check-new/--analyze-evasion read
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    #[test]
    fn history_record_round_trips(
        timestamp_secs in any::<u64>(),
        pid in any::<i32>(),
        starttime in any::<u64>(),
        comm in kernel_comm(),
        exe_path in ".{0,64}",
        // Serialization keeps two decimals, so generate values that are
        // exactly representable at that precision.
        cpu_cents in 0u32..100_000,
        read_cents in 0u64..10_000_000_000,
        write_cents in 0u64..10_000_000_000,
        suspicion_score in any::<u32>(),
        monitor_present in any::<bool>(),
    ) {
        let r = HistoryRecord {
            timestamp_secs, pid, starttime,
            comm: comm.clone(),
            exe_path: exe_path.clone(),
            cpu_percent: cpu_cents as f64 / 100.0,
            read_bytes_per_sec: read_cents as f64 / 100.0,
            write_bytes_per_sec: write_cents as f64 / 100.0,
            suspicion_score, monitor_present,
        };
        let line = serialize_record(&r);
        prop_assert_eq!(line.matches('\n').count(), 1, "a record must be exactly one line");

        let back = parse_record(&line).expect("serialized record must parse");
        let sanitize = |s: &str| s.replace(['\t', '\n', '\r'], "_");
        prop_assert_eq!(back.comm, sanitize(&comm));
        prop_assert_eq!(back.exe_path, sanitize(&exe_path));
        prop_assert_eq!(back.timestamp_secs, timestamp_secs);
        prop_assert_eq!(back.pid, pid);
        prop_assert_eq!(back.starttime, starttime);
        prop_assert!((back.cpu_percent - r.cpu_percent).abs() < 0.006);
        prop_assert!((back.read_bytes_per_sec - r.read_bytes_per_sec).abs() < 0.006 * r.read_bytes_per_sec.max(1.0));
        prop_assert_eq!(back.suspicion_score, suspicion_score);
        prop_assert_eq!(back.monitor_present, monitor_present);
    }

    #[test]
    fn history_parser_never_panics(line in ".*") {
        let _ = parse_record(&line);
    }

    /// The history file lives in the user's home directory and is read
    /// back by `--report`, which sorts by these values. Non-finite numbers
    /// must be rejected at parse time rather than reaching a sort.
    #[test]
    fn history_rejects_non_finite_rates(bad in prop::sample::select(vec!["NaN", "inf", "-inf", "infinity"]), col in 5usize..8) {
        let mut fields = vec!["1", "2", "3", "comm", "/bin/x", "1.00", "2.00", "3.00", "0", "0"];
        fields[col] = bad;
        let line = fields.join("\t");
        prop_assert!(parse_record(&line).is_none());
    }
}

// ---------------------------------------------------------------------------
// Ranking: total ordering, no panics, correct order
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn top_by_cpu_never_panics_and_is_sorted(
        // `prop::num::f64::ANY` includes NaN and infinities, unlike `any::<f64>()`.
        cpus in prop::collection::vec(prop::option::of(prop::num::f64::ANY), 0..64),
        n in 0usize..80,
    ) {
        let procs: Vec<ProcessMetrics> = cpus
            .iter()
            .map(|&c| metrics_with("p".into(), c, None, 'S'))
            .collect();
        let top = rank::top_by_cpu(&procs, n);
        let with_value = cpus.iter().filter(|c| c.is_some()).count();
        prop_assert_eq!(top.len(), n.min(with_value));
        let finite: Vec<f64> = top
            .iter()
            .filter_map(|m| m.cpu_percent)
            .filter(|v| !v.is_nan())
            .collect();
        prop_assert!(finite.windows(2).all(|w| w[0] >= w[1]), "not descending: {finite:?}");
    }

    #[test]
    fn top_by_mem_returns_the_largest(
        rss in prop::collection::vec(prop::option::of(any::<u64>()), 0..64),
        n in 0usize..80,
    ) {
        let procs: Vec<ProcessMetrics> = rss
            .iter()
            .map(|&r| metrics_with("p".into(), None, r, 'S'))
            .collect();
        let top: Vec<u64> = rank::top_by_mem(&procs, n).iter().map(|m| m.vm_rss_kb.unwrap()).collect();

        let mut expected: Vec<u64> = rss.iter().flatten().copied().collect();
        expected.sort_unstable_by(|a, b| b.cmp(a));
        expected.truncate(n);
        prop_assert_eq!(top, expected);
    }
}

// ---------------------------------------------------------------------------
// Suspicious-process heuristics: indexed evaluation == naive linear scan
// ---------------------------------------------------------------------------

/// The pre-index implementation of the mining-port check, kept here as the
/// reference: scan the whole socket table, first match in table order wins.
fn reference_mining_port(socket_inodes: &[u64], table: &[net::TcpSocket]) -> Option<u16> {
    table
        .iter()
        .filter(|s| s.state == net::TCP_STATE_ESTABLISHED)
        .filter(|s| socket_inodes.contains(&s.inode))
        .find(|s| suspicious::MINING_STRATUM_PORTS.contains(&s.remote_port))
        .map(|s| s.remote_port)
}

fn port() -> impl Strategy<Value = u16> {
    prop_oneof![
        prop::sample::select(suspicious::MINING_STRATUM_PORTS.to_vec()),
        any::<u16>(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn evaluate_all_matches_per_process_evaluate_and_reference_scan(
        procs in prop::collection::vec(prop::collection::vec(0u64..40, 0..6), 0..20),
        table in prop::collection::vec(
            (0u64..40, port(), prop::sample::select(vec![net::TCP_STATE_ESTABLISHED, net::TCP_STATE_LISTEN, 0x06])),
            0..60,
        ),
    ) {
        let table: Vec<net::TcpSocket> = table
            .into_iter()
            .map(|(inode, remote_port, state)| net::TcpSocket { inode, remote_port, state })
            .collect();
        let metrics: Vec<ProcessMetrics> = procs
            .iter()
            .enumerate()
            .map(|(i, inodes)| {
                let mut m = metrics_with(format!("p{i}"), Some(1.0), None, 'S');
                m.pid = i as i32 + 1;
                m.socket_inodes = inodes.clone();
                m
            })
            .collect();

        let all = suspicious::evaluate_all(&metrics, &table, None);
        let one_by_one: Vec<_> = metrics
            .iter()
            .filter_map(|m| suspicious::evaluate(m, &table, None))
            .collect();
        prop_assert_eq!(&all, &one_by_one);

        for m in &metrics {
            let expected = reference_mining_port(&m.socket_inodes, &table);
            let got = all.iter().find(|f| f.pid == m.pid).and_then(|f| {
                f.signals.iter().find_map(|s| match s {
                    suspicious::SuspicionSignal::MiningPortConnection(p) => Some(*p),
                    _ => None,
                })
            });
            prop_assert_eq!(got, expected, "pid {} inodes {:?}", m.pid, m.socket_inodes);
        }
    }
}
