//! Prometheus text-exposition-format rendering for `--serve-metrics`.
//! Pure string rendering, deliberately kept separate from the HTTP
//! transport (`serve.rs`) so it's testable without a real socket.

use crate::metrics::ProcessMetrics;

/// Escape a label value per the Prometheus text exposition format:
/// backslash and double-quote are backslash-escaped, newlines become
/// literal `\n`. `comm` (max 15 bytes, kernel-controlled) is unlikely to
/// contain any of these, but a process can rename itself to anything via
/// `prctl`, so this is not optional.
fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn metric_line(name: &str, pid: i32, comm: &str, value: impl std::fmt::Display) -> String {
    format!(
        "{name}{{pid=\"{pid}\",comm=\"{}\"}} {value}\n",
        escape_label(comm)
    )
}

/// Render the current process list as Prometheus text-format metrics.
/// One `# HELP`/`# TYPE` pair per metric family (not per process, which
/// Prometheus would reject as invalid), then one gauge line per process
/// that actually has a value for that family.
pub fn render_prometheus(metrics: &[ProcessMetrics]) -> String {
    let mut out = String::new();

    out.push_str(
        "# HELP culprit_process_cpu_percent Percent of total system CPU capacity used by this process (not per-core).\n\
         # TYPE culprit_process_cpu_percent gauge\n",
    );
    for m in metrics {
        if let Some(v) = m.cpu_percent {
            out.push_str(&metric_line(
                "culprit_process_cpu_percent",
                m.pid,
                &m.comm,
                format!("{v:.4}"),
            ));
        }
    }

    out.push_str(
        "# HELP culprit_process_rss_bytes Resident memory in bytes.\n\
         # TYPE culprit_process_rss_bytes gauge\n",
    );
    for m in metrics {
        if let Some(kb) = m.vm_rss_kb {
            out.push_str(&metric_line(
                "culprit_process_rss_bytes",
                m.pid,
                &m.comm,
                kb * 1024,
            ));
        }
    }

    out.push_str(
        "# HELP culprit_process_read_bytes_per_second Disk read rate in bytes/sec.\n\
         # TYPE culprit_process_read_bytes_per_second gauge\n",
    );
    for m in metrics {
        if let Some(v) = m.read_bytes_per_sec {
            out.push_str(&metric_line(
                "culprit_process_read_bytes_per_second",
                m.pid,
                &m.comm,
                format!("{v:.2}"),
            ));
        }
    }

    out.push_str(
        "# HELP culprit_process_write_bytes_per_second Disk write rate in bytes/sec.\n\
         # TYPE culprit_process_write_bytes_per_second gauge\n",
    );
    for m in metrics {
        if let Some(v) = m.write_bytes_per_sec {
            out.push_str(&metric_line(
                "culprit_process_write_bytes_per_second",
                m.pid,
                &m.comm,
                format!("{v:.2}"),
            ));
        }
    }

    out.push_str(
        "# HELP culprit_process_blocked 1 if this process is currently in D-state (uninterruptible sleep), else 0.\n\
         # TYPE culprit_process_blocked gauge\n",
    );
    for m in metrics {
        out.push_str(&metric_line(
            "culprit_process_blocked",
            m.pid,
            &m.comm,
            if m.is_blocked() { 1 } else { 0 },
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metric(
        pid: i32,
        comm: &str,
        cpu: Option<f64>,
        rss_kb: Option<u64>,
        state: char,
    ) -> ProcessMetrics {
        ProcessMetrics {
            pid,
            comm: comm.into(),
            state,
            ppid: 1,
            starttime: 0,
            cmdline: vec![],
            exe_link: None,
            vm_rss_kb: rss_kb,
            socket_inodes: vec![],
            cpu_percent: cpu,
            read_bytes_per_sec: Some(1234.5),
            write_bytes_per_sec: Some(0.0),
            high_cpu_streak: None,
            process_age: None,
        }
    }

    #[test]
    fn renders_help_and_type_once_per_family() {
        let out = render_prometheus(&[metric(1, "a", Some(5.0), Some(100), 'R')]);
        assert_eq!(out.matches("# HELP culprit_process_cpu_percent").count(), 1);
        assert_eq!(out.matches("# TYPE culprit_process_cpu_percent").count(), 1);
    }

    #[test]
    fn renders_a_cpu_percent_line_with_pid_and_comm_labels() {
        let out = render_prometheus(&[metric(4021, "node", Some(94.0), Some(812_000), 'R')]);
        assert!(out.contains("culprit_process_cpu_percent{pid=\"4021\",comm=\"node\"} 94.0000"));
    }

    #[test]
    fn converts_rss_kb_to_bytes() {
        let out = render_prometheus(&[metric(1, "x", None, Some(1000), 'R')]);
        assert!(out.contains("culprit_process_rss_bytes{pid=\"1\",comm=\"x\"} 1024000"));
    }

    #[test]
    fn skips_processes_with_no_value_for_a_family() {
        // No cpu_percent (first sample) -- must not emit a line for it,
        // but should still emit for families it does have data for.
        let out = render_prometheus(&[metric(1, "x", None, Some(500), 'R')]);
        assert!(!out.contains("culprit_process_cpu_percent{pid=\"1\""));
        assert!(out.contains("culprit_process_rss_bytes{pid=\"1\""));
    }

    #[test]
    fn blocked_state_is_reported_as_1() {
        let out = render_prometheus(&[metric(7, "nfsd", None, None, 'D')]);
        assert!(out.contains("culprit_process_blocked{pid=\"7\",comm=\"nfsd\"} 1"));
    }

    #[test]
    fn escapes_quotes_backslashes_and_newlines_in_comm() {
        let out = render_prometheus(&[metric(1, "weird\"name\\with\nstuff", Some(1.0), None, 'R')]);
        assert!(out.contains("comm=\"weird\\\"name\\\\with\\nstuff\""));
    }
}
