use clap::Parser;
use culprit::cli::{parse_duration_str, Cli};
use culprit::{baseline, daemon, evasion, history, oneshot, persistence, report, rootkit};
use std::collections::HashSet;
use std::time::Duration;

fn main() {
    let cli = Cli::parse();

    if cli.daemon {
        run_daemon(&cli);
        return;
    }

    if cli.analyze_evasion {
        run_analyze_evasion(&cli);
        return;
    }

    if cli.check_hidden {
        run_check_hidden();
        return;
    }

    if cli.check_persistence {
        run_check_persistence();
        return;
    }

    if cli.report {
        run_report(&cli);
        return;
    }

    if cli.check_new {
        run_check_new(&cli);
        return;
    }

    if let Some(addr) = &cli.serve_metrics {
        if let Err(e) = culprit::serve::run(addr) {
            eprintln!("culprit --serve-metrics: failed to start server on {addr}: {e}");
            std::process::exit(1);
        }
        return;
    }

    if cli.oneshot || cli.watch_for.is_some() || cli.json {
        run_oneshot(&cli);
        return;
    }

    if cli.gui {
        if let Err(e) = culprit::gui::run() {
            eprintln!("culprit --gui: failed to start: {e}");
            std::process::exit(1);
        }
        return;
    }

    culprit::ui::run(cli.top);
}

fn history_path(cli: &Cli) -> std::path::PathBuf {
    cli.history_path
        .clone()
        .unwrap_or_else(history::default_history_path)
}

fn run_daemon(cli: &Cli) {
    let config = daemon::DaemonConfig {
        history_path: history_path(cli),
        interval: Duration::from_millis(cli.daemon_interval_ms),
        retention: Duration::from_secs(cli.retention_hours * 3600),
        alert_mode: cli.alert,
    };
    eprintln!(
        "culprit --daemon: logging to {} every {}ms (retention: {}h, alert: {})",
        config.history_path.display(),
        cli.daemon_interval_ms,
        cli.retention_hours,
        cli.alert
            .map(|m| format!("{m:?}"))
            .unwrap_or_else(|| "off".to_string())
    );
    daemon::run(&config, || false);
}

fn run_analyze_evasion(cli: &Cli) {
    let path = history_path(cli);
    let Ok(contents) = std::fs::read_to_string(&path) else {
        println!(
            "No daemon history found at {}. Run `culprit --daemon` continuously first \
             (see README for the included systemd service) and check back later.",
            path.display()
        );
        return;
    };

    let records = history::parse_log(&contents);
    let since = parse_duration_str(&cli.since).unwrap_or(Duration::from_secs(24 * 3600));
    let cutoff = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().saturating_sub(since.as_secs()))
        .unwrap_or(0);
    let records: Vec<_> = records
        .into_iter()
        .filter(|r| r.timestamp_secs >= cutoff)
        .collect();

    if records.is_empty() {
        println!(
            "History log exists but has no records in the last {}. Nothing to analyze yet.",
            cli.since
        );
        return;
    }

    let findings = evasion::detect_evasion(&records, &evasion::EvasionParams::default());
    if findings.is_empty() {
        println!(
            "No monitor-evasion pattern detected in the last {} of history ({} records). \
             This means no process matched the correlation pattern in available data -- not \
             proof nothing is wrong, just nothing the heuristic caught.",
            cli.since,
            records.len()
        );
    } else {
        println!("Possible monitor-evasion patterns (correlation, not proof):\n");
        for f in &findings {
            println!(
                "  {} -- active {:.0}% of time outside monitor windows, {:.0}% during \
                 ({} monitor episodes observed). Investigate further; do not treat as confirmed.",
                f.comm,
                f.active_fraction_outside_monitor * 100.0,
                f.active_fraction_during_monitor * 100.0,
                f.monitor_episodes_observed
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run_check_hidden() {
    eprintln!(
        "culprit --check-hidden: not supported on this platform yet (it's built on Linux's \
         kill(pid, 0)-vs-/proc-listing cross-check, which has no Windows equivalent in this \
         version). See README's \"Windows support\" section."
    );
}

#[cfg(target_os = "linux")]
fn run_check_hidden() {
    println!("Running best-effort hidden-process cross-check (View A vs View B)...");
    println!("This is NOT rootkit detection -- see README for what it can and cannot catch.\n");

    let view_a: HashSet<i32> = culprit::process::list_pids().into_iter().collect();
    let pid_max_raw = std::fs::read_to_string("/proc/sys/kernel/pid_max").unwrap_or_default();
    let pid_max = rootkit::parse_pid_max(&pid_max_raw);

    println!("Scanning pids 1..{pid_max} not already in the /proc listing (this can take a few seconds)...");
    let mismatches = rootkit::brute_force_hidden_candidates(&view_a, pid_max);

    if mismatches.is_empty() {
        println!(
            "\nNo view mismatch found: every pid that responded to a direct existence probe \
             was also visible in the plain /proc directory listing. This means View A and \
             View B agree -- it does NOT mean the system is clean or free of rootkits; a \
             sufficiently thorough rootkit hooks every codepath checked here, including this one."
        );
    } else {
        println!(
            "\nPossible hidden process(es) (view mismatch) -- responded to a direct probe but \
             were absent from the /proc directory listing:"
        );
        for pid in mismatches {
            println!("  pid {pid}");
        }
        println!(
            "\nThis is weak, best-effort evidence, not confirmation. See README for what this \
             check can and cannot catch."
        );
    }
}

fn run_report(cli: &Cli) {
    let path = history_path(cli);
    let Ok(contents) = std::fs::read_to_string(&path) else {
        println!(
            "No daemon history found at {}. Run `culprit --daemon` continuously first \
             (see README for the included systemd service) and check back later.",
            path.display()
        );
        return;
    };

    let records = history::parse_log(&contents);
    let since = parse_duration_str(&cli.since).unwrap_or(Duration::from_secs(24 * 3600));
    let cutoff = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().saturating_sub(since.as_secs()))
        .unwrap_or(0);
    let records: Vec<_> = records
        .into_iter()
        .filter(|r| r.timestamp_secs >= cutoff)
        .collect();

    let Some(trend) = report::build_report(&records, cli.top) else {
        println!(
            "History log exists but has no records in the last {}. Nothing to report yet.",
            cli.since
        );
        return;
    };

    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&trend).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!("{}", report::render_text(&trend, &cli.since));
    }
}

fn run_check_new(cli: &Cli) {
    let path = history_path(cli);
    let Ok(contents) = std::fs::read_to_string(&path) else {
        println!(
            "No daemon history found at {}. Run `culprit --daemon` continuously first \
             (see README for the included systemd service) -- --check-new needs an \
             accumulated baseline to compare against, so this will take time to become useful.",
            path.display()
        );
        return;
    };
    let history_records = history::parse_log(&contents);

    let min_history =
        parse_duration_str(&cli.min_history).unwrap_or(Duration::from_secs(24 * 3600));
    let params = baseline::BaselineParams {
        min_history,
        ..baseline::BaselineParams::default()
    };

    // A real two-sample snapshot so the suspicious-process heuristics
    // have something to evaluate, same as --oneshot/--check-persistence.
    let snapshot = oneshot::take_snapshot(Duration::from_secs(1));
    let suspicious_pids: HashSet<i32> = snapshot.suspicious.iter().map(|f| f.pid).collect();

    match baseline::check_new_binaries(
        &history_records,
        &snapshot.metrics,
        &suspicious_pids,
        &params,
    ) {
        Err(insufficient) => {
            println!(
                "Not enough history yet to make a 'never seen before' claim: observed {:.1}h \
                 of history across {} distinct samples (need at least {:.1}h and {} samples). \
                 Keep `culprit --daemon` running and check back later.",
                insufficient.observed_span_secs as f64 / 3600.0,
                insufficient.distinct_samples,
                insufficient.required_span_secs as f64 / 3600.0,
                insufficient.required_samples
            );
        }
        Ok(findings) if findings.is_empty() => {
            println!(
                "No currently-running process has an executable path absent from recorded \
                 history. This means nothing new showed up against the baseline -- not proof \
                 nothing is wrong, just nothing novel by this specific signal."
            );
        }
        Ok(findings) => {
            println!("Executable paths never seen before in recorded history:\n");
            for f in &findings {
                let marker = if f.also_suspicious {
                    " [ALSO independently flagged as suspicious -- strong combined signal]"
                } else {
                    ""
                };
                println!("  {} (pid {}): {}{marker}", f.comm, f.pid, f.exe_path);
            }
            println!(
                "\nA new path alone is routine (every software update/install produces one); \
                 treat entries without the combined-signal marker as low priority."
            );
        }
    }
}

fn run_check_persistence() {
    println!("Cross-referencing currently-suspicious processes against autostart mechanisms...\n");

    // One real two-sample snapshot so the suspicious-process heuristics
    // (including the sustained-high-cpu signal, which needs a delta)
    // have something real to evaluate -- same as --oneshot.
    let snapshot = oneshot::take_snapshot(Duration::from_secs(1));
    if snapshot.suspicious.is_empty() {
        println!(
            "No suspicious processes currently flagged -- nothing to check persistence for \
             right now. This only audits processes already flagged by the suspicious-process \
             heuristics; it does not scan every autostart entry on the system against every \
             possible threat."
        );
        return;
    }

    let home_dir = std::env::var("HOME").ok();
    let entries = persistence::collect_real_entries(home_dir.as_deref());
    let results = persistence::audit(&snapshot.suspicious, &entries);

    if results.is_empty() {
        println!(
            "Suspicious processes were flagged, but none had a known executable path to search \
             for (exe path requires ptrace permission, generally only available for your own \
             processes)."
        );
        return;
    }

    for r in &results {
        println!("{} (pid {}) -- {}", r.comm, r.pid, r.exe_path);
        if r.has_persistence() {
            for entry in &r.references {
                let detail = if entry.kind == persistence::PersistenceKind::ShellRc {
                    persistence::scan_shell_rc_for_path(&entry.command, &r.exe_path)
                        .first()
                        .map(|line| format!(": {}", line.trim()))
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                println!(
                    "  -> wired into autostart via {} ({}){detail}",
                    entry.kind.label(),
                    entry.source_file
                );
            }
        } else {
            println!(
                "  -> no persistence mechanism found referencing this path (lower priority -- \
                 if this process is killed, it likely won't come back on its own)"
            );
        }
    }
    println!(
        "\nNote: this only checks systemd units, cron, XDG autostart, and shell rc files -- not \
         every possible Linux autostart mechanism (e.g. init.d scripts, udev rules, or distro-\
         specific hooks aren't covered). Absence of a result here is not proof of no persistence."
    );
}

fn run_oneshot(cli: &Cli) {
    // Plain --oneshot/--json samples for 1 second (long enough for a
    // stable cpu% reading without feeling slow for scripting use). With
    // --watch-for N, we genuinely sample across the full N seconds, since
    // that's the whole point of the flag: a longer, steadier window for
    // cron/scripting use.
    let interval = Duration::from_secs(cli.watch_for.unwrap_or(1).max(1));
    let snapshot = oneshot::take_snapshot(interval);

    let history_path = history_path(cli);
    let evasion_history_available = history_path.exists();
    let evasion_findings = if evasion_history_available {
        std::fs::read_to_string(&history_path).ok().map(|contents| {
            let records = history::parse_log(&contents);
            evasion::detect_evasion(&records, &evasion::EvasionParams::default())
        })
    } else {
        None
    };

    if cli.json {
        println!("{}", oneshot::render_json(&snapshot, cli.top));
    } else {
        println!(
            "{}",
            oneshot::render_text(
                &snapshot,
                cli.top,
                evasion_findings.as_deref(),
                evasion_history_available
            )
        );
    }
}
