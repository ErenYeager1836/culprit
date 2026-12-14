//! Parser for the system-wide `cpu` summary line in `/proc/stat`, used to
//! normalize a process's CPU ticks into a percentage of total system CPU
//! capacity between two samples.

/// Sum of every field on the aggregate `cpu` line (user+nice+system+idle+
/// iowait+irq+softirq+steal[+guest+guest_nice]). This is "total CPU-tick
/// capacity consumed by the whole machine" for the sampling interval, across
/// all cores combined.
pub fn parse_total_cpu_ticks(proc_stat_contents: &str) -> Option<u64> {
    for line in proc_stat_contents.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            // Saturating: `Iterator::sum` panics on overflow in debug builds
            // and wraps in release. Neither is acceptable in a sampler that
            // runs forever, even if real counters never get near u64::MAX.
            let sum: u64 = rest
                .split_whitespace()
                .filter_map(|f| f.parse::<u64>().ok())
                .fold(0u64, u64::saturating_add);
            return Some(sum);
        }
    }
    None
}

/// Number of logical CPUs, derived from the number of `cpuN` lines. Used to
/// cap/sanity-check percentages and to report "94% of one core" style
/// figures correctly on multi-core machines.
pub fn parse_cpu_count(proc_stat_contents: &str) -> usize {
    proc_stat_contents
        .lines()
        .filter(|l| {
            l.starts_with("cpu") && l[3..].chars().next().is_some_and(|c| c.is_ascii_digit())
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_STAT: &str = "cpu  3357001 1200 431309 136239300 50233 0 9981 0 0 0\n\
cpu0 839250 300 107827 34059825 12558 0 2495 0 0 0\n\
cpu1 839250 300 107827 34059825 12558 0 2495 0 0 0\n\
cpu2 839250 300 107827 34059825 12558 0 2495 0 0 0\n\
cpu3 839251 300 107828 34059825 12559 0 2496 0 0 0\n\
intr 123456789\n\
ctxt 987654321\n\
btime 1700000000\n\
processes 54321\n";

    #[test]
    fn sums_total_ticks() {
        let total = parse_total_cpu_ticks(REAL_STAT).unwrap();
        #[allow(clippy::identity_op)]
        let expected = 3357001 + 1200 + 431309 + 136239300 + 50233 + 0 + 9981;
        assert_eq!(total, expected);
    }

    #[test]
    fn counts_logical_cpus() {
        assert_eq!(parse_cpu_count(REAL_STAT), 4);
    }

    #[test]
    fn missing_cpu_line_returns_none() {
        assert_eq!(parse_total_cpu_ticks("intr 1\nctxt 2\n"), None);
    }
}
