//! Parser for the handful of fields we need from `/proc/[pid]/status`.

/// Extract `VmRSS` (resident set size) in kilobytes from the contents of
/// `/proc/[pid]/status`. Returns `None` if the field is absent (can happen
/// for zombie processes, which have no memory maps left).
pub fn parse_vm_rss_kb(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            // Format: "VmRSS:\t    1234 kB"
            let num = rest.split_whitespace().next()?;
            return num.parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_STATUS: &str = "Name:\tpacman\n\
State:\tR (running)\n\
Tgid:\t33987\n\
Pid:\t33987\n\
PPid:\t1\n\
VmPeak:\t  123456 kB\n\
VmSize:\t  120000 kB\n\
VmRSS:\t    45678 kB\n\
VmData:\t   90000 kB\n\
Threads:\t4\n";

    #[test]
    fn parses_vm_rss() {
        assert_eq!(parse_vm_rss_kb(REAL_STATUS), Some(45678));
    }

    #[test]
    fn missing_field_returns_none() {
        let s = "Name:\tzombie\nState:\tZ (zombie)\n";
        assert_eq!(parse_vm_rss_kb(s), None);
    }

    #[test]
    fn malformed_number_returns_none() {
        let s = "VmRSS:\t   not-a-number kB\n";
        assert_eq!(parse_vm_rss_kb(s), None);
    }
}
