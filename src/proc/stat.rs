//! Parser for `/proc/[pid]/stat`.
//!
//! The format is a single line of space-separated fields. Field 2 (`comm`) is
//! wrapped in parentheses and may itself contain spaces, parentheses, or
//! newlines (processes can rename themselves to almost anything via
//! `prctl(PR_SET_NAME)` or by rewriting `argv[0]`), so it cannot be parsed by
//! a naive `split_whitespace()` over the whole line. We find the *last*
//! `')'` in the line (the kernel escapes stray `)` inside comm as `)` is not
//! possible to escape, but comm is truncated to 16 bytes and the remaining
//! fields are always well-formed numbers, so scanning from the end for the
//! last `)` reliably finds the boundary) and split there.

#[derive(Debug, Clone, PartialEq)]
pub struct ProcStat {
    pub pid: i32,
    pub comm: String,
    /// Process state: R, S, D, Z, T, etc.
    pub state: char,
    pub ppid: i32,
    /// User-mode CPU time in clock ticks.
    pub utime: u64,
    /// Kernel-mode CPU time in clock ticks.
    pub stime: u64,
    /// Time the process started, in clock ticks since boot. Combined with
    /// `pid`, this uniquely identifies a process instance and lets us detect
    /// PID reuse between samples.
    pub starttime: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatParseError {
    MissingCommParens,
    MissingPid,
    TooFewFields,
    BadField(&'static str),
}

impl std::fmt::Display for StatParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StatParseError::MissingCommParens => write!(f, "could not find comm parentheses"),
            StatParseError::MissingPid => write!(f, "missing pid field"),
            StatParseError::TooFewFields => write!(f, "too few fields after comm"),
            StatParseError::BadField(name) => write!(f, "bad field: {name}"),
        }
    }
}

pub fn parse_stat(contents: &str) -> Result<ProcStat, StatParseError> {
    let line = contents.trim_end_matches('\n');

    let open_paren = line.find('(').ok_or(StatParseError::MissingCommParens)?;
    let close_paren = line.rfind(')').ok_or(StatParseError::MissingCommParens)?;
    if close_paren <= open_paren {
        return Err(StatParseError::MissingCommParens);
    }

    let pid_str = line[..open_paren].trim();
    let pid: i32 = pid_str.parse().map_err(|_| StatParseError::MissingPid)?;

    let comm = line[open_paren + 1..close_paren].to_string();

    let rest = &line[close_paren + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After comm, field index 0 is original field 3 (state).
    // We need up through starttime which is original field 22, i.e.
    // index 22 - 3 = 19 in this zero-based slice.
    if fields.len() < 20 {
        return Err(StatParseError::TooFewFields);
    }

    let state = fields[0]
        .chars()
        .next()
        .ok_or(StatParseError::BadField("state"))?;
    let ppid: i32 = fields[1]
        .parse()
        .map_err(|_| StatParseError::BadField("ppid"))?;
    let utime: u64 = fields[11]
        .parse()
        .map_err(|_| StatParseError::BadField("utime"))?;
    let stime: u64 = fields[12]
        .parse()
        .map_err(|_| StatParseError::BadField("stime"))?;
    let starttime: u64 = fields[19]
        .parse()
        .map_err(|_| StatParseError::BadField("starttime"))?;

    Ok(ProcStat {
        pid,
        comm,
        state,
        ppid,
        utime,
        stime,
        starttime,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Realistic line captured in shape from a real `/proc/[pid]/stat`.
    const REAL_LINE: &str = "33987 (pacman) R 1 33987 33987 0 -1 4194304 1234 0 12 0 450 120 0 0 20 0 1 0 998877 123456789 4567 18446744073709551615 94834239488 94834256789 140737488343296 0 0 0 0 4096 0 0 0 17 3 0 0 0 0 0 94834258880 94834259904 94834999296 140737488347334 140737488347354 140737488347354 140737488348663 0";

    #[test]
    fn parses_realistic_line() {
        let s = parse_stat(REAL_LINE).unwrap();
        assert_eq!(s.pid, 33987);
        assert_eq!(s.comm, "pacman");
        assert_eq!(s.state, 'R');
        assert_eq!(s.ppid, 1);
        assert_eq!(s.utime, 450);
        assert_eq!(s.stime, 120);
        assert_eq!(s.starttime, 998877);
    }

    #[test]
    fn handles_comm_with_spaces_and_parens() {
        // A process that renamed itself to something adversarial-looking.
        let line = "42 (weird (name) here) S 1 42 42 0 -1 4194304 0 0 0 0 10 5 0 0 20 0 1 0 500 1000 100 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0";
        let s = parse_stat(line).unwrap();
        assert_eq!(s.comm, "weird (name) here");
        assert_eq!(s.state, 'S');
        assert_eq!(s.utime, 10);
        assert_eq!(s.stime, 5);
        assert_eq!(s.starttime, 500);
    }

    #[test]
    fn detects_d_state() {
        let line = "7 (nfsd) D 1 7 7 0 -1 4194304 0 0 0 0 3 1 0 0 20 0 1 0 10 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0";
        let s = parse_stat(line).unwrap();
        assert_eq!(s.state, 'D');
    }

    #[test]
    fn rejects_truncated_line() {
        let line = "1 (init) R 0 1 1";
        assert_eq!(parse_stat(line), Err(StatParseError::TooFewFields));
    }

    #[test]
    fn rejects_missing_parens() {
        let line = "1 init R 0 1 1 0 0 0";
        assert_eq!(parse_stat(line), Err(StatParseError::MissingCommParens));
    }
}
