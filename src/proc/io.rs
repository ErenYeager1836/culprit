//! Parser for `/proc/[pid]/io`.
//!
//! Reading this file requires the process to belong to the caller (or the
//! caller to have `CAP_SYS_PTRACE`-equivalent privilege over it); for other
//! users' processes it returns `EACCES`. Callers must treat that as "no I/O
//! data available for this pid" rather than a fatal error.

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcIo {
    pub read_bytes: u64,
    pub write_bytes: u64,
}

pub fn parse_io(contents: &str) -> ProcIo {
    let mut io = ProcIo::default();
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("read_bytes:") {
            io.read_bytes = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("write_bytes:") {
            io.write_bytes = rest.trim().parse().unwrap_or(0);
        }
    }
    io
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_IO: &str = "rchar: 102400\n\
wchar: 51200\n\
syscr: 20\n\
syscw: 10\n\
read_bytes: 4096\n\
write_bytes: 12582912\n\
cancelled_write_bytes: 0\n";

    #[test]
    fn parses_read_and_write_bytes() {
        let io = parse_io(REAL_IO);
        assert_eq!(io.read_bytes, 4096);
        assert_eq!(io.write_bytes, 12582912);
    }

    #[test]
    fn missing_fields_default_to_zero() {
        let io = parse_io("rchar: 1\nwchar: 2\n");
        assert_eq!(io.read_bytes, 0);
        assert_eq!(io.write_bytes, 0);
    }
}
