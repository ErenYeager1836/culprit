//! Parser for `/proc/net/tcp` and `/proc/net/tcp6`.
//!
//! Each row describes one socket: local/remote address:port in hex, a
//! connection state byte, and the inode of the socket. We use this for two
//! purposes elsewhere in the tool:
//!   1. Per-process: does this pid hold a socket connected to a well-known
//!      crypto-mining "stratum protocol" port? (joined via `/proc/[pid]/fd`
//!      inode matching, see `proc::fd`)
//!   2. System-wide: is there a socket inode that no visible pid's `fd`
//!      table references? That is weak evidence of a hidden process holding
//!      an open connection (see `hidden.rs`).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSocket {
    pub inode: u64,
    pub remote_port: u16,
    /// Raw `st` field from /proc/net/tcp. 0x01 = ESTABLISHED, 0x0A = LISTEN.
    pub state: u8,
}

/// Parse the body of `/proc/net/tcp` or `/proc/net/tcp6`. The first line is
/// a header (`sl  local_address rem_address st ...`) and is skipped.
pub fn parse_tcp_table(contents: &str) -> Vec<TcpSocket> {
    let mut out = Vec::new();
    for line in contents.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // sl(0) local_address(1) rem_address(2) st(3) tx:rx(4) tr:tm(5)
        // retrnsmt(6) uid(7) timeout(8) inode(9)
        if fields.len() < 10 {
            continue;
        }
        let rem_address = fields[2];
        let st = fields[3];
        let inode = fields[9];

        let Some(remote_port) = rem_address
            .rsplit(':')
            .next()
            .and_then(|p| u16::from_str_radix(p, 16).ok())
        else {
            continue;
        };
        let Ok(state) = u8::from_str_radix(st, 16) else {
            continue;
        };
        let Ok(inode) = inode.parse::<u64>() else {
            continue;
        };

        out.push(TcpSocket {
            inode,
            remote_port,
            state,
        });
    }
    out
}

pub const TCP_STATE_ESTABLISHED: u8 = 0x01;
pub const TCP_STATE_LISTEN: u8 = 0x0A;

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n\
   1: 0A00020F:C350 0101010A:0D05 01 00000000:00000000 00:00000000 00000000     0        0 54321 1 0000000000000000 100 0 0 10 0\n";

    #[test]
    fn parses_listen_and_established() {
        let sockets = parse_tcp_table(REAL_TCP);
        assert_eq!(sockets.len(), 2);
        assert_eq!(sockets[0].inode, 12345);
        assert_eq!(sockets[0].remote_port, 0);
        assert_eq!(sockets[0].state, TCP_STATE_LISTEN);

        // 0x0D05 = 3333, a classic stratum mining port.
        assert_eq!(sockets[1].inode, 54321);
        assert_eq!(sockets[1].remote_port, 3333);
        assert_eq!(sockets[1].state, TCP_STATE_ESTABLISHED);
    }

    #[test]
    fn ignores_malformed_rows() {
        let contents = "header\nbad row with too few fields\n";
        assert_eq!(parse_tcp_table(contents), vec![]);
    }

    #[test]
    fn empty_table_is_fine() {
        assert_eq!(parse_tcp_table("header only\n"), vec![]);
    }
}
