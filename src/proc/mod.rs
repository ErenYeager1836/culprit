//! Pure parsers for the `/proc` text formats `culprit` depends on, plus a
//! thin layer of real filesystem reads. Parsing logic is kept separate from
//! I/O wherever practical so it can be unit-tested against synthetic
//! fixture strings without needing a live `/proc` filesystem (CI runners
//! and sandboxes vary in what's actually readable there).

pub mod exe;
pub mod fd;
pub mod io;
pub mod net;
pub mod stat;
pub mod status;
pub mod sysstat;
pub mod uptime;
