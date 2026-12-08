//! `culprit` — a Linux process-ranking and anomaly-flagging tool.
//!
//! The crate is split into a library (everything testable without a real
//! terminal) and a thin `main.rs` binary that wires the library up to a CLI.

pub mod alert;
pub mod baseline;
pub mod cli;
pub mod collector;
pub mod daemon;
pub mod evasion;
pub mod explain;
pub mod gui;
pub mod hidden;
pub mod history;
pub mod icon;
pub mod metrics;
pub mod oneshot;
pub mod persistence;
pub mod proc;
pub mod process;
pub mod process_source;
pub mod promexport;
pub mod rank;
pub mod report;
pub mod rootkit;
pub mod serve;
pub mod suspicious;
pub mod ui;
