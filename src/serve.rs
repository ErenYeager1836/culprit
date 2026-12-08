//! `--serve-metrics [ADDR]`: a minimal, hand-rolled HTTP server (no web
//! framework, not even a lightweight one -- `std::net` is enough for
//! "respond to GET /metrics with a text body") exposing current process
//! rankings as Prometheus text-format metrics, so an existing monitoring
//! stack can scrape `culprit` like anything else.
//!
//! Deliberately single-threaded and blocking: a metrics endpoint scraped
//! every 15-60s by Prometheus has no need for concurrent connection
//! handling, and keeping this simple means less surface area in code
//! that's listening on a socket. Each incoming connection triggers one
//! fresh `Sampler::tick()`, so the rates reported are the deltas *since
//! the last scrape* (or since startup for the first one) -- a natural
//! fit for Prometheus's own pull model, and it means no background
//! thread or shared mutable state is needed at all.

use crate::collector::Sampler;
use crate::promexport::render_prometheus;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};

const NOT_FOUND_BODY: &str = "culprit metrics exporter -- try GET /metrics\n";

fn read_request_path(stream: &TcpStream) -> std::io::Result<String> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    // Drain the rest of the headers up to the blank line terminating
    // them; we don't need any of their content for a GET-only exporter.
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    Ok(request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string())
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())
}

fn handle_connection(mut stream: TcpStream, metrics_body: &str) -> std::io::Result<()> {
    let path = read_request_path(&stream)?;
    if path == "/metrics" {
        write_response(
            &mut stream,
            "200 OK",
            "text/plain; version=0.0.4",
            metrics_body,
        )
    } else {
        write_response(&mut stream, "404 Not Found", "text/plain", NOT_FOUND_BODY)
    }
}

/// Bind and serve forever. Returns only on a bind error; per-connection
/// errors are logged to stderr and otherwise don't interrupt the loop --
/// one malformed or dropped scrape request should never take the
/// exporter down.
pub fn run(addr: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    eprintln!("culprit: serving Prometheus metrics at http://{addr}/metrics (Ctrl-C to stop)");
    let mut sampler = Sampler::default();

    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("culprit --serve-metrics: accept error: {e}");
                continue;
            }
        };
        let metrics = sampler.tick();
        let body = render_prometheus(&metrics);
        if let Err(e) = handle_connection(stream, &body) {
            eprintln!("culprit --serve-metrics: connection error: {e}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener as StdTcpListener;

    /// Real end-to-end test: bind to an OS-assigned port, serve exactly
    /// one real request over a real TCP connection, and check the actual
    /// HTTP response -- not a mock of the handler function.
    #[test]
    fn serves_a_real_http_request_for_metrics() {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().unwrap();

        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept one connection");
            let mut sampler = Sampler::default();
            let metrics = sampler.tick();
            let body = render_prometheus(&metrics);
            handle_connection(stream, &body).expect("handle connection");
        });

        let mut client = TcpStream::connect(addr).expect("connect to server");
        client
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();

        handle.join().unwrap();

        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.contains("Content-Type: text/plain"));
        assert!(response.contains("culprit_process_blocked"));
    }

    #[test]
    fn unknown_path_returns_404() {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().unwrap();

        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept one connection");
            handle_connection(stream, "unused body").expect("handle connection");
        });

        let mut client = TcpStream::connect(addr).expect("connect to server");
        client
            .write_all(b"GET /nonsense HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        handle.join().unwrap();

        assert!(response.starts_with("HTTP/1.1 404 Not Found"));
    }
}
