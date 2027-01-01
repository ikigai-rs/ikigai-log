//! Shared by the `otlp` tests: door lines to render, and a collector on
//! 127.0.0.1 that each test starts itself. No test sends to a real collector.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use ikigai_log::{Access, Caller, Credential, Entry, Principal, Timestamp, W3cContext};

pub const T0: u64 = 1_700_000_000_000;
// The example ids of W3C Trace Context Level 1, section 3.2.
pub const TRACE_HEX: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
pub const PARENT_HEX: &str = "00f067aa0ba902b7";
pub const SPAN_HEX: &str = "53995c3f42cd8ad8";

pub fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    let mut out = [0; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

pub fn context(sampled: bool) -> W3cContext {
    W3cContext {
        trace_id: bytes(TRACE_HEX),
        parent_id: bytes(PARENT_HEX),
        sampled,
    }
}

pub fn alice() -> Caller {
    Caller::authenticated(
        Principal::new("urn:agent:alice").unwrap(),
        Credential::Passkey,
    )
}

/// A full door line from an authenticated caller that sent a context.
pub fn traced_line() -> Entry {
    Access::new(
        Timestamp::from_millis(T0),
        "urn:iki:ledger:default:item:4820",
        "http",
        "source",
        "ok",
        alice(),
    )
    .bytes(5120)
    .duration_ms(12)
    .wait_ms(3)
    .budget_ms(5000)
    .argument("lang", "en")
    .trace(context(true), bytes(SPAN_HEX))
    .entry()
    .unwrap()
}

/// One request the collector received.
#[derive(Clone, Debug)]
pub struct Received {
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// A collector on 127.0.0.1 answering every OTLP request `200 OK`.
pub struct Collector {
    pub url: String,
    pub received: Arc<Mutex<Vec<Received>>>,
}

pub fn collector() -> Collector {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/traces", listener.local_addr().unwrap());
    let received = Arc::new(Mutex::new(Vec::new()));
    let sink = received.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let sink = sink.clone();
            thread::spawn(move || serve(stream, &sink));
        }
    });
    Collector { url, received }
}

fn serve(stream: TcpStream, sink: &Mutex<Vec<Received>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut stream = stream;
    loop {
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
            return;
        }
        let path = request_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
        let length: usize = headers
            .iter()
            .find(|(n, _)| n == "content-length")
            .map(|(_, v)| v.parse().unwrap())
            .unwrap_or(0);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        sink.lock().unwrap().push(Received {
            path,
            headers,
            body,
        });
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/x-protobuf\r\ncontent-length: 0\r\n\r\n",
            )
            .unwrap();
    }
}

/// A collector that accepts connections and never answers: the worst a
/// stopped or wedged collector can do to a sender.
pub fn wedged_collector() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/traces", listener.local_addr().unwrap());
    thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            held.push(stream);
        }
    });
    url
}

/// A server on 127.0.0.1 that answers every request with a redirect to `to`,
/// which keeps the method and the body (307).
pub fn redirecting_to(to: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/traces", listener.local_addr().unwrap());
    let answer = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nlocation: {to}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim_end().is_empty() {
                    break;
                }
                let line = line.to_ascii_lowercase();
                if let Some(value) = line.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    url
}

/// gunzip a request body.
pub fn gunzip(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(body)
        .read_to_end(&mut out)
        .unwrap();
    out
}

pub fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}
