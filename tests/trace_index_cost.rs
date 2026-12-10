//! The measured cost of reading traces back from a dense log on disk (ledger
//! #4774). Ignored by default; run in a release build on Linux (it reads
//! `/proc/self/status`):
//!
//! ```text
//! cargo test --release --test trace_index_cost -- --ignored --nocapture
//! ```
//!
//! Method: four segments of about 16.7 MB each (66.7 MB, under the 64 MiB scan
//! bound), 378,724 one-span traces of about 176 bytes a line, as dense as a log
//! of traces gets. Then, from one fresh recorder: the first list (which builds
//! the index), a second list, a found read of the oldest trace, a miss, a
//! line appended to the last segment and a list after it (one segment
//! reparsed). The resident set is read before the first list, after it and at
//! the end.

use std::io::Write;
use std::sync::Arc;
use std::time::Instant;

use futures::executor::block_on;
use ikigai_core::{ArgRef, Capability, EndpointSpace, Iri, Kernel, Request, Verb};
use ikigai_log::{
    trace_space, Destination, LogConfig, LogHandle, Timestamp, TraceRecorder, Vocabulary,
};

const SEGMENTS: usize = 4;
const PER_SEGMENT: usize = 94_681;

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

fn header(n: usize) -> String {
    format!(
        "# ikigai-log v1\n@prefix log:  <https://ikigai-rs.dev/ns/log#> .\n\
         @prefix prov: <http://www.w3.org/ns/prov#> .\n\
         @name     urn:log:dense:2023-11-14T22-13-2{n}Z\n\
         @instance urn:ikigai:instance:dense\n@level    log:trace\n\
         @started  2023-11-14T22:13:20.000Z\n@prev     genesis\n\n"
    )
}

fn line(i: usize) -> String {
    let ms = 1_700_000_000_000u64 + i as u64;
    format!(
        "{} log:Resolution urn:dense:target:{} seq={} principal=urn:agent:p{} worker=main \
         span=0 dur=3 cap=urn:cap:dense trace={:032x}\n",
        Timestamp::from_millis(ms).render(),
        i % 50,
        i + 1,
        i % 20,
        i as u128 * 0x9e37_79b9_7f4a_7c15,
    )
}

#[test]
#[ignore = "a measurement: run with --release -- --ignored --nocapture"]
fn a_dense_log_read_back() {
    let dir = std::env::temp_dir().join(format!("ikigai-log-dense-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut bytes = 0usize;
    for s in 0..SEGMENTS {
        let mut text = header(s);
        for i in s * PER_SEGMENT..(s + 1) * PER_SEGMENT {
            text.push_str(&line(i));
        }
        bytes += text.len();
        std::fs::write(dir.join(format!("{s:02}-dense.log")), text).unwrap();
    }
    let traces = SEGMENTS * PER_SEGMENT;
    let config = LogConfig::default()
        .with_instance("dense")
        .with_destination(Destination::File)
        .with_directory(dir.clone());
    let handle = Arc::new(LogHandle::new(Some(dir.clone()), None, config));
    handle
        .open(Vocabulary::shared_builtin(), Timestamp::from_millis(1))
        .unwrap();
    let recorder = Arc::new(TraceRecorder::new([5; 32]).with_log(handle.clone()));
    let kernel = Kernel::new(Arc::new(trace_space(recorder.clone()).bind(
        ikigai_core::Exact::new("urn:dense:unused"),
        ikigai_core::FnEndpoint::new("unused", |_| unreachable!()),
    )));
    let _ = EndpointSpace::new();
    let root = Capability::root();
    let read = |iri: &str| {
        let r = Request::new(Verb::Source, Iri::parse(iri).unwrap())
            .with_arg("as", ArgRef::Inline(b"text/plain".to_vec()));
        block_on(kernel.issue(r, &root)).map(|r| r.bytes.len())
    };
    let before = rss_kib();
    let t = Instant::now();
    read("urn:log:trace").unwrap();
    let first = t.elapsed();
    let after_first = rss_kib();
    let t = Instant::now();
    read("urn:log:trace").unwrap();
    let second = t.elapsed();
    let oldest = format!("urn:log:trace:id:{:032x}", 0u128);
    let t = Instant::now();
    read(&oldest).unwrap();
    let found = t.elapsed();
    let t = Instant::now();
    assert!(read("urn:log:trace:id:no-such-id").is_err());
    let miss = t.elapsed();
    let last = dir.join(format!("{:02}-dense.log", SEGMENTS - 1));
    std::fs::OpenOptions::new()
        .append(true)
        .open(&last)
        .unwrap()
        .write_all(line(traces).as_bytes())
        .unwrap();
    let t = Instant::now();
    read("urn:log:trace").unwrap();
    let appended = t.elapsed();
    let end = rss_kib();
    println!(
        "{} bytes in {SEGMENTS} segments, {traces} traces; index entries {}",
        bytes,
        recorder.indexed_on_disk()
    );
    println!(
        "first list {first:.2?} (RSS {} → {} KiB, +{} KiB); second list {second:.2?}; \
         found read of the oldest {found:.2?}; miss {miss:.2?}; list after one line appended \
         {appended:.2?}; RSS at the end {end} KiB (+{} KiB over the start)",
        before,
        after_first,
        after_first.saturating_sub(before),
        end.saturating_sub(before),
    );
    handle.close(Timestamp::from_millis(2)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
