//! The measured cost of reading traces back from a dense log on disk (ledger
//! #4774). Ignored by default; run in a release build:
//!
//! ```text
//! cargo test --release --test trace_index_cost -- --ignored --nocapture
//! ```
//!
//! Memory is counted by a counting global allocator: the live heap (bytes
//! allocated and not yet freed) and its peak, not the resident set, which
//! keeps freed pages and differs by platform.
//!
//! Three logs, each under the 64 MiB scan bound, each read by one fresh
//! recorder: a miss first (which builds the index and assembles nothing, so
//! the live heap it leaves is the index alone), then the first list (which
//! assembles and keeps the recorder's trace bound of the newest traces), a
//! second list, a found read of the oldest trace, and a list after one line
//! is appended to the last segment (that segment reparsed).
//!
//! - `50 targets`: four segments of about 16.7 MB, 378,724 one-span traces of
//!   about 176 bytes a line, 50 root targets and 20 principals.
//! - `distinct targets`: the same, every root target its own.
//! - `shortest lines`: the worst case for the index at the scan bound: the
//!   shortest line the read-back indexes (a timestamp, a type, a target,
//!   `span=` and `trace=`), every target distinct, four segments of just under
//!   16 MiB each.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use futures::executor::block_on;
use ikigai_core::{ArgRef, Capability, Iri, Kernel, Request, Verb};
use ikigai_log::{
    trace_space, Destination, LogConfig, LogHandle, Timestamp, TraceRecorder, Vocabulary,
};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let now = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe { System.dealloc(p, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, layout, new) };
        if !q.is_null() {
            if new >= layout.size() {
                let now =
                    LIVE.fetch_add(new - layout.size(), Ordering::Relaxed) + new - layout.size();
                PEAK.fetch_max(now, Ordering::Relaxed);
            } else {
                LIVE.fetch_sub(layout.size() - new, Ordering::Relaxed);
            }
        }
        q
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn live() -> usize {
    LIVE.load(Ordering::Relaxed)
}

/// Start a peak count from the live heap now.
fn reset_peak() -> usize {
    let now = live();
    PEAK.store(now, Ordering::Relaxed);
    now
}

fn mib(bytes: usize) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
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

#[derive(Clone, Copy)]
enum Shape {
    FiftyTargets,
    DistinctTargets,
    ShortestLines,
}

impl Shape {
    fn name(self) -> &'static str {
        match self {
            Shape::FiftyTargets => "50 targets",
            Shape::DistinctTargets => "distinct targets",
            Shape::ShortestLines => "shortest lines",
        }
    }

    fn line(self, i: usize) -> String {
        let ms = 1_700_000_000_000u64 + i as u64;
        let at = Timestamp::from_millis(ms).render();
        let id = i as u128 * 0x9e37_79b9_7f4a_7c15;
        match self {
            Shape::FiftyTargets | Shape::DistinctTargets => {
                let target = match self {
                    Shape::FiftyTargets => i % 50,
                    _ => i,
                };
                format!(
                    "{at} log:Resolution urn:dense:target:{target} seq={} principal=urn:agent:p{} \
                     worker=main span=0 dur=3 cap=urn:cap:dense trace={id:032x}\n",
                    i + 1,
                    i % 20,
                )
            }
            Shape::ShortestLines => format!("{at} log:X t:{i:x} span=0 trace={i:x}\n"),
        }
    }
}

const SEGMENTS: usize = 4;
/// Just under the 16 MiB bound for one segment, and four of them under the
/// 64 MiB scan bound.
const SEGMENT_BYTES: usize = 16 * 1024 * 1024 - 4096;

fn measure(shape: Shape) {
    let dir = std::env::temp_dir().join(format!(
        "ikigai-log-dense-{}-{}",
        std::process::id(),
        shape.name().replace(' ', "-")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut bytes = 0usize;
    let mut i = 0usize;
    for s in 0..SEGMENTS {
        let mut text = header(s);
        loop {
            let line = shape.line(i);
            if text.len() + line.len() > SEGMENT_BYTES {
                break;
            }
            text.push_str(&line);
            i += 1;
        }
        bytes += text.len();
        std::fs::write(dir.join(format!("{s:02}-dense.log")), text).unwrap();
    }
    let traces = i;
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
    let root = Capability::root();
    let read = |iri: &str| {
        let r = Request::new(Verb::Source, Iri::parse(iri).unwrap())
            .with_arg("as", ArgRef::Inline(b"text/plain".to_vec()));
        block_on(kernel.issue(r, &root)).map(|r| r.bytes.len())
    };

    // The index alone: a miss builds it and assembles nothing.
    let start = reset_peak();
    let t = Instant::now();
    assert!(read("urn:log:trace:id:no-such-id").is_err());
    let build = t.elapsed();
    let index_live = live() - start;
    let index_peak = PEAK.load(Ordering::Relaxed) - start;
    let entries = recorder.indexed_on_disk();
    assert_eq!(entries, traces, "one entry per trace: every line indexed");

    let before_list = reset_peak();
    let t = Instant::now();
    read("urn:log:trace").unwrap();
    let first = t.elapsed();
    let list_live = live() - before_list;
    let before_second = reset_peak();
    let t = Instant::now();
    read("urn:log:trace").unwrap();
    let second = t.elapsed();
    let second_peak = PEAK.load(Ordering::Relaxed) - before_second;
    // A principal's listing, theirs one in 20 (none in the shortest lines).
    let p0 = Capability::scoped(Vec::<String>::new())
        .with_principal("urn:agent:p0")
        .unwrap();
    let before_owner = reset_peak();
    let t = Instant::now();
    let r = Request::new(Verb::Source, Iri::parse("urn:log:trace").unwrap())
        .with_arg("as", ArgRef::Inline(b"text/plain".to_vec()));
    block_on(kernel.issue(r, &p0)).unwrap();
    let owner_list = t.elapsed();
    let owner_peak = PEAK.load(Ordering::Relaxed) - before_owner;
    let nobody = Capability::scoped(Vec::<String>::new());
    let before_nobody = reset_peak();
    let t = Instant::now();
    let r = Request::new(Verb::Source, Iri::parse("urn:log:trace").unwrap())
        .with_arg("as", ArgRef::Inline(b"text/plain".to_vec()));
    block_on(kernel.issue(r, &nobody)).unwrap();
    let nobody_list = t.elapsed();
    let nobody_peak = PEAK.load(Ordering::Relaxed) - before_nobody;
    let oldest = format!("urn:log:trace:id:{:032x}", 0u128);
    let t = Instant::now();
    let found = read(&oldest);
    let found_at = t.elapsed();
    if !matches!(shape, Shape::ShortestLines) {
        found.unwrap();
    }
    let t = Instant::now();
    assert!(read("urn:log:trace:id:no-such-id").is_err());
    let miss = t.elapsed();
    let last = dir.join(format!("{:02}-dense.log", SEGMENTS - 1));
    std::fs::OpenOptions::new()
        .append(true)
        .open(&last)
        .unwrap()
        .write_all(shape.line(traces).as_bytes())
        .unwrap();
    let t = Instant::now();
    read("urn:log:trace").unwrap();
    let appended = t.elapsed();
    println!(
        "{}: {bytes} bytes in {SEGMENTS} segments, {traces} traces, {entries} index entries\n  \
         index built by a miss in {build:.2?}: live +{} ({} B a trace), peak while building +{}\n  \
         first list {first:.2?}, live +{} more (the {} assembled traces kept); second list \
         {second:.2?} (peak +{}); a principal's list {owner_list:.2?} (peak +{}); a list by a \
         caller with no principal and no scope {nobody_list:.2?} (peak +{}); found read of the oldest {found_at:.2?}; miss {miss:.2?}; list after one \
         line appended {appended:.2?}",
        shape.name(),
        mib(index_live),
        index_live / traces,
        mib(index_peak),
        mib(list_live),
        256,
        mib(second_peak),
        mib(owner_peak),
        mib(nobody_peak),
    );
    handle.close(Timestamp::from_millis(2)).unwrap();
    drop(kernel);
    drop(recorder);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "a measurement: run with --release -- --ignored --nocapture"]
fn a_dense_log_read_back() {
    let only = std::env::var("SHAPE").ok();
    for shape in [
        Shape::FiftyTargets,
        Shape::DistinctTargets,
        Shape::ShortestLines,
    ] {
        if only.as_deref().is_some_and(|o| o != shape.name()) {
            continue;
        }
        measure(shape);
    }
}
