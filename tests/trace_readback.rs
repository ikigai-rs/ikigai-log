//! A read-back that is shortened says so (ledger #4774): the scan's total
//! bound, a segment over its own bound, a parent cycle, a repeated span id and
//! a line whose own columns are out of order are each said in the outline, the
//! JSON, the Turtle and the set. And a recording made through the Sink reaches
//! the log when the recorder has one.

use std::sync::Arc;

use futures::executor::block_on;
use ikigai_core::{
    ArgRef, Capability, Clock, Endpoint, Error, Exact, Invocation, Iri, Kernel, Representation,
    Request, Result, Time, TraceEvent, Verb,
};
use ikigai_log::{
    trace_space, Destination, LogConfig, LogHandle, LogTracer, RecordedSpan, RecordedTrace,
    Timestamp, TraceRecorder, Vocabulary, CAP_TRACE_RECORD,
};

fn text(body: &str) -> Representation {
    Representation::new(
        ikigai_core::ReprType::new("text/plain"),
        body.as_bytes().to_vec(),
    )
}

struct Parent;
#[async_trait::async_trait]
impl Endpoint for Parent {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        inv.issue(source("urn:test:leaf", None)).await?;
        Ok(text("parent"))
    }
}

struct Leaf;
#[async_trait::async_trait]
impl Endpoint for Leaf {
    async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
        Ok(text("leaf"))
    }
}

struct Fixed(u64);
impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

fn kernel(recorder: Arc<TraceRecorder>) -> Arc<Kernel> {
    let space = trace_space(recorder.clone())
        .bind(Exact::new("urn:test:parent"), Parent)
        .bind(Exact::new("urn:test:leaf"), Leaf);
    let kernel = Arc::new(Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(1_000))));
    recorder.attach(&kernel);
    kernel
}

fn source(iri: &str, face: Option<&str>) -> Request {
    let mut r = Request::new(Verb::Source, Iri::parse(iri).unwrap());
    if let Some(face) = face {
        r = r.with_arg("as", ArgRef::Inline(face.as_bytes().to_vec()));
    }
    r
}

fn read(kernel: &Kernel, iri: &str, face: Option<&str>, cap: &Capability) -> Result<String> {
    block_on(kernel.issue(source(iri, face), cap))
        .map(|r| String::from_utf8(r.bytes.to_vec()).unwrap())
}

/// Every face of one trace and of the set, as root reads them.
fn faces(kernel: &Kernel, id: &str) -> [String; 5] {
    let root = Capability::root();
    let iri = format!("urn:log:trace:id:{id}");
    [
        read(kernel, &iri, None, &root).unwrap(),
        read(kernel, &iri, Some("application/json"), &root).unwrap(),
        read(kernel, &iri, Some("text/turtle"), &root).unwrap(),
        read(kernel, "urn:log:trace", None, &root).unwrap(),
        read(kernel, "urn:log:trace", Some("application/json"), &root).unwrap(),
    ]
}

/// The JSON `incomplete` of the trace and of its item in the set: each must
/// say the trace is shortened, as the Turtle's `log:incomplete true` does.
fn assert_json_says_incomplete(trace_json: &str, set_json: &str, id: &str) {
    let trace: serde_json::Value = serde_json::from_str(trace_json).unwrap();
    assert!(
        trace["incomplete"]
            .as_str()
            .is_some_and(|w| w.starts_with("incomplete")),
        "the trace's JSON: {trace}"
    );
    let set: serde_json::Value = serde_json::from_str(set_json).unwrap();
    let item = set["traces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == id)
        .unwrap_or_else(|| panic!("{id} in the set: {set}"));
    assert!(
        item["incomplete"]
            .as_str()
            .is_some_and(|w| w.starts_with("incomplete")),
        "the set's JSON: {item}"
    );
}

struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ikigai-log-readback-{}-{}-{tag}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Scratch(dir)
    }

    fn segments(&self) -> Vec<std::path::PathBuf> {
        let mut out: Vec<_> = std::fs::read_dir(&self.0)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "log"))
            .collect();
        out.sort();
        out
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open_log(dir: &std::path::Path, at: u64) -> Arc<LogHandle> {
    let config = LogConfig::default()
        .with_instance("readback-test")
        .with_level("trace")
        .unwrap()
        .with_destination(Destination::File)
        .with_directory(dir.to_path_buf());
    let handle = Arc::new(LogHandle::new(Some(dir.to_path_buf()), None, config));
    handle
        .open(Vocabulary::shared_builtin(), Timestamp::from_millis(at))
        .unwrap();
    handle
}

/// Record `urn:test:parent` into a fresh log in `dir`, as `cap`, and close it.
fn record_to_log(dir: &std::path::Path, at: u64, n: u8, cap: &Capability) -> String {
    let handle = open_log(dir, at);
    let log = LogTracer::new(handle.clone(), Arc::new(Fixed(at + 100)));
    let recorder = Arc::new(TraceRecorder::new([n; 32]));
    let kernel = kernel(recorder.clone());
    let forward: &ikigai_log::trace::Forward =
        &move |id: &str| -> Arc<dyn ikigai_core::Tracer> { Arc::new(log.with_trace(id)) };
    let (id, result) =
        block_on(recorder.record(&kernel, source("urn:test:parent", None), cap, Some(forward)));
    result.unwrap();
    handle.close(Timestamp::from_millis(at + 500)).unwrap();
    id
}

/// A reader of the log in `dir`, holding nothing in memory.
fn reader_of(
    dir: &std::path::Path,
    scan_bound: Option<usize>,
) -> (Arc<TraceRecorder>, Arc<Kernel>) {
    let handle = open_log(dir, 900_000);
    let mut recorder = TraceRecorder::new([200; 32]).with_log(handle);
    if let Some(b) = scan_bound {
        recorder = recorder.with_scan_bound(b).unwrap();
    }
    let recorder = Arc::new(recorder);
    let kernel = kernel(recorder.clone());
    (recorder, kernel)
}

/// A reader over the log on disk whose recorder holds a trace to `spans` and
/// `bytes`, as a restart under a smaller bound would.
fn reader_bounded(dir: &std::path::Path, spans: usize, bytes: usize) -> Arc<Kernel> {
    let handle = open_log(dir, 900_000);
    let recorder = Arc::new(TraceRecorder::bounded([201; 32], 8, spans, bytes).with_log(handle));
    kernel(recorder)
}

/// Each segment written by `record_to_log` into its own directory, copied into
/// `into`: two traces, two segments.
fn two_segments(into: &Scratch) -> (String, String) {
    let a = Scratch::new("a");
    let b = Scratch::new("b");
    let first = record_to_log(&a.0, 1_000, 1, &Capability::root());
    let second = record_to_log(&b.0, 5_000, 2, &Capability::root());
    for (n, path) in a.segments().into_iter().chain(b.segments()).enumerate() {
        std::fs::copy(&path, into.0.join(format!("{n:02}-copied.log"))).unwrap();
    }
    (first, second)
}

#[test]
fn a_scan_stopped_at_its_bound_says_so_in_every_face() {
    let dir = Scratch::new("bound");
    let (first, second) = two_segments(&dir);
    let sizes: Vec<u64> = dir
        .segments()
        .iter()
        .map(|p| std::fs::metadata(p).unwrap().len())
        .collect();
    // Room for the first copied segment only.
    let (_, kernel) = reader_of(&dir.0, Some(sizes[0] as usize + 1));
    let [outline, json, turtle, set, set_json] = faces(&kernel, &first);
    let words = "the log was not read whole: the read-back stops at";
    assert!(outline.contains(words), "{outline}");
    assert!(outline.contains("past that were not read"), "{outline}");
    assert!(json.contains(words), "{json}");
    assert!(turtle.contains("log:leftOut"), "{turtle}");
    assert!(turtle.contains(words), "{turtle}");
    assert!(turtle.contains("log:incomplete true"), "{turtle}");
    assert!(
        set.contains(words) && set.contains("so a trace may be missing"),
        "{set}"
    );
    assert!(
        set_json.contains("logNotRead") && set_json.contains(words),
        "{set_json}"
    );
    // The second trace lies wholly past the bound: absent, and its absence
    // is explained, in the set and in the not-found answer.
    assert!(!set.contains(&second), "{set}");
    let missing = read(
        &kernel,
        &format!("urn:log:trace:id:{second}"),
        None,
        &Capability::root(),
    );
    assert!(
        matches!(&missing, Err(Error::NotFound(m)) if m.contains(words)),
        "{missing:?}"
    );
    // Read whole, nothing is said.
    let (_, whole) = reader_of(&dir.0, None);
    let [outline, _, turtle, set, _] = faces(&whole, &second);
    assert!(!outline.contains("not read whole"), "{outline}");
    assert!(!set.contains("not read whole"), "{set}");
    assert!(turtle.contains("log:incomplete false"), "{turtle}");
}

#[test]
fn a_segment_over_its_bound_is_named_not_silently_skipped() {
    let dir = Scratch::new("oversize");
    let (first, second) = two_segments(&dir);
    // Pad the second segment past 16 MiB: it is not read at all.
    let big = &dir.segments()[1];
    let mut bytes = std::fs::read(big).unwrap();
    bytes.extend(std::iter::repeat_n(b'\n', 16 * 1024 * 1024));
    std::fs::write(big, &bytes).unwrap();
    let (_, kernel) = reader_of(&dir.0, None);
    let [outline, json, turtle, set, set_json] = faces(&kernel, &first);
    let words = format!(
        "the log was not read whole: 1 segment ({} bytes) over the bound of {} bytes for one \
         segment were not read",
        bytes.len(),
        16 * 1024 * 1024
    );
    for face in [&outline, &json, &turtle, &set, &set_json] {
        assert!(face.contains(&words), "{face}");
    }
    assert!(!set.contains(&second), "{set}");
}

fn event(span: u64, parent: Option<u64>) -> TraceEvent {
    TraceEvent {
        target: format!("urn:test:span:{span}"),
        thread: "t".to_string(),
        started: Some(Time::from_millis(10)),
        ended: Some(Time::from_millis(12)),
        cache_hit: false,
        span,
        parent,
        capability: None,
        notes: vec![("uncached".to_string(), "declared".to_string())],
    }
}

fn assembled(id: &str, events: &[TraceEvent]) -> (Arc<TraceRecorder>, Arc<Kernel>) {
    let recorder = Arc::new(TraceRecorder::new([9; 32]));
    let kernel = kernel(recorder.clone());
    recorder.insert(RecordedTrace::new(
        id,
        None,
        events.iter().map(RecordedSpan::from_event).collect(),
    ));
    (recorder, kernel)
}

#[test]
fn a_parent_cycle_is_said_in_every_face() {
    // A root, and two spans whose parents point at each other.
    let (_, kernel) = assembled(
        "cycle",
        &[event(1, None), event(2, Some(3)), event(3, Some(2))],
    );
    let [outline, json, turtle, set, set_json] = faces(&kernel, "cycle");
    let words = "2 spans left out: their parent links form a cycle, so they hang under no root";
    assert!(outline.contains("1 span shown"), "{outline}");
    for face in [&outline, &json, &turtle, &set_json] {
        assert!(face.contains(words), "{face}");
    }
    assert!(turtle.contains("log:incomplete true"), "{turtle}");
    assert!(
        set.contains("trace cycle:") && set.contains("1 shortening left out"),
        "{set}"
    );
}

#[test]
fn a_repeated_span_id_is_said_in_every_face() {
    let (_, kernel) = assembled(
        "dup",
        &[event(1, None), event(2, Some(1)), event(2, Some(1))],
    );
    let [outline, json, turtle, set, set_json] = faces(&kernel, "dup");
    let words =
        "1 span left out: it repeats a span id already in this trace, and of two spans with \
                 one id the one placed first in tree order is kept";
    assert!(outline.contains("2 spans shown"), "{outline}");
    for face in [&outline, &json, &turtle, &set_json] {
        assert!(face.contains(words), "{face}");
    }
    assert!(set.contains("1 shortening left out"), "{set}");
}

#[test]
fn a_line_with_its_own_columns_out_of_order_is_counted() {
    let dir = Scratch::new("order");
    let alice = Capability::scoped(["urn:cap:test:any"])
        .with_principal("urn:agent:alice")
        .unwrap();
    let id = record_to_log(&dir.0, 1_000, 3, &alice);
    let path = &dir.segments()[0];
    let original = std::fs::read_to_string(path).unwrap();
    // Swap `principal=` and `worker=` on the leaf's line.
    let mut swapped = 0;
    let edited: String = original
        .lines()
        .map(|line| {
            if !line.contains(" log:Resolution urn:test:leaf ") || !line.contains(" principal=") {
                return format!("{line}\n");
            }
            let cols: Vec<&str> = line.split(' ').collect();
            let p = cols
                .iter()
                .position(|c| c.starts_with("principal="))
                .unwrap();
            let w = cols.iter().position(|c| c.starts_with("worker=")).unwrap();
            assert_eq!(w, p + 1, "{line}");
            let mut cols = cols.clone();
            cols.swap(p, w);
            swapped += 1;
            format!("{}\n", cols.join(" "))
        })
        .collect();
    assert_eq!(swapped, 1, "{original}");
    std::fs::write(path, edited).unwrap();
    let (_, kernel) = reader_of(&dir.0, None);
    let [outline, json, turtle, set, set_json] = faces(&kernel, &id);
    let words = "1 line of this trace left out: its own columns were out of order or named no span";
    assert!(outline.contains("1 span shown"), "{outline}");
    for face in [&outline, &json, &turtle, &set_json] {
        assert!(face.contains(words), "{face}");
    }
    assert!(set.contains("1 shortening left out"), "{set}");
}

fn sink(target: &str) -> Request {
    Request::new(Verb::Sink, Iri::parse("urn:log:trace").unwrap())
        .with_arg("target", ArgRef::Inline(target.as_bytes().to_vec()))
}

/// The Sink writes the recording's lines to the recorder's log: a recorder
/// made afresh, with nothing in memory, reads the trace back.
#[test]
fn a_recording_through_the_sink_reaches_the_log() {
    let dir = Scratch::new("sink");
    let handle = open_log(&dir.0, 1_000);
    let recorder = Arc::new(TraceRecorder::new([4; 32]).with_log(handle.clone()));
    let kernel = kernel(recorder.clone());
    let alice = Capability::scoped([CAP_TRACE_RECORD])
        .with_principal("urn:agent:alice")
        .unwrap();
    let answer = block_on(kernel.issue(sink("urn:test:parent"), &alice)).unwrap();
    let answer = String::from_utf8(answer.bytes.to_vec()).unwrap();
    let id = answer.lines().next().unwrap().to_string();
    assert!(!answer.contains("not written to the log"), "{answer}");
    drop(kernel);
    drop(recorder);
    handle.close(Timestamp::from_millis(3_000)).unwrap();
    let written = std::fs::read_to_string(&dir.segments()[0]).unwrap();
    assert_eq!(
        written
            .lines()
            .filter(|l| l.ends_with(&format!(" trace={id}")))
            .count(),
        2,
        "{written}"
    );
    let (_, kernel) = reader_of(&dir.0, None);
    let outline = read(&kernel, &format!("urn:log:trace:id:{id}"), None, &alice)
        .expect("alice reads her Sink recording back from the log");
    assert!(
        outline.contains("read back from the log on disk"),
        "{outline}"
    );
    assert!(outline.contains("2 spans shown"), "{outline}");
    assert!(outline.contains("depth 1: urn:test:leaf"), "{outline}");
}

/// A kernel with no clock cannot stamp the lines: the Sink still records in
/// memory and says, in words, that it wrote nothing to the log.
#[test]
fn a_sink_recording_on_a_kernel_without_a_clock_says_it_was_not_written() {
    let dir = Scratch::new("noclock");
    let handle = open_log(&dir.0, 1_000);
    let recorder = Arc::new(TraceRecorder::new([5; 32]).with_log(handle.clone()));
    let space = trace_space(recorder.clone())
        .bind(Exact::new("urn:test:parent"), Parent)
        .bind(Exact::new("urn:test:leaf"), Leaf);
    let kernel = Arc::new(Kernel::new(Arc::new(space)));
    recorder.attach(&kernel);
    let answer = block_on(kernel.issue(sink("urn:test:parent"), &Capability::root())).unwrap();
    let answer = String::from_utf8(answer.bytes.to_vec()).unwrap();
    assert!(
        answer.contains("kept in memory only, not written to the log: the kernel has no clock"),
        "{answer}"
    );
}

/// The Sink declares `exactly_one(target, content)` and holds to it, and it
/// matches the trace namespace by segment.
#[test]
fn the_sink_takes_exactly_one_target_and_matches_the_namespace_by_segment() {
    let recorder = Arc::new(TraceRecorder::new([6; 32]));
    let kernel = kernel(recorder.clone());
    let root = Capability::root();
    let both = sink("urn:test:leaf").with_arg("content", ArgRef::Inline(b"urn:test:leaf".to_vec()));
    let refused = block_on(kernel.issue(both, &root));
    assert!(
        matches!(&refused, Err(Error::InvalidArgument { detail, .. }) if detail.contains("not both")),
        "{refused:?}"
    );
    for named in ["urn:log:trace", "urn:log:trace:id:x"] {
        assert!(
            matches!(
                block_on(kernel.issue(sink(named), &root)),
                Err(Error::Refused(_))
            ),
            "{named}"
        );
    }
    // A name that only begins with the same letters is not a trace resource:
    // it is resolved (and, bound to nothing, not found), never refused as one.
    let other = block_on(kernel.issue(sink("urn:log:tracery:x"), &root)).unwrap();
    assert!(String::from_utf8_lossy(&other.bytes).contains("recorded trace"));
}

fn open_log_at(dir: &std::path::Path, at: u64, level: &str) -> Arc<LogHandle> {
    let config = LogConfig::default()
        .with_instance("readback-test")
        .with_level(level)
        .unwrap()
        .with_destination(Destination::File)
        .with_directory(dir.to_path_buf());
    let handle = Arc::new(LogHandle::new(Some(dir.to_path_buf()), None, config));
    handle
        .open(Vocabulary::shared_builtin(), Timestamp::from_millis(at))
        .unwrap();
    handle
}

fn answer_of(kernel: &Kernel, request: Request, cap: &Capability) -> String {
    let answer = block_on(kernel.issue(request, cap)).unwrap();
    String::from_utf8(answer.bytes.to_vec()).unwrap()
}

/// The engine attaches an EMPTY `content` to a `sink` typed with no body: that
/// is no content, so `target=` alone records. A blank one is the same.
#[test]
fn an_empty_or_blank_content_is_no_content_beside_target() {
    let recorder = Arc::new(TraceRecorder::new([8; 32]));
    let kernel = kernel(recorder);
    let root = Capability::root();
    for body in ["", "   ", "\n"] {
        let request = sink("urn:test:leaf").with_arg("content", ArgRef::Inline(body.into()));
        let answer = answer_of(&kernel, request, &root);
        assert!(answer.contains("recorded trace"), "{body:?}: {answer}");
    }
    // The piped form still works, and the two given together are still refused.
    let piped = Request::new(Verb::Sink, Iri::parse("urn:log:trace").unwrap())
        .with_arg("content", ArgRef::Inline(b"urn:test:leaf".to_vec()));
    assert!(answer_of(&kernel, piped, &root).contains("recorded trace"));
    let both = sink("urn:test:leaf").with_arg("content", ArgRef::Inline(b"urn:test:leaf".to_vec()));
    assert!(matches!(
        block_on(kernel.issue(both, &root)),
        Err(Error::InvalidArgument { detail, .. }) if detail.contains("not both")
    ));
}

/// Whenever the Sink wrote no line, the answer says so and why, and a fresh
/// recorder over the same log does not find the trace.
#[test]
fn a_sink_recording_with_no_line_written_says_why() {
    // The log's level is info: a resolution needs debug.
    let dir = Scratch::new("sink-info");
    let handle = open_log_at(&dir.0, 1_000, "info");
    let recorder = Arc::new(TraceRecorder::new([9; 32]).with_log(handle.clone()));
    let kernel = kernel(recorder);
    let answer = answer_of(&kernel, sink("urn:test:parent"), &Capability::root());
    assert!(
        answer.contains("not written to the log: the log's level is below debug"),
        "{answer}"
    );
    let id = answer.lines().next().unwrap().to_string();
    handle.close(Timestamp::from_millis(3_000)).unwrap();
    let written = std::fs::read_to_string(&dir.segments()[0]).unwrap();
    assert!(!written.contains(" trace="), "{written}");
    let (_, fresh) = reader_of(&dir.0, None);
    assert!(matches!(
        read(
            &fresh,
            &format!("urn:log:trace:id:{id}"),
            None,
            &Capability::root()
        ),
        Err(Error::NotFound(_))
    ));

    // Level debug writes the resolutions and not the cache hits: said, in part.
    let dir = Scratch::new("sink-debug");
    let handle = open_log_at(&dir.0, 1_000, "debug");
    let recorder = Arc::new(TraceRecorder::new([9; 32]).with_log(handle.clone()));
    let kernel = self::kernel(recorder);
    let answer = answer_of(&kernel, sink("urn:test:parent"), &Capability::root());
    // The parent's two reads are no cache hit, so nothing is said of one.
    assert!(!answer.contains("cache hit"), "{answer}");
    assert!(!answer.contains("not written"), "{answer}");

    // A handle never opened.
    let dir = Scratch::new("sink-unopened");
    let config = LogConfig::default()
        .with_level("trace")
        .unwrap()
        .with_destination(Destination::File)
        .with_directory(dir.0.clone());
    let handle = Arc::new(LogHandle::new(Some(dir.0.clone()), None, config));
    let recorder = Arc::new(TraceRecorder::new([9; 32]).with_log(handle));
    let kernel = self::kernel(recorder);
    let answer = answer_of(&kernel, sink("urn:test:parent"), &Capability::root());
    assert!(
        answer.contains("not written to the log: the log is not open"),
        "{answer}"
    );

    // A handle closed before the Sink.
    let dir = Scratch::new("sink-closed");
    let handle = open_log_at(&dir.0, 1_000, "trace");
    handle.close(Timestamp::from_millis(2_000)).unwrap();
    let recorder = Arc::new(TraceRecorder::new([9; 32]).with_log(handle));
    let kernel = self::kernel(recorder);
    let answer = answer_of(&kernel, sink("urn:test:parent"), &Capability::root());
    assert!(
        answer.contains("not written to the log: the log is not open"),
        "{answer}"
    );

    // And when it is written, nothing is said.
    let dir = Scratch::new("sink-ok");
    let handle = open_log_at(&dir.0, 1_000, "trace");
    let recorder = Arc::new(TraceRecorder::new([9; 32]).with_log(handle));
    let kernel = self::kernel(recorder);
    let answer = answer_of(&kernel, sink("urn:test:parent"), &Capability::root());
    assert!(!answer.contains("not written"), "{answer}");
}

struct Wide(usize);
#[async_trait::async_trait]
impl Endpoint for Wide {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        for _ in 0..self.0 {
            inv.issue(source("urn:test:leaf", None)).await?;
        }
        Ok(text("wide"))
    }
}

/// The span bound is on the recording only: a recorder bounded to 4 spans over
/// a target with 51 spans keeps 4 in memory, root first among them, and the
/// host's log stays whole with all 51 lines. A default recorder over the log
/// after a restart reads the same 4, held to its own bound the same way.
#[test]
fn the_span_bound_holds_for_the_lines_written() {
    let dir = Scratch::new("bound-written");
    let handle = open_log_at(&dir.0, 1_000, "trace");
    let recorder =
        Arc::new(TraceRecorder::bounded([10; 32], 8, 4, 1 << 20).with_log(handle.clone()));
    let space = trace_space(recorder.clone())
        .bind(Exact::new("urn:test:wide"), Wide(50))
        .bind(Exact::new("urn:test:leaf"), Leaf);
    let kernel = Arc::new(Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(1_000))));
    recorder.attach(&kernel);
    let answer = answer_of(&kernel, sink("urn:test:wide"), &Capability::root());
    let id = answer.lines().next().unwrap().to_string();
    let memory = read(
        &kernel,
        &format!("urn:log:trace:id:{id}"),
        None,
        &Capability::root(),
    )
    .unwrap();
    assert!(memory.contains("4 spans shown"), "{memory}");
    handle.close(Timestamp::from_millis(3_000)).unwrap();
    let written = std::fs::read_to_string(&dir.segments()[0]).unwrap();
    let lines = written
        .lines()
        .filter(|l| l.ends_with(&format!(" trace={id}")))
        .count();
    assert_eq!(lines, 51, "the host's log is never shortened: {written}");
    let fresh = reader_bounded(&dir.0, 4, 1 << 20);
    let back = read(
        &fresh,
        &format!("urn:log:trace:id:{id}"),
        None,
        &Capability::root(),
    )
    .unwrap();
    assert!(back.contains("4 spans shown"), "{back}");
    // Memory and read-back keep the same spans: which ones, at which depth.
    let shape = |outline: &str| -> Vec<String> {
        outline
            .lines()
            .map(str::trim_start)
            .filter(|l| l.starts_with("span "))
            .map(|l| l.split(", ").next().unwrap().to_string())
            .collect()
    };
    assert_eq!(shape(&memory), shape(&back), "{memory}\n{back}");
    // Read back, the root is there and the spans left out are said in words.
    let root = Capability::root();
    let iri = format!("urn:log:trace:id:{id}");
    assert!(back.contains("depth 0: urn:test:wide"), "{back}");
    assert!(!back.contains("root span was not read back"), "{back}");
    assert!(
        back.contains("reached its bound") && back.contains("were not recorded"),
        "{back}"
    );
    let turtle = read(&fresh, &iri, Some("text/turtle"), &root).unwrap();
    assert!(turtle.contains("log:incomplete true"), "{turtle}");
    let [_, json, _, _, set] = faces(&fresh, &id);
    assert_json_says_incomplete(&json, &set, &id);
}

/// The not-found answer with the asked id replaced, so two ids compare by bytes.
fn not_found_for(kernel: &Kernel, id: &str, cap: &Capability) -> String {
    match read(kernel, &format!("urn:log:trace:id:{id}"), None, cap) {
        Err(Error::NotFound(m)) => m.replace(id, "ID"),
        other => panic!("expected not found for {id}: {other:?}"),
    }
}

/// An id the caller may not read and an id that does not exist answer the
/// same bytes: held in memory with the log not read whole, and on disk beside
/// lines that carry the id and do not parse.
#[test]
fn a_not_found_answer_does_not_say_whether_the_id_exists() {
    let alice = Capability::scoped(["urn:cap:test:any"])
        .with_principal("urn:agent:alice")
        .unwrap();
    let bob = Capability::scoped(["urn:cap:test:any"])
        .with_principal("urn:agent:bob")
        .unwrap();

    // In memory, the log not read whole.
    let dir = Scratch::new("nf-memory");
    let (_, _) = two_segments(&dir);
    let handle = open_log(&dir.0, 900_000);
    let recorder = Arc::new(
        TraceRecorder::new([30; 32])
            .with_log(handle)
            .with_scan_bound(1)
            .unwrap(),
    );
    let kernel = kernel(recorder.clone());
    let (held, _) = block_on(recorder.record(&kernel, source("urn:test:leaf", None), &alice, None));
    let theirs = not_found_for(&kernel, &held, &bob);
    let unknown = not_found_for(&kernel, "no-such-id", &bob);
    assert_eq!(theirs, unknown);
    // bob has a principal, so the log is read for him: to its bound.
    assert!(
        theirs.contains("the read-back stops at 1 bytes of segments"),
        "{theirs}"
    );
    // Alice reads hers.
    assert!(read(&kernel, &format!("urn:log:trace:id:{held}"), None, &alice).is_ok());

    // On disk: unparsable lines carrying one id.
    let dir = Scratch::new("nf-disk");
    let id = record_to_log(&dir.0, 1_000, 31, &alice);
    let path = dir.segments()[0].clone();
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("not an entry at all trace=carried-id\nnot an entry either trace=carried-id\n");
    std::fs::write(&path, text).unwrap();
    let (_, kernel) = reader_of(&dir.0, None);
    let carried = not_found_for(&kernel, "carried-id", &bob);
    let unknown = not_found_for(&kernel, "unknown-id", &bob);
    let theirs = not_found_for(&kernel, &id, &bob);
    assert_eq!(carried, unknown);
    assert_eq!(theirs, unknown);
    assert!(
        unknown.contains("2 lines carrying a trace id did not parse"),
        "{unknown}"
    );
}

/// The sentence names the bound in force; 0 is refused and a larger bound is
/// capped at 64 MiB.
#[test]
fn the_scan_sentence_names_the_bound_in_force() {
    let dir = Scratch::new("bound-words");
    let (_, _) = two_segments(&dir);
    let (_, kernel) = reader_of(&dir.0, Some(387));
    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(set.contains("the read-back stops at 387 bytes"), "{set}");
    assert!(!set.contains("67108864"), "{set}");
    assert!(TraceRecorder::new([1; 32]).with_scan_bound(0).is_err());
    let (_, kernel) = reader_of(&dir.0, Some(usize::MAX));
    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(!set.contains("not read whole"), "{set}");
}

/// A segment's last line with no newline is a torn line: left out of every
/// trace, never made into a trace, and said.
#[test]
fn a_torn_last_line_is_left_out_and_said() {
    let alice = Capability::scoped(["urn:cap:test:any"])
        .with_principal("urn:agent:alice")
        .unwrap();
    for cut in ["before trace=", "inside the id"] {
        let dir = Scratch::new("torn");
        let id = record_to_log(&dir.0, 1_000, 40, &alice);
        let path = dir.segments()[0].clone();
        let text = std::fs::read_to_string(&path).unwrap();
        let mut kept = String::new();
        let mut torn = String::new();
        for line in text.lines() {
            if line.contains(" log:Resolution urn:test:parent ") {
                let at = line.find(" trace=").unwrap();
                let end = match cut {
                    "before trace=" => at,
                    _ => at + " trace=".len() + 3,
                };
                torn = line[..end].to_string();
                break;
            }
            kept.push_str(line);
            kept.push('\n');
        }
        assert!(!torn.is_empty());
        kept.push_str(&torn);
        std::fs::write(&path, kept).unwrap();
        let (_, kernel) = reader_of(&dir.0, None);
        let root = Capability::root();
        let set = read(&kernel, "urn:log:trace", None, &root).unwrap();
        let words = "1 torn line at the end of a segment was left out";
        assert!(set.contains(words), "{cut}: {set}");
        assert_eq!(
            set.lines().filter(|l| l.starts_with("trace ")).count(),
            1,
            "{cut}: one trace, not a fragment's: {set}"
        );
        let outline = read(&kernel, &format!("urn:log:trace:id:{id}"), None, &root).unwrap();
        assert!(outline.contains(words), "{cut}: {outline}");
        assert!(outline.contains("1 span shown"), "{cut}: {outline}");
        assert!(outline.contains("root not recorded"), "{cut}: {outline}");
    }
}

// ---- tests of what the scan added: each fails when its edit is undone ----

/// The scan bound's bytes and segment count are the real ones: undone, bytes
/// read 0 or segments counted twice.
#[test]
fn the_scan_bound_counts_the_segments_and_bytes_past_it() {
    let dir = Scratch::new("count");
    let (_, _) = two_segments(&dir);
    let bound = std::fs::metadata(&dir.segments()[0]).unwrap().len() as usize + 1;
    let (_, kernel) = reader_of(&dir.0, Some(bound));
    // After the reader opened its own segment in the same directory.
    let sizes: Vec<u64> = dir
        .segments()
        .iter()
        .map(|p| std::fs::metadata(p).unwrap().len())
        .collect();
    let past: u64 = sizes[1..].iter().sum();
    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    let words = format!(
        "{} bytes of segments, and {} ({} bytes) past that were not read",
        bound,
        if sizes.len() == 2 {
            "1 segment".to_string()
        } else {
            format!("{} segments", sizes.len() - 1)
        },
        past
    );
    assert!(set.contains(&words), "{words}\n{set}");
}

/// Every line of a trace broken: the trace is still listed to a reader of
/// every trace, with no spans and no owner.
#[test]
fn a_trace_of_only_broken_lines_is_listed() {
    let dir = Scratch::new("broken-only");
    let alice = Capability::scoped(["urn:cap:test:any"])
        .with_principal("urn:agent:alice")
        .unwrap();
    let id = record_to_log(&dir.0, 1_000, 41, &alice);
    let path = dir.segments()[0].clone();
    let edited: String = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| {
            if !line.contains(" principal=") || !line.contains(" trace=") {
                return format!("{line}\n");
            }
            let mut cols: Vec<&str> = line.split(' ').collect();
            let p = cols
                .iter()
                .position(|c| c.starts_with("principal="))
                .unwrap();
            cols.swap(p, p + 1);
            format!("{}\n", cols.join(" "))
        })
        .collect();
    std::fs::write(&path, edited).unwrap();
    let (_, kernel) = reader_of(&dir.0, None);
    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(set.contains(&id), "{set}");
    assert!(
        set.contains("0 spans shown") || set.contains("0 spans"),
        "{set}"
    );
}

/// A line carrying a trace id that does not parse is counted and said, in the
/// set as in a not-found answer.
#[test]
fn an_unparsable_trace_line_is_counted_and_said() {
    let dir = Scratch::new("unparsable");
    let id = record_to_log(&dir.0, 1_000, 42, &Capability::root());
    let path = dir.segments()[0].clone();
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str(&format!(
        "not an entry trace=zzz\nnot an entry trace={id}\n"
    ));
    std::fs::write(&path, text).unwrap();
    let (_, kernel) = reader_of(&dir.0, None);
    for face in [None, Some("application/json")] {
        let set = read(&kernel, "urn:log:trace", face, &Capability::root()).unwrap();
        assert!(
            set.contains(
                "2 lines carrying a trace id did not parse and were left out of every trace"
            ),
            "{set}"
        );
    }
    let outline = read(
        &kernel,
        &format!("urn:log:trace:id:{id}"),
        None,
        &Capability::root(),
    )
    .unwrap();
    // One scan serves every read: the page counts the whole log's unparsable lines.
    assert!(
        outline.contains("2 lines carrying a trace id did not parse and were left out"),
        "{outline}"
    );
}

/// A segment that cannot be read is counted and said.
#[test]
fn an_unreadable_segment_is_counted_and_said() {
    let dir = Scratch::new("unreadable");
    let (first, _) = two_segments(&dir);
    let mut bad = std::fs::read(&dir.segments()[0]).unwrap();
    bad.extend_from_slice(&[0xff, 0xfe, b'\n']);
    std::fs::write(dir.0.join("99-bad.log"), bad).unwrap();
    let (_, kernel) = reader_of(&dir.0, None);
    let [outline, json, turtle, set, set_json] = faces(&kernel, &first);
    let words = "the log was not read whole: 1 segment could not be read";
    for face in [&outline, &json, &turtle, &set, &set_json] {
        assert!(face.contains(words), "{face}");
    }
}

/// The trace's own bound is written in Turtle as `log:leftOut`, and the set's
/// JSON `logNotRead` is filled.
#[test]
fn the_own_bound_and_the_log_not_read_are_in_turtle_and_json() {
    let recorder = Arc::new(TraceRecorder::bounded([50; 32], 8, 2, 1 << 20));
    let space = trace_space(recorder.clone())
        .bind(Exact::new("urn:test:wide"), Wide(5))
        .bind(Exact::new("urn:test:leaf"), Leaf);
    let kernel = Arc::new(Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(1_000))));
    recorder.attach(&kernel);
    let answer = answer_of(&kernel, sink("urn:test:wide"), &Capability::root());
    let id = answer.lines().next().unwrap();
    let turtle = read(
        &kernel,
        &format!("urn:log:trace:id:{id}"),
        Some("text/turtle"),
        &Capability::root(),
    )
    .unwrap();
    assert!(
        turtle.contains("log:leftOut \"incomplete: the trace reached its bound of 2 spans"),
        "{turtle}"
    );

    let dir = Scratch::new("lognotread");
    let (_, _) = two_segments(&dir);
    let (_, kernel) = reader_of(&dir.0, Some(387));
    let json = read(
        &kernel,
        "urn:log:trace",
        Some("application/json"),
        &Capability::root(),
    )
    .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
    let not_read = doc["logNotRead"].as_array().unwrap();
    assert!(!not_read.is_empty(), "{json}");
}

/// A partition says what the log's read-back did not read, in its outline and
/// in its JSON.
#[test]
fn a_partition_carries_the_scan_words() {
    let dir = Scratch::new("partition");
    let (_, _) = two_segments(&dir);
    let (_, kernel) = reader_of(&dir.0, Some(387));
    for iri in [
        "urn:log:trace:principal:urn:agent:nobody",
        "urn:log:trace:target:urn:test:parent",
    ] {
        for face in [None, Some("application/json")] {
            let out = read(&kernel, iri, face, &Capability::root()).unwrap();
            assert!(
                out.contains("the log was not read whole: the read-back stops at 387 bytes"),
                "{iri} {face:?}: {out}"
            );
        }
    }
}

/// The byte bound read back after a restart says it too: the root stays,
/// the spans left out are said, `leftOut` and `log:incomplete true`.
#[test]
fn the_byte_bound_read_back_keeps_the_root_and_says_what_was_left_out() {
    let dir = Scratch::new("bound-bytes");
    let handle = open_log_at(&dir.0, 1_000, "trace");
    let recorder =
        Arc::new(TraceRecorder::bounded([11; 32], 8, 1000, 1500).with_log(handle.clone()));
    let space = trace_space(recorder.clone())
        .bind(Exact::new("urn:test:wide"), Wide(50))
        .bind(Exact::new("urn:test:leaf"), Leaf);
    let kernel = Arc::new(Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(1_000))));
    recorder.attach(&kernel);
    let answer = answer_of(&kernel, sink("urn:test:wide"), &Capability::root());
    let id = answer.lines().next().unwrap().to_string();
    // The memory face: the collector held the recording to 1,500 bytes,
    // root kept, and says so in every face.
    let [memory, memory_json, memory_turtle, _, memory_set] = faces(&kernel, &id);
    assert!(
        memory.contains("depth 0: urn:test:wide") && memory.contains("outcome ok"),
        "{memory}"
    );
    assert!(
        memory.contains("incomplete: the trace reached its bound of 1500 bytes"),
        "{memory}"
    );
    assert!(
        memory_turtle.contains("log:incomplete true"),
        "{memory_turtle}"
    );
    assert_json_says_incomplete(&memory_json, &memory_set, &id);
    let shown = |outline: &str| {
        outline
            .lines()
            .next()
            .and_then(|l| l.split(": ").nth(1))
            .map(str::to_string)
            .unwrap()
    };
    handle.close(Timestamp::from_millis(3_000)).unwrap();
    let fresh = reader_bounded(&dir.0, 1000, 1500);
    let [outline, json, turtle, _, _] = faces(&fresh, &id);
    assert_eq!(shown(&memory), shown(&outline), "{memory}\n{outline}");
    assert!(
        outline.contains("depth 0: urn:test:wide") && outline.contains("outcome ok"),
        "{outline}"
    );
    assert!(
        !outline.contains("root span was not read back"),
        "{outline}"
    );
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(json["incomplete"].is_string(), "{json}");
    assert!(turtle.contains("log:incomplete true"), "{turtle}");
    let [_, json, _, _, set] = faces(&fresh, &id);
    assert_json_says_incomplete(&json, &set, &id);
}

/// The diff's not-found says what the log's read-back did not read, as the
/// trace's own does: an absent trace may lie past it.
#[test]
fn the_diff_not_found_carries_the_scan_words() {
    let dir = Scratch::new("diff-words");
    let _ = record_to_log(&dir.0, 1_000, 3, &Capability::root());
    let path = &dir.segments()[0];
    let mut text = std::fs::read_to_string(path).unwrap();
    text.push_str("2026-12-06T00:00:00.000Z log:Resolution urn:test:leaf trace=cut");
    std::fs::write(path, text).unwrap();
    let (_, kernel) = reader_of(&dir.0, None);
    let request = Request::new(Verb::Source, Iri::parse("urn:log:trace:diff").unwrap())
        .with_arg("a", ArgRef::Inline(b"nope".to_vec()))
        .with_arg("b", ArgRef::Inline(b"nada".to_vec()));
    let error = block_on(kernel.issue(request, &Capability::root())).unwrap_err();
    assert!(error.to_string().contains("1 torn line"), "{error}");
    let own = not_found_for(&kernel, "nope", &Capability::root());
    assert!(own.contains("1 torn line"), "{own}");
}

/// A caller with no scopes and no principal cannot make the host read the log:
/// it is told the log was not read for it. A reader of every trace makes the
/// one scan, whose index is then kept for everyone until a segment file
/// changes, and a new segment is seen by the next read.
#[test]
fn a_scopeless_caller_causes_no_scan_and_a_new_segment_cuts_the_kept_one() {
    let dir = Scratch::new("scan-cache");
    let first = record_to_log(&dir.0, 1_000, 1, &Capability::root());
    let (_, kernel) = reader_of(&dir.0, None);
    let nobody = Capability::scoped(["urn:cap:test:any"]);
    let said = "the log on disk was not read for you";
    for face in [None, Some("application/json")] {
        let set = read(&kernel, "urn:log:trace", face, &nobody).unwrap();
        assert!(set.contains(said), "{set}");
    }
    let miss = not_found_for(&kernel, &first, &nobody);
    assert!(miss.contains(said), "{miss}");
    // A reader of every trace scans once; the scopeless caller is then served
    // the kept scan (a cache hit), and is told nothing is unread.
    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(set.contains("1 trace you may read"), "{set}");
    let set = read(&kernel, "urn:log:trace", None, &nobody).unwrap();
    assert!(!set.contains(said), "{set}");
    // A new segment cuts the kept scan: the next read sees both traces.
    let other = Scratch::new("scan-cache-other");
    let second = record_to_log(&other.0, 5_000, 2, &Capability::root());
    std::fs::copy(&other.segments()[0], dir.0.join("99-new.log")).unwrap();
    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(set.contains("2 traces you may read"), "{set}");
    assert!(set.contains(&second), "{set}");
}

/// A torn last line is said only of the traces that have a line in the torn
/// segment; a trace in another segment stays complete.
#[test]
fn a_torn_line_is_said_only_of_the_traces_in_its_segment() {
    let dir = Scratch::new("torn-scoped");
    let (first, second) = two_segments(&dir);
    let path = dir.segments()[0].clone();
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("2026-12-06T00:00:00.000Z log:Resolution urn:test:leaf trace=cut");
    std::fs::write(&path, text).unwrap();
    let (_, kernel) = reader_of(&dir.0, None);
    let root = Capability::root();
    let torn = read(&kernel, &format!("urn:log:trace:id:{first}"), None, &root).unwrap();
    assert!(torn.contains("1 torn line"), "{torn}");
    let whole = read(&kernel, &format!("urn:log:trace:id:{second}"), None, &root).unwrap();
    assert!(!whole.contains("torn"), "{whole}");
    assert!(!whole.contains("incomplete"), "{whole}");
    let json = read(
        &kernel,
        &format!("urn:log:trace:id:{second}"),
        Some("application/json"),
        &root,
    )
    .unwrap();
    assert!(json.contains("\"incomplete\":null"), "{json}");
    // The set still says the log has a torn line.
    let set = read(&kernel, "urn:log:trace", None, &root).unwrap();
    assert!(set.contains("1 torn line"), "{set}");
}

/// A span that ran under no scope at all is for the root alone, in memory as
/// on read-back.
#[test]
fn a_span_under_zero_scopes_is_for_the_root_alone_in_memory_and_on_disk() {
    let event = TraceEvent {
        target: "urn:test:bare".to_string(),
        thread: String::new(),
        started: None,
        ended: None,
        cache_hit: false,
        span: 0,
        parent: None,
        capability: Some(Vec::new()),
        notes: Vec::new(),
    };
    let span = RecordedSpan::from_event(&event);
    let reader = Capability::scoped(["urn:cap:test:any"]);
    assert!(!span.readable_by(&reader));
    assert!(span.readable_by(&Capability::root()));
    // Read back, a line with no `cap=` is the same: root alone.
    let mut on_disk = span.clone();
    on_disk.capability = None;
    assert!(!on_disk.readable_by(&reader));
    assert!(on_disk.readable_by(&Capability::root()));
}

/// Rework round 3, item 1: the owner reads their own trace back from disk with
/// no read by a reader of every trace first, and again after a line is
/// appended to the live segment; a caller with no principal and no scope still
/// cannot make the host read the log.
#[test]
fn the_owner_reads_their_trace_from_disk_after_an_append_with_no_root_read() {
    let dir = Scratch::new("owner-append");
    let alice = Capability::scoped([CAP_TRACE_RECORD])
        .with_principal("urn:agent:alice")
        .unwrap();
    let id = record_to_log(&dir.0, 1_000, 41, &alice);
    let handle = open_log(&dir.0, 900_000);
    let recorder = Arc::new(TraceRecorder::new([202; 32]).with_log(handle.clone()));
    let kernel = kernel(recorder.clone());
    let iri = format!("urn:log:trace:id:{id}");

    let outline = read(&kernel, &iri, None, &alice).expect("the owner reads it, no root read");
    assert!(
        outline.contains("read back from the log on disk"),
        "{outline}"
    );
    assert!(outline.contains("2 spans shown"), "{outline}");

    // A line appended to the live segment changes the log; the owner still
    // reads the trace back.
    let log = LogTracer::new(handle.clone(), Arc::new(Fixed(900_100)));
    let forward: &ikigai_log::trace::Forward =
        &move |id: &str| -> Arc<dyn ikigai_core::Tracer> { Arc::new(log.with_trace(id)) };
    let (other, result) = block_on(recorder.record(
        &kernel,
        source("urn:test:leaf", None),
        &Capability::root(),
        Some(forward),
    ));
    result.unwrap();
    assert!(
        std::fs::read_to_string(dir.segments().last().unwrap())
            .unwrap()
            .contains(&format!("trace={other}")),
        "a line was appended to the live segment"
    );
    let outline = read(&kernel, &iri, None, &alice).expect("still read after the append");
    assert!(outline.contains("2 spans shown"), "{outline}");
    let set = read(&kernel, "urn:log:trace", None, &alice).unwrap();
    assert!(set.contains(&id), "{set}");
    assert!(!set.contains("was not read for you"), "{set}");

    // A caller with no principal and no scope causes no read of the log.
    let nobody = Capability::scoped(Vec::<String>::new());
    let set = read(&kernel, "urn:log:trace", None, &nobody).unwrap();
    assert!(!set.contains(&id), "{set}");
    handle.close(Timestamp::from_millis(900_500)).unwrap();
}

/// `n` traces of `urn:test:parent` recorded into one fresh log in `dir`, the
/// i-th at `at + 100 × i`: oldest first.
fn record_many(dir: &std::path::Path, at: u64, n: u64, cap: &Capability) -> Vec<String> {
    record_many_seeded(dir, at, n, cap, 77)
}

/// [`record_many`] by a recorder seeded with `seed`: two seeds, two sets of ids.
fn record_many_seeded(
    dir: &std::path::Path,
    at: u64,
    n: u64,
    cap: &Capability,
    seed: u8,
) -> Vec<String> {
    let handle = open_log(dir, at);
    let recorder = Arc::new(TraceRecorder::new([seed; 32]));
    let kernel = kernel(recorder.clone());
    let mut ids = Vec::new();
    for i in 0..n {
        let log = LogTracer::new(handle.clone(), Arc::new(Fixed(at + 100 * (i + 1))));
        let forward: &ikigai_log::trace::Forward =
            &move |id: &str| -> Arc<dyn ikigai_core::Tracer> { Arc::new(log.with_trace(id)) };
        let (id, result) =
            block_on(recorder.record(&kernel, source("urn:test:parent", None), cap, Some(forward)));
        result.unwrap();
        ids.push(id);
    }
    handle
        .close(Timestamp::from_millis(at + 100 * (n + 2)))
        .unwrap();
    ids
}

/// Rework round 3, item 2: what is kept of the log on disk is bounded. The
/// index holds one entry per trace id per segment, never the assembled
/// traces; the set assembles at most the recorder's trace bound of the newest
/// and says, in words and in JSON, how many more there are; each of those can
/// still be read by its id.
#[test]
fn the_set_lists_at_most_the_trace_bound_from_disk_and_says_how_many_more() {
    let dir = Scratch::new("not-listed");
    let ids = record_many(&dir.0, 1_000, 5, &Capability::root());
    let handle = open_log(&dir.0, 900_000);
    let recorder = Arc::new(TraceRecorder::bounded([203; 32], 2, 64, 64 * 1024).with_log(handle));
    let kernel = kernel(recorder.clone());
    let root = Capability::root();

    let set = read(&kernel, "urn:log:trace", None, &root).unwrap();
    assert!(set.contains("2 traces you may read"), "{set}");
    assert!(
        set.contains(&ids[4]) && set.contains(&ids[3]),
        "the newest two: {set}"
    );
    assert!(!set.contains(&ids[0]), "{set}");
    assert!(
        set.contains(
            "3 older traces read back from the log are not listed: the set lists the newest 2 \
             on disk; each can still be read by its id"
        ),
        "{set}"
    );
    let json = read(&kernel, "urn:log:trace", Some("application/json"), &root).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(doc["notListed"], 3, "{json}");
    assert_eq!(doc["traces"].as_array().unwrap().len(), 2, "{json}");
    assert_eq!(
        recorder.indexed_on_disk(),
        5,
        "one entry per trace in one segment"
    );

    // The oldest, not listed, is read by its id: the id-only parse.
    let oldest = read(
        &kernel,
        &format!("urn:log:trace:id:{}", ids[0]),
        None,
        &root,
    )
    .unwrap();
    assert!(oldest.contains("2 spans shown"), "{oldest}");
    assert!(
        oldest.contains("read back from the log on disk"),
        "{oldest}"
    );
}

/// Rework round 4, item 1: a trace recorded with no principal is not read
/// back from disk by a caller with no principal. It is not found, in the same
/// bytes as an id that does not exist: (a) for a caller holding
/// `urn:cap:log:trace:record` on a cold recorder, (b) for a caller with no
/// principal and no scope after a reader of every trace has read the log.
#[test]
fn an_ownerless_trace_on_disk_is_not_found_for_a_caller_with_no_principal() {
    let recorder_cap = Capability::scoped([CAP_TRACE_RECORD]);
    let dir = Scratch::new("ownerless");
    let id = record_to_log(&dir.0, 1_000, 51, &recorder_cap);

    // (a) A cold recorder, a caller with the same capability it was recorded under.
    let (_, kernel) = reader_of(&dir.0, None);
    let theirs = not_found_for(&kernel, &id, &recorder_cap);
    let unknown = not_found_for(&kernel, "no-such-id", &recorder_cap);
    assert_eq!(theirs, unknown);

    // (b) After a root read, a caller with no principal and no scope.
    let (_, kernel) = reader_of(&dir.0, None);
    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(set.contains(&id), "{set}");
    let nobody = Capability::scoped(Vec::<String>::new());
    let theirs = not_found_for(&kernel, &id, &nobody);
    let unknown = not_found_for(&kernel, "no-such-id", &nobody);
    assert_eq!(theirs, unknown);
    let set = read(&kernel, "urn:log:trace", None, &nobody).unwrap();
    assert!(!set.contains(&id), "{set}");
}

/// Rework round 4, item 2: a listing merges only the index entries its caller
/// may read. A caller with no principal and no way to read every trace merges
/// none; an owner merges only their own.
#[test]
fn a_listing_merges_only_the_entries_its_caller_may_read() {
    let alice = Capability::scoped([CAP_TRACE_RECORD])
        .with_principal("urn:agent:alice")
        .unwrap();
    let bob = Capability::scoped([CAP_TRACE_RECORD])
        .with_principal("urn:agent:bob")
        .unwrap();
    let dir = Scratch::new("merge-owner");
    let a = Scratch::new("merge-a");
    let b = Scratch::new("merge-b");
    let theirs = record_many_seeded(&a.0, 1_000, 3, &alice, 78);
    let others = record_many_seeded(&b.0, 5_000, 2, &bob, 79);
    std::fs::copy(&a.segments()[0], dir.0.join("01-a.log")).unwrap();
    std::fs::copy(&b.segments()[0], dir.0.join("02-b.log")).unwrap();
    let (recorder, kernel) = reader_of(&dir.0, None);

    // Warm the index with a root read.
    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(set.contains("5 traces you may read"), "{set}");
    let warm = recorder.merged_on_disk();

    // No principal, no scope: an empty listing, with nothing merged.
    let nobody = Capability::scoped(Vec::<String>::new());
    let set = read(&kernel, "urn:log:trace", None, &nobody).unwrap();
    assert!(!set.contains(&theirs[0]), "{set}");
    assert_eq!(recorder.merged_on_disk(), warm, "nothing merged for nobody");
    // A scope but no principal: the same.
    let set = read(
        &kernel,
        "urn:log:trace",
        None,
        &Capability::scoped([CAP_TRACE_RECORD]),
    )
    .unwrap();
    assert!(!set.contains(&theirs[0]), "{set}");
    assert_eq!(
        recorder.merged_on_disk(),
        warm,
        "nothing merged without a principal"
    );

    // An owner merges their own entries only.
    let set = read(&kernel, "urn:log:trace", None, &alice).unwrap();
    assert!(theirs.iter().all(|id| set.contains(id.as_str())), "{set}");
    assert!(!others.iter().any(|id| set.contains(id.as_str())), "{set}");
    assert_eq!(
        recorder.merged_on_disk(),
        warm + 3,
        "alice's three entries alone"
    );
}
