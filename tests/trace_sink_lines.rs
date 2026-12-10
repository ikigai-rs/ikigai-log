//! What the Sink says about the lines it wrote is true, and counted (ledger
//! #4774): a capability denial lands at every level and past the span bound, a
//! cache hit not written is said only when there was one, and a log closed
//! midway is said with how many lines were written.

use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use ikigai_core::{
    ArgRef, Capability, Clock, Description, Endpoint, Exact, Invocation, Iri, Kernel,
    Representation, Request, Result, Time, Verb,
};
use ikigai_log::{
    trace_space, Destination, LogConfig, LogHandle, LogTracer, Timestamp, TraceRecorder, Vocabulary,
};

fn text(body: &str) -> Representation {
    Representation::new(
        ikigai_core::ReprType::new("text/plain"),
        body.as_bytes().to_vec(),
    )
}

fn source(iri: &str) -> Request {
    Request::new(Verb::Source, Iri::parse(iri).unwrap())
}

struct Leaf;
#[async_trait::async_trait]
impl Endpoint for Leaf {
    async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
        Ok(text("leaf"))
    }
}

struct Cached;
#[async_trait::async_trait]
impl Endpoint for Cached {
    async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
        Ok(text("cached").cacheable())
    }
}

/// `cached` twice (the second a cache hit) and `leaf`: four spans.
struct Twice;
#[async_trait::async_trait]
impl Endpoint for Twice {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        inv.issue(source("urn:test:cached")).await?;
        inv.issue(source("urn:test:cached")).await?;
        inv.issue(source("urn:test:leaf")).await?;
        Ok(text("twice"))
    }
}

struct Floored;
#[async_trait::async_trait]
impl Endpoint for Floored {
    async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
        Ok(text("floored"))
    }
    fn describe(&self) -> Description {
        Description::new("floored")
            .verb(Verb::Source)
            .requires("urn:cap:test:floor")
    }
}

/// `leaf` `n` times, then the floored one it may not read.
struct Asks(usize);
#[async_trait::async_trait]
impl Endpoint for Asks {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        for _ in 0..self.0 {
            inv.issue(source("urn:test:leaf")).await?;
        }
        let _ = inv.issue(source("urn:test:floored")).await;
        Ok(text("asked"))
    }
}

/// Closes the log between two sub-requests.
struct Closer(Arc<LogHandle>);
#[async_trait::async_trait]
impl Endpoint for Closer {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        inv.issue(source("urn:test:leaf")).await?;
        self.0.close(Timestamp::from_millis(2_000)).unwrap();
        inv.issue(source("urn:test:leaf")).await?;
        Ok(text("closer"))
    }
}

struct Fixed(u64);
impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("ikigai-log-sinklines-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
    fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(&self.0).unwrap().flatten() {
            if e.path().extension().is_some_and(|x| x == "log") {
                out.extend(
                    std::fs::read_to_string(e.path())
                        .unwrap()
                        .lines()
                        .map(str::to_string),
                );
            }
        }
        out
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Scratch, level: Option<&str>) -> Arc<LogHandle> {
    let mut config = LogConfig::default()
        .with_instance("sink-lines")
        .with_destination(Destination::File)
        .with_directory(dir.0.clone());
    if let Some(level) = level {
        config = config.with_level(level).unwrap();
    }
    let handle = Arc::new(LogHandle::new(Some(dir.0.clone()), None, config));
    handle
        .open(Vocabulary::shared_builtin(), Timestamp::from_millis(1_000))
        .unwrap();
    handle
}

fn kernel(
    recorder: Arc<TraceRecorder>,
    handle: Arc<LogHandle>,
    host: Option<Arc<LogTracer>>,
) -> Arc<Kernel> {
    let space = trace_space(recorder.clone())
        .bind(Exact::new("urn:test:leaf"), Leaf)
        .bind(Exact::new("urn:test:cached"), Cached)
        .bind(Exact::new("urn:test:twice"), Twice)
        .bind(Exact::new("urn:test:floored"), Floored)
        .bind(Exact::new("urn:test:asks"), Asks(1))
        .bind(Exact::new("urn:test:asks-many"), Asks(20))
        .bind(Exact::new("urn:test:closer"), Closer(handle));
    let kernel = Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(1_000)));
    if let Some(host) = host {
        kernel.set_tracer(host);
    }
    let kernel = Arc::new(kernel);
    recorder.attach(&kernel);
    kernel
}

fn sink(target: &str) -> Request {
    Request::new(Verb::Sink, Iri::parse("urn:log:trace").unwrap())
        .with_arg("target", ArgRef::Inline(target.as_bytes().to_vec()))
}

fn answer(kernel: &Kernel, request: Request, cap: &Capability) -> String {
    let a = block_on(kernel.issue(request, cap)).unwrap();
    String::from_utf8(a.bytes.to_vec()).unwrap()
}

fn traced(dir: &Scratch, id: &str) -> Vec<String> {
    dir.lines()
        .into_iter()
        .filter(|l| l.ends_with(&format!(" trace={id}")))
        .collect()
}

fn lacking() -> Capability {
    Capability::scoped(["urn:cap:test:other", "urn:cap:log:trace:record"])
}

/// At the default level a resolution is not written and a denial is: the
/// recording writes the denial, and says what it did not write.
#[test]
fn a_denial_is_written_at_the_default_level() {
    let dir = Scratch::new("default");
    let handle = open(&dir, None);
    let recorder = Arc::new(TraceRecorder::new([1; 32]).with_log(handle.clone()));
    let kernel = kernel(recorder, handle.clone(), None);
    let said = answer(&kernel, sink("urn:test:asks"), &lacking());
    let id = said.lines().next().unwrap().to_string();
    handle.close(Timestamp::from_millis(3_000)).unwrap();
    let lines = traced(&dir, &id);
    assert_eq!(lines.len(), 1, "{said}\n{:?}", dir.lines());
    assert!(lines[0].contains("log:CapabilityDenied"), "{lines:?}");
    assert!(said.contains("below debug"), "{said}");
    assert!(said.contains("capability denial"), "{said}");
    assert!(
        !said.contains("kept in memory only"),
        "a line was written: {said}"
    );
}

/// Beside a host tracer, the recorded run holds the same denial the
/// unrecorded run writes.
#[test]
fn a_recording_hides_no_denial_the_host_log_would_hold() {
    let count = |recorded: bool| {
        let dir = Scratch::new(if recorded { "host-rec" } else { "host-plain" });
        let handle = open(&dir, None);
        let host = Arc::new(LogTracer::new(handle.clone(), Arc::new(Fixed(1_000))));
        let recorder = Arc::new(TraceRecorder::new([1; 32]).with_log(handle.clone()));
        let kernel = kernel(recorder, handle.clone(), Some(host));
        if recorded {
            answer(&kernel, sink("urn:test:asks"), &lacking());
        } else {
            let _ = block_on(kernel.issue(source("urn:test:asks"), &lacking()));
        }
        handle.close(Timestamp::from_millis(3_000)).unwrap();
        dir.lines()
            .iter()
            .filter(|l| l.contains("log:CapabilityDenied"))
            .count()
    };
    assert_eq!(count(false), 1);
    assert_eq!(count(true), 1);
}

/// The bound is on the recording only: past it every line is still written,
/// the denial once, and the answer says nothing of lines past a bound.
#[test]
fn the_host_log_stays_whole_past_the_span_bound() {
    let count = |bound: usize| {
        let dir = Scratch::new(&format!("past-{bound}"));
        let handle = open(&dir, Some("trace"));
        let recorder =
            Arc::new(TraceRecorder::bounded([2; 32], 8, bound, 1 << 20).with_log(handle.clone()));
        let kernel = kernel(recorder, handle.clone(), None);
        let said = answer(&kernel, sink("urn:test:asks-many"), &lacking());
        let id = said.lines().next().unwrap().to_string();
        handle.close(Timestamp::from_millis(3_000)).unwrap();
        let lines = traced(&dir, &id);
        let denials = lines
            .iter()
            .filter(|l| l.contains("log:CapabilityDenied"))
            .count();
        assert_eq!(denials, 1, "{lines:?}");
        assert!(!said.contains("past the bound"), "{said}");
        lines.len()
    };
    let bounded = count(3);
    assert!(bounded > 4, "{bounded}");
    assert_eq!(bounded, count(1024), "a bound of 3 shortened the log");
}

/// Level debug, no cache hit: nothing is said about cache hits, and every
/// line is written.
#[test]
fn nothing_is_said_of_cache_hits_when_there_was_none() {
    let dir = Scratch::new("nohit");
    let handle = open(&dir, Some("debug"));
    let recorder = Arc::new(TraceRecorder::new([3; 32]).with_log(handle.clone()));
    let kernel = kernel(recorder, handle.clone(), None);
    let said = answer(&kernel, sink("urn:test:asks"), &Capability::root());
    let id = said.lines().next().unwrap().to_string();
    handle.close(Timestamp::from_millis(3_000)).unwrap();
    assert!(!said.contains("cache hit"), "{said}");
    assert!(!said.contains("not written"), "{said}");
    assert_eq!(traced(&dir, &id).len(), 3, "{:?}", dir.lines());
}

/// Level debug with a cache hit: 4 spans kept, 3 lines written, and both are
/// said.
#[test]
fn a_cache_hit_not_written_is_said_and_the_lines_are_counted() {
    let dir = Scratch::new("hit");
    let handle = open(&dir, Some("debug"));
    let recorder = Arc::new(TraceRecorder::new([4; 32]).with_log(handle.clone()));
    let kernel = kernel(recorder, handle.clone(), None);
    let said = answer(&kernel, sink("urn:test:twice"), &Capability::root());
    let id = said.lines().next().unwrap().to_string();
    handle.close(Timestamp::from_millis(3_000)).unwrap();
    assert!(
        said.contains("1 cache hit was not written to the log: the log's level is below trace"),
        "{said}"
    );
    assert!(said.contains("3 of 4 spans written"), "{said}");
    assert_eq!(traced(&dir, &id).len(), 3, "{:?}", dir.lines());
}

/// A log closed between two sub-requests: 1 of 3 lines is written, and said.
#[test]
fn a_write_that_stops_midway_is_said_with_its_count() {
    let dir = Scratch::new("midway");
    let handle = open(&dir, Some("trace"));
    let recorder = Arc::new(TraceRecorder::new([5; 32]).with_log(handle.clone()));
    let kernel = kernel(recorder, handle.clone(), None);
    let said = answer(&kernel, sink("urn:test:closer"), &Capability::root());
    let id = said.lines().next().unwrap().to_string();
    assert!(said.contains("closed while the target ran"), "{said}");
    assert!(said.contains("1 of 3 spans written"), "{said}");
    assert_eq!(traced(&dir, &id).len(), 1, "{:?}", dir.lines());
    let _ = Mutex::new(());
}

/// Rework round 3, item 3: a denial past the span bound reads the same in
/// memory and on read-back. `Asks(20)` recorded at bound 3 under a capability
/// lacking the floor, then read from memory and, after a restart, from the log
/// by a recorder under the same bound: the same spans, and the same words for
/// the denial and for what was left out.
#[test]
fn a_denial_past_the_bound_reads_the_same_in_memory_and_on_read_back() {
    let dir = Scratch::new("denial-past-bound");
    let handle = open(&dir, Some("trace"));
    let recorder =
        Arc::new(TraceRecorder::bounded([6; 32], 8, 3, 1 << 20).with_log(handle.clone()));
    let kernel = kernel(recorder, handle.clone(), None);
    let said = answer(&kernel, sink("urn:test:asks-many"), &lacking());
    let id = said.lines().next().unwrap().to_string();
    let iri = format!("urn:log:trace:id:{id}");
    let read = |kernel: &Kernel, face: Option<&str>| {
        let mut r = source(&iri);
        if let Some(face) = face {
            r = r.with_arg("as", ArgRef::Inline(face.as_bytes().to_vec()));
        }
        String::from_utf8(
            block_on(kernel.issue(r, &Capability::root()))
                .unwrap()
                .bytes
                .to_vec(),
        )
        .unwrap()
    };
    let memory = read(&kernel, None);
    let memory_json = read(&kernel, Some("application/json"));
    handle.close(Timestamp::from_millis(3_000)).unwrap();
    assert_eq!(
        traced(&dir, &id)
            .iter()
            .filter(|l| l.contains("log:CapabilityDenied"))
            .count(),
        1,
        "the host log holds the denial"
    );

    let reopened = open(&dir, Some("trace"));
    let restarted = Arc::new(TraceRecorder::bounded([7; 32], 8, 3, 1 << 20).with_log(reopened));
    let k2 = kernel_over(restarted);
    let disk = read(&k2, None);
    let disk_json = read(&k2, Some("application/json"));
    // The span lines and what was left out, without the line saying where the
    // trace was read from, and without the argument digest, which only the
    // recorder that made it holds (it is keyed by that recorder's seed).
    let body = |outline: &str| -> Vec<String> {
        outline
            .lines()
            .filter(|l| !l.contains("read back from the log") && !l.contains("held in memory"))
            .map(|l| l.split(", no arguments").next().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        body(&memory),
        body(&disk),
        "memory:\n{memory}\ndisk:\n{disk}"
    );
    let spans = |json: &str| {
        let mut doc: serde_json::Value = serde_json::from_str(json).unwrap();
        for span in doc["spans"].as_array_mut().unwrap() {
            span.as_object_mut().unwrap().remove("arguments");
        }
        (
            doc["spans"].clone(),
            doc["leftOut"].clone(),
            doc["incomplete"].clone(),
        )
    };
    assert_eq!(
        spans(&memory_json),
        spans(&disk_json),
        "{memory_json}\n{disk_json}"
    );
    assert!(memory.contains("3 spans shown"), "{memory}");
    assert!(memory.contains("incomplete"), "{memory}");
    for outline in [&memory, &disk] {
        assert!(outline.contains("denied urn:test:floored"), "{outline}");
        assert!(
            outline.contains(
                "the trace reached its bound of 3 spans and 19 more spans were not recorded"
            ),
            "{outline}"
        );
    }
}

fn kernel_over(recorder: Arc<TraceRecorder>) -> Arc<Kernel> {
    let kernel = Arc::new(Kernel::new(Arc::new(trace_space(recorder.clone()))));
    recorder.attach(&kernel);
    kernel
}

/// Notes the run's deadline it was invoked under.
struct Deadline(Arc<Mutex<Option<Option<Time>>>>);
#[async_trait::async_trait]
impl Endpoint for Deadline {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        *self.0.lock().unwrap() = Some(inv.not_after());
        Ok(text("deadline"))
    }
}

/// Rework round 3, item 4: the caller's run context reaches the resolution the
/// Sink records. A deadline the caller's run carries is the deadline the
/// recorded target sees; with none, it sees none.
#[test]
fn the_callers_run_context_reaches_the_recorded_resolution() {
    let seen = Arc::new(Mutex::new(None));
    let recorder = Arc::new(TraceRecorder::new([8; 32]));
    let space =
        trace_space(recorder.clone()).bind(Exact::new("urn:test:deadline"), Deadline(seen.clone()));
    let kernel = Arc::new(Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(1_000))));
    recorder.attach(&kernel);

    let run = ikigai_core::IssueContext::new().with_not_after(Time::from_millis(5_000));
    let answer =
        block_on(kernel.issue_with_context(sink("urn:test:deadline"), &Capability::root(), run))
            .unwrap();
    assert!(!answer.bytes.is_empty());
    assert_eq!(
        *seen.lock().unwrap(),
        Some(Some(Time::from_millis(5_000))),
        "the recorded target ran under the caller's deadline"
    );

    *seen.lock().unwrap() = None;
    block_on(kernel.issue(sink("urn:test:deadline"), &Capability::root())).unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        Some(None),
        "no deadline when the caller had none"
    );
}
