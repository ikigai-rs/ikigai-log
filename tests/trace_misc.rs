//! Bounds and the Sink's verb, pinned (ledger #4774): the scan bound is capped
//! at 64 MiB and refuses 0, `verb=` reaches the request, and a span keeps its
//! LAST sixteen notes.

use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use ikigai_core::{
    ArgRef, Capability, Clock, Endpoint, Exact, Invocation, Iri, Kernel, Representation, Request,
    Result, Time, Verb,
};
use ikigai_log::{trace_space, TraceRecorder};

struct Fixed(u64);
impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

#[test]
fn the_scan_bound_is_capped_at_64_mib_and_refuses_zero() {
    let cap = 64 * 1024 * 1024;
    let at = |bytes: usize| TraceRecorder::new([1; 32]).with_scan_bound(bytes);
    assert!(at(0).is_err());
    assert_eq!(at(1).unwrap().scan_bound(), 1);
    assert_eq!(at(cap).unwrap().scan_bound(), cap);
    assert_eq!(at(cap + 1).unwrap().scan_bound(), cap);
    assert_eq!(at(usize::MAX).unwrap().scan_bound(), cap);
    assert_eq!(TraceRecorder::new([1; 32]).scan_bound(), cap);
}

/// Remembers the verb of every request it answers, and answers any.
struct Watch(Arc<Mutex<Vec<Verb>>>);
#[async_trait::async_trait]
impl Endpoint for Watch {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        self.0.lock().unwrap().push(inv.request.verb);
        Ok(Representation::new(
            ikigai_core::ReprType::new("text/plain"),
            b"x".to_vec(),
        ))
    }
}

/// Eighteen `depends-on` notes under one span.
struct Noisy;
#[async_trait::async_trait]
impl Endpoint for Noisy {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        for n in 0..18 {
            inv.trace_note("depends-on", format!("urn:test:dep-{n:02}"));
        }
        Ok(Representation::new(
            ikigai_core::ReprType::new("text/plain"),
            b"x".to_vec(),
        ))
    }
}

fn kernel(recorder: Arc<TraceRecorder>, seen: Arc<Mutex<Vec<Verb>>>) -> Arc<Kernel> {
    let space = trace_space(recorder.clone())
        .bind(Exact::new("urn:test:watch"), Watch(seen))
        .bind(Exact::new("urn:test:noisy"), Noisy);
    let kernel = Arc::new(Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(1_000))));
    recorder.attach(&kernel);
    kernel
}

#[test]
fn the_sinks_verb_reaches_the_request() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::new(TraceRecorder::new([1; 32]));
    let kernel = kernel(recorder, seen.clone());
    for (name, verb) in [("exists", Verb::Exists), ("source", Verb::Source)] {
        let request = Request::new(Verb::Sink, Iri::parse("urn:log:trace").unwrap())
            .with_arg("target", ArgRef::Inline(b"urn:test:watch".to_vec()))
            .with_arg("verb", ArgRef::Inline(name.as_bytes().to_vec()));
        block_on(kernel.issue(request, &Capability::root())).unwrap();
        assert_eq!(seen.lock().unwrap().last(), Some(&verb), "{name}");
    }
    // No verb= is a source.
    let request = Request::new(Verb::Sink, Iri::parse("urn:log:trace").unwrap())
        .with_arg("target", ArgRef::Inline(b"urn:test:watch".to_vec()));
    block_on(kernel.issue(request, &Capability::root())).unwrap();
    assert_eq!(seen.lock().unwrap().last(), Some(&Verb::Source));
}

#[test]
fn a_span_keeps_its_last_notes_not_its_first() {
    // Core reserves `depends-on` for the kernel, so a span with 18 of them is
    // built by hand, as a peer's subtree would arrive.
    let event = ikigai_core::TraceEvent {
        target: "urn:test:noisy".to_string(),
        thread: String::new(),
        started: None,
        ended: None,
        cache_hit: false,
        span: 0,
        parent: None,
        capability: None,
        notes: (0..18)
            .map(|i| ("depends-on".to_string(), format!("urn:test:dep-{i:02}")))
            .collect(),
    };
    let span = ikigai_log::trace::RecordedSpan::from_event(&event);
    let trace = ikigai_log::trace::RecordedTrace::new("noisy", None, vec![span]);
    let outline = trace.outline(&Capability::root());
    assert!(outline.contains("urn:test:dep-17"), "{outline}");
    assert!(outline.contains("urn:test:dep-02"), "{outline}");
    assert!(!outline.contains("urn:test:dep-00"), "{outline}");
    assert!(!outline.contains("urn:test:dep-01"), "{outline}");
}
