//! Recorded traces (ledger #4774): a nested resolution read back as an outline,
//! as PROV-O and as JSON; a cache hit beside an uncached read and its reason; a
//! denied sub-request, by the endpoint and by the kernel's floor; a reader
//! without one span's scopes; a full recorder; a trace past its bound; the
//! Sink; the partitions; a trace read back from the log on disk; two runs and
//! their difference; a subtree that arrived from a mounted peer.

use std::sync::Arc;

use async_trait::async_trait;
use futures::executor::block_on;
use ikigai_core::{
    principal_scope, ArgRef, Capability, Clock, Description, Endpoint, EndpointSpace, Error, Exact,
    Invocation, Iri, Kernel, Representation, Request, Result, Time, TraceEvent, Verb,
};
use ikigai_log::{
    trace_space, RecordedSpan, RecordedTrace, TraceRecorder, CAP_TRACE_READ, CAP_TRACE_RECORD,
};

fn text(body: &str) -> Representation {
    Representation::new(
        ikigai_core::ReprType::new("text/plain"),
        body.as_bytes().to_vec(),
    )
}

/// `urn:test:parent` issues `urn:test:leaf`, then `urn:test:secret` under the
/// scope `urn:cap:test:secret`, which the caller may lack.
struct Parent;

#[async_trait]
impl Endpoint for Parent {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        inv.issue(source("urn:test:leaf", None)).await?;
        let _ = inv.issue(source("urn:test:secret", None)).await;
        Ok(text("parent"))
    }
}

struct Leaf;

#[async_trait]
impl Endpoint for Leaf {
    async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
        Ok(text("leaf"))
    }
}

struct Secret;

#[async_trait]
impl Endpoint for Secret {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if !inv.capability.allows("urn:cap:test:secret") {
            return Err(Error::Denied(
                "needs urn:cap:test:secret".to_string().into(),
            ));
        }
        Ok(text("secret"))
    }
}

/// An endpoint that writes notes no kernel would: a secret under an unkept
/// key, a kept key whose value forges a line and reorders text, and sixteen
/// more `uncached` notes ahead of the kernel's own.
struct Noisy;

#[async_trait]
impl Endpoint for Noisy {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        inv.trace_note("password", "hunter2");
        inv.trace_note("uncached", "x\nspan 9 depth 0: forged\u{202e}gnp.exe");
        for i in 0..16 {
            inv.trace_note("uncached", format!("endpoint {i}"));
        }
        Ok(text("noisy"))
    }
}

/// Fails with a message that must never be recorded.
struct Failing;

/// Notes a 1 MiB `uncached` value.
struct Huge;

#[async_trait]
impl Endpoint for Huge {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        inv.trace_note("denied", "x".repeat(1 << 20));
        // Sixteen more push the big note out of `notes`; the status still
        // takes the LAST note under a kernel key.
        for _ in 0..16 {
            inv.trace_note("verb", "source");
        }
        Ok(text("huge"))
    }
}

/// 200 sub-requests of `Huge`.
struct Many;

#[async_trait]
impl Endpoint for Many {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        for _ in 0..200 {
            inv.issue(source("urn:test:huge", None)).await?;
        }
        Ok(text("many"))
    }
}

/// Never answers.
struct Pending;

#[async_trait]
impl Endpoint for Pending {
    async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
        futures::future::pending().await
    }
}

/// The id of the trace `Forger` tries to write itself into.
static VICTIM: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Notes the log's own columns: an owner for the trace and another trace's id.
struct Forger;

#[async_trait]
impl Endpoint for Forger {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        inv.trace_note("principal", "urn:agent:mallory");
        inv.trace_note("trace", VICTIM.lock().unwrap().clone());
        inv.trace_note("cap", "urn:cap:test:never");
        Ok(text("forged"))
    }
}

#[async_trait]
impl Endpoint for Failing {
    async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
        Err(Error::NotFound("the-secret-message".to_string()))
    }
}

/// Cacheable.
struct Cached;

#[async_trait]
impl Endpoint for Cached {
    async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
        Ok(text("cached").cacheable())
    }
}

/// Reads `urn:test:cached` twice (the second a cache hit) and `urn:test:leaf`
/// once (uncached: it declared nothing).
struct Twice;

#[async_trait]
impl Endpoint for Twice {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        inv.issue(source("urn:test:cached", None)).await?;
        inv.issue(source("urn:test:cached", None)).await?;
        inv.issue(source("urn:test:leaf", None)).await?;
        Ok(text("twice"))
    }
}

/// Behind the kernel's capability floor: declares `requires`.
struct Floored;

#[async_trait]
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

/// Issues `urn:test:floored`, which the kernel's floor refuses a caller
/// without `urn:cap:test:floor`.
struct AsksFloored;

#[async_trait]
impl Endpoint for AsksFloored {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let _ = inv.issue(source("urn:test:floored", None)).await;
        Ok(text("asked"))
    }
}

/// A chain four deep: `urn:test:chain:3` → 2 → 1 → 0.
struct Chain(u32);

#[async_trait]
impl Endpoint for Chain {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if self.0 > 0 {
            inv.issue(source(&format!("urn:test:chain:{}", self.0 - 1), None))
                .await?;
        }
        Ok(text("link"))
    }
}

/// A mount: forwards to a peer and stitches the peer's own trace under its
/// span, as a mounted `RemoteSpace` does (`Invocation::record_subtree`).
struct Mount;

#[async_trait]
impl Endpoint for Mount {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let ev = |target: &str, span: u64, parent: Option<u64>| TraceEvent {
            target: target.to_string(),
            thread: "peer".to_string(),
            started: Some(Time::from_millis(5)),
            ended: Some(Time::from_millis(7)),
            cache_hit: false,
            span,
            parent,
            capability: Some(vec!["urn:cap:test:secret".to_string()]),
            notes: vec![("uncached".to_string(), "declared".to_string())],
        };
        inv.record_subtree(vec![
            ev("urn:peer:root", 100, None),
            ev("urn:peer:child", 101, Some(100)),
        ]);
        Ok(text("mounted"))
    }
}

fn space(recorder: Arc<TraceRecorder>) -> EndpointSpace {
    trace_space(recorder)
        .bind(Exact::new("urn:test:parent"), Parent)
        .bind(Exact::new("urn:test:leaf"), Leaf)
        .bind(Exact::new("urn:test:secret"), Secret)
        .bind(Exact::new("urn:test:noisy"), Noisy)
        .bind(Exact::new("urn:test:huge"), Huge)
        .bind(Exact::new("urn:test:many"), Many)
        .bind(Exact::new("urn:test:pending"), Pending)
        .bind(Exact::new("urn:test:forger"), Forger)
        .bind(Exact::new("urn:test:failing"), Failing)
        .bind(Exact::new("urn:test:cached"), Cached)
        .bind(Exact::new("urn:test:twice"), Twice)
        .bind(Exact::new("urn:test:floored"), Floored)
        .bind(Exact::new("urn:test:asks-floored"), AsksFloored)
        .bind(Exact::new("urn:test:mount"), Mount)
        .bind(Exact::new("urn:test:chain:0"), Chain(0))
        .bind(Exact::new("urn:test:chain:1"), Chain(1))
        .bind(Exact::new("urn:test:chain:2"), Chain(2))
        .bind(Exact::new("urn:test:chain:3"), Chain(3))
}

struct Fixed(u64);
impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

fn kernel(recorder: Arc<TraceRecorder>) -> Arc<Kernel> {
    let space = space(recorder.clone()).bind(Exact::new("urn:rdf:diff"), rdf_diff());
    let kernel = Arc::new(Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(1_000))));
    recorder.attach(&kernel);
    kernel
}

/// The real `urn:rdf:diff`, taken out of ikigai-rdf's space.
fn rdf_diff() -> impl Endpoint {
    struct Via(Kernel);
    #[async_trait]
    impl Endpoint for Via {
        async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
            self.0.issue(inv.request.clone(), &Capability::root()).await
        }
    }
    Via(Kernel::new(Arc::new(ikigai_rdf::space())))
}

fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}

fn recorder() -> Arc<TraceRecorder> {
    Arc::new(TraceRecorder::new(seed(7)))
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

fn record_of(recorder: &TraceRecorder, kernel: &Kernel, target: &str, cap: &Capability) -> String {
    block_on(recorder.record(kernel, source(target, None), cap, None)).0
}

fn record(recorder: &TraceRecorder, kernel: &Kernel, cap: &Capability) -> String {
    let (id, result) =
        block_on(recorder.record(kernel, source("urn:test:parent", None), cap, None));
    result.expect("the parent resolves");
    id
}

fn span_lines(outline: &str) -> Vec<&str> {
    outline
        .lines()
        .filter(|l| l.trim_start().starts_with("span "))
        .collect()
}

#[test]
fn a_nested_resolution_reads_back_as_outline_graph_and_json() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let id = record(&recorder, &kernel, &Capability::root());
    let iri = format!("urn:log:trace:id:{id}");

    let outline = read(&kernel, &iri, None, &Capability::root()).unwrap();
    assert!(outline.contains("root urn:test:parent"), "{outline}");
    assert!(outline.contains("depth 0: urn:test:parent"), "{outline}");
    assert!(outline.contains("depth 1: urn:test:leaf"), "{outline}");
    // Every span line states its depth, duration and what happened in words.
    for line in span_lines(&outline) {
        assert!(line.contains(" depth "), "{line}");
        assert!(
            line.contains(" ms,") || line.contains("did not run"),
            "{line}"
        );
        assert!(
            line.contains("cached") || line.contains("computed") || line.contains("failed"),
            "{line}"
        );
    }
    // The root keeps its argument names and one digest, never a value.
    assert!(
        outline.contains("no arguments (digest sha256:"),
        "{outline}"
    );

    let turtle = read(&kernel, &iri, Some("text/turtle"), &Capability::root()).unwrap();
    assert!(turtle.contains("prov:wasInformedBy"), "{turtle}");
    assert!(turtle.contains("a prov:Activity"), "{turtle}");

    let json = read(&kernel, &iri, Some("application/json"), &Capability::root()).unwrap();
    let json: serde_json::Value = serde_json::from_str(&json).expect("the JSON face parses");
    assert_eq!(json["id"], id.as_str());
    assert_eq!(json["spans"].as_array().unwrap().len(), 3);
    assert_eq!(json["withheld"], 0);

    let span = read(&kernel, &format!("{iri}:span:0"), None, &Capability::root());
    // Span 0 is the first id the kernel handed out: the root.
    let span = span.unwrap();
    assert!(span.contains("span 0 depth 0"), "{span}");

    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(
        set.contains(&format!("trace {id}: root urn:test:parent")),
        "{set}"
    );
}

#[test]
fn arguments_are_named_and_digested_never_kept() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let with = |v: &str| {
        source("urn:test:leaf", None).with_arg("q", ArgRef::Inline(v.as_bytes().to_vec()))
    };
    let (a, _) = block_on(recorder.record(&kernel, with("first-value"), &Capability::root(), None));
    let (b, _) = block_on(recorder.record(&kernel, with("first-value"), &Capability::root(), None));
    let (c, _) = block_on(recorder.record(&kernel, with("other-value"), &Capability::root(), None));
    let args = |id: &str| {
        recorder.get(id, &Capability::root()).unwrap().spans[0]
            .arguments
            .clone()
            .unwrap()
    };
    assert_eq!(args(&a).names, vec!["q".to_string()]);
    assert_eq!(
        args(&a).digest,
        args(&b).digest,
        "equal arguments, equal digest"
    );
    assert_ne!(args(&a).digest, args(&c).digest);
    for face in [None, Some("text/turtle"), Some("application/json")] {
        let body = read(
            &kernel,
            &format!("urn:log:trace:id:{a}"),
            face,
            &Capability::root(),
        )
        .unwrap();
        assert!(!body.contains("first-value"), "{body}");
        assert!(body.contains("sha256:"), "{body}");
    }
}

#[test]
fn a_cache_hit_and_an_uncached_read_say_so_with_the_reason() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let id = record_of(&recorder, &kernel, "urn:test:twice", &Capability::root());
    let outline = read(
        &kernel,
        &format!("urn:log:trace:id:{id}"),
        None,
        &Capability::root(),
    )
    .unwrap();
    let cached: Vec<&str> = span_lines(&outline)
        .into_iter()
        .filter(|l| l.contains("depth 1: urn:test:cached"))
        .collect();
    assert_eq!(cached.len(), 2, "{outline}");
    assert!(
        cached.iter().any(|l| l.contains(", cached")),
        "the second read is a cache hit: {outline}"
    );
    assert!(
        span_lines(&outline)
            .iter()
            .any(|l| l.contains("urn:test:leaf") && l.contains("uncached (declared)")),
        "the leaf declared nothing, in words: {outline}"
    );
    assert!(
        span_lines(&outline)
            .iter()
            .any(|l| l.contains("urn:test:twice") && l.contains("dependency urn:test:leaf")),
        "{outline}"
    );
}

#[test]
fn a_denied_sub_request_is_a_span_that_says_so() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let id = record(
        &recorder,
        &kernel,
        &Capability::scoped(["urn:cap:test:other"]),
    );
    let trace = recorder.get(&id, &Capability::root()).unwrap();
    // The endpoint refused (the module's own gate): a timed failed span.
    let secret = trace
        .spans
        .iter()
        .find(|s| s.target == "urn:test:secret")
        .expect("the refused sub-request is a span");
    assert_eq!(secret.status(), "failed (denied)");
    assert!(!format!("{trace:?}").contains("needs urn:cap:test:secret"));
}

/// The kernel's floor refuses before dispatch: the span never ran and says
/// which scope was lacking. (ikigai-core 0.5.10 reports this event for a
/// refused ROOT request; a sub-request its floor refuses reaches the tracer
/// only as the parent's uncached reason, `denied <iri>`, which this test pins
/// too.)
#[test]
fn the_kernel_floor_denial_reads_as_denied_lacking_the_scope() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let other = Capability::scoped(["urn:cap:test:other"]);
    let id = record_of(&recorder, &kernel, "urn:test:floored", &other);
    let trace = recorder.get(&id, &Capability::root()).unwrap();
    assert_eq!(trace.outcome, "denied");
    let outline = trace.outline(&Capability::root());
    let line = span_lines(&outline)[0].to_string();
    assert!(
        line.contains("urn:test:floored, did not run, denied, lacking urn:cap:test:floor"),
        "{outline}"
    );
    let id = record_of(&recorder, &kernel, "urn:test:asks-floored", &other);
    let outline = recorder
        .get(&id, &Capability::root())
        .unwrap()
        .outline(&Capability::root());
    assert!(outline.contains("denied urn:test:floored"), "{outline}");
}

#[test]
fn the_outcome_is_the_error_kind_never_its_message() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let (id, result) = block_on(recorder.record(
        &kernel,
        source("urn:test:failing", None),
        &Capability::root(),
        None,
    ));
    assert!(result.is_err());
    let trace = recorder.get(&id, &Capability::root()).unwrap();
    assert_eq!(trace.outcome, "not-found");
    for face in [None, Some("text/turtle"), Some("application/json")] {
        let body = read(&kernel, &trace.iri(), face, &Capability::root()).unwrap();
        assert!(!body.contains("the-secret-message"), "{body}");
        assert!(body.contains("not-found"), "{body}");
    }
    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(!set.contains("the-secret-message"), "{set}");
}

#[test]
fn a_reader_reads_its_own_traces_and_cap_trace_read_reads_any() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let alice = Capability::scoped(["urn:cap:test:secret"])
        .with_principal("urn:agent:alice")
        .unwrap();
    let bob = Capability::scoped(["urn:cap:test:secret"])
        .with_principal("urn:agent:bob")
        .unwrap();
    let id = record(&recorder, &kernel, &alice);
    assert!(recorder.get(&id, &alice).is_some());
    assert!(recorder.get(&id, &bob).is_none());
    assert!(recorder
        .get(&id, &Capability::scoped([CAP_TRACE_READ]))
        .is_some());
}

#[test]
fn a_span_whose_scopes_the_reader_lacks_is_withheld_and_counted() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let writer = Capability::scoped(["urn:cap:test:secret"]);
    let id = record(&recorder, &kernel, &Capability::root());
    let trace = recorder.get(&id, &Capability::root()).unwrap();
    // Root ran every span, so a scoped reader holds none of them.
    let outline = trace.outline(&writer);
    assert!(
        outline.contains("3 spans withheld: you do not hold their scopes"),
        "{outline}"
    );
}

/// Review A1: every scope is checked, however many.
#[test]
fn every_scope_is_checked_not_only_the_first_sixteen() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let mut scopes: Vec<String> = (0..18).map(|i| format!("urn:cap:test:s{i:02}")).collect();
    scopes.push("urn:cap:test:secret".to_string());
    let owner = Capability::scoped(scopes.clone())
        .with_principal("urn:agent:owner")
        .unwrap();
    let id = record(&recorder, &kernel, &owner);
    // Sixteen of them, the trace reader's scope, and neither the secret nor
    // the owner's principal.
    let mut sixteen: Vec<String> = scopes[..16].to_vec();
    sixteen.push(CAP_TRACE_READ.to_string());
    let reader = Capability::scoped(sixteen);
    let outline = read(&kernel, &format!("urn:log:trace:id:{id}"), None, &reader).unwrap();
    assert!(outline.contains("0 spans shown"), "{outline}");
    assert!(outline.contains("3 spans withheld"), "{outline}");
    // The owner reads all of its own.
    let own = read(&kernel, &format!("urn:log:trace:id:{id}"), None, &owner).unwrap();
    assert!(own.contains("3 spans shown"), "{own}");
}

/// Review A2: a carried scope counts only when it is an exclusion.
#[test]
fn a_carried_principal_scope_does_not_read_another_principals_spans() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let alice = Capability::scoped(["urn:cap:test:secret"])
        .with_principal("urn:agent:alice")
        .unwrap();
    let id = record(&recorder, &kernel, &alice);
    let two = Capability::scoped([
        CAP_TRACE_READ.to_string(),
        "urn:cap:test:secret".to_string(),
        principal_scope("urn:agent:alice").unwrap(),
        principal_scope("urn:agent:mallory").unwrap(),
    ]);
    assert!(two.principal().is_none(), "two principals name no one");
    let outline = read(&kernel, &format!("urn:log:trace:id:{id}"), None, &two).unwrap();
    assert!(outline.contains("0 spans shown"), "{outline}");
}

/// Review A3: a long scope is kept whole, compared whole, and never written
/// into Turtle cut.
#[test]
fn a_long_scope_is_compared_whole_and_never_written_cut() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let long = format!("urn:cap:test:{}", "x".repeat(618));
    assert!(long.len() > 512);
    let owner = Capability::scoped([long.clone(), "urn:cap:test:secret".to_string()])
        .with_principal("urn:agent:long")
        .unwrap();
    let id = record(&recorder, &kernel, &owner);
    let iri = format!("urn:log:trace:id:{id}");
    let outline = read(&kernel, &iri, None, &owner).unwrap();
    assert!(outline.contains("3 spans shown"), "{outline}");
    assert!(!outline.contains("withheld"), "{outline}");
    let turtle = read(&kernel, &iri, Some("text/turtle"), &owner).unwrap();
    assert!(!turtle.contains('…'), "no cut value as an IRI: {turtle}");
    assert!(turtle.contains(&long), "the scope whole: {turtle}");
}

#[test]
fn a_full_recorder_drops_whole_oldest_traces_and_says_how_many() {
    let recorder = Arc::new(TraceRecorder::bounded(seed(1), 2, 64, 1 << 20));
    let kernel = kernel(recorder.clone());
    let first = record(&recorder, &kernel, &Capability::root());
    record(&recorder, &kernel, &Capability::root());
    record(&recorder, &kernel, &Capability::root());
    assert!(recorder.get(&first, &Capability::root()).is_none());
    assert_eq!(recorder.dropped(), 1);
    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(
        set.contains("1 older trace dropped: the recorder was full"),
        "{set}"
    );
}

/// Spans finish leaf first, so the bound is held to the OUTER spans: the root
/// stays, the innermost span is left out, and the words say how many.
#[test]
fn a_trace_past_its_bound_keeps_its_root_and_says_how_many_were_left_out() {
    let recorder = Arc::new(TraceRecorder::bounded(seed(2), 4, 3, 1 << 20));
    let kernel = kernel(recorder.clone());
    let id = record_of(&recorder, &kernel, "urn:test:chain:3", &Capability::root());
    let trace = recorder.get(&id, &Capability::root()).unwrap();
    assert!(trace.incomplete.is_some());
    assert_eq!(trace.spans.len(), 3);
    assert_eq!(trace.spans_past_bound, 1);
    let outline = trace.outline(&Capability::root());
    assert!(
        outline.contains(
            "incomplete: the trace reached its bound of 3 spans and 1 more span was not recorded"
        ),
        "{outline}"
    );
    assert!(!outline.contains("root not recorded"), "{outline}");
    assert!(outline.contains("depth 0: urn:test:chain:3"), "{outline}");
    assert!(!outline.contains("depth unknown"), "{outline}");
    let set = read(&kernel, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(!set.contains("root not recorded"), "{set}");
}

#[test]
fn a_trace_past_its_byte_bound_says_so() {
    let recorder = Arc::new(TraceRecorder::bounded(seed(3), 4, 64, 600));
    let kernel = kernel(recorder.clone());
    let id = record(&recorder, &kernel, &Capability::root());
    let outline = recorder
        .get(&id, &Capability::root())
        .unwrap()
        .outline(&Capability::root());
    assert!(
        outline.contains("incomplete: the trace reached its bound of 600 bytes and"),
        "{outline}"
    );
}

#[test]
fn insert_holds_a_trace_to_the_span_bound() {
    let recorder = TraceRecorder::bounded(seed(4), 4, 2, 1 << 20);
    let kernel = kernel(Arc::new(TraceRecorder::new(seed(5))));
    let full = Arc::new(TraceRecorder::new(seed(6)));
    let k2 = self::kernel(full.clone());
    let id = record(&full, &k2, &Capability::root());
    let spans = full.get(&id, &Capability::root()).unwrap().spans.clone();
    assert_eq!(spans.len(), 3);
    recorder.insert(RecordedTrace::new("assembled", None, spans));
    let kept = recorder.get("assembled", &Capability::root()).unwrap();
    assert_eq!(kept.spans.len(), 2);
    assert_eq!(kept.spans_past_bound, 1);
    assert!(kept
        .outline(&Capability::root())
        .contains("bound of 2 spans and 1 more span was not recorded"));
    drop(kernel);
}

/// Review A5: the status comes from the whole event; the kernel's note is the
/// last under its key, and an endpoint's notes cannot push it out.
#[test]
fn an_endpoints_notes_neither_mask_nor_displace_the_kernels() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let id = record_of(&recorder, &kernel, "urn:test:noisy", &Capability::root());
    let iri = format!("urn:log:trace:id:{id}");
    for face in [None, Some("text/turtle"), Some("application/json")] {
        let body = read(&kernel, &iri, face, &Capability::root()).unwrap();
        assert!(!body.contains("hunter2"), "{body}");
        assert!(!body.contains("password"), "{body}");
    }
    let outline = read(&kernel, &iri, None, &Capability::root()).unwrap();
    assert!(!outline.contains('\u{202e}'), "{outline}");
    let spans = span_lines(&outline);
    assert_eq!(spans.len(), 1, "one span, one line: {outline}");
    assert!(spans[0].contains("uncached (declared)"), "{outline}");
    assert!(
        spans[0].contains("3 earlier notes not kept: over the bound of 16"),
        "{outline}"
    );
    assert!(
        spans[0].contains("1 note not kept: not a kept key"),
        "{outline}"
    );
}

#[test]
fn a_caller_under_an_exclusion_reads_its_own_spans_through_the_kernel() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let alice = Capability::scoped(["urn:cap:test:secret", "urn:cap:fs:read:-/secret"])
        .with_principal("urn:agent:alice")
        .unwrap();
    let id = record(&recorder, &kernel, &alice);
    let outline = read(&kernel, &format!("urn:log:trace:id:{id}"), None, &alice).unwrap();
    assert!(outline.contains("3 spans shown"), "{outline}");
    assert!(!outline.contains("withheld"), "{outline}");
    let bob = Capability::scoped(["urn:cap:test:secret"])
        .with_principal("urn:agent:bob")
        .unwrap();
    let err = read(&kernel, &format!("urn:log:trace:id:{id}"), None, &bob).unwrap_err();
    assert!(matches!(err, Error::NotFound(_)), "{err:?}");
}

#[test]
fn the_set_withholds_what_the_trace_withholds_and_lists_newest_first() {
    let recorder = Arc::new(TraceRecorder::bounded(seed(8), 2, 64, 1 << 20));
    let kernel = kernel(recorder.clone());
    let first = record(&recorder, &kernel, &Capability::root());
    let second = record(&recorder, &kernel, &Capability::root());
    let third = record(&recorder, &kernel, &Capability::root());
    let reader = Capability::scoped([CAP_TRACE_READ]);
    let set = read(&kernel, "urn:log:trace", None, &reader).unwrap();
    assert!(!set.contains("urn:test:parent"), "{set}");
    assert!(set.contains("root withheld"), "{set}");
    assert!(set.contains("0 spans shown, 3 withheld"), "{set}");
    let pos = |id: &str| set.find(id).unwrap();
    assert!(pos(&third) < pos(&second), "newest first: {set}");
    assert!(!set.contains(&first));
    let alice = Capability::scoped(["urn:cap:test:secret"])
        .with_principal("urn:agent:alice")
        .unwrap();
    let set = read(&kernel, "urn:log:trace", None, &alice).unwrap();
    assert!(!set.contains("dropped"), "{set}");
}

/// Review A8: a one-span answer does not claim a withheld count.
#[test]
fn one_span_states_its_depth_and_claims_no_withheld_count() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let id = record(&recorder, &kernel, &Capability::root());
    let trace = recorder.get(&id, &Capability::root()).unwrap();
    let leaf = trace
        .spans
        .iter()
        .find(|s| s.target == "urn:test:leaf")
        .unwrap();
    let iri = format!("urn:log:trace:id:{id}:span:{}", leaf.span);
    let one = read(&kernel, &iri, None, &Capability::root()).unwrap();
    assert!(one.contains("depth 1: urn:test:leaf"), "{one}");
    assert!(one.contains("1 span shown"), "{one}");
    assert!(!one.contains("withheld"), "{one}");
    let json: serde_json::Value = serde_json::from_str(
        &read(&kernel, &iri, Some("application/json"), &Capability::root()).unwrap(),
    )
    .unwrap();
    assert_eq!(json["spans"][0]["depth"], 1);
    assert!(json.get("withheld").is_none(), "{json}");
    let turtle = read(&kernel, &iri, Some("text/turtle"), &Capability::root()).unwrap();
    assert!(!turtle.contains("withheldSpans"), "{turtle}");
    assert!(read(&kernel, &iri, Some("text/plainXYZ"), &Capability::root()).is_err());
}

#[test]
fn the_graph_links_parent_to_child_with_named_spans() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let id = record(&recorder, &kernel, &Capability::root());
    let trace = recorder.get(&id, &Capability::root()).unwrap();
    let iri = format!("urn:log:trace:id:{id}");
    let turtle = read(&kernel, &iri, Some("text/turtle"), &Capability::root()).unwrap();
    let quads = parse(&turtle);
    let informed = "http://www.w3.org/ns/prov#wasInformedBy";
    for span in trace.spans.iter().filter(|s| s.parent.is_some()) {
        let parent = format!("<{iri}:span:{}>", span.parent.unwrap());
        let child = format!("<{iri}:span:{}>", span.span);
        assert!(
            quads.iter().any(|q| q.predicate.as_str() == informed
                && q.subject.to_string() == parent
                && q.object.to_string() == child),
            "{parent} wasInformedBy {child}: {turtle}"
        );
    }
    assert!(quads
        .iter()
        .all(|q| matches!(q.subject, oxrdf::NamedOrBlankNode::NamedNode(_))));
    let has_span = quads
        .iter()
        .filter(|q| q.predicate.as_str() == "https://ikigai-rs.dev/ns/log#hasSpan")
        .count();
    assert_eq!(has_span, 3, "{turtle}");
}

fn parse(turtle: &str) -> Vec<oxrdf::Quad> {
    oxrdfio::RdfParser::from_format(oxrdfio::RdfFormat::Turtle)
        .for_reader(turtle.as_bytes())
        .collect::<std::result::Result<_, _>>()
        .expect("the face is Turtle")
}

/// Every `log:` predicate the Turtle face writes is defined, and every
/// triple is inside its domain and range (with `rdfs:subClassOf` closure),
/// over every span kind the tests make.
#[test]
fn every_emitted_predicate_is_inside_its_domain_and_range() {
    const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
    const SUB: &str = "http://www.w3.org/2000/01/rdf-schema#subClassOf";
    const DOMAIN: &str = "http://www.w3.org/2000/01/rdf-schema#domain";
    const RANGE: &str = "http://www.w3.org/2000/01/rdf-schema#range";
    const RESOURCE: &str = "http://www.w3.org/2000/01/rdf-schema#Resource";
    let ns = "https://ikigai-rs.dev/ns/log#";
    let vocab = parse(ikigai_log::VOCABULARY_TTL);
    let one = |s: &str, p: &str| -> Option<String> {
        vocab
            .iter()
            .find(|q| q.subject.to_string() == format!("<{s}>") && q.predicate.as_str() == p)
            .map(|q| q.object.to_string().trim_matches(['<', '>']).to_string())
    };
    let supers = |class: &str| -> Vec<String> {
        let mut out = vec![class.to_string()];
        let mut i = 0;
        while i < out.len() {
            for q in &vocab {
                if q.predicate.as_str() == SUB && q.subject.to_string() == format!("<{}>", out[i]) {
                    let o = q.object.to_string().trim_matches(['<', '>']).to_string();
                    if !out.contains(&o) {
                        out.push(o);
                    }
                }
            }
            i += 1;
        }
        out
    };

    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let mut ids = vec![
        record(
            &recorder,
            &kernel,
            &Capability::scoped(["urn:cap:test:other"]),
        ),
        record_of(&recorder, &kernel, "urn:test:twice", &Capability::root()),
        record_of(&recorder, &kernel, "urn:test:failing", &Capability::root()),
        record_of(
            &recorder,
            &kernel,
            "urn:test:asks-floored",
            &Capability::scoped(["urn:cap:test:other"]),
        ),
        record_of(&recorder, &kernel, "urn:test:noisy", &Capability::root()),
        record_of(&recorder, &kernel, "urn:test:mount", &Capability::root()),
        record_of(
            &recorder,
            &kernel,
            "urn:test:floored",
            &Capability::scoped(["urn:cap:test:other"]),
        ),
    ];
    let small = Arc::new(TraceRecorder::bounded(seed(9), 4, 2, 1 << 20));
    let k2 = self::kernel(small.clone());
    ids.push(record_of(
        &small,
        &k2,
        "urn:test:chain:3",
        &Capability::root(),
    ));
    let mut checked = 0;
    for (i, id) in ids.iter().enumerate() {
        let k = if i == ids.len() - 1 { &k2 } else { &kernel };
        let turtle = read(
            k,
            &format!("urn:log:trace:id:{id}"),
            Some("text/turtle"),
            &Capability::root(),
        )
        .unwrap();
        let quads = parse(&turtle);
        let types = |node: &str| -> Vec<String> {
            quads
                .iter()
                .filter(|q| q.subject.to_string() == node && q.predicate.as_str() == RDF_TYPE)
                .flat_map(|q| supers(q.object.to_string().trim_matches(['<', '>'])))
                .collect()
        };
        for q in &quads {
            let p = q.predicate.as_str();
            let Some(local) = p.strip_prefix(ns) else {
                continue;
            };
            assert!(
                ikigai_log::VOCABULARY_TTL.contains(&format!("log:{local} a ")),
                "log:{local} is not in the vocabulary"
            );
            if let Some(domain) = one(p, DOMAIN) {
                assert!(
                    types(&q.subject.to_string()).contains(&domain),
                    "{} log:{local}: subject is not a {domain}\n{turtle}",
                    q.subject
                );
            }
            if let Some(range) = one(p, RANGE) {
                match &q.object {
                    oxrdf::Term::Literal(l) => assert_eq!(
                        l.datatype().as_str(),
                        range,
                        "log:{local} literal outside its range"
                    ),
                    oxrdf::Term::NamedNode(n) => {
                        assert!(
                            range == RESOURCE || types(&n.to_string()).contains(&range),
                            "log:{local} object {n} is not a {range}"
                        )
                    }
                    other => panic!("log:{local} object {other} is a blank node"),
                }
            }
            checked += 1;
        }
    }
    assert!(checked > 100, "{checked} triples checked");
}

#[test]
fn the_sink_records_under_the_callers_capability_and_answers_the_id() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let alice = Capability::scoped([CAP_TRACE_RECORD, "urn:cap:test:other"])
        .with_principal("urn:agent:alice")
        .unwrap();
    let sink = |cap: &Capability, target: &str| {
        block_on(
            kernel.issue(
                Request::new(Verb::Sink, Iri::parse("urn:log:trace").unwrap())
                    .with_arg("target", ArgRef::Inline(target.as_bytes().to_vec()))
                    .with_arg("verb", ArgRef::Inline(b"source".to_vec())),
                cap,
            ),
        )
        .map(|r| String::from_utf8(r.bytes.to_vec()).unwrap())
    };
    let answer = sink(&alice, "urn:test:parent").expect("the Sink records");
    let id = answer.lines().next().unwrap().to_string();
    assert!(answer.contains("outcome ok"), "{answer}");
    let trace = recorder.get(&id, &alice).expect("alice reads her own");
    assert_eq!(trace.owner.as_deref(), Some("urn:agent:alice"));
    // Under the CALLER's capability: the secret was refused to alice.
    let secret = trace
        .spans
        .iter()
        .find(|s| s.target == "urn:test:secret")
        .unwrap();
    assert_eq!(secret.status(), "failed (denied)");
    // The floor: without urn:cap:log:trace:record the kernel refuses.
    let without = Capability::scoped(["urn:cap:test:other"]);
    assert!(matches!(
        sink(&without, "urn:test:parent"),
        Err(Error::Denied(_))
    ));
    // A recording of a trace resource is refused, so the Sink cannot recurse.
    assert!(matches!(
        sink(&alice, "urn:log:trace"),
        Err(Error::Refused(_))
    ));
}

#[test]
fn the_partitions_are_by_root_target_and_by_principal() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let alice = Capability::scoped(["urn:cap:test:secret"])
        .with_principal("urn:agent:alice")
        .unwrap();
    let parent = record(&recorder, &kernel, &alice);
    let leaf = record_of(&recorder, &kernel, "urn:test:leaf", &alice);
    let by_target = read(&kernel, "urn:log:trace:target:urn:test:leaf", None, &alice).unwrap();
    assert!(by_target.contains(&leaf), "{by_target}");
    assert!(!by_target.contains(&parent), "{by_target}");
    assert!(by_target.starts_with("traces whose root resolved urn:test:leaf: 1 trace"));
    // The principal partition has a floor: urn:cap:log:trace:read.
    let by_p = "urn:log:trace:principal:urn:agent:alice";
    assert!(read(&kernel, by_p, None, &alice).is_err());
    let all = read(&kernel, by_p, None, &Capability::scoped([CAP_TRACE_READ])).unwrap();
    assert!(all.contains(&leaf) && all.contains(&parent), "{all}");
    // A target partition does not match a root the reader may not see.
    let blind = read(
        &kernel,
        "urn:log:trace:target:urn:test:leaf",
        None,
        &Capability::scoped([CAP_TRACE_READ]),
    )
    .unwrap();
    assert!(blind.contains("0 traces"), "{blind}");
}

#[test]
fn the_turtle_face_is_cached_under_the_readers_capability() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let id = record(&recorder, &kernel, &Capability::root());
    let iri = format!("urn:log:trace:id:{id}");
    read(&kernel, &iri, Some("text/turtle"), &Capability::root()).unwrap();
    assert!(kernel.is_cached(&source(&iri, Some("text/turtle")), &Capability::root()));
    assert!(!kernel.is_cached(
        &source(&iri, Some("text/turtle")),
        &Capability::scoped([CAP_TRACE_READ])
    ));
}

#[test]
fn two_runs_and_their_difference_through_rdf_diff() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let a = record(&recorder, &kernel, &Capability::root());
    let b = record(&recorder, &kernel, &Capability::root());
    let c = record(
        &recorder,
        &kernel,
        &Capability::scoped(["urn:cap:test:other"]),
    );
    let diff = |x: &str, y: &str, face: Option<&str>| {
        let mut r = source("urn:log:trace:diff", face)
            .with_arg("a", ArgRef::Inline(x.as_bytes().to_vec()))
            .with_arg("b", ArgRef::Inline(y.as_bytes().to_vec()));
        if face.is_some() {
            r = r.with_arg("mode", ArgRef::Inline(b"removed".to_vec()));
        }
        block_on(kernel.issue(r, &Capability::root()))
            .map(|r| String::from_utf8(r.bytes.to_vec()).unwrap())
            .unwrap()
    };
    let same = diff(&a, &b, None);
    assert!(
        same.contains("0 statements only in b, 0 statements only in a"),
        "{same}"
    );
    let changed = diff(&a, &c, None);
    assert!(!changed.contains(" 0 statements only in b"), "{changed}");
    assert!(changed.contains("only in a:"), "{changed}");
    assert!(changed.contains("only in b:"), "{changed}");
    // The scoped run's secret failed where root's ran.
    assert!(changed.contains("\"denied\""), "{changed}");
    let removed = diff(&a, &c, Some("text/turtle"));
    assert!(!parse(&removed).is_empty(), "{removed}");
}

#[test]
fn a_subtree_from_a_mounted_peer_hangs_under_the_mount() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let id = record_of(&recorder, &kernel, "urn:test:mount", &Capability::root());
    let outline = recorder
        .get(&id, &Capability::root())
        .unwrap()
        .outline(&Capability::root());
    assert!(outline.contains("depth 0: urn:test:mount"), "{outline}");
    assert!(outline.contains("depth 1: urn:peer:root"), "{outline}");
    assert!(outline.contains("depth 2: urn:peer:child"), "{outline}");
    // The peer's spans keep the scopes they ran under there.
    let reader = Capability::scoped(["urn:cap:test:secret"]);
    let trace = recorder.get(&id, &Capability::root()).unwrap();
    let view = trace.view(&reader);
    assert_eq!(view.shown.len(), 2, "{outline}");
}

#[test]
fn ids_are_unique_across_seeds_and_tell_no_count() {
    let a = Arc::new(TraceRecorder::new(seed(10)));
    let b = Arc::new(TraceRecorder::new(seed(11)));
    let ka = kernel(a.clone());
    let kb = kernel(b.clone());
    let x = record(&a, &ka, &Capability::root());
    let y = record(&b, &kb, &Capability::root());
    let z = record(&a, &ka, &Capability::root());
    assert_ne!(x, y);
    assert_ne!(x, z);
    assert_eq!(x.len(), 32, "{x}");
}

struct Discard;
impl ikigai_core::Tracer for Discard {
    fn record(&self, _: ikigai_core::TraceEvent) {}
}

#[test]
fn the_recording_future_is_send() {
    fn is_send<T: Send>(_: &T) {}
    let recorder = TraceRecorder::new(seed(12));
    let root = Capability::root();
    let kernel = kernel(Arc::new(TraceRecorder::new(seed(13))));
    let forward: &ikigai_log::trace::Forward =
        &|_id: &str| -> Arc<dyn ikigai_core::Tracer> { Arc::new(Discard) };
    let fut = recorder.record(&kernel, source("urn:test:leaf", None), &root, Some(forward));
    is_send(&fut);
    drop(fut);
}

#[test]
fn the_vocabulary_declares_no_subject_twice_with_different_types() {
    let quads = parse(ikigai_log::VOCABULARY_TTL);
    let mut types: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        Default::default();
    for q in &quads {
        if q.predicate.as_str() == "http://www.w3.org/1999/02/22-rdf-syntax-ns#type" {
            types
                .entry(q.subject.to_string())
                .or_default()
                .insert(q.object.to_string());
        }
    }
    let kinds = |t: &str| {
        if t.contains("rdf-syntax-ns#Property") {
            "property"
        } else if t.contains("rdf-schema#Class") {
            "class"
        } else {
            "individual"
        }
    };
    for (subject, ts) in types {
        let k: std::collections::BTreeSet<&str> = ts.iter().map(|t| kinds(t)).collect();
        assert_eq!(k.len(), 1, "{subject} is declared as {ts:?}");
    }
}

/// A span built by hand reads its status from what it carries.
#[test]
fn a_span_from_an_event_takes_the_last_kernel_note() {
    let event = TraceEvent {
        target: "urn:x:y".to_string(),
        thread: "t".to_string(),
        started: Some(Time::from_millis(1)),
        ended: Some(Time::from_millis(3)),
        cache_hit: false,
        span: 0,
        parent: None,
        capability: None,
        notes: vec![
            ("failed".to_string(), "fake".to_string()),
            ("failed".to_string(), "not-found".to_string()),
        ],
    };
    let span = RecordedSpan::from_event(&event);
    assert_eq!(span.status(), "failed (not-found)");
}

/// A scratch directory that removes itself.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ikigai-log-trace-{}-{}-{tag}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `with_trace` writes `trace=<id>` on every line of the recording, and a
/// recorder that holds nothing in memory reads the trace back from the log
/// behind the same names.
#[test]
fn a_trace_is_read_back_from_the_log_on_disk() {
    use ikigai_log::{Destination, LogConfig, LogHandle, LogTracer, Timestamp, Vocabulary};
    let scratch = Scratch::new("disk");
    let config = LogConfig::default()
        .with_instance("trace-test")
        .with_level("trace")
        .unwrap()
        .with_destination(Destination::File)
        .with_directory(scratch.0.clone());
    let handle = Arc::new(LogHandle::new(Some(scratch.0.clone()), None, config));
    handle
        .open(Vocabulary::shared_builtin(), Timestamp::from_millis(500))
        .unwrap();
    let log = LogTracer::new(handle.clone(), Arc::new(Fixed(1_000)));
    let first = recorder();
    let kernel = kernel(first.clone());
    let forward: &ikigai_log::trace::Forward =
        &move |id: &str| -> Arc<dyn ikigai_core::Tracer> { Arc::new(log.with_trace(id)) };
    let alice = Capability::scoped(["urn:cap:test:secret"])
        .with_principal("urn:agent:alice")
        .unwrap();
    let (id, _) = block_on(first.record(
        &kernel,
        source("urn:test:parent", None),
        &alice,
        Some(forward),
    ));
    let (noisy, _) = block_on(first.record(
        &kernel,
        source("urn:test:noisy", None),
        &Capability::root(),
        Some(forward),
    ));
    handle.close(Timestamp::from_millis(2_000)).unwrap();

    let text: String = std::fs::read_dir(&scratch.0)
        .unwrap()
        .flatten()
        .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
        .collect();
    let lines: Vec<&str> = text.lines().filter(|l| l.contains(" span=")).collect();
    assert!(lines.len() >= 4, "{text}");
    for line in &lines {
        assert!(
            line.contains(" trace="),
            "every line of a recording: {line}"
        );
    }
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains(&format!("trace={id}")))
            .count(),
        3,
        "{text}"
    );

    // A fresh recorder: nothing in memory, the log on disk behind it.
    let second = Arc::new(TraceRecorder::new(seed(99)).with_log(handle.clone()));
    let k2 = self::kernel(second.clone());
    let iri = format!("urn:log:trace:id:{id}");
    // The log on disk is read for a reader of every trace; the owner is then
    // served the kept scan.
    read(&k2, "urn:log:trace", None, &Capability::root()).unwrap();
    let outline = read(&k2, &iri, None, &alice).expect("the owner reads it back");
    assert!(
        outline.contains("read back from the log on disk"),
        "{outline}"
    );
    assert!(outline.contains("3 spans shown"), "{outline}");
    assert!(outline.contains("depth 1: urn:test:leaf"), "{outline}");
    let bob = Capability::scoped(["urn:cap:test:secret"])
        .with_principal("urn:agent:bob")
        .unwrap();
    assert!(read(&k2, &iri, None, &bob).is_err());
    let set = read(&k2, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(
        set.contains(&id) && set.contains(", read back from the log"),
        "{set}"
    );
    // A note under an unkept key reached the log (the LogTracer writes every
    // note), but the trace read back keeps none of it.
    let noisy = read(
        &k2,
        &format!("urn:log:trace:id:{noisy}"),
        Some("application/json"),
        &Capability::root(),
    )
    .unwrap();
    assert!(!noisy.contains("hunter2"), "{noisy}");
    // Not cacheable: a trace on disk may still be growing.
    read(&k2, &iri, Some("text/turtle"), &alice).unwrap();
    assert!(!k2.is_cached(&source(&iri, Some("text/turtle")), &alice));
}

fn open_log(scratch: &Scratch) -> Arc<ikigai_log::LogHandle> {
    use ikigai_log::{Destination, LogConfig, LogHandle, Timestamp, Vocabulary};
    let config = LogConfig::default()
        .with_instance("trace-test")
        .with_level("trace")
        .unwrap()
        .with_destination(Destination::File)
        .with_directory(scratch.0.clone());
    let handle = Arc::new(LogHandle::new(Some(scratch.0.clone()), None, config));
    handle
        .open(Vocabulary::shared_builtin(), Timestamp::from_millis(500))
        .unwrap();
    handle
}

/// An endpoint's notes under the log's own column names (`principal=`,
/// `trace=`, `cap=`) neither change a trace's owner nor move a span into
/// another trace when the trace is read back from disk.
#[test]
fn a_note_under_a_log_column_cannot_change_owner_or_trace_on_read_back() {
    use ikigai_log::{LogTracer, Timestamp};
    let scratch = Scratch::new("forger");
    let handle = open_log(&scratch);
    let log = LogTracer::new(handle.clone(), Arc::new(Fixed(1_000)));
    let first = recorder();
    let kernel = kernel(first.clone());
    let forward: &ikigai_log::trace::Forward =
        &move |id: &str| -> Arc<dyn ikigai_core::Tracer> { Arc::new(log.with_trace(id)) };
    let alice = Capability::scoped(Vec::<String>::new())
        .with_principal("urn:agent:alice")
        .unwrap();
    let (victim, _) = block_on(first.record(
        &kernel,
        source("urn:test:parent", None),
        &alice,
        Some(forward),
    ));
    *VICTIM.lock().unwrap() = victim.clone();
    // An anonymous caller (no principal, no scopes).
    let anon = Capability::scoped(Vec::<String>::new());
    let (forged, _) = block_on(first.record(
        &kernel,
        source("urn:test:forger", None),
        &anon,
        Some(forward),
    ));
    handle.close(Timestamp::from_millis(2_000)).unwrap();
    let mallory = Capability::scoped(Vec::<String>::new())
        .with_principal("urn:agent:mallory")
        .unwrap();
    let in_memory = |id: &str, who: &Capability| {
        read(
            &kernel,
            &format!("urn:log:trace:id:{id}"),
            Some("application/json"),
            who,
        )
    };
    assert!(
        in_memory(&forged, &mallory).is_err(),
        "memory refuses mallory"
    );

    let second = Arc::new(TraceRecorder::new(seed(99)).with_log(handle.clone()));
    let k2 = self::kernel(second.clone());
    read(&k2, "urn:log:trace", None, &Capability::root()).unwrap();
    let disk = |id: &str, who: &Capability| {
        read(
            &k2,
            &format!("urn:log:trace:id:{id}"),
            Some("application/json"),
            who,
        )
    };
    assert!(
        disk(&forged, &mallory).is_err(),
        "the disk refuses mallory too"
    );
    let set = read(&k2, "urn:log:trace", None, &mallory).unwrap();
    assert!(!set.contains(&forged), "not in mallory's set: {set}");
    // The victim keeps exactly its own spans, as in memory.
    let spans = |text: &str| text.matches("\"span\"").count();
    let memory = in_memory(&victim, &alice).unwrap();
    assert_eq!(spans(&disk(&victim, &alice).unwrap()), spans(&memory));
    // The forger's own trace keeps its span, and the notes survive renamed.
    let own = disk(&forged, &Capability::root()).unwrap();
    assert!(own.contains("urn:test:forger"), "{own}");
}

/// A `urn:log:write` holder cannot write a line into a trace.
#[test]
fn urn_log_write_refuses_the_tracers_columns() {
    let scratch = Scratch::new("write");
    let handle = open_log(&scratch);
    let space = ikigai_log::endpoints::space(handle.clone());
    let kernel = Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(1_000)));
    for fields in ["trace=abc", "span=1", "parent=1", "dur=3"] {
        let request = Request::new(Verb::Sink, Iri::parse(ikigai_log::WRITE_IRI).unwrap())
            .with_arg("msg", ArgRef::Inline(b"x".to_vec()))
            .with_arg("fields", ArgRef::Inline(fields.as_bytes().to_vec()));
        let err = block_on(kernel.issue(request, &Capability::scoped([ikigai_log::CAP_WRITE])))
            .expect_err(fields);
        let said = err.to_string();
        assert!(
            said.contains("written by this log itself"),
            "{fields}: {said}"
        );
    }
}

// ---- Review round 4, part 2: access rules a test now holds. Each test names
// the edit that makes it fail.

fn diff_as(kernel: &Kernel, a: &str, b: &str, reader: &Capability) -> String {
    let request = source("urn:log:trace:diff", None)
        .with_arg("a", ArgRef::Inline(a.as_bytes().to_vec()))
        .with_arg("b", ArgRef::Inline(b.as_bytes().to_vec()));
    block_on(kernel.issue(request, reader))
        .map(|r| String::from_utf8(r.bytes.to_vec()).unwrap())
        .unwrap()
}

/// Fails if the diff reads its two traces as root, or builds their shapes as
/// root: a reader who lacks every span's scopes would then see the difference.
#[test]
fn the_diff_withholds_spans_the_reader_lacks_scopes_for_on_both_sides() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let a = record(&recorder, &kernel, &Capability::root());
    let c = record(
        &recorder,
        &kernel,
        &Capability::scoped(["urn:cap:test:other"]),
    );
    let blind = Capability::scoped([CAP_TRACE_READ]);
    let seen = diff_as(&kernel, &a, &c, &blind);
    assert!(
        seen.contains("0 statements only in b, 0 statements only in a"),
        "{seen}"
    );
    assert!(
        !seen.contains("urn:test:"),
        "no withheld span appears: {seen}"
    );
    let root = diff_as(&kernel, &a, &c, &Capability::root());
    assert!(root.contains("urn:test:"), "{root}");
    // The two traces are read as the reader, too: one it did not record is
    // refused, not diffed.
    let who = |p: &str| {
        Capability::scoped(["urn:cap:test:secret"])
            .with_principal(p)
            .unwrap()
    };
    let alices = record(&recorder, &kernel, &who("urn:agent:alice"));
    let bobs = record(&recorder, &kernel, &who("urn:agent:bob"));
    let request = source("urn:log:trace:diff", None)
        .with_arg("a", ArgRef::Inline(alices.as_bytes().to_vec()))
        .with_arg("b", ArgRef::Inline(bobs.as_bytes().to_vec()));
    assert!(block_on(kernel.issue(request, &who("urn:agent:alice"))).is_err());
}

/// Fails if `may_read` answers true for a trace with no owner.
#[test]
fn a_trace_with_no_owner_is_read_only_by_a_reader_of_every_trace() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let anonymous = Capability::scoped(["urn:cap:test:secret"]);
    let id = record(&recorder, &kernel, &anonymous);
    let alice = Capability::scoped(["urn:cap:test:secret"])
        .with_principal("urn:agent:alice")
        .unwrap();
    assert!(recorder.get(&id, &alice).is_none());
    assert!(recorder.get(&id, &anonymous).is_none());
    assert!(recorder
        .get(&id, &Capability::scoped([CAP_TRACE_READ]))
        .is_some());
    let set = read(&kernel, "urn:log:trace", None, &alice).unwrap();
    assert!(!set.contains(&id), "{set}");
}

/// Fails if a line on disk with no `cap=` is read as zero scopes (which every
/// reader holds) instead of as full authority (which only root holds).
#[test]
fn a_root_span_on_disk_is_withheld_from_a_reader_who_is_not_root() {
    use ikigai_log::{LogTracer, Timestamp};
    let scratch = Scratch::new("rootdisk");
    let handle = open_log(&scratch);
    let log = LogTracer::new(handle.clone(), Arc::new(Fixed(1_000)));
    let first = recorder();
    let kernel = kernel(first.clone());
    let forward: &ikigai_log::trace::Forward =
        &move |id: &str| -> Arc<dyn ikigai_core::Tracer> { Arc::new(log.with_trace(id)) };
    let (id, _) = block_on(first.record(
        &kernel,
        source("urn:test:parent", None),
        &Capability::root(),
        Some(forward),
    ));
    handle.close(Timestamp::from_millis(2_000)).unwrap();
    let second = Arc::new(TraceRecorder::new(seed(5)).with_log(handle.clone()));
    let k2 = self::kernel(second.clone());
    let iri = format!("urn:log:trace:id:{id}");
    let reader = Capability::scoped([CAP_TRACE_READ, "urn:cap:test:secret"]);
    let outline = read(&k2, &iri, None, &reader).unwrap();
    assert!(outline.contains("0 spans shown"), "{outline}");
    assert!(outline.contains("3 spans withheld"), "{outline}");
    let root = read(&k2, &iri, None, &Capability::root()).unwrap();
    assert!(root.contains("3 spans shown"), "{root}");
}

/// Fails if the principal partition ignores `{p}`.
#[test]
fn the_principal_partition_holds_only_that_principals_traces() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let who = |p: &str| {
        Capability::scoped(["urn:cap:test:secret"])
            .with_principal(p)
            .unwrap()
    };
    let alices = record(&recorder, &kernel, &who("urn:agent:alice"));
    let bobs = record(&recorder, &kernel, &who("urn:agent:bob"));
    let all = Capability::scoped([CAP_TRACE_READ]);
    let a = read(
        &kernel,
        "urn:log:trace:principal:urn:agent:alice",
        None,
        &all,
    )
    .unwrap();
    assert!(a.contains(&alices) && !a.contains(&bobs), "{a}");
    let b = read(&kernel, "urn:log:trace:principal:urn:agent:bob", None, &all).unwrap();
    assert!(b.contains(&bobs) && !b.contains(&alices), "{b}");
}

/// Fails with `.take(16)` on the scopes checked: the owner has NO principal
/// scope, which would sort first and be caught by the sixteen.
#[test]
fn nineteen_scopes_and_no_principal_are_all_checked() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let mut scopes: Vec<String> = (0..18).map(|i| format!("urn:cap:test:s{i:02}")).collect();
    scopes.push("urn:cap:test:secret".to_string());
    let id = record(&recorder, &kernel, &Capability::scoped(scopes.clone()));
    let mut held: Vec<String> = scopes[..16].to_vec();
    held.push(CAP_TRACE_READ.to_string());
    let outline = read(
        &kernel,
        &format!("urn:log:trace:id:{id}"),
        None,
        &Capability::scoped(held),
    )
    .unwrap();
    assert!(outline.contains("0 spans shown"), "{outline}");
    assert!(outline.contains("3 spans withheld"), "{outline}");
}

fn sink_target(target: &str) -> Request {
    Request::new(Verb::Sink, Iri::parse("urn:log:trace").unwrap())
        .with_arg("target", ArgRef::Inline(target.as_bytes().to_vec()))
}

/// Eight pending recordings fill the Sink; dropping them gives the slots back,
/// so a ninth records. Fails if a slot is released only after the await.
#[test]
fn a_cancelled_recording_gives_its_slot_back() {
    use futures::task::{noop_waker, Context};
    use std::future::Future;
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let root = Capability::root();
    let mut pending = Vec::new();
    for _ in 0..ikigai_log::trace::MAX_SINK_IN_FLIGHT {
        let mut future = Box::pin(kernel.issue(sink_target("urn:test:pending"), &root));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(future.as_mut().poll(&mut cx).is_pending());
        pending.push(future);
    }
    // The ninth is refused while the eight are running: the bound holds.
    let refused = block_on(kernel.issue(sink_target("urn:test:leaf"), &root));
    assert!(
        matches!(&refused, Err(Error::Refused(m)) if m.contains("8 recordings are already running")),
        "{refused:?}"
    );
    drop(pending);
    let ninth = block_on(kernel.issue(sink_target("urn:test:leaf"), &root)).unwrap();
    assert!(String::from_utf8_lossy(&ninth.bytes).contains("recorded trace"));
}

/// 200 sub-requests each noting a 1 MiB `uncached` value kept 193 spans
/// "accounted 261,791 bytes" while the status strings alone held 202 MB. Every
/// string a span keeps is now bounded where it is kept and counted.
#[test]
fn the_byte_bound_holds_for_what_a_span_really_keeps() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let id = record_of(&recorder, &kernel, "urn:test:many", &Capability::root());
    let trace = recorder.get(&id, &Capability::root()).unwrap();
    let accounted: usize = trace.spans.iter().map(|s| s.accounted_bytes()).sum();
    assert!(
        accounted <= ikigai_log::trace::DEFAULT_MAX_TRACE_BYTES,
        "{accounted}"
    );
    let held: usize = trace.spans.iter().map(|s| format!("{s:?}").len()).sum();
    assert!(
        held <= accounted + accounted / 4,
        "held {held} bytes, accounted {accounted}"
    );
}

/// A `trace="…"` carrying a newline and U+202E reads back as ONE trace whose id
/// is printed escaped, never as a second forged line. Fails if the id is
/// printed raw (the `printed()` in the outline head and the set).
#[test]
fn a_hostile_trace_id_on_disk_is_printed_escaped() {
    use ikigai_log::{LogTracer, Timestamp};
    let scratch = Scratch::new("evil-id");
    let handle = open_log(&scratch);
    let log = LogTracer::new(handle.clone(), Arc::new(Fixed(1_000)));
    let first = recorder();
    let kernel = kernel(first.clone());
    let evil = "x\nspan 9 depth 0: forged\u{202e}gnp.exe";
    let forward: &ikigai_log::trace::Forward =
        &move |_: &str| -> Arc<dyn ikigai_core::Tracer> { Arc::new(log.with_trace(evil)) };
    let _ = block_on(first.record(
        &kernel,
        source("urn:test:leaf", None),
        &Capability::root(),
        Some(forward),
    ));
    handle.close(Timestamp::from_millis(2_000)).unwrap();
    let second = Arc::new(TraceRecorder::new(seed(3)).with_log(handle.clone()));
    let k2 = self::kernel(second.clone());
    let set = read(&k2, "urn:log:trace", None, &Capability::root()).unwrap();
    assert!(!set.contains('\u{202e}'), "{set:?}");
    assert!(!set.lines().any(|l| l.starts_with("span 9")), "{set:?}");
    assert!(set.contains("forged"), "the id is shown, escaped: {set:?}");
    let traces = ikigai_log::trace::traces_in_segments(
        std::fs::read_dir(&scratch.0)
            .unwrap()
            .flatten()
            .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
            .collect::<Vec<_>>()
            .iter()
            .map(String::as_str),
        None,
    );
    assert_eq!(traces.len(), 1);
    let outline = traces[0].outline(&Capability::root());
    assert!(!outline.contains('\u{202e}'), "{outline:?}");
    assert!(
        !outline.lines().any(|l| l.starts_with("span 9")),
        "{outline:?}"
    );
}

/// Notes `verb` and `depends-on` whose values carry U+202E and a newline.
/// `verb` and `depends-on` notes read as the span's verb and links; a value
/// with U+202E is an escaped literal in Turtle, never a raw character, and no
/// face carries it raw.
#[test]
fn verb_and_depends_on_notes_are_escaped_where_they_hold_a_hostile_value() {
    let recorder = recorder();
    // Core reserves `verb` and `depends-on` for the kernel, so an endpoint cannot
    // write them; a hostile value reaches the recorder from a peer's stitched
    // subtree, here an event built by hand.
    let kernel = kernel(recorder.clone());
    let event = ikigai_core::TraceEvent {
        target: "urn:test:noted".to_string(),
        thread: String::new(),
        started: Some(ikigai_core::Time::from_millis(1_000)),
        ended: Some(ikigai_core::Time::from_millis(1_000)),
        cache_hit: false,
        span: 0,
        parent: None,
        capability: None,
        notes: vec![
            ("verb".into(), "sink\u{202e}evil\nspan 9 forged".into()),
            ("depends-on".into(), "urn:test:dep\u{202e}x\nforged".into()),
            ("depends-on".into(), "urn:test:plain".into()),
        ],
    };
    let id = "feedfeedfeedfeedfeedfeedfeedfeed".to_string();
    recorder.insert(ikigai_log::trace::RecordedTrace::new(
        id.clone(),
        None,
        vec![ikigai_log::trace::RecordedSpan::from_event(&event)],
    ));
    let iri = format!("urn:log:trace:id:{id}");
    for face in [None, Some("text/turtle"), Some("application/json")] {
        let body = read(&kernel, &iri, face, &Capability::root()).unwrap();
        assert!(!body.contains('\u{202e}'), "{face:?}: {body}");
        assert!(!body.contains("\nforged"), "{face:?}: {body}");
    }
    let turtle = read(&kernel, &iri, Some("text/turtle"), &Capability::root()).unwrap();
    assert!(turtle.contains("urn:test:plain"), "{turtle}");
    assert!(
        turtle.contains("\\u202E") || turtle.contains("\\u202e"),
        "{turtle}"
    );
    let outline = read(&kernel, &iri, None, &Capability::root()).unwrap();
    assert!(outline.contains("depends on urn:test:plain"), "{outline}");
    assert_eq!(span_lines(&outline).len(), 1, "{outline}");
}

/// `verb=` on the Sink: `exists` records an exists request and the span's
/// verb is read back; an unknown verb is refused naming the choices.
#[test]
fn the_sink_takes_a_verb() {
    let recorder = recorder();
    let kernel = kernel(recorder.clone());
    let root = Capability::root();
    let with = |verb: &str| {
        Request::new(Verb::Sink, Iri::parse("urn:log:trace").unwrap())
            .with_arg("target", ArgRef::Inline(b"urn:test:leaf".to_vec()))
            .with_arg("verb", ArgRef::Inline(verb.as_bytes().to_vec()))
    };
    let answer = block_on(kernel.issue(with("exists"), &root)).unwrap();
    let answer = String::from_utf8(answer.bytes.to_vec()).unwrap();
    assert!(answer.contains("recorded trace"), "{answer}");
    let refused = block_on(kernel.issue(with("frobnicate"), &root));
    assert!(
        matches!(&refused, Err(Error::InvalidArgument { detail, .. }) if detail.contains("source, sink, exists, delete or meta")),
        "{refused:?}"
    );
}

/// The digest is keyed by the recorder's seed: the same arguments digest
/// differently under two seeds, so a digest cannot be matched across hosts.
#[test]
fn the_arguments_digest_is_keyed_by_the_seed() {
    let digest = |n: u8| {
        let recorder = Arc::new(TraceRecorder::new([n; 32]));
        let kernel = kernel(recorder.clone());
        let request =
            source("urn:test:leaf", None).with_arg("q", ArgRef::Inline(b"same-value".to_vec()));
        let (id, _) = block_on(recorder.record(&kernel, request, &Capability::root(), None));
        recorder.get(&id, &Capability::root()).unwrap().spans[0]
            .arguments
            .clone()
            .unwrap()
            .digest
    };
    assert_eq!(digest(1), digest(1));
    assert_ne!(digest(1), digest(2));
}
