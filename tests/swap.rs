//! The swap line (ledger #4841): one `log:Swap` per swap the kernel reports to its
//! one observer, written by the observer `LogTracer::swap_observer` returns.

use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use ikigai_core::{
    Clock, DynamicSpace, EndpointSpace, Iri, Kernel, Registry, Space, SwapEvent, Swappable, Time,
};
use ikigai_log::{
    swap_entry, to_triples, verify_segment, ClosureSink, Entry, Header, Line, LogConfig, LogHandle,
    LogTracer, Options, Timestamp, Vocabulary, DROP_REASONS, LOG_NS, SWAP_CLASS,
};
use oxrdf::{NamedOrBlankNode, Term, Triple};

const T0: u64 = 1_800_000_000_000;
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";

struct Fixed(u64);

impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}

fn log(local: &str) -> String {
    format!("{LOG_NS}{local}")
}

/// An open segment writing into memory, a tracer over it (log clock `T0 + 500`),
/// and a kernel with the swap observer installed.
struct Rig {
    handle: Arc<LogHandle>,
    tracer: LogTracer,
    lines: Arc<Mutex<Vec<String>>>,
}

fn rig_with(sink: impl FnMut(&str) + Send + 'static) -> (Arc<LogHandle>, LogTracer) {
    let config = LogConfig::default()
        .with_instance("swap:test")
        .with_level("error")
        .expect("a real level");
    let handle = Arc::new(LogHandle::new(None, None, config));
    handle
        .open_with_sink(
            Vocabulary::shared_builtin(),
            at(T0),
            Box::new(ClosureSink(sink)),
        )
        .expect("the segment opens");
    let tracer = LogTracer::new(Arc::clone(&handle), Arc::new(Fixed(T0 + 500)));
    (handle, tracer)
}

fn rig() -> Rig {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let (handle, tracer) = rig_with(move |line: &str| sink.lock().unwrap().push(line.to_string()));
    Rig {
        handle,
        tracer,
        lines,
    }
}

impl Rig {
    fn text(&self) -> String {
        let mut out = self.lines.lock().unwrap().join("\n");
        out.push('\n');
        out
    }

    /// The `log:Swap` entries written, parsed back.
    fn swaps(&self) -> Vec<Entry> {
        let text = self.text();
        let (header, _) = Header::parse(&text).expect("the header parses");
        text.lines()
            .filter_map(|l| match Line::parse(l, &header.prefixes) {
                Ok(Line::Entry(e)) if e.class == SWAP_CLASS => Some(e),
                _ => None,
            })
            .collect()
    }
}

fn column<'a>(entry: &'a Entry, key: &str) -> Option<&'a str> {
    entry
        .fields
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn kernel_with_observer(space: Arc<dyn ikigai_core::Space>, tracer: &LogTracer) -> Kernel {
    let kernel = Kernel::new(space).with_clock(Arc::new(Fixed(T0 + 100)));
    kernel.set_swap_observer(tracer.swap_observer());
    kernel
}

fn empty_registry_space(name: &str) -> DynamicSpace {
    DynamicSpace::new(name, Iri::parse("urn:test:decl").unwrap(), Registry::new())
}

#[test]
fn a_swap_on_a_swappable_writes_one_line_without_a_digest() {
    let rig = rig();
    let space = Arc::new(Swappable::new("roots").with_clock(Arc::new(Fixed(T0 + 7))));
    let kernel = kernel_with_observer(space.clone(), &rig.tracer);
    space.swap(&kernel, Arc::new(EndpointSpace::new()));

    let swaps = rig.swaps();
    assert_eq!(swaps.len(), 1, "{}", rig.text());
    let e = &swaps[0];
    assert_eq!(e.subject, "urn:iki:space:swappable:roots");
    assert_eq!(column(e, "swaps"), Some("1"));
    assert_eq!(column(e, "swapped-at"), Some((T0 + 7).to_string().as_str()));
    assert_eq!(column(e, "declaration"), None, "a Rust-built swap has none");
    // The entry's own time is the log's clock when it was written, not the swap's.
    assert_eq!(e.time, at(T0 + 500));
}

#[test]
fn the_kernels_clock_stands_in_when_the_space_has_none() {
    let rig = rig();
    let space = Arc::new(Swappable::new("roots"));
    let kernel = kernel_with_observer(space.clone(), &rig.tracer);
    space.swap(&kernel, Arc::new(EndpointSpace::new()));
    let swaps = rig.swaps();
    assert_eq!(
        column(&swaps[0], "swapped-at"),
        Some((T0 + 100).to_string().as_str())
    );
}

#[test]
fn a_bind_on_a_dynamic_space_writes_the_declarations_digest() {
    let rig = rig();
    let space = Arc::new(empty_registry_space("demo").with_clock(Arc::new(Fixed(T0 + 9))));
    let kernel = kernel_with_observer(space.clone(), &rig.tracer);
    block_on(space.install_topology(&kernel, &EndpointSpace::new().topology())).unwrap();

    let swaps = rig.swaps();
    assert_eq!(swaps.len(), 1, "{}", rig.text());
    let e = &swaps[0];
    assert_eq!(e.subject, "urn:iki:space:dynamic:demo");
    assert_eq!(column(e, "swaps"), Some("1"));
    let digest = column(e, "declaration").expect("a bind carries the digest");
    assert_eq!(
        Some(digest.to_string()),
        space.status().in_force.map(|d| d.to_string())
    );
    assert!(
        digest.starts_with("b3:") && digest.len() == 3 + 64,
        "{digest}"
    );
}

#[test]
fn a_refused_bind_writes_nothing() {
    let rig = rig();
    let check: ikigai_core::SpaceCheck =
        Arc::new(|_| Box::pin(async { Err("not this one".to_string()) }));
    let space = Arc::new(empty_registry_space("refuse").with_check(check));
    let kernel = kernel_with_observer(space.clone(), &rig.tracer);
    let refused = block_on(space.install_topology(&kernel, &EndpointSpace::new().topology()));
    assert!(refused.is_err());
    assert!(rig.swaps().is_empty(), "{}", rig.text());
    assert!(
        !rig.text().contains("log:Swap"),
        "no line of any kind: {}",
        rig.text()
    );
}

#[test]
fn the_line_lifts_to_one_skolemized_activity_with_typed_columns() {
    let rig = rig();
    let space = Arc::new(empty_registry_space("demo").with_clock(Arc::new(Fixed(T0 + 9))));
    let kernel = kernel_with_observer(space.clone(), &rig.tracer);
    block_on(space.install_topology(&kernel, &EndpointSpace::new().topology())).unwrap();

    let triples = to_triples(&rig.text(), Vocabulary::builtin(), &Options::default()).unwrap();
    let blank = triples.iter().any(|t| {
        matches!(t.subject, NamedOrBlankNode::BlankNode(_))
            || matches!(t.object, Term::BlankNode(_))
    });
    assert!(!blank, "no blank nodes");
    let entry = triples
        .iter()
        .find(|t| {
            t.predicate.as_str() == RDF_TYPE && t.object.to_string() == format!("<{}>", log("Swap"))
        })
        .expect("a log:Swap activity")
        .subject
        .clone();
    let NamedOrBlankNode::NamedNode(entry_iri) = &entry else {
        panic!("skolemized")
    };
    assert!(entry_iri.as_str().starts_with("urn:log:"), "{entry_iri}");
    let object = |p: &str| -> Vec<&Triple> {
        triples
            .iter()
            .filter(|t| t.subject == entry && t.predicate.as_str() == p)
            .collect()
    };
    let swapped = object(&log("swappedSpace"));
    assert_eq!(swapped.len(), 1);
    assert_eq!(
        swapped[0].object.to_string(),
        "<urn:iki:space:dynamic:demo>"
    );
    for (term, value) in [
        ("swapCount", "1"),
        ("swappedAtMs", &(T0 + 9).to_string()[..]),
    ] {
        let found = object(&log(term));
        assert_eq!(found.len(), 1, "{term}");
        assert_eq!(
            found[0].object.to_string(),
            format!("\"{value}\"^^<{XSD_INTEGER}>"),
            "{term}"
        );
    }
    assert_eq!(object(&log("declarationDigest")).len(), 1);
}

/// Replays what a recording observer saw, reversed, into the log's observer: what
/// concurrent swaps reported out of order look like.
#[test]
fn two_swaps_reported_out_of_order_are_both_recorded_and_orderable_by_count() {
    let rig = rig();
    let seen: Arc<Mutex<Vec<SwapEvent>>> = Arc::default();
    let space = Arc::new(Swappable::new("roots").with_clock(Arc::new(Fixed(T0 + 1))));
    let kernel = Kernel::new(space.clone());
    let sink = Arc::clone(&seen);
    kernel.set_swap_observer(Arc::new(move |e| sink.lock().unwrap().push(e)));
    space.swap(&kernel, Arc::new(EndpointSpace::new()));
    space.swap(&kernel, Arc::new(EndpointSpace::new()));

    let observer = rig.tracer.swap_observer();
    let events = seen.lock().unwrap().clone();
    assert_eq!(events.len(), 2);
    for event in events.into_iter().rev() {
        observer(event);
    }
    let written: Vec<u64> = rig
        .swaps()
        .iter()
        .map(|e| column(e, "swaps").unwrap().parse().unwrap())
        .collect();
    assert_eq!(written, vec![2, 1], "written in the order reported");
    let mut ordered = written;
    ordered.sort_unstable();
    assert_eq!(ordered, vec![1, 2]);
}

#[test]
fn the_chain_and_verify_hold_across_swap_entries() {
    let rig = rig();
    let space = Arc::new(Swappable::new("roots"));
    let kernel = kernel_with_observer(space.clone(), &rig.tracer);
    for _ in 0..3 {
        space.swap(&kernel, Arc::new(EndpointSpace::new()));
    }
    rig.handle.close(at(T0 + 900)).unwrap();
    let text = rig.text();
    assert_eq!(rig.swaps().len(), 3);
    let report = verify_segment(&text, Vocabulary::builtin(), None);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.entries, 5, "start, three swaps, stop");
}

#[test]
fn a_swap_written_while_no_segment_is_open_is_not_a_drop() {
    let rig = rig();
    rig.handle.close(at(T0 + 900)).unwrap();
    let space = Arc::new(Swappable::new("roots"));
    let kernel = kernel_with_observer(space.clone(), &rig.tracer);
    space.swap(&kernel, Arc::new(EndpointSpace::new()));
    assert_eq!(rig.tracer.pending_drops(), [0; DROP_REASONS.len()]);
}

#[test]
fn a_swap_that_cannot_be_written_is_counted_and_marked() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let fail = Arc::new(AtomicBool::new(false));
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let (flag, sink) = (Arc::clone(&fail), Arc::clone(&lines));
    let (_handle, tracer) = rig_with(move |line: &str| {
        if flag.load(Ordering::SeqCst) {
            panic!("the sink is broken");
        }
        sink.lock().unwrap().push(line.to_string());
    });
    let space = Arc::new(Swappable::new("roots"));
    let kernel = kernel_with_observer(space.clone(), &tracer);
    fail.store(true, Ordering::SeqCst);
    space.swap(&kernel, Arc::new(EndpointSpace::new()));
    let pending: u64 = tracer.pending_drops().iter().sum();
    assert_eq!(pending, 1, "the lost swap is counted, not silent");
    fail.store(false, Ordering::SeqCst);
    assert_eq!(tracer.flush_drops(at(T0 + 600)), 1);
    let text = lines.lock().unwrap().join("\n");
    assert!(text.contains("log:Dropped"), "{text}");
}

#[test]
fn the_entry_builder_omits_what_the_kernel_did_not_know() {
    let space = Swappable::new("bare");
    let kernel = Kernel::new(Arc::new(Swappable::new("other")));
    let seen: Arc<Mutex<Vec<SwapEvent>>> = Arc::default();
    let sink = Arc::clone(&seen);
    kernel.set_swap_observer(Arc::new(move |e| sink.lock().unwrap().push(e)));
    space.swap(&kernel, Arc::new(EndpointSpace::new()));
    let event = seen.lock().unwrap()[0].clone();
    let entry = swap_entry(&event, at(T0));
    assert_eq!(entry.fields.len(), 1, "only swaps=: {:?}", entry.fields);
}

// ---------------------------------------------------------------------------
// The previous release (0.15.1, from crates.io, under the name `ikigai_log_prev`)
// ---------------------------------------------------------------------------

/// A segment this branch wrote, with a swap line in it.
fn segment_with_a_swap() -> String {
    let rig = rig();
    let space = Arc::new(Swappable::new("roots").with_clock(Arc::new(Fixed(T0 + 7))));
    let kernel = kernel_with_observer(space.clone(), &rig.tracer);
    space.swap(&kernel, Arc::new(EndpointSpace::new()));
    rig.handle.close(at(T0 + 900)).unwrap();
    rig.text()
}

/// What 0.15.1 does with a `log:Swap` line, stated by this test: it VERIFIES the
/// segment (the chain does not depend on the class) and LIFTS the line as a
/// generic entry. It neither skips nor refuses it.
#[test]
fn the_previous_release_reads_a_segment_with_a_swap_line() {
    let text = segment_with_a_swap();
    let report =
        ikigai_log_prev::verify_segment(&text, ikigai_log_prev::Vocabulary::builtin(), None);
    assert!(
        report.findings.is_empty(),
        "the previous release finds the chain intact: {:?}",
        report.findings
    );
    let lifted = ikigai_log_prev::to_turtle(
        &text,
        ikigai_log_prev::Vocabulary::builtin(),
        &ikigai_log_prev::Options::default(),
    );
    match lifted {
        Ok(turtle) => {
            // Lifted as a generic entry, neither skipped nor refused: typed by the
            // class IRI it does not know, with its time and subject, and its
            // columns kept under `logkey:` and flagged `log:undeclaredKey`.
            assert!(turtle.contains("a log:Swap"), "{turtle}");
            assert!(
                turtle.contains("log:subject <urn:iki:space:swappable:roots>"),
                "{turtle}"
            );
            assert!(turtle.contains("logkey:swaps \"1\""), "{turtle}");
            assert!(turtle.contains("log:undeclaredKey \"swaps\""), "{turtle}");
        }
        Err(error) => panic!("the previous release refused the line: {error}"),
    }
}

/// A segment written by 0.15.1 still verifies and lifts here.
#[test]
fn a_segment_the_previous_release_wrote_still_verifies_and_lifts() {
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&lines);
    let config = ikigai_log_prev::LogConfig::default()
        .with_instance("prev:test")
        .with_level("info")
        .expect("a real level");
    let handle = ikigai_log_prev::LogHandle::new(None, None, config);
    handle
        .open_with_sink(
            ikigai_log_prev::Vocabulary::shared_builtin(),
            ikigai_log_prev::Timestamp::from_millis(T0),
            Box::new(ikigai_log_prev::ClosureSink(move |l: &str| {
                sink.lock().unwrap().push(l.to_string())
            })),
        )
        .unwrap();
    handle
        .write(
            ikigai_log_prev::Entry::new(
                ikigai_log_prev::Timestamp::from_millis(T0 + 1),
                ikigai_log_prev::MESSAGE_CLASS,
                "urn:agent:calendar",
            )
            .with("msg", "sync started"),
        )
        .unwrap();
    handle
        .close(ikigai_log_prev::Timestamp::from_millis(T0 + 2))
        .unwrap();
    let mut text = lines.lock().unwrap().join("\n");
    text.push('\n');

    let report = verify_segment(&text, Vocabulary::builtin(), None);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::default()).unwrap();
    assert!(!triples.is_empty());
}
