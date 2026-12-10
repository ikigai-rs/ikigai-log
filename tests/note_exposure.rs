//! Ledger #4852: does an endpoint's free-text trace note reach the segment file?
//!
//! An endpoint attaches `key = value` facts to its own span with
//! `Invocation::trace_note`. The value is free text the endpoint chooses, and it
//! can carry request data. This test resolves through a real kernel with a
//! `LogTracer` writing a real segment file, has the endpoint note a marker
//! (on an answer and on a refusal), and reads the file.
//!
//! Both tests below failed on f9570ba: the line carried
//! `detail="read /home/alice/MARKER-4852-user-input"`. The tracer now writes an
//! endpoint's note under an undeclared key as a `sha256:` digest.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use futures::executor::block_on;
use ikigai_core::{
    Capability, Clock, EndpointSpace, Error, Exact, FnEndpoint, Iri, Kernel, ReprType,
    Representation, Request, Time, Tracer, Verb,
};
use ikigai_log::{
    persisted_note, to_triples, verify_segment, Destination, LogConfig, LogHandle, LogTracer,
    Options, Timestamp, Vocabulary,
};
use std::sync::Mutex;

const T0: u64 = 1_800_000_000_000;
const MARKER: &str = "MARKER-4852-user-input";

struct Fixed(u64);
impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("ikl-4852-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn segment_text(dir: &Path) -> String {
    let mut out = String::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "log") {
            out.push_str(&std::fs::read_to_string(path).unwrap());
        }
    }
    out
}

/// Resolve `target` once, traced into a segment file, and return the file's text.
fn traced_to_disk(tag: &str, target: &str) -> String {
    traced_to_disk_with(tag, target, Vocabulary::shared_builtin())
}

fn traced_to_disk_with(tag: &str, target: &str, vocabulary: Arc<Vocabulary>) -> String {
    let dir = Scratch::new(tag);
    let config = LogConfig::default()
        .with_instance("note:test")
        .with_level("debug")
        .unwrap()
        .with_destination(Destination::File)
        .with_directory(dir.path());
    let handle = Arc::new(LogHandle::new(None, None, config));
    handle.open(vocabulary, Timestamp::from_millis(T0)).unwrap();

    let answers = FnEndpoint::new("answers", |inv| {
        inv.trace_note("detail", format!("read /home/alice/{MARKER}"));
        inv.trace_note("model", format!("model-{MARKER}"));
        Ok(Representation::new(
            ReprType::new("text/plain"),
            b"ok".to_vec(),
        ))
    });
    let refuses = FnEndpoint::new("refuses", |inv| {
        inv.trace_note("detail", format!("no grant for /home/alice/{MARKER}"));
        Err(Error::Denied(
            format!("no grant for /home/alice/{MARKER}").into(),
        ))
    });
    let space = EndpointSpace::new()
        .bind(Exact::new("urn:note:answers"), answers)
        .bind(Exact::new("urn:note:refuses"), refuses);
    let kernel = Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(T0)));
    let tracer: Arc<dyn Tracer> =
        Arc::new(LogTracer::new(Arc::clone(&handle), Arc::new(Fixed(T0 + 1))));
    let _ = block_on(kernel.issue_traced(
        Request::new(Verb::Source, Iri::parse(target).unwrap()),
        &Capability::scoped(Vec::<String>::new()),
        tracer,
    ));
    handle.close(Timestamp::from_millis(T0 + 10)).unwrap();
    segment_text(dir.path())
}

#[test]
fn an_answers_free_text_note_does_not_reach_the_segment_file() {
    let text = traced_to_disk("answer", "urn:note:answers");
    assert!(
        text.contains("urn:note:answers"),
        "the span was logged:\n{text}"
    );
    assert!(
        !text.contains(MARKER),
        "the note's text reached disk:\n{text}"
    );
}

#[test]
fn a_refusals_free_text_note_does_not_reach_the_segment_file() {
    let text = traced_to_disk("refusal", "urn:note:refuses");
    assert!(
        text.contains("urn:note:refuses"),
        "the span was logged:\n{text}"
    );
    assert!(
        !text.contains(MARKER),
        "the note's text reached disk:\n{text}"
    );
}

/// The line keeps the column and a digest of the text, so the note is still
/// visible, still comparable, and the segment still verifies and lifts.
#[test]
fn the_note_is_kept_as_a_digest_and_the_segment_verifies_and_lifts() {
    let text = traced_to_disk("digest", "urn:note:answers");
    let note = format!("read /home/alice/{MARKER}");
    let digest = persisted_note("detail", &note, Vocabulary::builtin());
    assert!(digest.starts_with("sha256:"));
    assert!(
        text.contains(&format!(" detail={digest} ")),
        "the column is kept with the digest:\n{text}"
    );
    let report = verify_segment(&text, Vocabulary::builtin(), None);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(
        !to_triples(&text, Vocabulary::builtin(), &Options::default())
            .unwrap()
            .is_empty()
    );
}

/// Core's own notes are not endpoint text and stay verbatim.
#[test]
fn cores_own_notes_stay_text() {
    let text = traced_to_disk("core", "urn:note:refuses");
    assert!(text.contains(" failed=denied "), "{text}");
    let text = traced_to_disk("core-answer", "urn:note:answers");
    assert!(text.contains(" uncached=declared "), "{text}");
}

/// A host that declares a key in the segment's vocabulary states that its
/// values are fit to keep, and they are written as text.
#[test]
fn a_key_the_host_declares_is_kept_as_text() {
    let mut vocabulary = Vocabulary::builtin().clone();
    vocabulary
        .extend(
            r#"@prefix log: <https://ikigai-rs.dev/ns/log#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
<urn:example:model> a rdf:Property ;
    log:keyName "model" ;
    rdfs:domain log:Entry ."#,
        )
        .unwrap();
    let text = traced_to_disk_with("declared", "urn:note:answers", Arc::new(vocabulary));
    assert!(text.contains(&format!(" model=model-{MARKER} ")), "{text}");
    assert!(
        !text.contains(&format!("/home/alice/{MARKER}")),
        "the undeclared note is still a digest:\n{text}"
    );
}

/// An older segment, written by the previous release (0.15.1, from crates.io)
/// with an endpoint's note as text the way its tracer wrote it, still verifies
/// and lifts here, note text and all.
#[test]
fn an_older_segment_holding_note_text_still_verifies_and_lifts() {
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&lines);
    let config = ikigai_log_prev::LogConfig::default()
        .with_instance("prev:note")
        .with_level("debug")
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
                ikigai_log_prev::RESOLUTION_CLASS,
                "urn:note:answers",
            )
            .with("worker", "main")
            .with("span", "0")
            .with("dur", "0")
            .with("detail", format!("read /home/alice/{MARKER}")),
        )
        .unwrap();
    handle
        .close(ikigai_log_prev::Timestamp::from_millis(T0 + 2))
        .unwrap();
    let mut text = lines.lock().unwrap().join("\n");
    text.push('\n');
    assert!(
        text.contains(MARKER),
        "the older segment holds the text:\n{text}"
    );

    let report = verify_segment(&text, Vocabulary::builtin(), None);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::default()).unwrap();
    assert!(
        triples
            .iter()
            .any(|t| t.object.to_string().contains(MARKER)),
        "the note text lifts as it did"
    );
}
