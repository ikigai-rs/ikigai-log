//! One decision on what a face hides (ledger #4774): every character that
//! reorders or hides text is written as an escape in the Turtle, the JSON and
//! the outline, and the Turtle still parses, an IRI in the `log:` namespace
//! included (a prefixed name has no escape, so such an IRI is written in full).

use std::sync::Arc;

use futures::executor::block_on;
use ikigai_core::{ArgRef, Capability, Clock, Iri, Kernel, Request, Time, Verb};
use ikigai_log::trace::{RecordedSpan, RecordedTrace};
use ikigai_log::{trace_space, TraceRecorder};
use oxrdfio::{RdfFormat, RdfParser};

/// Every class the escape covers, one character each.
const HIDDEN: &[char] = &[
    '\u{80}', '\u{9f}', '\u{61c}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{200e}', '\u{200f}',
    '\u{2028}', '\u{2029}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2060}',
    '\u{2061}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{feff}',
];

struct Fixed(u64);
impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

fn read(kernel: &Kernel, iri: &str, face: Option<&str>) -> String {
    let mut r = Request::new(Verb::Source, Iri::parse(iri).unwrap());
    if let Some(face) = face {
        r = r.with_arg("as", ArgRef::Inline(face.as_bytes().to_vec()));
    }
    let a = block_on(kernel.issue(r, &Capability::root())).unwrap();
    String::from_utf8(a.bytes.to_vec()).unwrap()
}

/// A trace of spans `(span, parent, target, notes)` handed to the recorder as
/// a peer's subtree would be: core reserves `verb` and `depends-on` for the
/// kernel, so an endpoint cannot write the hostile values these tests need.
type SpanSpec = (u64, Option<u64>, String, Vec<(String, String)>);

fn inserted(spans: Vec<SpanSpec>) -> (Arc<Kernel>, String) {
    let recorder = Arc::new(TraceRecorder::new([1; 32]));
    let kernel = Arc::new(
        Kernel::new(Arc::new(trace_space(recorder.clone()))).with_clock(Arc::new(Fixed(1_000))),
    );
    recorder.attach(&kernel);
    let spans = spans
        .into_iter()
        .map(|(span, parent, target, notes)| {
            RecordedSpan::from_event(&ikigai_core::TraceEvent {
                target,
                thread: String::new(),
                started: Some(ikigai_core::Time::from_millis(1_000)),
                ended: Some(ikigai_core::Time::from_millis(1_000)),
                cache_hit: false,
                span,
                parent,
                capability: None,
                notes,
            })
        })
        .collect();
    let id = "0123456789abcdef0123456789abcdef".to_string();
    recorder.insert(RecordedTrace::new(id.clone(), None, spans));
    (kernel, id)
}

fn note(k: &str, v: impl Into<String>) -> (String, String) {
    (k.to_string(), v.into())
}

fn setup(target: &str) -> (Arc<Kernel>, String) {
    let mut notes: Vec<_> = HIDDEN
        .iter()
        .map(|c| note("depends-on", format!("https://ikigai-rs.dev/ns/log#a{c}b")))
        .collect();
    notes.push(note("verb", "so\u{200d}urce\u{80}"));
    inserted(vec![(0, None, target.to_string(), notes)])
}

fn raw(face: &str) -> Option<char> {
    face.chars().find(|c| ikigai_log::is_hidden_char(*c))
}

/// Every triple of the trace's Turtle, which must parse.
fn triples(kernel: &Kernel, id: &str) -> Vec<(String, String, oxrdf::Term)> {
    let turtle = read(
        kernel,
        &format!("urn:log:trace:id:{id}"),
        Some("text/turtle"),
    );
    assert_eq!(raw(&turtle), None, "{turtle}");
    RdfParser::from_format(RdfFormat::Turtle)
        .for_slice(turtle.as_bytes())
        .map(|q| {
            let q = q.unwrap_or_else(|e| panic!("the Turtle must parse: {e}\n{turtle}"));
            (q.subject.to_string(), q.predicate.into_string(), q.object)
        })
        .collect()
}

fn links(triples: &[(String, String, oxrdf::Term)]) -> Vec<String> {
    triples
        .iter()
        .filter_map(|(_, _, o)| match o {
            oxrdf::Term::NamedNode(n) => Some(n.as_str().to_string()),
            _ => None,
        })
        .collect()
}

/// The round-seven reproduction: an IRI in the `log:` namespace holding a
/// hidden character must come back whole, written in full with the character
/// escaped. Fails if such an IRI is written as a prefixed name again.
#[test]
fn every_hidden_class_in_a_log_namespace_iri_parses_back_escaped() {
    let mut spans = vec![(0, None, "urn:test:spread".to_string(), Vec::new())];
    for (i, c) in HIDDEN.iter().enumerate() {
        spans.push((
            i as u64 + 1,
            Some(0),
            format!("urn:test:one:{i}"),
            vec![note(
                "depends-on",
                format!("https://ikigai-rs.dev/ns/log#a{c}b"),
            )],
        ));
    }
    let (kernel, id) = inserted(spans);
    let links = links(&triples(&kernel, &id));
    for c in HIDDEN {
        let want = format!("https://ikigai-rs.dev/ns/log#a{c}b");
        if matches!(c, '\u{80}' | '\u{9f}') {
            // A C1 control is no IRI code point (RFC 3987's ucschar starts at
            // U+00A0), so the Turtle leaves the note out as not a link; the
            // outline and the JSON still carry it, escaped.
            assert!(!links.contains(&want), "U+{:04X}: {links:?}", *c as u32);
        } else {
            assert!(
                links.contains(&want),
                "U+{:04X} not carried: {links:?}",
                *c as u32
            );
        }
    }
}

/// A caller's note that names the serializer's old stand-in is not rewritten
/// by an IRI that needs an escape (the round-eight reproduction).
#[test]
fn a_note_naming_a_stand_in_is_not_rewritten() {
    let hidden = "https://ikigai-rs.dev/ns/log#a\u{200d}b".to_string();
    let verb = "see <urn:x-hidden-iri:0> here".to_string();
    let (kernel, id) = inserted(vec![(
        0,
        None,
        "urn:test:collide".to_string(),
        vec![
            note("depends-on", hidden.clone()),
            note("verb", verb.clone()),
        ],
    )]);
    let all = triples(&kernel, &id);
    let verbs: Vec<_> = all
        .iter()
        .filter(|(_, p, _)| p == "https://ikigai-rs.dev/ns/log#verb")
        .map(|(_, _, o)| o.clone())
        .collect();
    assert_eq!(
        verbs,
        vec![oxrdf::Term::from(oxrdf::Literal::new_simple_literal(verb))],
        "{all:?}"
    );
    assert!(links(&all).contains(&hidden), "{all:?}");
}

/// A real link to the stand-in's name stays that link, beside an IRI that
/// needs an escape.
#[test]
fn a_link_naming_a_stand_in_is_not_rewritten() {
    let hidden = "https://ikigai-rs.dev/ns/log#a\u{200d}b".to_string();
    let (kernel, id) = inserted(vec![(
        0,
        None,
        "urn:test:collide".to_string(),
        vec![
            note("depends-on", hidden.clone()),
            note("depends-on", "urn:x-hidden-iri:0"),
        ],
    )]);
    let links = links(&triples(&kernel, &id));
    assert!(links.contains(&hidden), "{links:?}");
    assert!(
        links.contains(&"urn:x-hidden-iri:0".to_string()),
        "{links:?}"
    );
}

/// Fails if the escape is narrowed to U+202E alone, or removed from the set's
/// JSON, the trace's JSON or the outline.
#[test]
fn every_face_carries_every_hidden_class_escaped() {
    let (kernel, id) = setup("urn:test:hid\u{202e}den");
    let iri = format!("urn:log:trace:id:{id}");
    for (name, face) in [
        ("outline", read(&kernel, &iri, None)),
        ("json", read(&kernel, &iri, Some("application/json"))),
        ("turtle", read(&kernel, &iri, Some("text/turtle"))),
        ("set", read(&kernel, "urn:log:trace", None)),
        (
            "set json",
            read(&kernel, "urn:log:trace", Some("application/json")),
        ),
    ] {
        assert_eq!(raw(&face), None, "{name}: {face}");
    }
    let json = read(&kernel, &iri, Some("application/json"));
    assert!(json.contains("\\u202E"), "{json}");
    assert!(json.contains("so\\u200Durce\\u0080"), "{json}");
    let turtle = read(&kernel, &iri, Some("text/turtle"));
    assert!(turtle.contains("so\\u200Durce\\u0080"), "{turtle}");
    serde_json::from_str::<serde_json::Value>(&json).unwrap();
    let set = read(&kernel, "urn:log:trace", Some("application/json"));
    assert!(set.contains("\\u202E"), "{set}");
    serde_json::from_str::<serde_json::Value>(&set).unwrap();
    let outline = read(&kernel, &iri, None);
    assert!(outline.contains("so\\u{200d}urce\\u{80}"), "{outline}");
}
