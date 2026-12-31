//! Door tracing, step 2 (ledger #5116): the door line's `trace-id=`, `trace-span=`,
//! `trace-parent=`, `budget=` and `eval=` columns.
//!
//! Each test parses or transrepts what was written, as `tests/access.rs` does.
//! The previous release (0.15.1, from crates.io as `ikigai_log_prev`) stands in
//! for every older reader.

use std::sync::{Arc, Mutex};

use ikigai_core::{Clock, Time};
use ikigai_log::{
    to_triples, verify_segment, Access, AccessLog, Caller, ClosureSink, Credential, Entry, Header,
    Line, LogConfig, LogHandle, Options, Principal, Vocabulary, W3cContext, ACCESS_CLASS,
    BUDGET_KEY, EVAL_KEY, LOG_KEY_NS, LOG_NS, TRACE_ID_KEY, TRACE_PARENT_KEY, TRACE_SPAN_KEY,
};
use oxrdf::{NamedOrBlankNode, Term, Triple};

const T0: u64 = 1_700_000_000_000;
const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";

// The example ids of W3C Trace Context Level 1, section 3.2.
const TRACE_HEX: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT_HEX: &str = "00f067aa0ba902b7";
const SPAN_HEX: &str = "53995c3f42cd8ad8";

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    let mut out = [0; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn context() -> W3cContext {
    W3cContext {
        trace_id: bytes(TRACE_HEX),
        parent_id: bytes(PARENT_HEX),
        sampled: true,
    }
}

fn at(ms: u64) -> ikigai_log::Timestamp {
    ikigai_log::Timestamp::from_millis(ms)
}

struct Fixed(u64);

impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

struct Rig {
    handle: Arc<LogHandle>,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Rig {
    fn new() -> Rig {
        let config = LogConfig::default()
            .with_instance("bug:door-tracing")
            .with_level("info")
            .expect("a real level");
        let handle = Arc::new(LogHandle::new(None, None, config));
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        handle
            .open_with_sink(
                Vocabulary::shared_builtin(),
                at(T0),
                Box::new(ClosureSink(move |line: &str| {
                    sink.lock().unwrap().push(line.to_string())
                })),
            )
            .expect("the segment opens");
        Rig { handle, lines }
    }

    fn record(&self, access: Access) {
        AccessLog::new(Arc::clone(&self.handle), Arc::new(Fixed(T0)))
            .record(&access)
            .unwrap()
            .expect("it lands");
    }

    /// The closed segment's text.
    fn close(self) -> String {
        self.handle.close(at(T0 + 900)).unwrap();
        let mut out = self.lines.lock().unwrap().join("\n");
        out.push('\n');
        out
    }
}

/// The door lines in `text`, parsed back through the grammar.
fn door_lines(text: &str) -> Vec<Entry> {
    let (header, _) = Header::parse(text).expect("the header parses");
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('@') && !l.starts_with('#'))
        .filter_map(|l| match Line::parse(l, &header.prefixes) {
            Ok(Line::Entry(entry)) if entry.class == ACCESS_CLASS => Some(entry),
            Ok(_) => None,
            Err(e) => panic!("{l}\ndoes not parse: {e}"),
        })
        .collect()
}

fn alice() -> Caller {
    Caller::authenticated(
        Principal::new("urn:agent:alice").unwrap(),
        Credential::Passkey,
    )
}

/// A door line with all five new columns.
fn traced() -> Access {
    Access::new(at(T0 + 5), "urn:cms:page:home", "web", "GET", "ok", alice())
        .duration_ms(40)
        .wait_ms(3)
        .eval_ms(31)
        .budget_ms(5000)
        .trace(context(), bytes(SPAN_HEX))
}

fn segment_with_a_traced_line() -> String {
    let rig = Rig::new();
    rig.record(traced());
    rig.close()
}

/// The objects of `predicate` on `node`.
fn objects<'a>(triples: &'a [Triple], node: &str, predicate: &str) -> Vec<&'a Term> {
    triples
        .iter()
        .filter(|t| matches!(&t.subject, NamedOrBlankNode::NamedNode(n) if n.as_str() == node))
        .filter(|t| t.predicate.as_str() == predicate)
        .map(|t| &t.object)
        .collect()
}

fn access_node(triples: &[Triple]) -> String {
    let nodes: Vec<String> = triples
        .iter()
        .filter(|t| t.predicate.as_str() == "http://www.w3.org/1999/02/22-rdf-syntax-ns#type")
        .filter(|t| matches!(&t.object, Term::NamedNode(n) if n.as_str() == ACCESS_CLASS))
        .filter_map(|t| match &t.subject {
            NamedOrBlankNode::NamedNode(n) => Some(n.as_str().to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    nodes.into_iter().next().unwrap()
}

#[test]
fn the_new_columns_parse_and_transrept_as_log_properties() {
    let text = segment_with_a_traced_line();
    let line = &door_lines(&text)[0];
    assert_eq!(line.get(EVAL_KEY), Some("31"));
    assert_eq!(line.get(BUDGET_KEY), Some("5000"));
    assert_eq!(line.get(TRACE_ID_KEY), Some(TRACE_HEX));
    assert_eq!(line.get(TRACE_SPAN_KEY), Some(SPAN_HEX));
    assert_eq!(line.get(TRACE_PARENT_KEY), Some(PARENT_HEX));
    // The trace columns end the line, so a grep or a script that reads the
    // columns it knows sees the rest where they were.
    let keys: Vec<&str> = line.fields.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys[keys.len() - 3..],
        [TRACE_ID_KEY, TRACE_SPAN_KEY, TRACE_PARENT_KEY]
    );
    // Core's internal span columns are not written on a door line.
    assert_eq!(line.get("span"), None);
    assert_eq!(line.get("parent"), None);

    let report = verify_segment(&text, Vocabulary::builtin(), None);
    assert!(report.findings.is_empty(), "{:?}", report.findings);

    let triples = to_triples(&text, Vocabulary::builtin(), &Options::all()).unwrap();
    let node = access_node(&triples);
    let log = |term: &str| format!("{LOG_NS}{term}");
    assert!(
        objects(&triples, &node, &log("undeclaredKey")).is_empty(),
        "every column is declared: {:?}",
        objects(&triples, &node, &log("undeclaredKey"))
    );
    for (property, value, datatype) in [
        ("evalMs", "31", XSD_INTEGER),
        ("budgetMs", "5000", XSD_INTEGER),
        (
            "w3cTraceId",
            TRACE_HEX,
            "http://www.w3.org/2001/XMLSchema#string",
        ),
        (
            "w3cSpanId",
            SPAN_HEX,
            "http://www.w3.org/2001/XMLSchema#string",
        ),
        (
            "w3cParentId",
            PARENT_HEX,
            "http://www.w3.org/2001/XMLSchema#string",
        ),
    ] {
        let found = objects(&triples, &node, &log(property));
        assert_eq!(found.len(), 1, "log:{property}: {found:?}");
        assert!(
            matches!(found[0], Term::Literal(l)
                if l.value() == value && l.datatype().as_str() == datatype),
            "log:{property}: {:?}",
            found[0]
        );
    }
    // The W3C ids are never filed as core's internal spans, and no call-tree
    // edge is joined from the caller's parent id.
    for property in ["span", "parentSpan"] {
        assert!(
            objects(&triples, &node, &log(property)).is_empty(),
            "log:{property} on a door line"
        );
    }
    assert!(!triples
        .iter()
        .any(|t| t.predicate.as_str() == log("invoked")));
}

/// Why the columns are `trace-span=` and `trace-parent=`: `span=` and `parent=`
/// already mean core's internal `u64` spans, as integers, to this release and
/// to every older one. A W3C id written there would become an ill-typed
/// `log:span` in every reader, not an undeclared column.
#[test]
fn span_and_parent_were_already_core_spans_to_every_reader() {
    let current = Vocabulary::builtin();
    let previous = ikigai_log_prev::Vocabulary::builtin();
    for (key, property) in [("span", "span"), ("parent", "parentSpan")] {
        let now = current.key(key).expect("declared here");
        assert_eq!(now.property, format!("{LOG_NS}{property}"));
        assert_eq!(now.range.as_deref(), Some(XSD_INTEGER));
        let then = previous.key(key).expect("declared in 0.15.1");
        assert_eq!(then.property, format!("{LOG_NS}{property}"));
        assert_eq!(then.range.as_deref(), Some(XSD_INTEGER));
    }
    for ours in ["traceId", "trace"] {
        assert!(
            current.key(ours).is_none(),
            "`{ours}=` is left for a trace ikigai records"
        );
    }
    for key in [
        TRACE_ID_KEY,
        TRACE_SPAN_KEY,
        TRACE_PARENT_KEY,
        BUDGET_KEY,
        EVAL_KEY,
    ] {
        assert!(current.key(key).is_some(), "{key} is declared here");
        assert!(previous.key(key).is_none(), "{key} is new to 0.15.1");
    }
}

/// An older reader's behavior is unchanged: 0.15.1's own parser reads the new
/// line as ordinary `key=value` columns, its verifier finds the chain intact,
/// and its transreptor keeps every new column under `logkey:` with
/// `log:undeclaredKey`, never dropped and never guessed.
#[test]
fn an_older_reader_reads_the_new_columns_as_ordinary_columns() {
    let text = segment_with_a_traced_line();

    let (header, _) = ikigai_log_prev::Header::parse(&text).expect("0.15.1 reads the header");
    let parsed: Vec<ikigai_log_prev::Entry> = text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('@') && !l.starts_with('#'))
        .filter_map(
            |l| match ikigai_log_prev::Line::parse(l, &header.prefixes) {
                Ok(ikigai_log_prev::Line::Entry(e)) if e.class == ACCESS_CLASS => Some(e),
                Ok(_) => None,
                Err(e) => panic!("0.15.1 does not parse {l}: {e}"),
            },
        )
        .collect();
    assert_eq!(parsed.len(), 1);
    let ours = &door_lines(&text)[0];
    assert_eq!(parsed[0].fields, ours.fields, "the same columns, in order");

    let report =
        ikigai_log_prev::verify_segment(&text, ikigai_log_prev::Vocabulary::builtin(), None);
    assert!(report.findings.is_empty(), "{:?}", report.findings);

    let triples = ikigai_log_prev::to_triples(
        &text,
        ikigai_log_prev::Vocabulary::builtin(),
        &ikigai_log_prev::Options::all(),
    )
    .expect("0.15.1 transrepts it");
    let node = access_node(&triples);
    let undeclared: Vec<String> = objects(&triples, &node, &format!("{LOG_NS}undeclaredKey"))
        .into_iter()
        .map(|t| match t {
            Term::Literal(l) => l.value().to_string(),
            other => panic!("{other:?}"),
        })
        .collect();
    for (key, value) in [
        (EVAL_KEY, "31"),
        (BUDGET_KEY, "5000"),
        (TRACE_ID_KEY, TRACE_HEX),
        (TRACE_SPAN_KEY, SPAN_HEX),
        (TRACE_PARENT_KEY, PARENT_HEX),
    ] {
        assert!(undeclared.iter().any(|k| k == key), "{key}: {undeclared:?}");
        let found = objects(&triples, &node, &format!("{LOG_KEY_NS}{key}"));
        assert!(
            matches!(found[..], [Term::Literal(l)] if l.value() == value),
            "logkey:{key}: {found:?}"
        );
    }
    for property in ["span", "parentSpan"] {
        assert!(
            objects(&triples, &node, &format!("{LOG_NS}{property}")).is_empty(),
            "0.15.1 files no W3C id as log:{property}"
        );
    }
}

/// The never-written rules still hold: an anonymous caller's trace context is
/// never written, because a caller-chosen trace id would correlate one
/// person's requests, and an invalid context writes nothing.
#[test]
fn an_anonymous_or_invalid_context_writes_no_trace_column() {
    let rig = Rig::new();
    rig.record(
        Access::new(
            at(T0 + 1),
            "urn:cms:page:home",
            "web",
            "GET",
            "ok",
            Caller::Anonymous,
        )
        .budget_ms(5000)
        .trace(context(), bytes(SPAN_HEX)),
    );
    let zero_trace = W3cContext {
        trace_id: [0; 16],
        ..context()
    };
    let zero_parent = W3cContext {
        parent_id: [0; 8],
        ..context()
    };
    for (context, span) in [
        (zero_trace, bytes(SPAN_HEX)),
        (zero_parent, bytes(SPAN_HEX)),
        (context(), [0; 8]),
    ] {
        rig.record(
            Access::new(at(T0 + 2), "urn:cms:page:home", "web", "GET", "ok", alice())
                .trace(context, span),
        );
    }
    let text = rig.close();
    assert!(!text.contains(TRACE_HEX), "{text}");
    assert!(!text.contains(SPAN_HEX), "{text}");
    assert!(!text.contains(PARENT_HEX), "{text}");
    let lines = door_lines(&text);
    assert_eq!(lines.len(), 4);
    for line in &lines {
        for key in [TRACE_ID_KEY, TRACE_SPAN_KEY, TRACE_PARENT_KEY] {
            assert_eq!(line.get(key), None, "{line:?}");
        }
    }
    // What does not identify anyone is still written for an anonymous caller.
    assert_eq!(lines[0].get(BUDGET_KEY), Some("5000"));
    assert_eq!(
        lines[0].get(ikigai_log::PRINCIPAL_KEY),
        Some(ikigai_log::ANONYMOUS_PRINCIPAL)
    );
}

/// The ids are written whole, in lowercase hex, at their fixed widths: never
/// truncated, never widened, never a decimal.
#[test]
fn the_ids_are_fixed_width_lowercase_hex() {
    let context = W3cContext {
        trace_id: [0xAB; 16],
        parent_id: [0x01; 8],
        sampled: false,
    };
    let entry = Access::new(at(T0), "urn:cms:page:home", "web", "GET", "ok", alice())
        .trace(context, [0xFF; 8])
        .entry()
        .unwrap();
    assert_eq!(entry.get(TRACE_ID_KEY), Some("ab".repeat(16).as_str()));
    assert_eq!(entry.get(TRACE_SPAN_KEY), Some("ff".repeat(8).as_str()));
    assert_eq!(entry.get(TRACE_PARENT_KEY), Some("01".repeat(8).as_str()));
    // `sampled` decides export, not the record: an unsampled context is still
    // written, and the flag itself is not.
    assert_eq!(entry.fields.len(), 8, "{:?}", entry.fields);
}

/// The trace columns end the line even when it carries every optional column
/// before them, and a zero that was measured is written, not left out.
#[test]
fn the_trace_columns_follow_every_other_column() {
    let entry = Access::new(at(T0), "urn:cms:page:home", "web", "GET", "denied", alice())
        .eval_ms(0)
        .budget_ms(0)
        .argument("lang", "en")
        .needs("urn:cap:cms:read")
        .trace(context(), bytes(SPAN_HEX))
        .entry()
        .unwrap();
    let keys: Vec<&str> = entry.fields.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys[keys.len() - 5..],
        ["q", "needs", TRACE_ID_KEY, TRACE_SPAN_KEY, TRACE_PARENT_KEY]
    );
    assert_eq!(entry.get(EVAL_KEY), Some("0"));
    assert_eq!(entry.get(BUDGET_KEY), Some("0"));
}
