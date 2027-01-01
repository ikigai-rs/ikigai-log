//! Tests for the grammar and the vocabulary.
//!
//! Two claims carry most of the weight and are tested directly: that the term
//! table is DATA (an extension adds classes and keys with no code change), and
//! that one entry is one line (nothing rendered can contain a raw newline).

use std::collections::BTreeMap;

use crate::config::ConfigError;
use crate::line::{Entry, Header, Line, ParseError, Prev, Seal, Timestamp};
use crate::vocabulary::{Vocabulary, DEFAULT_MIN_LEVEL, ENTRY_CLASS, LOG_KEY_NS, LOG_NS};

fn log(term: &str) -> String {
    format!("{LOG_NS}{term}")
}

fn prefixes() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("log".to_string(), LOG_NS.to_string()),
        ("prov".to_string(), "http://www.w3.org/ns/prov#".to_string()),
    ])
}

fn rank(vocab: &Vocabulary, level: &str) -> i64 {
    vocab
        .rank(&log(level))
        .unwrap_or_else(|| panic!("level {level} has a rank"))
}

// =====================================================================================
// The vocabulary
// =====================================================================================

#[test]
fn the_embedded_vocabulary_parses_and_is_prov_rooted() {
    let vocab = Vocabulary::builtin();
    let entry = vocab.class(ENTRY_CLASS).expect("log:Entry is declared");
    assert!(
        entry
            .super_classes
            .contains(&"http://www.w3.org/ns/prov#Activity".to_string()),
        "log:Entry is a prov:Activity: {:?}",
        entry.super_classes
    );
    let segment = vocab
        .class(&log("Segment"))
        .expect("log:Segment is declared");
    assert!(
        segment
            .super_classes
            .contains(&"http://www.w3.org/ns/prov#Bundle".to_string()),
        "a segment is a prov:Bundle — PROV's own word for a named set of provenance descriptions"
    );
}

#[test]
fn the_ladder_is_ordered_and_always_sits_below_it() {
    let vocab = Vocabulary::builtin();
    let ladder = ["error", "warn", "info", "debug", "trace"];
    for pair in ladder.windows(2) {
        assert!(
            rank(vocab, pair[0]) < rank(vocab, pair[1]),
            "{} ranks below {}",
            pair[0],
            pair[1]
        );
    }
    assert!(
        rank(vocab, "always") < rank(vocab, "error"),
        "log:always ranks below every settable level, which is what makes the \
         always-land set arithmetic instead of a list in code"
    );
}

#[test]
fn the_dial_includes_what_the_vocabulary_says_it_includes() {
    let vocab = Vocabulary::builtin();
    let (info, debug, trace) = (
        rank(vocab, "info"),
        rank(vocab, "debug"),
        rank(vocab, "trace"),
    );

    assert!(
        !vocab.emits(&log("Resolution"), info),
        "info: no resolutions"
    );
    assert!(vocab.emits(&log("Resolution"), debug));

    assert!(
        !vocab.emits(&log("CacheHit"), debug),
        "debug: resolutions but not cache hits — the highest-volume, \
         lowest-information events sit at the top of the dial"
    );
    assert!(vocab.emits(&log("CacheHit"), trace));

    assert!(vocab.emits(&log("Message"), info));
    assert!(!vocab.emits(&log("Message"), rank(vocab, "warn")));
    assert!(
        vocab.emits(&log("Warning"), rank(vocab, "warn")),
        "severity is carried by subclass, so the class alone decides emission"
    );

    for always in [
        "Seal",
        "ChainBroken",
        "Rotation",
        "Tombstone",
        "Dropped",
        "LevelChange",
        "ConfigChange",
        "CapabilityDenied",
        "KeyChange",
        "ProcessStart",
        "ProcessStop",
    ] {
        assert!(
            vocab.emits(&log(always), rank(vocab, "error")),
            "{always} lands whatever the dial says: every legitimate source of \
             absence must leave a marker in the chain"
        );
    }
}

#[test]
fn the_key_table_types_its_values() {
    let vocab = Vocabulary::builtin();

    let cap = vocab.key("cap").expect("cap is declared");
    assert_eq!(cap.property, log("capability"));
    assert_eq!(
        cap.range.as_deref(),
        Some("http://www.w3.org/2000/01/rdf-schema#Resource"),
        "a capability column transrepts to an IRI, not a string — otherwise no \
         entry joins to any other entry"
    );

    let dur = vocab.key("dur").expect("dur is declared");
    assert_eq!(
        dur.range.as_deref(),
        Some("http://www.w3.org/2001/XMLSchema#integer")
    );

    assert_eq!(
        vocab.key("msg").map(|k| k.property.clone()),
        Some(log("text"))
    );
    assert!(
        vocab.key("nonesuch").is_none(),
        "an unclaimed key is not an error here — it lands losslessly and \
         flagged, so drift is measurable"
    );
}

#[test]
fn every_declared_key_types_its_range() {
    let vocab = Vocabulary::builtin();
    for key in vocab.keys() {
        assert!(
            key.range.is_some(),
            "{} has no rdfs:range, so the transreptor cannot type its value",
            key.key
        );
    }
}

#[test]
fn every_class_is_placeable_on_the_dial() {
    let vocab = Vocabulary::builtin();
    let structural = [
        log("Segment"),
        log("Instance"),
        log("Level"),
        log("Config"),
        log("Destination"),
        log("Cadence"),
        log("Retention"),
        log("RetentionPolicy"),
        log("CredentialKind"),
        log("Session"),
    ];
    for class in vocab.classes() {
        if structural.contains(&class.iri) {
            continue;
        }
        assert!(
            vocab.is_a(&class.iri, ENTRY_CLASS),
            "{} is neither an entry class nor a declared structural class",
            class.iri
        );
        let min = vocab.min_level(&class.iri).to_string();
        assert!(
            vocab.rank(&min).is_some(),
            "{} declares log:minLevel {min}, which no level defines",
            class.iri
        );
    }
}

#[test]
fn the_subject_column_is_refined_per_class_and_inherited() {
    let vocab = Vocabulary::builtin();
    assert_eq!(
        vocab.subject_predicate(&log("Resolution")),
        Some(log("resolved")).as_deref(),
        "a resolution's subject is what it resolved"
    );
    assert_eq!(
        vocab.subject_predicate(&log("CacheHit")),
        Some(log("resolved")).as_deref(),
        "and a cache hit inherits that reading from its superclass"
    );
    assert_eq!(
        vocab.subject_predicate(&log("ProcessStart")),
        Some("http://www.w3.org/ns/prov#wasAssociatedWith"),
        "a liveness event is about the agent it attributes to"
    );
}

#[test]
fn a_module_extends_the_table_without_touching_code() {
    // Exactly what a module ships: a subclass, a minimum, and its own keys.
    // Nothing in this crate knows these terms exist.
    let extension = r#"
        @prefix log:  <https://ikigai-rs.dev/ns/log#> .
        @prefix rdf:  <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
        @prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
        @prefix ex:   <https://example.org/sync#> .

        ex:SyncRun a rdfs:Class ;
            rdfs:subClassOf log:Entry ;
            log:minLevel log:warn ;
            log:subjectPredicate log:subject .

        ex:SyncFailed a rdfs:Class ;
            rdfs:subClassOf ex:SyncRun .

        ex:peer a rdf:Property ;
            log:keyName "peer" ;
            rdfs:range rdfs:Resource .
    "#;
    let mut vocab = Vocabulary::parse(crate::VOCABULARY_TTL).expect("builtin parses");
    vocab.extend(extension).expect("the extension parses");

    let warn = rank(&vocab, "warn");
    assert!(vocab.emits("https://example.org/sync#SyncRun", warn));
    assert!(
        !vocab.emits("https://example.org/sync#SyncRun", rank(&vocab, "error")),
        "the extension's own minimum is respected"
    );
    assert_eq!(
        vocab.min_level("https://example.org/sync#SyncFailed"),
        log("warn"),
        "a subclass that declares no minimum inherits its parent's"
    );
    assert!(
        vocab.is_a("https://example.org/sync#SyncFailed", ENTRY_CLASS),
        "and it is still an entry, two hops up"
    );

    let peer = vocab
        .key("peer")
        .expect("the extension's key is in the table");
    assert_eq!(peer.property, "https://example.org/sync#peer");
    assert_eq!(
        peer.range.as_deref(),
        Some("http://www.w3.org/2000/01/rdf-schema#Resource")
    );
}

#[test]
fn an_undeclared_class_still_lands_at_the_default() {
    let vocab = Vocabulary::builtin();
    assert_eq!(
        vocab.min_level("https://example.org/unknown#Thing"),
        DEFAULT_MIN_LEVEL,
        "a class nothing declares is visible at the day-to-day default rather \
         than silently invisible"
    );
}

// =====================================================================================
// Time
// =====================================================================================

#[test]
fn timestamps_are_fixed_width_utc_and_round_trip() {
    assert_eq!(
        Timestamp::from_millis(0).render(),
        "1970-01-01T00:00:00.000Z"
    );
    let stamp = Timestamp::parse("2026-08-23T09:14:22.031Z").expect("parses");
    assert_eq!(stamp.render(), "2026-08-23T09:14:22.031Z");
    // A leap day, and the day after it.
    for text in ["2024-02-29T23:59:59.999Z", "2024-03-01T00:00:00.000Z"] {
        assert_eq!(Timestamp::parse(text).expect("parses").render(), text);
    }
    // Lexical order is chronological order — the reason the column is fixed
    // width and always UTC.
    let mut rendered = [
        Timestamp::from_millis(2_000).render(),
        Timestamp::from_millis(1_000).render(),
        Timestamp::from_millis(1_500).render(),
    ];
    rendered.sort();
    assert_eq!(rendered[0], Timestamp::from_millis(1_000).render());
    assert_eq!(rendered[2], Timestamp::from_millis(2_000).render());
}

#[test]
fn impossible_and_loose_timestamps_are_refused() {
    for bad in [
        "2026-02-30T00:00:00.000Z", // no such day
        "2026-13-01T00:00:00.000Z", // no such month
        "2026-08-23T24:00:00.000Z", // no such hour
        "2026-08-23T09:14:22Z",     // no millis
        "2026-08-23T09:14:22.031",  // no zone
        "2026-08-23T09:14:22.031+01:00",
        "2026-8-23T09:14:22.031Z",
    ] {
        assert!(
            matches!(Timestamp::parse(bad), Err(ParseError::Timestamp(_))),
            "{bad} must not parse"
        );
    }
}

// =====================================================================================
// Entries
// =====================================================================================

#[test]
fn an_entry_round_trips_through_its_line() {
    let entry = Entry::new(
        Timestamp::parse("2026-08-23T09:14:22.031Z").unwrap(),
        log("Resolution"),
        "urn:calendar:today",
    )
    .with("worker", "ikigai-sched-2")
    .with("span", "7")
    .with("cap", "urn:cap:fs:read")
    .with("cap", "urn:cap:net:api.example.com");

    let line = entry.render(&prefixes()).expect("renders");
    assert_eq!(
        line,
        "2026-08-23T09:14:22.031Z log:Resolution urn:calendar:today \
         worker=ikigai-sched-2 span=7 cap=urn:cap:fs:read cap=urn:cap:net:api.example.com"
    );
    assert_eq!(Entry::parse(&line, &prefixes()).expect("parses"), entry);
    assert_eq!(
        entry.all("cap").collect::<Vec<_>>(),
        vec!["urn:cap:fs:read", "urn:cap:net:api.example.com"],
        "a repeated key is a repeated column: attenuation is multi-valued"
    );
}

#[test]
fn one_entry_is_one_line_whatever_the_payload() {
    let entry = Entry::new(
        Timestamp::from_millis(0),
        log("Error"),
        "urn:agent:calendar",
    )
    .with("msg", "sync failed:\n  connection refused\tafter 3 retries")
    .with("detail", r#"he said "no""#);

    let line = entry.render(&prefixes()).expect("renders");
    assert!(
        !line.contains('\n') && !line.contains('\r'),
        "a raw newline would break grep, the per-line hash chain, and any \
         rotation reasoning about a prefix of the file: {line}"
    );
    assert!(line.contains(r#"msg="sync failed:\n  connection refused\tafter 3 retries""#));
    assert_eq!(
        Entry::parse(&line, &prefixes()).expect("parses"),
        entry,
        "and the escapes come back as the characters they stood for"
    );
}

#[test]
fn a_class_from_an_unbound_vocabulary_still_renders() {
    let entry = Entry::new(
        Timestamp::from_millis(0),
        "https://example.org/sync#SyncRun",
        "urn:peer:plasma",
    );
    let line = entry.render(&prefixes()).expect("renders");
    assert!(
        line.contains("<https://example.org/sync#SyncRun>"),
        "the CURIE is a convenience for readers, not a constraint on what can \
         be logged: {line}"
    );
    assert_eq!(Entry::parse(&line, &prefixes()).expect("parses"), entry);
}

#[test]
fn columns_that_would_parse_back_as_something_else_are_refused() {
    let stamp = Timestamp::from_millis(0);

    // A subject that is not an IRI.
    let entry = Entry::new(stamp, log("Message"), "not an iri");
    assert!(entry.render(&prefixes()).is_err());

    // A key with a space in it would split into two columns on the way back.
    let entry = Entry::new(stamp, log("Message"), "urn:x:y").with("two words", "v");
    assert!(entry.render(&prefixes()).is_err());

    // A CURIE whose prefix the header never bound.
    assert!(matches!(
        Entry::parse("1970-01-01T00:00:00.000Z nope:Thing urn:x:y", &prefixes()),
        Err(ParseError::UnboundPrefix(_))
    ));

    // A subject column that is not an absolute IRI.
    assert!(matches!(
        Entry::parse("1970-01-01T00:00:00.000Z log:Message plain", &prefixes()),
        Err(ParseError::NotAnIri(_))
    ));

    // A trailing column that is not key=value.
    assert!(matches!(
        Entry::parse(
            "1970-01-01T00:00:00.000Z log:Message urn:x:y stray",
            &prefixes()
        ),
        Err(ParseError::Field(_))
    ));
}

// =====================================================================================
// Seals, headers, whole segments
// =====================================================================================

#[test]
fn a_seal_round_trips_signed_and_unsigned() {
    let sealed = Seal {
        first: 1,
        last: 42,
        hash: "sha256:4c1e".to_string(),
        signature: Some("sig:MEUCIQD".to_string()),
    };
    assert_eq!(sealed.render(), "#seal 1-42 sha256:4c1e sig:MEUCIQD");
    assert_eq!(Seal::parse(&sealed.render()).expect("parses"), sealed);

    let unsigned = Seal {
        signature: None,
        ..sealed
    };
    assert_eq!(
        Seal::parse(&unsigned.render()).expect("parses"),
        unsigned,
        "an unsigned seal still localizes tampering to a range"
    );
}

fn header() -> Header {
    Header {
        version: crate::FORMAT_VERSION,
        prefixes: prefixes(),
        name: "urn:log:bug:daemon:2026-08-23T09-00-00Z".to_string(),
        instance: "urn:ikigai:instance:bug:daemon".to_string(),
        level: log("info"),
        started: Timestamp::parse("2026-08-23T09:00:00.000Z").unwrap(),
        prev: Prev::Genesis,
    }
}

#[test]
fn a_header_round_trips_and_carries_the_chain_across_the_rotation() {
    let genesis = header();
    let text = genesis.render().expect("renders");
    assert!(text.contains("@prev     genesis"));
    let (parsed, offset) = Header::parse(&text).expect("parses");
    assert_eq!(parsed, genesis);
    assert_eq!(
        offset,
        text.len(),
        "the header block ends at the blank line"
    );

    let next = Header {
        prev: Prev::Seal("sha256:9f3a".to_string()),
        ..header()
    };
    let (parsed, _) = Header::parse(&next.render().expect("renders")).expect("parses");
    assert_eq!(
        parsed.prev,
        Prev::Seal("sha256:9f3a".to_string()),
        "without this link, rotation is the seam at which a whole file can be \
         replaced and nothing detects it"
    );
}

#[test]
fn an_incomplete_or_foreign_header_is_an_error_not_a_default() {
    let full = header().render().expect("renders");

    for directive in ["@name", "@instance", "@level", "@started", "@prev"] {
        let pruned: String = full
            .lines()
            .filter(|line| !line.starts_with(directive))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(
            Header::parse(&pruned).is_err(),
            "a missing {directive} must fail loudly: a level or a destination \
             that silently defaults is a hole nothing brackets"
        );
    }

    let wrong_version = full.replacen("v1", "v2", 1);
    assert!(matches!(
        Header::parse(&wrong_version),
        Err(ParseError::Version(_))
    ));

    assert!(
        Header::parse(&full.replacen("# ikigai-log v1\n", "", 1)).is_err(),
        "and a segment with no version line is not a segment"
    );
}

#[test]
fn a_whole_segment_reads_back_line_by_line() {
    let header = header();
    let entries = [
        Entry::new(
            Timestamp::parse("2026-08-23T09:00:00.000Z").unwrap(),
            log("ProcessStart"),
            "urn:ikigai:instance:bug:daemon",
        ),
        Entry::new(
            Timestamp::parse("2026-08-23T09:14:22.031Z").unwrap(),
            log("Message"),
            "urn:agent:calendar",
        )
        .with("msg", "sync started"),
    ];
    let seal = Seal {
        first: 1,
        last: 2,
        hash: "sha256:4c1e".to_string(),
        signature: None,
    };

    let mut file = header.render().expect("renders");
    for entry in &entries {
        file.push_str(&entry.render(&header.prefixes).expect("renders"));
        file.push('\n');
    }
    file.push_str(&seal.render());
    file.push('\n');

    let (parsed_header, offset) = Header::parse(&file).expect("header parses");
    assert_eq!(parsed_header, header);

    let body: Vec<Line> = file[offset..]
        .lines()
        .map(|line| Line::parse(line, &parsed_header.prefixes).expect("line parses"))
        .collect();
    assert_eq!(
        body,
        vec![
            Line::Entry(entries[0].clone()),
            Line::Entry(entries[1].clone()),
            Line::Seal(seal),
        ]
    );
}

#[test]
fn lines_are_classified_by_shape() {
    let p = prefixes();
    assert_eq!(Line::parse("   ", &p).unwrap(), Line::Blank);
    assert_eq!(
        Line::parse("# a note", &p).unwrap(),
        Line::Comment("a note".to_string()),
        "a seal reads as a comment to anything that does not know the format"
    );
    assert!(matches!(
        Line::parse("#seal 1-2 sha256:ab", &p).unwrap(),
        Line::Seal(_)
    ));
    assert_eq!(
        Line::parse("@name urn:log:x", &p).unwrap(),
        Line::Directive {
            name: "name".to_string(),
            value: "urn:log:x".to_string()
        }
    );
}

// =====================================================================================
// The writer
// =====================================================================================
//
// Hermetic by construction, not by redirection: every path below is either an
// explicit scratch directory or a caller-supplied sink, and every config home
// is passed in. Nothing here consults `$HOME`, so nothing can read or write the
// real `~/.ikigai` — and no test has to fight the process-global environment to
// stay honest about it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ikigai_core::{
    ArgRef, Capability, Clock, Endpoint, Error, Iri, Kernel, Representation, Request, Time, Verb,
};

use crate::config::{Destination, LogConfig, Patch};
use crate::endpoints::{LogHandle, CAP_CONFIG, CAP_READ, CAP_WRITE, CONFIG_IRI, WRITE_IRI};
use crate::vocabulary::{
    CONFIG_CHANGE_CLASS, LEVEL_CHANGE_CLASS, MESSAGE_CLASS, PROCESS_START_CLASS,
};
use crate::writer::{ClosureSink, WriteError, Writer};

/// A scratch directory that removes itself. No dev-dependency for two
/// directories, and no `$TMPDIR` collision between concurrent tests.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        // ⚠ The counter is not belt-and-braces over the nanoseconds: two tests
        // starting together really do read the same `SystemTime` — the clock's
        // resolution is coarser than its unit — and two fixtures sharing one
        // directory then share an instance name, which the writer disambiguates
        // rather than refusing. Seen in `tests/conformance.rs` on 2026-09-13,
        // in a suite that had passed for days.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ikigai-log-{}-{}-{}-{tag}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("the clock is after the epoch")
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Scratch(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, name: &str, contents: &str) {
        std::fs::write(self.0.join(name), contents).expect("scratch write");
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).expect("scratch read")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Lines captured from a writer, without a filesystem.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<String>>>);

impl Captured {
    fn sink(&self) -> Box<ClosureSink<impl FnMut(&str) + Send>> {
        let lines = self.0.clone();
        Box::new(ClosureSink(move |line: &str| {
            lines.lock().expect("captured").push(line.to_string())
        }))
    }

    fn text(&self) -> String {
        let lines = self.0.lock().expect("captured");
        let mut out = lines.join("\n");
        out.push('\n');
        out
    }
}

fn at(millis: u64) -> Timestamp {
    Timestamp::from_millis(millis)
}

fn config_at(level: &str) -> LogConfig {
    LogConfig::default()
        .with_instance("bug:test")
        .with_level(level)
        .expect("a level this vocabulary defines")
}

/// Open a writer onto a capture buffer at `level`, and hand back both.
fn writer_at(level: &str) -> (Writer, Captured) {
    let captured = Captured::default();
    let writer = Writer::open_with_sink(
        &config_at(level),
        Vocabulary::shared_builtin(),
        at(1_700_000_000_000),
        captured.sink(),
    )
    .expect("the segment opens");
    (writer, captured)
}

#[test]
fn a_written_segment_reparses_and_yields_back_what_went_in() {
    let (mut writer, captured) = writer_at("debug");
    writer
        .write(
            Entry::new(
                at(1_700_000_001_000),
                log("Resolution"),
                "urn:calendar:today",
            )
            .with("worker", "ikigai-sched-2")
            .with("dur", "12"),
        )
        .expect("the entry writes")
        .expect("and is not filtered");
    writer
        .write(
            Entry::new(at(1_700_000_002_000), MESSAGE_CLASS, "urn:agent:calendar")
                .with("msg", "sync started"),
        )
        .expect("the entry writes")
        .expect("and is not filtered");

    let text = captured.text();
    let (header, offset) = Header::parse(&text).expect("the header this writer wrote parses");
    assert_eq!(header.level, log("debug"));
    assert_eq!(header.instance, "urn:ikigai:instance:bug:test");
    assert_eq!(
        header.prev,
        Prev::Genesis,
        "the header carries the chain link explicitly — genesis is WRITTEN, so a \
         missing @prev is unambiguously an error rather than an ambiguous \
         \"maybe first\""
    );
    assert_eq!(header.started, at(1_700_000_000_000));

    let entries: Vec<Entry> = text[offset..]
        .lines()
        .map(|line| Line::parse(line, &header.prefixes).expect("every line parses"))
        .filter_map(|line| match line {
            Line::Entry(entry) => Some(entry),
            _ => None,
        })
        .collect();

    // The liveness marker the writer laid down first, then the two entries.
    assert_eq!(entries.len(), 3, "{entries:#?}");
    assert_eq!(entries[0].class, PROCESS_START_CLASS);
    assert_eq!(entries[0].get("seq"), Some("1"));
    assert_eq!(entries[1].class, log("Resolution"));
    assert_eq!(entries[1].subject, "urn:calendar:today");
    assert_eq!(
        entries[1].get("seq"),
        Some("2"),
        "seq is written EXPLICITLY"
    );
    assert_eq!(entries[1].get("worker"), Some("ikigai-sched-2"));
    assert_eq!(entries[1].get("dur"), Some("12"));
    assert_eq!(entries[2].get("msg"), Some("sync started"));
}

#[test]
fn the_level_dial_excludes_resolutions_at_info_and_never_the_always_land_set() {
    let (mut info, captured) = writer_at("info");
    assert!(!info.emits(&log("Resolution")), "no resolutions at info");
    assert!(!info.emits(&log("CacheHit")), "and certainly no cache hits");
    assert!(info.emits(MESSAGE_CLASS));
    let filtered = info
        .write(Entry::new(at(1), log("Resolution"), "urn:calendar:today"))
        .expect("a filtered entry is not an error");
    assert_eq!(filtered, None);
    assert!(
        !captured.text().contains("Resolution"),
        "and nothing reached the file"
    );

    // At the bottom of the dial, every always-land class still lands: rank -1
    // sorts below every settable level, so the set needs no list in code.
    let (mut error, captured) = writer_at("error");
    for class in [
        "ProcessStart",
        "ProcessStop",
        "ConfigChange",
        "LevelChange",
        "LevelChangeRejected",
        "Rotation",
        "Seal",
        "ChainBroken",
        "Tombstone",
        "Dropped",
        "CapabilityDenied",
        "KeyChange",
    ] {
        assert!(
            error.emits(&log(class)),
            "log:{class} lands at every level or the chain blesses a hole"
        );
        error
            .write(Entry::new(at(2), log(class), "urn:log:test"))
            .expect("it writes")
            .unwrap_or_else(|| panic!("log:{class} must not be filtered"));
    }
    assert!(!error.emits(MESSAGE_CLASS), "but ordinary prose does not");
    let text = captured.text();
    for class in ["ProcessStart", "Dropped", "CapabilityDenied"] {
        assert!(text.contains(&format!("log:{class}")), "{text}");
    }
}

#[test]
fn a_level_the_vocabulary_does_not_define_fails_at_open() {
    let mut config = config_at("info");
    // Shape-valid, so the config layer accepts it — and meaningless, so the
    // writer must not.
    config.level = log("verbose");
    let opened = Writer::open_with_sink(
        &config,
        Vocabulary::shared_builtin(),
        at(0),
        Captured::default().sink(),
    );
    match opened
        .err()
        .expect("a level nothing can place on the dial is a hard stop")
    {
        WriteError::UnknownLevel { level, known } => {
            assert_eq!(level, log("verbose"));
            assert!(known.contains(&log("info")), "{known:?}");
        }
        other => panic!("expected UnknownLevel, got {other}"),
    }
}

#[test]
fn prose_with_a_newline_survives_escaped_on_one_line() {
    let (mut writer, captured) = writer_at("info");
    writer
        .write(
            Entry::new(at(3), MESSAGE_CLASS, "urn:agent:calendar")
                .with("msg", "first\nsecond\ttabbed"),
        )
        .expect("it writes")
        .expect("and is not filtered");
    let text = captured.text();
    assert!(text.contains(r#"msg="first\nsecond\ttabbed""#), "{text}");

    let (header, offset) = Header::parse(&text).expect("header");
    let entries: Vec<Entry> = text[offset..]
        .lines()
        .filter_map(|line| match Line::parse(line, &header.prefixes) {
            Ok(Line::Entry(entry)) => Some(entry),
            _ => None,
        })
        .collect();
    assert_eq!(
        entries.last().expect("the message").get("msg"),
        Some("first\nsecond\ttabbed"),
        "one entry is one line on the way out AND the way back"
    );
}

#[test]
fn the_file_destination_writes_a_segment_and_a_second_process_does_not_interleave() {
    let scratch = Scratch::new("segments");
    let config = LogConfig::default()
        .with_destination(Destination::File)
        .with_directory(scratch.path())
        .with_instance("serve");

    let first = Writer::open(&config, Vocabulary::shared_builtin(), at(1_700_000_000_000))
        .expect("the first segment opens")
        .expect("a file destination is a writer");
    assert_eq!(first.instance(), "urn:ikigai:instance:serve");
    assert!(
        first.configured_instance().is_none(),
        "no disambiguation yet"
    );
    assert_eq!(
        first.segment(),
        "urn:log:serve:2023-11-14T22-13-20Z",
        "the segment IRI carries the instant, so two runs of one name stay apart"
    );

    // The same name, in the same process, while the first writer still holds
    // the lock: this is what a second `ikigai serve` looks like from here. It
    // does NOT refuse — a logging subsystem that takes out the second server on
    // the box is backwards — it disambiguates, and it records that it did.
    let second = Writer::open(&config, Vocabulary::shared_builtin(), at(1_700_000_060_000))
        .expect("the second segment opens too")
        .expect("a writer");
    assert_ne!(second.instance(), first.instance());
    assert!(
        second
            .instance()
            .ends_with(&format!("-{}", std::process::id())),
        "the pid is the token: unique among LIVE processes, and it points at one"
    );
    assert_eq!(
        second.configured_instance(),
        Some("urn:ikigai:instance:serve"),
        "what was asked for is in the record, not lost"
    );
    assert_ne!(second.path(), first.path(), "two names, two files");

    let text = std::fs::read_to_string(first.path().expect("a file")).expect("the segment");
    let (header, offset) = Header::parse(&text).expect("the header parses");
    assert_eq!(header.name, first.segment());
    let start = text[offset..]
        .lines()
        .find_map(|line| match Line::parse(line, &header.prefixes) {
            Ok(Line::Entry(entry)) if entry.class == PROCESS_START_CLASS => Some(entry),
            _ => None,
        })
        .expect("every segment opens with liveness");
    assert_eq!(
        start.get("pid"),
        Some(std::process::id().to_string()).as_deref()
    );

    let second_text =
        std::fs::read_to_string(second.path().expect("a file")).expect("the second segment");
    let (_, second_offset) = Header::parse(&second_text).expect("header");
    assert!(
        second_text[second_offset..].contains("configured=urn:ikigai:instance:serve"),
        "{second_text}"
    );
}

#[test]
fn an_orderly_close_writes_a_stop_marker_and_a_drop_does_not() {
    let (writer, captured) = writer_at("error");
    writer.close(at(9)).expect("the close writes");
    assert!(
        captured.text().contains("log:ProcessStop"),
        "{}",
        captured.text()
    );

    let (writer, captured) = writer_at("error");
    drop(writer);
    assert!(
        !captured.text().contains("log:ProcessStop"),
        "a segment that ends without one ended because the process DIED — which \
         is exactly what the absence query will want to see"
    );
}

// =====================================================================================
// The layered config
// =====================================================================================

#[test]
fn no_files_at_all_is_the_host_defaults_not_an_error() {
    let home = Scratch::new("empty-config");
    let base = LogConfig::default().with_destination(Destination::Console);
    let effective = crate::load::complete_in(home.path(), Some("serve"), base.clone())
        .expect("an absent file is a layer that states nothing");
    assert_eq!(effective.destination, Destination::Console);
    assert_eq!(effective.level, log("info"));
    assert!(effective.layers.is_empty());
}

#[test]
fn the_app_layer_overrides_the_shared_one_key_wise() {
    let home = Scratch::new("layered-config");
    home.write("log.toml", "level = \"debug\"\ndestination = \"file\"\n");
    home.write("serve.log.toml", "instance = \"bug:serve\"\n");

    let effective = crate::load::complete_in(home.path(), Some("serve"), LogConfig::default())
        .expect("both layers parse");
    assert_eq!(effective.instance, "urn:ikigai:instance:bug:serve");
    assert_eq!(effective.level, log("debug"), "the shared level SURVIVES");
    assert_eq!(effective.destination, Destination::File);
    assert_eq!(effective.layers.len(), 2);

    // Another application sees the shared file only.
    let other = crate::load::complete_in(home.path(), Some("web"), LogConfig::default())
        .expect("the shared layer parses");
    assert_eq!(other.instance, "urn:ikigai:instance:repl");
    assert_eq!(other.level, log("debug"));
    assert_eq!(other.layers.len(), 1);
}

#[test]
fn a_present_but_wrong_key_fails_loudly_and_names_itself() {
    let home = Scratch::new("bad-config");
    home.write("log.toml", "destination = \"flie\"\n");
    let error = crate::load::complete_in(home.path(), None, LogConfig::default())
        .expect_err("a typo that silently does nothing is the defect this prevents");
    assert!(matches!(error, ConfigError::Parse { .. }), "{error:?}");

    let home = Scratch::new("unknown-key");
    home.write("log.toml", "levle = \"debug\"\n");
    assert!(
        crate::load::complete_in(home.path(), None, LogConfig::default()).is_err(),
        "an unknown key is the same defect as a misspelled value"
    );

    let home = Scratch::new("bad-level");
    home.write("log.toml", "level = \"not a level\"\n");
    let error = crate::load::complete_in(home.path(), None, LogConfig::default())
        .expect_err("a level that is not even IRI-shaped stops at the layer");
    assert!(
        matches!(error, ConfigError::BadValue { key: "level", .. }),
        "{error:?}"
    );
}

#[test]
fn the_threads_name_every_candidate_including_the_ones_not_created_yet() {
    let threads = crate::load::threads_in(Path::new("/cfg/ikigai"), Some("serve"));
    assert_eq!(
        threads,
        vec![
            "urn:file:/cfg/ikigai/log.toml".to_string(),
            "urn:file:/cfg/ikigai/serve.log.toml".to_string(),
        ],
        "a config that named only the files it READ would never notice an \
         override being created"
    );
}

// =====================================================================================
// The endpoints
// =====================================================================================

/// A clock that does not move — the only kind a test should reason against.
struct Fixed(u64);

impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

/// A kernel over the log's own space, with a fixed clock. Entries are stamped
/// from the KERNEL's clock and nowhere else — a caller-supplied timestamp would
/// be a forgery surface on a record whose whole value is that it can be trusted.
fn kernel(handle: Arc<LogHandle>) -> Kernel {
    Kernel::new(Arc::new(crate::endpoints::space(handle)))
        .with_clock(Arc::new(Fixed(1_700_000_000_000)))
}

fn sink_request(iri: &str, args: &[(&str, &str)]) -> Request {
    let mut request = Request::new(Verb::Sink, Iri::parse(iri).expect("a valid IRI"));
    for (name, value) in args {
        request = request.with_arg(*name, ArgRef::Inline(value.as_bytes().to_vec()));
    }
    request
}

fn text(repr: &Representation) -> String {
    String::from_utf8(repr.bytes.to_vec()).expect("utf-8")
}

/// A handle with a segment open onto a capture buffer.
fn open_handle(home: &Path, app: Option<&str>, level: &str) -> (Arc<LogHandle>, Captured) {
    let config = crate::load::complete_in(
        home,
        app,
        LogConfig::default()
            .with_instance("bug:test")
            .with_level(level)
            .expect("a real level"),
    )
    .expect("the layers parse");
    let handle = Arc::new(LogHandle::new(
        Some(home.to_path_buf()),
        app.map(str::to_string),
        config,
    ));
    let captured = Captured::default();
    handle
        .open_with_sink(
            Vocabulary::shared_builtin(),
            at(1_700_000_000_000),
            captured.sink(),
        )
        .expect("the segment opens");
    (handle, captured)
}

#[test]
fn binding_the_endpoints_starts_nothing() {
    let home = Scratch::new("closed");
    let handle = Arc::new(LogHandle::new(
        Some(home.path().to_path_buf()),
        None,
        LogConfig::default(),
    ));
    let _space = crate::endpoints::space(handle.clone());
    assert!(
        !handle.is_open(),
        "the module cannot judge what it is inside; the HOST decides who logs"
    );

    // And a write against a closed log says so rather than pretending.
    let kernel = kernel(handle);
    let repr = futures::executor::block_on(kernel.issue(
        sink_request(WRITE_IRI, &[("msg", "nothing to see")]),
        &Capability::root(),
    ))
    .expect("a closed log is not an error");
    assert!(text(&repr).starts_with("closed:"), "{}", text(&repr));
}

#[test]
fn the_convenience_write_normalizes_to_log_message() {
    let home = Scratch::new("convenience");
    let (handle, captured) = open_handle(home.path(), None, "info");
    let kernel = kernel(handle);

    // Piped content, no class, no subject — the whole convenience path.
    let repr = futures::executor::block_on(kernel.issue(
        sink_request(WRITE_IRI, &[("content", "sync started\nand continued")]),
        &Capability::root(),
    ))
    .expect("the write lands");
    assert!(
        text(&repr).starts_with("urn:log:bug:test:"),
        "the entry's IRI comes back, so it pipes: {}",
        text(&repr)
    );

    let written = captured.text();
    assert!(written.contains("log:Message"), "{written}");
    assert!(
        written.contains(r#"msg="sync started\nand continued""#),
        "prose survives a newline ESCAPED, on one line: {written}"
    );
    assert!(
        written.contains("urn:ikigai:instance:bug:test"),
        "an entry with no stated subject is about the process that wrote it"
    );
    assert_eq!(
        written
            .lines()
            .filter(|l| l.contains("log:Message"))
            .count(),
        1,
        "one entry is one line"
    );
    assert!(
        !written.contains("level="),
        "severity is carried by SUBCLASS, never by a level= column"
    );
}

#[test]
fn the_typed_write_takes_its_fields_in_the_lines_own_tail_syntax() {
    let home = Scratch::new("typed");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let kernel = kernel(handle);

    futures::executor::block_on(kernel.issue(
        sink_request(
            WRITE_IRI,
            &[
                ("class", "log:Resolution"),
                ("subject", "urn:calendar:today"),
                // `cap=` is the kernel's column and the door refuses it (ledger
                // #904); a repeated key is shown with one a caller owns.
                ("fields", r#"span=7 dur=12 tag=fs tag=net msg="two words""#),
            ],
        ),
        &Capability::root(),
    ))
    .expect("the write lands");

    let written = captured.text();
    let (header, offset) = Header::parse(&written).expect("header");
    let entry = written[offset..]
        .lines()
        .find_map(|line| match Line::parse(line, &header.prefixes) {
            Ok(Line::Entry(entry)) if entry.class == log("Resolution") => Some(entry),
            _ => None,
        })
        .expect("the resolution");
    assert_eq!(entry.get("span"), Some("7"));
    assert_eq!(entry.get("dur"), Some("12"));
    assert_eq!(
        entry.all("tag").collect::<Vec<_>>(),
        vec!["fs", "net"],
        "a repeated key is a list, in written order"
    );
    assert_eq!(
        entry.get("msg"),
        Some("two words"),
        "the same scanner as the file, so quoting behaves identically"
    );
}

#[test]
fn a_write_without_the_capability_is_denied_before_the_endpoint_is_entered() {
    let home = Scratch::new("denied");
    let (handle, captured) = open_handle(home.path(), None, "error");
    let kernel = kernel(handle.clone());

    let error = futures::executor::block_on(kernel.issue(
        sink_request(WRITE_IRI, &[("msg", "forged")]),
        &Capability::scoped(["urn:cap:something:else"]),
    ))
    .expect_err("a forged entry is the threat this gate exists for");
    assert!(matches!(error, Error::Denied(_)), "{error:?}");
    assert!(
        !captured.text().contains("forged"),
        "and the payload does not land"
    );

    // ★ The kernel refuses BEFORE dispatch (core 0.1.49 onward), so the entry
    // that would record the refusal is written by the action that was refused —
    // and never runs. With NO TRACER INSTALLED the refusal therefore reaches no
    // observer in this process at all, which is what this asserts; core 0.1.62
    // grew the seam that closes it, and
    // `the_kernel_reports_a_refusal_the_denied_action_could_never_write` is the
    // same scenario with a `LogTracer` in place.
    assert!(
        !captured.text().contains("log:CapabilityDenied"),
        "without a tracer there is no observer the kernel can report to: {}",
        captured.text()
    );

    // The door a host still has for a refusal the KERNEL never saw — a module's
    // own runtime gate above the declared floor.
    handle
        .record_denial(at(1_700_000_000_500), CAP_WRITE, "appending a log entry")
        .expect("a refused authority is a security fact, so it lands at EVERY level");
    let written = captured.text();
    assert!(written.contains("log:CapabilityDenied"), "{written}");
    assert!(
        written.contains(&format!("denied={CAP_WRITE}")),
        "{written}"
    );

    // The declared requirement and the enforced one are the same string.
    let described =
        crate::endpoints::write(Arc::new(LogHandle::new(None, None, LogConfig::default())))
            .describe();
    let sink = described
        .action_specs()
        .into_iter()
        .find(|a| a.verb == Verb::Sink)
        .expect("a Sink action");
    assert_eq!(sink.requires, vec![CAP_WRITE.to_string()]);
}

#[test]
fn the_config_source_serves_the_effective_config_and_whether_a_segment_is_open() {
    let home = Scratch::new("config-source");
    home.write("log.toml", "level = \"debug\"\n");
    let (handle, _captured) = open_handle(home.path(), None, "info");
    let kernel = kernel(handle);

    let plain = futures::executor::block_on(kernel.issue(
        Request::new(Verb::Source, Iri::parse(CONFIG_IRI).expect("iri")),
        &Capability::scoped([CAP_READ]),
    ))
    .expect("the read lands");
    let body = text(&plain);
    assert!(body.contains("level = \"debug\""), "{body}");
    assert!(body.contains("# open = true"), "{body}");
    assert!(body.contains("# segment = urn:log:bug:test:"), "{body}");
    assert!(
        Patch::parse(&body, None).is_ok(),
        "the plain face round-trips as a config file — the live state is comments: {body}"
    );

    let turtle = futures::executor::block_on(
        kernel.issue(
            Request::new(Verb::Source, Iri::parse(CONFIG_IRI).expect("iri"))
                .with_arg("as", ArgRef::Inline(b"text/turtle".to_vec())),
            &Capability::scoped([CAP_READ]),
        ),
    )
    .expect("the graph face lands");
    let graph = text(&turtle);
    assert!(graph.contains("a log:Config"), "{graph}");
    assert!(
        graph.contains("log:currentSegment <urn:log:bug:test:"),
        "{graph}"
    );
    assert!(!graph.contains("[]"), "skolemized; no blank nodes: {graph}");

    // Reading where the log lives is itself gated.
    let denied = futures::executor::block_on(kernel.issue(
        Request::new(Verb::Source, Iri::parse(CONFIG_IRI).expect("iri")),
        &Capability::scoped([CAP_WRITE]),
    ))
    .expect_err("a write grant is not a read grant");
    assert!(matches!(denied, Error::Denied(_)), "{denied:?}");
}

#[test]
fn a_config_write_lands_its_always_land_entry_at_every_level_and_persists() {
    // `error` is the bottom of the dial: if the bracket lands here it lands
    // everywhere, which is the whole point of log:always.
    let home = Scratch::new("config-sink");
    let (handle, captured) = open_handle(home.path(), Some("serve"), "error");
    let kernel = kernel(handle.clone());

    let repr = futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("level", "debug"), ("destination", "file")]),
        &Capability::scoped([CAP_CONFIG]),
    ))
    .expect("the change lands");
    let body = text(&repr);
    assert!(
        body.contains("serve.log.toml"),
        "the file it touched: {body}"
    );
    assert!(
        body.contains("level: effective at the next segment")
            && body.contains("destination: effective at the next process start"),
        "a segment's level is fixed for its life, and a rotation stays where its \
         writer is: {body}"
    );

    // Persisted to the HIGHEST-precedence layer, or the change could be
    // silently overridden by a file the writer never mentioned.
    let written = home.read("serve.log.toml");
    assert!(written.contains("level = \"debug\""), "{written}");
    assert!(written.contains("destination = \"file\""), "{written}");

    // And in memory, for the next segment.
    assert_eq!(handle.config().level, log("debug"));
    assert_eq!(handle.config().destination, Destination::File);

    let log_text = captured.text();
    let (header, offset) = Header::parse(&log_text).expect("header");
    assert_eq!(
        header.level,
        log("error"),
        "the OPEN segment keeps its level"
    );
    let entries: Vec<Entry> = log_text[offset..]
        .lines()
        .filter_map(|line| match Line::parse(line, &header.prefixes) {
            Ok(Line::Entry(entry)) => Some(entry),
            _ => None,
        })
        .collect();
    let level_change = entries
        .iter()
        .find(|e| e.class == LEVEL_CHANGE_CLASS)
        .expect("a level change brackets the hole it creates");
    assert_eq!(level_change.get("from"), Some(log("error")).as_deref());
    assert_eq!(level_change.get("to"), Some(log("debug")).as_deref());
    assert_eq!(level_change.get("effective"), Some("next-segment"));
    let config_change = entries
        .iter()
        .find(|e| e.class == CONFIG_CHANGE_CLASS)
        .expect("a destination change matters MORE than a level change");
    assert_eq!(config_change.get("key"), Some("destination"));

    // A change nobody is entitled to make does not touch the file.
    let error = futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("level", "trace")]),
        &Capability::scoped([CAP_READ]),
    ))
    .expect_err("reading the config is not changing it");
    assert!(matches!(error, Error::Denied(_)), "{error:?}");
    assert!(
        !home.read("serve.log.toml").contains("trace"),
        "a denied change is not a change"
    );
}

#[test]
fn a_level_the_config_write_cannot_parse_is_rejected_and_the_rejection_lands() {
    let home = Scratch::new("rejected");
    let (handle, captured) = open_handle(home.path(), None, "error");
    let kernel = kernel(handle);

    let error = futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("level", "not a level")]),
        &Capability::scoped([CAP_CONFIG]),
    ))
    .expect_err("a level that is not even IRI-shaped is refused");
    assert!(
        matches!(error, Error::InvalidArgument { ref name, .. } if name == "level"),
        "{error:?}"
    );
    assert!(
        captured.text().contains("log:LevelChangeRejected"),
        "the evidence that the change did NOT take: {}",
        captured.text()
    );
    assert!(
        !home.path().join("log.toml").exists(),
        "and nothing was written"
    );
}

// ----- The content door (ledger #156) -------------------------------------------------
//
// The engine lands a pipe — and a top-level `sink`'s body — in `content`, by name,
// for every Sink. Before this door `urn:log:config` read only named scalars, so
// `cat serve.log.toml | sink urn:log:config` reached it as an argument nothing read
// and was refused as if nothing had been said.

#[test]
fn a_piped_layer_file_is_a_config_write() {
    let home = Scratch::new("config-content");
    let (handle, captured) = open_handle(home.path(), None, "error");
    let kernel = kernel(handle.clone());

    let repr = futures::executor::block_on(kernel.issue(
        sink_request(
            CONFIG_IRI,
            &[(
                "content",
                "level = \"debug\"\ndestination = \"file\"\n\n[seal]\nevery_entries = 7\n",
            )],
        ),
        &Capability::scoped([CAP_CONFIG]),
    ))
    .expect("a layer file is a config write");
    let body = text(&repr);
    assert!(
        body.contains("level: effective at the next segment")
            && body.contains("destination: effective at the next process start")
            && body.contains("seal.every_entries: effective at the next segment"),
        "every key the body stated is reported: {body}"
    );

    // Persisted, in the same file and the same spelling a named-argument write
    // produces — the body is a layer, so it lands as one.
    let written = home.read("log.toml");
    assert!(written.contains("level = \"debug\""), "{written}");
    assert!(written.contains("destination = \"file\""), "{written}");
    assert!(written.contains("[seal]\nevery_entries = 7\n"), "{written}");

    assert_eq!(handle.config().level, log("debug"));
    assert_eq!(handle.config().destination, Destination::File);
    assert_eq!(handle.policies().0.every_entries, 7);

    // And recorded like any other config write: the door is a different intake,
    // not a quieter one.
    let text = captured.text();
    assert!(text.contains("log:LevelChange"), "{text}");
    assert!(text.contains("key=destination"), "{text}");
    assert!(text.contains("key=seal.every_entries"), "{text}");
}

#[test]
fn named_arguments_win_over_the_body_key_wise_even_inside_a_table() {
    let home = Scratch::new("config-content-overlay");
    let (handle, _captured) = open_handle(home.path(), None, "error");
    let kernel = kernel(handle.clone());

    futures::executor::block_on(kernel.issue(
        sink_request(
            CONFIG_IRI,
            &[
                (
                    "content",
                    "level = \"debug\"\ndestination = \"console\"\n\n\
                     [seal]\nevery_entries = 5\nevery_millis = 100\n",
                ),
                ("level", "warn"),
                ("seal_every_millis", "200"),
            ],
        ),
        &Capability::scoped([CAP_CONFIG]),
    ))
    .expect("the body and the arguments compose");

    let config = handle.config();
    assert_eq!(config.level, log("warn"), "the named argument wins");
    assert_eq!(
        config.destination,
        Destination::Console,
        "and a key it is silent about survives from the body"
    );
    let (seals, _) = handle.policies();
    assert_eq!(
        (seals.every_entries, seals.every_millis),
        (5, 200),
        "key-wise inside [seal]: one bound from each, not the last table wholesale"
    );
    let written = home.read("log.toml");
    assert!(written.contains("level = \"warn\""), "{written}");
    assert!(!written.contains("debug"), "{written}");
}

#[test]
fn a_body_that_is_not_a_layer_is_refused_by_name_and_nothing_is_written() {
    let home = Scratch::new("config-content-bad");
    let (handle, captured) = open_handle(home.path(), None, "error");
    let kernel = kernel(handle.clone());

    for (body, says) in [
        // Not TOML at all — what a stray `echo debug | sink …` delivers.
        ("debug\n", "layer"),
        // A key the schema does not define: `deny_unknown_fields`, the same rule
        // that makes a typo in log.toml loud.
        ("levle = \"debug\"\n", "levle"),
        // Present and wrong, judged by the rule a config file is judged by —
        // even though a named argument would have stated the dial.
        ("[seal]\nevery_entries = 0\n", "seal.every_entries"),
    ] {
        let error = futures::executor::block_on(kernel.issue(
            sink_request(CONFIG_IRI, &[("content", body), ("level", "info")]),
            &Capability::scoped([CAP_CONFIG]),
        ))
        .expect_err("a body that is not a layer is refused");
        match &error {
            Error::InvalidArgument { name, detail } => {
                assert_eq!(name, "content", "{error:?}");
                assert!(detail.contains(says), "{body:?}: {detail}");
            }
            other => panic!("{body:?}: expected InvalidArgument, got {other:?}"),
        }
    }
    assert!(
        !home.path().join("log.toml").exists(),
        "a refused body writes nothing"
    );
    assert_eq!(handle.config().level, log("error"), "and changes nothing");

    // A level the vocabulary does not place on the dial is refused by the same
    // check a named `level=` meets, and the rejection lands the same way.
    let error = futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("content", "level = \"log:chatty\"\n")]),
        &Capability::scoped([CAP_CONFIG]),
    ))
    .expect_err("a level this vocabulary does not define");
    assert!(
        matches!(&error, Error::InvalidArgument { name, detail }
            if name == "content" && detail.contains("not a level this vocabulary defines")),
        "{error:?}"
    );
    assert!(
        captured.text().contains("log:LevelChangeRejected"),
        "{}",
        captured.text()
    );
    assert!(!home.path().join("log.toml").exists());

    // And a body that is not even IRI-shaped where a level goes lands the
    // rejection too: the evidence does not depend on which door was used.
    let before = captured.text().matches("log:LevelChangeRejected").count();
    futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("content", "level = \"not a level\"\n")]),
        &Capability::scoped([CAP_CONFIG]),
    ))
    .expect_err("not a level at all");
    assert_eq!(
        captured.text().matches("log:LevelChangeRejected").count(),
        before + 1,
        "{}",
        captured.text()
    );
}

#[test]
fn a_refused_config_write_names_the_input_that_stated_the_bad_value() {
    // Ledger #1070: every validation failure used to come back blaming
    // `cadence`, whichever input carried it, so a caller (and an agent reading
    // the error) was sent to fix an argument it had not passed. Each refusal
    // names the door the bad value came through, and the detail keeps the
    // dotted config spelling, which is the line an operator edits.
    let home = Scratch::new("config-error-names");
    let (handle, _captured) = open_handle(home.path(), None, "error");
    let kernel = kernel(handle.clone());

    for (args, blamed, says) in [
        (&[("instance", "has a space")][..], "instance", "instance"),
        // A blank directory is the only one `validate` refuses, and a blank
        // named argument never reaches it: it is refused at the door, by name,
        // as stated-but-blank (ledger #1080). The body can carry one (below).
        (&[("directory", "  ")][..], "directory", "blank"),
        (
            &[("seal_every_entries", "0")][..],
            "seal_every_entries",
            "seal.every_entries",
        ),
        (
            &[("seal_every_millis", "sometimes")][..],
            "seal_every_millis",
            "seal.every_millis",
        ),
        (
            &[("rotation_max_entries", "-3")][..],
            "rotation_max_entries",
            "rotation.max_entries",
        ),
        (
            &[("rotation_max_age_millis", "0")][..],
            "rotation_max_age_millis",
            "rotation.max_age_millis",
        ),
        // A good body under a bad named argument: the argument is to blame,
        // not the body it was layered over.
        (
            &[
                ("content", "[seal]\nevery_entries = 5\n"),
                ("seal_every_entries", "0"),
            ][..],
            "seal_every_entries",
            "seal.every_entries",
        ),
        // A bad body under a good named argument for a DIFFERENT key: the body
        // is to blame, judged as a whole layer before anything is merged.
        (
            &[
                ("content", "instance = \"has a space\"\n"),
                ("directory", "/x"),
            ][..],
            "content",
            "instance",
        ),
        (
            &[("content", "directory = \"  \"\n")][..],
            "content",
            "directory",
        ),
        (
            &[("content", "[rotation]\nmax_age_millis = 0\n")][..],
            "content",
            "rotation.max_age_millis",
        ),
    ] {
        let error = futures::executor::block_on(kernel.issue(
            sink_request(CONFIG_IRI, args),
            &Capability::scoped([CAP_CONFIG]),
        ))
        .expect_err("a bad value is refused");
        match &error {
            Error::InvalidArgument { name, detail } => {
                assert_eq!(name, blamed, "{args:?}: {error:?}");
                assert!(detail.contains(says), "{args:?}: {detail}");
            }
            other => panic!("{args:?}: expected InvalidArgument, got {other:?}"),
        }
    }
    assert!(
        !home.path().join("log.toml").exists(),
        "a refused write writes nothing"
    );
}

#[test]
fn an_empty_body_states_nothing_and_a_denied_one_is_not_read() {
    let home = Scratch::new("config-content-empty");
    let (handle, _captured) = open_handle(home.path(), None, "error");
    let kernel = kernel(handle);

    // A layer file that states nothing is a write that states nothing — the
    // same refusal as no arguments at all, not a successful no-op.
    let error = futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("content", "# just a comment\n")]),
        &Capability::scoped([CAP_CONFIG]),
    ))
    .expect_err("nothing stated");
    assert!(matches!(error, Error::MissingArgument(_)), "{error:?}");

    let error = futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("content", "level = \"trace\"\n")]),
        &Capability::scoped([CAP_READ]),
    ))
    .expect_err("reading the config is not changing it");
    assert!(matches!(error, Error::Denied(_)), "{error:?}");
    assert!(!home.path().join("log.toml").exists());
}

#[test]
fn the_config_sink_declares_the_content_door() {
    let described =
        crate::endpoints::config(Arc::new(LogHandle::new(None, None, LogConfig::default())))
            .describe();
    let sink = described
        .action_specs()
        .into_iter()
        .find(|a| a.verb == Verb::Sink)
        .expect("a Sink action");
    let content = sink
        .inputs
        .iter()
        .find(|i| i.name == "content")
        .expect("the Sink declares `content`, where the engine lands a pipe");
    assert!(
        !content.required,
        "optional: the named arguments alone are still a complete write"
    );
}

// =====================================================================================
// The transreptor, and the named-graph story
// =====================================================================================

use oxrdf::{NamedNodeRef, NamedOrBlankNode, Term as OxTerm, Triple};
use oxrdfio::{RdfFormat, RdfParser};

use crate::graph::{to_triples, to_turtle, GraphError, Options, LOG_MEDIA_TYPE};
use crate::segments::{SegmentEndpoint, TransreptEndpoint, SEGMENTS_IRI, TRANSREPT_IRI};

const PROV: &str = "http://www.w3.org/ns/prov#";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const TURTLE: &str = "text/turtle";

/// Re-parse a serialization as RDF and hand back its triples.
///
/// Every assertion below goes through this: asserting on the Turtle TEXT would
/// test the serializer's whitespace, not the mapping, and would pass on a graph
/// that no parser accepts.
fn reparse(turtle: &str) -> Vec<Triple> {
    RdfParser::from_format(RdfFormat::Turtle)
        .for_slice(turtle.as_bytes())
        .map(|quad| quad.expect("the emitted Turtle re-parses").into())
        .collect()
}

/// Whether `triples` states `subject predicate object`.
fn states(triples: &[Triple], subject: &str, predicate: &str, object: OxTerm) -> bool {
    let subject =
        NamedOrBlankNode::NamedNode(NamedNodeRef::new(subject).expect("an IRI").into_owned());
    let predicate = NamedNodeRef::new(predicate).expect("an IRI").into_owned();
    triples
        .iter()
        .any(|t| t.subject == subject && t.predicate == predicate && t.object == object)
}

fn node(iri: &str) -> OxTerm {
    OxTerm::NamedNode(NamedNodeRef::new(iri).expect("an IRI").into_owned())
}

fn string(value: &str) -> OxTerm {
    OxTerm::Literal(oxrdf::Literal::new_simple_literal(value))
}

fn typed(value: &str, datatype: &str) -> OxTerm {
    OxTerm::Literal(oxrdf::Literal::new_typed_literal(
        value,
        NamedNodeRef::new(datatype).expect("an IRI").into_owned(),
    ))
}

fn objects<'a>(triples: &'a [Triple], subject: &str, predicate: &str) -> Vec<&'a OxTerm> {
    let subject =
        NamedOrBlankNode::NamedNode(NamedNodeRef::new(subject).expect("an IRI").into_owned());
    let predicate = NamedNodeRef::new(predicate).expect("an IRI").into_owned();
    triples
        .iter()
        .filter(|t| t.subject == subject && t.predicate == predicate)
        .map(|t| &t.object)
        .collect()
}

/// A segment written by the WRITER, not by hand — so the transreptor is tested
/// against the bytes the rest of the crate actually produces.
fn written_segment(level: &str, write: impl FnOnce(&mut Writer)) -> (String, String) {
    let (mut writer, captured) = writer_at(level);
    let name = writer.segment().to_string();
    write(&mut writer);
    (name, captured.text())
}

#[test]
fn a_written_segment_becomes_a_graph_that_reparses_as_rdf() {
    let (segment, text) = written_segment("debug", |writer| {
        writer
            .write(
                Entry::new(
                    at(1_700_000_001_000),
                    log("Resolution"),
                    "urn:calendar:today",
                )
                .with("span", "7")
                .with("dur", "12")
                .with("worker", "ikigai-sched-2")
                .with("cap", "urn:cap:personal:calendar"),
            )
            .expect("a resolution at debug");
    });

    let turtle = to_turtle(&text, Vocabulary::builtin(), &Options::all()).expect("it transrepts");
    let triples = reparse(&turtle);

    // The header became a segment node.
    assert!(states(&triples, &segment, RDF_TYPE, node(&log("Segment"))));
    assert!(states(
        &triples,
        &segment,
        &log("level"),
        node(&log("debug"))
    ));
    assert!(states(
        &triples,
        &segment,
        &format!("{PROV}startedAtTime"),
        typed(
            "2023-11-14T22:13:20.000Z",
            "http://www.w3.org/2001/XMLSchema#dateTime"
        )
    ));
    // `genesis` is STATED, not omitted: an absent @prev is unambiguously an
    // error, and a graph that dropped the token would give that away.
    assert!(states(
        &triples,
        &segment,
        &log("prevSeal"),
        string("genesis")
    ));

    let instance = "urn:ikigai:instance:bug:test";
    assert!(states(&triples, instance, RDF_TYPE, node(&log("Instance"))));
    assert!(
        states(
            &triples,
            instance,
            RDF_TYPE,
            node(&format!("{PROV}SoftwareAgent"))
        ),
        "a consumer of this graph alone has no reasoner and no copy of the log \
         vocabulary, so the PROV type is stated rather than inferred"
    );

    // seq=1 is log:ProcessStart, seq=2 the resolution.
    let entry = format!("{segment}:2");
    assert!(states(&triples, &entry, RDF_TYPE, node(&log("Resolution"))));
    assert!(states(
        &triples,
        &entry,
        &format!("{PROV}wasAssociatedWith"),
        node(instance)
    ));
    assert!(
        states(
            &triples,
            &entry,
            &log("span"),
            typed("7", "http://www.w3.org/2001/XMLSchema#integer")
        ),
        "an xsd:integer range makes a typed literal, so a threshold query can compare"
    );
    assert!(states(
        &triples,
        &entry,
        &log("worker"),
        string("ikigai-sched-2")
    ));

    // The subject column emits TWICE: log:subject always, plus the class's
    // declared log:subjectPredicate. Two triples, both true, no reasoner.
    assert!(states(
        &triples,
        &entry,
        &log("subject"),
        node("urn:calendar:today")
    ));
    assert!(
        states(
            &triples,
            &entry,
            &log("resolved"),
            node("urn:calendar:today")
        ),
        "log:Resolution declares log:subjectPredicate log:resolved"
    );
}

#[test]
fn a_range_typed_key_lands_as_an_iri_and_not_as_a_string() {
    let (segment, text) = written_segment("info", |writer| {
        writer
            .write(
                Entry::new(at(1_700_000_001_000), log("Message"), "urn:agent:calendar")
                    .with("cap", "urn:cap:personal:calendar")
                    .with("cap", "urn:cap:fs:read")
                    .with("msg", "sync started"),
            )
            .expect("a message at info");
    });
    let triples = reparse(&to_turtle(&text, Vocabulary::builtin(), &Options::all()).unwrap());
    let entry = format!("{segment}:2");

    // `cap` is rdfs:range rdfs:Resource. As a string it would join to nothing,
    // and the whole capability axis is a join.
    let caps = objects(&triples, &entry, &log("capability"));
    assert_eq!(caps.len(), 2, "a key may repeat: two scopes, two triples");
    for cap in caps {
        assert!(
            matches!(cap, OxTerm::NamedNode(_)),
            "an rdfs:Resource range makes an IRI: {cap:?}"
        );
    }

    // `configured` is rdfs:range log:Instance — a CLASS, not an XSD datatype,
    // and it must be an IRI for the same reason. The rule is one rule: XSD
    // datatype ⇒ typed literal, anything else ⇒ IRI.
    let (_, start_text) = written_segment("info", |_| {});
    let started = reparse(&to_turtle(&start_text, Vocabulary::builtin(), &Options::all()).unwrap());
    assert!(
        started.iter().all(
            |t| t.predicate.as_str() != format!("{LOG_NS}configuredInstance")
                || matches!(t.object, OxTerm::NamedNode(_))
        ),
        "a class-ranged key is an IRI"
    );

    // And prose stays prose.
    assert!(states(
        &triples,
        &entry,
        &log("text"),
        string("sync started")
    ));
}

#[test]
fn an_undeclared_key_lands_losslessly_and_flagged() {
    let (segment, text) = written_segment("info", |writer| {
        writer
            .write(
                Entry::new(at(1_700_000_001_000), log("Message"), "urn:agent:calendar")
                    .with("nonesuch", "42")
                    .with("nonesuch", "43"),
            )
            .expect("a message at info");
    });
    let triples = reparse(&to_turtle(&text, Vocabulary::builtin(), &Options::all()).unwrap());
    let entry = format!("{segment}:2");

    // Lossless: both values, on logkey:{key}, as plain literals — never guessed
    // into a range nobody declared.
    let values = objects(&triples, &entry, &format!("{LOG_KEY_NS}nonesuch"));
    assert_eq!(values.len(), 2, "{values:?}");
    assert!(values.contains(&&string("42")) && values.contains(&&string("43")));

    // AND flagged, once — the hygiene signal the design counts, not a
    // per-occurrence rash.
    let flags = objects(&triples, &entry, &log("undeclaredKey"));
    assert_eq!(flags, vec![&string("nonesuch")], "{flags:?}");
}

#[test]
fn log_segment_is_on_every_entry_so_a_flattened_triple_keeps_its_attribution() {
    let (segment, text) = written_segment("debug", |writer| {
        for n in 0..3 {
            writer
                .write(Entry::new(
                    at(1_700_000_001_000 + n),
                    log("Message"),
                    "urn:agent:calendar",
                ))
                .expect("a message at debug");
        }
    });
    let triples = reparse(&to_turtle(&text, Vocabulary::builtin(), &Options::all()).unwrap());

    // urn:rdf:union is triple-only and loses graph names, so this is what keeps
    // a triple self-identifying if it is ever flattened into one graph — and it
    // lets a query written against a union keep working on a single segment.
    for seq in 1..=4 {
        assert!(
            states(
                &triples,
                &format!("{segment}:{seq}"),
                &log("segment"),
                node(&segment)
            ),
            "entry {seq} names its segment"
        );
    }
}

#[test]
fn nothing_transrepts_to_a_blank_node() {
    let (_, text) = written_segment("debug", |writer| {
        writer
            .write(
                Entry::new(
                    at(1_700_000_001_000),
                    log("Resolution"),
                    "urn:calendar:today",
                )
                .with("span", "7")
                .with("parent", "1")
                .with("undeclared", "x"),
            )
            .expect("a resolution at debug");
    });
    let mut text = text;
    text.push_str("#seal 1-2 sha256:4c1e sig:MEUCIQD\n");

    let triples = reparse(&to_turtle(&text, Vocabulary::builtin(), &Options::all()).unwrap());
    assert!(!triples.is_empty());
    for triple in &triples {
        assert!(
            matches!(triple.subject, NamedOrBlankNode::NamedNode(_)),
            "a blank node in a log is a fact you cannot cite: {triple}"
        );
        assert!(
            !matches!(triple.object, OxTerm::BlankNode(_)),
            "a blank node in a log is a fact you cannot cite: {triple}"
        );
    }
}

#[test]
fn a_graph_states_each_fact_once_and_two_runs_are_byte_identical() {
    // log:ProcessStart declares `log:subjectPredicate prov:wasAssociatedWith`,
    // which is also the per-entry attribution — so the naive emission writes
    // that triple twice. A set has no duplicates and neither should the
    // serialization: two runs over one segment agreeing as graphs but differing
    // in bytes costs the artifact its diffability for nothing.
    let (_, text) = written_segment("info", |writer| {
        writer
            .write(
                Entry::new(at(1_700_000_001_000), log("Message"), "urn:agent:calendar")
                    .with("cap", "urn:cap:fs:read")
                    .with("cap", "urn:cap:fs:read"),
            )
            .unwrap();
    });
    let turtle = to_turtle(&text, Vocabulary::builtin(), &Options::all()).unwrap();
    let triples = reparse(&turtle);
    let mut seen = std::collections::HashSet::new();
    for triple in &triples {
        assert!(seen.insert(triple.to_string()), "stated twice: {triple}");
    }
    assert_eq!(
        turtle,
        to_turtle(&text, Vocabulary::builtin(), &Options::all()).unwrap(),
        "the same segment serializes to the same bytes"
    );
}

#[test]
fn invoked_is_materialized_within_one_run_and_never_across_a_process_start() {
    // Two runs in one segment — which is what a rotation-free restart looks
    // like from the writer's side, and exactly where a naive span join breaks:
    // the kernel's span counter restarts with the process, so span 7 in run two
    // is a different activity from span 7 in run one.
    let (segment, text) = written_segment("debug", |writer| {
        let resolution = |ms: u64, span: &str| {
            Entry::new(at(ms), log("Resolution"), "urn:calendar:today").with("span", span)
        };
        writer
            .write(resolution(1_700_000_001_000, "9").with("parent", "7"))
            .unwrap();
        writer.write(resolution(1_700_000_002_000, "7")).unwrap();
        // A second run. Its child claims parent 7 — which exists, but in the
        // OTHER run.
        writer
            .write(Entry::new(
                at(1_700_000_003_000),
                log("ProcessStart"),
                "urn:ikigai:instance:bug:test",
            ))
            .unwrap();
        writer
            .write(resolution(1_700_000_004_000, "11").with("parent", "7"))
            .unwrap();
    });

    let triples = reparse(&to_turtle(&text, Vocabulary::builtin(), &Options::all()).unwrap());
    let invoked = objects(&triples, &format!("{segment}:3"), &log("invoked"));
    assert_eq!(
        invoked,
        vec![&node(&format!("{segment}:2"))],
        "parent → child, and the parent's line is written when it COMPLETES, so \
         the child's line came first: {invoked:?}"
    );

    // The cross-run child got no edge — and kept its literal, so the fact is
    // still recoverable by a union that can see both runs.
    let across = triples
        .iter()
        .filter(|t| t.predicate.as_str() == format!("{LOG_NS}invoked"))
        .count();
    assert_eq!(across, 1, "no edge crosses a log:ProcessStart");
    assert!(states(
        &triples,
        &format!("{segment}:5"),
        &log("parentSpan"),
        typed("7", "http://www.w3.org/2001/XMLSchema#integer")
    ));
}

#[test]
fn a_seal_transrepts_as_what_it_says_and_asserts_nothing_about_its_validity() {
    let (segment, text) = written_segment("info", |_| {});
    let mut text = text;
    text.push_str("#seal 1-42 sha256:4c1e0d Ed25519:MEUCIQD\n");
    text.push_str("#seal 43-99 sha256:9ab7\n");

    let triples = reparse(&to_turtle(&text, Vocabulary::builtin(), &Options::all()).unwrap());
    let seal = format!("{segment}:seal:1-42");
    assert!(states(&triples, &seal, RDF_TYPE, node(&log("Seal"))));
    assert!(states(&triples, &seal, &log("segment"), node(&segment)));
    assert!(states(
        &triples,
        &seal,
        &log("firstSequence"),
        typed("1", "http://www.w3.org/2001/XMLSchema#integer")
    ));
    assert!(states(
        &triples,
        &seal,
        &log("lastSequence"),
        typed("42", "http://www.w3.org/2001/XMLSchema#integer")
    ));
    // The digest EXACTLY as the line wrote it — tagged, which is the same
    // lexical form ikigai-sign writes on the same predicate, so the two producers
    // join instead of silently never matching.
    assert!(states(
        &triples,
        &seal,
        ikigai_sign::SIG_CONTENT_HASH,
        string("sha256:4c1e0d")
    ));
    // The signature column is SPLIT: a line has columns and a graph does not, and
    // a graph that kept the packing would make sig:value mean something different
    // here than in a signature-graph — which is exactly the join being bought.
    assert!(states(
        &triples,
        &seal,
        ikigai_sign::SIG_ALGORITHM,
        string("Ed25519")
    ));
    assert!(states(
        &triples,
        &seal,
        ikigai_sign::SIG_VALUE,
        string("MEUCIQD")
    ));

    // An unsigned seal still localizes tampering, so it is not an error and it
    // carries no sig:value to imply otherwise.
    let unsigned = format!("{segment}:seal:43-99");
    assert!(states(
        &triples,
        &unsigned,
        ikigai_sign::SIG_CONTENT_HASH,
        string("sha256:9ab7")
    ));
    assert!(objects(&triples, &unsigned, ikigai_sign::SIG_VALUE).is_empty());

    // Nothing anywhere claims a seal is valid, verified, or intact.
    let turtle = to_turtle(&text, Vocabulary::builtin(), &Options::all()).unwrap();
    for word in ["verif", "valid", "intact"] {
        assert!(
            !turtle.contains(word),
            "a transreptor that implied verification would be worse than one \
             that ignored seals: {turtle}"
        );
    }
}

#[test]
fn a_module_extends_the_mapping_without_touching_the_transreptor() {
    // The same claim T1 tests for the writer, now for the reader: the table is
    // data, so a module's own class and key transrept with no code change here.
    let mut vocab = Vocabulary::builtin().clone();
    vocab
        .extend(
            r#"
            @prefix log:  <https://ikigai-rs.dev/ns/log#> .
            @prefix rdf:  <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
            @prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
            @prefix xsd:  <http://www.w3.org/2001/XMLSchema#> .
            <urn:demo:Fetch> a rdfs:Class ;
                rdfs:subClassOf log:Entry ;
                log:minLevel log:info ;
                log:subjectPredicate <urn:demo:fetched> .
            <urn:demo:status> a rdf:Property ;
                log:keyName "status" ;
                rdfs:range xsd:integer .
            "#,
        )
        .expect("the extension parses");

    let (mut writer, captured) = {
        let captured = Captured::default();
        let writer = Writer::open_with_sink(
            &config_at("info"),
            Arc::new(vocab.clone()),
            at(1_700_000_000_000),
            captured.sink(),
        )
        .expect("the segment opens");
        (writer, captured)
    };
    let segment = writer.segment().to_string();
    writer
        .write(
            Entry::new(at(1_700_000_001_000), "urn:demo:Fetch", "urn:page:home")
                .with("status", "200"),
        )
        .expect("the extension's class emits at info");

    let triples = reparse(&to_turtle(&captured.text(), &vocab, &Options::all()).unwrap());
    let entry = format!("{segment}:2");
    assert!(states(&triples, &entry, RDF_TYPE, node("urn:demo:Fetch")));
    assert!(
        states(&triples, &entry, "urn:demo:fetched", node("urn:page:home")),
        "the extension's log:subjectPredicate refines the subject column"
    );
    assert!(
        states(
            &triples,
            &entry,
            "urn:demo:status",
            typed("200", "http://www.w3.org/2001/XMLSchema#integer")
        ),
        "and its rdfs:range types the value"
    );
    assert!(
        objects(&triples, &entry, &log("undeclaredKey")).is_empty(),
        "a key the EXTENDED table claims is not undeclared"
    );
}

#[test]
fn the_window_narrows_the_entries_and_never_the_header() {
    let (segment, text) = written_segment("info", |writer| {
        for n in 1..=5 {
            writer
                .write(Entry::new(
                    at(1_700_000_000_000 + n * 1000),
                    log("Message"),
                    "urn:agent:calendar",
                ))
                .unwrap();
        }
    });
    let window = Options {
        from_seq: Some(3),
        to_seq: Some(4),
        ..Options::default()
    };
    let triples = reparse(&to_turtle(&text, Vocabulary::builtin(), &window).unwrap());

    // O(segment) is the design's own first stated weakness, and the window is
    // how a long segment stays affordable — so it must narrow before the graph
    // is built, not after.
    for seq in [3, 4] {
        assert!(states(
            &triples,
            &format!("{segment}:{seq}"),
            &log("segment"),
            node(&segment)
        ));
    }
    for seq in [1, 2, 5] {
        assert!(
            objects(&triples, &format!("{segment}:{seq}"), &log("segment")).is_empty(),
            "entry {seq} is outside the window"
        );
    }
    // The header always lands: a segment node with no level and no start time
    // would be a graph that cannot say what it is a window into.
    assert!(states(&triples, &segment, RDF_TYPE, node(&log("Segment"))));
    assert!(states(
        &triples,
        &segment,
        &log("level"),
        node(&log("info"))
    ));

    let by_time = Options {
        since: Some(at(1_700_000_004_000)),
        ..Options::default()
    };
    let triples = reparse(&to_turtle(&text, Vocabulary::builtin(), &by_time).unwrap());
    assert!(objects(&triples, &format!("{segment}:4"), &log("segment")).is_empty());
    assert!(!objects(&triples, &format!("{segment}:5"), &log("segment")).is_empty());
}

#[test]
fn a_corrupt_line_names_its_position_rather_than_saying_invalid() {
    let (_, text) = written_segment("info", |_| {});
    let mut text = text;
    text.push_str("2026-13-45T99:99:99.999Z log:Message urn:agent:calendar\n");
    match to_triples(&text, Vocabulary::builtin(), &Options::all()) {
        // The corrupt line is the last one, and the error says so — "line N" is
        // what an operator can act on; "invalid" is not.
        Err(GraphError::Parse { line, .. }) => assert_eq!(line, text.lines().count(), "{text}"),
        other => panic!("a corrupt line is located, not shrugged at: {other:?}"),
    }
}

// =====================================================================================
// The addressable space
// =====================================================================================

use ikigai_core::{Expiry, Fallback, Space};

/// A handle writing real segment files into `dir`.
fn file_handle(dir: &Path, level: &str) -> Arc<LogHandle> {
    let config = LogConfig::default()
        .with_instance("bug:seg")
        .with_level(level)
        .expect("a real level")
        .with_destination(Destination::File)
        .with_directory(dir);
    let handle = Arc::new(LogHandle::new(Some(dir.to_path_buf()), None, config));
    handle
        .open(Vocabulary::shared_builtin(), at(1_700_000_000_000))
        .expect("the segment opens");
    handle
}

fn source_request(iri: &str, args: &[(&str, &str)]) -> Request {
    let mut request = Request::new(Verb::Source, Iri::parse(iri).expect("a valid IRI"));
    for (name, value) in args {
        request = request.with_arg(*name, ArgRef::Inline(value.as_bytes().to_vec()));
    }
    request
}

fn source(kernel: &Kernel, iri: &str, args: &[(&str, &str)]) -> Representation {
    futures::executor::block_on(kernel.issue(source_request(iri, args), &Capability::root()))
        .unwrap_or_else(|e| panic!("<{iri}> resolves: {e}"))
}

#[test]
fn the_transreptor_declares_its_conversion_and_runs_over_piped_bytes() {
    let (segment, text) = written_segment("info", |writer| {
        writer
            .write(Entry::new(
                at(1_700_000_001_000),
                log("Message"),
                "urn:agent:calendar",
            ))
            .unwrap();
    });

    // Declared, so the shipped sniff-and-dispatch machinery can SELECT it —
    // `Description::transreptor` is what puts it in the transreptor graph, and
    // an undeclared converter is invisible to every caller that does not name
    // it directly.
    let described = TransreptEndpoint::new(Vocabulary::shared_builtin()).describe();
    let conversion = described
        .transreption()
        .expect("it is a transreptor, not an endpoint that happens to convert");
    assert_eq!(conversion.from, vec![LOG_MEDIA_TYPE.to_string()]);
    assert_eq!(conversion.to, vec![TURTLE.to_string()]);

    let home = Scratch::new("transrept");
    let handle = Arc::new(LogHandle::new(
        Some(home.path().to_path_buf()),
        None,
        LogConfig::default(),
    ));
    let kernel = kernel(handle);
    let repr = source(&kernel, TRANSREPT_IRI, &[("content", &text)]);
    assert_eq!(repr.repr_type.media_type.as_str(), TURTLE);
    assert!(states(
        &reparse(&text_of(&repr)),
        &format!("{segment}:2"),
        RDF_TYPE,
        node(&log("Message"))
    ));
}

fn text_of(repr: &Representation) -> String {
    String::from_utf8(repr.bytes.clone()).expect("utf-8")
}

#[test]
fn a_segment_resolves_to_turtle_at_its_own_iri_and_the_file_face_is_opt_in() {
    let dir = Scratch::new("segment-face");
    let handle = file_handle(dir.path(), "info");
    let (segment, _) = handle.open_segment().expect("a segment is open");
    handle
        .write(Entry::new(
            at(1_700_000_001_000),
            MESSAGE_CLASS,
            "urn:agent:calendar",
        ))
        .expect("a message at info");
    let kernel = kernel(handle);

    // ★ Turtle is the DEFAULT, and that is not a preference. `urn:sparql:*`
    // issues a bare Source with no `as=`, so a segment that answered it with log
    // lines would not be a graph source and the whole named-graph story would
    // need a second mechanism.
    let repr = source(&kernel, &segment, &[]);
    assert_eq!(repr.repr_type.media_type.as_str(), TURTLE);
    let triples = reparse(&text_of(&repr));
    assert!(states(&triples, &segment, RDF_TYPE, node(&log("Segment"))));
    assert!(states(
        &triples,
        &format!("{segment}:2"),
        &log("subject"),
        node("urn:agent:calendar")
    ));

    // The file itself is still addressable — it is the thing you grep.
    let raw = source(&kernel, &segment, &[("as", LOG_MEDIA_TYPE)]);
    assert_eq!(raw.repr_type.media_type.as_str(), LOG_MEDIA_TYPE);
    assert!(text_of(&raw).starts_with("# ikigai-log v1"));

    // A window over the raw face would hand back something that is not a
    // segment, so it is refused rather than silently truncated.
    let error = futures::executor::block_on(kernel.issue(
        source_request(&segment, &[("as", LOG_MEDIA_TYPE), ("from_seq", "2")]),
        &Capability::root(),
    ))
    .expect_err("a windowed segment file is not a segment");
    assert!(matches!(error, Error::InvalidArgument { .. }), "{error:?}");

    // On the graph face it narrows.
    let windowed = source(&kernel, &segment, &[("from_seq", "2")]);
    let triples = reparse(&text_of(&windowed));
    assert!(objects(&triples, &format!("{segment}:1"), &log("segment")).is_empty());
    assert!(!objects(&triples, &format!("{segment}:2"), &log("segment")).is_empty());
}

#[test]
fn the_segment_template_is_bound_last_so_the_exact_iris_still_win() {
    // `urn:log:{segment}` matches EVERY IRI in this space. The exact bindings
    // are registered first and the template last, and if that ever inverts,
    // `urn:log:write` becomes a segment named "write" — which fails as "no
    // segment" rather than as an unbound IRI, so nothing else would catch it.
    let dir = Scratch::new("binding-order");
    let handle = file_handle(dir.path(), "info");
    let kernel = kernel(handle);

    let written = futures::executor::block_on(kernel.issue(
        sink_request(WRITE_IRI, &[("msg", "still the writer")]),
        &Capability::root(),
    ))
    .expect("urn:log:write is not a segment named `write`");
    assert!(
        text(&written).starts_with("urn:log:bug:seg:"),
        "{}",
        text(&written)
    );

    assert!(text_of(&source(&kernel, CONFIG_IRI, &[])).contains("destination"));
    assert!(!source(&kernel, SEGMENTS_IRI, &[]).bytes.is_empty());
}

#[test]
fn a_finished_segment_caches_and_a_live_one_does_not() {
    // ★ The trap in this task. Effective expiry PROPAGATES from dependencies, so
    // a live source joined into a cached graph silently un-caches it and NO test
    // fails. The rule is therefore asserted directly rather than trusted.
    let dir = Scratch::new("cacheability");
    let handle = file_handle(dir.path(), "info");
    let (segment, _) = handle.open_segment().expect("a segment is open");
    let kernel = kernel(handle.clone());

    let live = source(&kernel, &segment, &[]);
    assert_eq!(
        live.expiry,
        Expiry::Always,
        "this process is appending to it right now; a cached tail would be a lie \
         about the one fact a reader came for"
    );
    // And the thread is declared anyway — the read did not go through
    // `urn:file:`, but what the kernel needs from it is the dependency.
    assert!(
        live.threads()
            .iter()
            .any(|t| t.as_str().starts_with("urn:file:")),
        "{:?}",
        live.threads()
    );

    // An orderly close writes log:ProcessStop, which is what makes the segment
    // FINISHED — nothing will append to it again.
    handle
        .close(at(1_700_000_009_000))
        .expect("an orderly close");
    let finished = source(&kernel, &segment, &[]);
    assert_eq!(
        finished.expiry,
        Expiry::Never,
        "a rotated segment is immutable, and it is the common case for analysis"
    );
    assert!(finished
        .threads()
        .iter()
        .any(|t| t.as_str().starts_with("urn:file:")));

    // A segment that ends WITHOUT a stop marker ended because the process died,
    // and a dead process's segment is indistinguishable from a running one's —
    // so it stays live rather than being guessed finished.
    let orphan = dir.path().join("bug-orphan-2023-11-14T22-13-20Z.log");
    let mut truncated = std::fs::read_to_string(
        std::fs::read_dir(dir.path())
            .expect("the scratch dir")
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|x| x == "log"))
            .expect("a segment file"),
    )
    .expect("readable");
    truncated = truncated
        .lines()
        .filter(|l| !l.contains("ProcessStop"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("urn:log:bug:seg:", "urn:log:bug:orphan:")
        .replace("instance:bug:seg", "instance:bug:orphan");
    std::fs::write(&orphan, format!("{truncated}\n")).expect("writable");
    let orphaned = source(&kernel, "urn:log:bug:orphan:2023-11-14T22-13-20Z", &[]);
    assert_eq!(orphaned.expiry, Expiry::Always);
}

#[test]
fn the_listing_reads_each_file_s_own_name_and_is_never_cached() {
    let dir = Scratch::new("listing");
    let handle = file_handle(dir.path(), "info");
    let (segment, _) = handle.open_segment().expect("a segment is open");
    let kernel = kernel(handle);

    let listing = source(&kernel, SEGMENTS_IRI, &[]);
    assert_eq!(text_of(&listing), format!("{segment}\n"));
    assert_eq!(
        listing.expiry,
        Expiry::Always,
        "the directory changes under rotation and nothing cuts a thread on a \
         directory, so a cached listing would send a chain walk after a segment \
         that is no longer there"
    );

    // The `@name` in the file is the authority; the filename is a convenience.
    // A renamed file is still found, and still found by what it says it is.
    let path = std::fs::read_dir(dir.path())
        .expect("the scratch dir")
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "log"))
        .expect("a segment file");
    std::fs::rename(&path, dir.path().join("renamed-by-an-operator.log")).expect("renamable");
    assert_eq!(
        text_of(&source(&kernel, SEGMENTS_IRI, &[])),
        format!("{segment}\n")
    );
    assert!(text_of(&source(&kernel, &segment, &[])).contains("log:Segment"));
}

#[test]
fn reading_a_segment_without_the_capability_is_refused() {
    let dir = Scratch::new("segment-denied");
    let handle = file_handle(dir.path(), "info");
    let (segment, _) = handle.open_segment().expect("a segment is open");
    let kernel = kernel(handle);

    for iri in [segment.as_str(), SEGMENTS_IRI] {
        let error = futures::executor::block_on(
            kernel.issue(source_request(iri, &[]), &Capability::scoped([CAP_WRITE])),
        )
        .expect_err("segment content is at least as sensitive as the log's whereabouts");
        assert!(matches!(error, Error::Denied(_)), "<{iri}>: {error:?}");
    }

    // Declared == enforced: the manifold says exactly what the body checks.
    let described = SegmentEndpoint::new(
        Arc::new(LogHandle::new(None, None, LogConfig::default())),
        Vocabulary::shared_builtin(),
    )
    .describe();
    let read = described
        .action_specs()
        .into_iter()
        .find(|a| a.verb == Verb::Source)
        .expect("a Source action");
    assert_eq!(read.requires, vec![CAP_READ.to_string()]);
}

#[test]
fn a_segment_is_a_named_graph_to_sparql_because_it_resolves_to_turtle() {
    // ★ THE test. Everything else in this file asserts what this crate does;
    // this asserts what it BUYS — that resolving to Turtle at your own IRI is
    // the entire named-graph story, with no N-Quads, no TriG and no union
    // machinery, because `urn:sparql:*` already loads each `graph=` source
    // "through the kernel and loaded as a named graph (named by its URI)".
    let dir = Scratch::new("named-graph");
    let handle = file_handle(dir.path(), "info");
    let (segment, _) = handle.open_segment().expect("a segment is open");
    handle
        .record_denial(at(1_700_000_002_000), "urn:cap:fs:write", "writing a file")
        .expect("a refused authority lands at every level");

    let space = Fallback::new(vec![
        Arc::new(crate::endpoints::space(handle)) as Arc<dyn Space>,
        Arc::new(ikigai_sparql::space()) as Arc<dyn Space>,
    ]);
    let kernel = Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(1_700_000_000_000)));

    let results = source(
        &kernel,
        "urn:sparql:select",
        &[
            (
                "query",
                "SELECT ?g ?e WHERE { GRAPH ?g { ?e a \
                 <https://ikigai-rs.dev/ns/log#CapabilityDenied> } }",
            ),
            ("graph", &segment),
        ],
    );
    let body = text_of(&results);
    assert!(
        body.contains(&segment),
        "the graph is named by the IRI it was dereferenced at: {body}"
    );
    assert!(
        body.contains(&format!("{segment}:2")),
        "and the entry is in it: {body}"
    );

    // Golden threads reach through too, so an analysis result dies when a
    // segment it read changes. Verified, not assumed — this is the "alerting =
    // golden threads" line of the design working through shipped machinery.
    assert!(
        results
            .threads()
            .iter()
            .any(|t| t.as_str().starts_with("urn:file:")),
        "the segment's thread reached the query result: {:?}",
        results.threads()
    );
    // The live segment un-caches the query over it. That is expiry PROPAGATING,
    // and it is correct: a cached answer about a log that is still being written
    // is a stale answer.
    assert_eq!(results.expiry, Expiry::Always);
}

// =====================================================================================
// The chain, the seal, the rotation, and verify
//
// Four layers, tested as one piece — because a partial chain is worse than none:
// it looks verifiable. Each test below names which layer it is defending, and the
// forged-segment test is the one a naive implementation passes silently.
// =====================================================================================

use crate::chain::{
    head_of, split_signature, verify_chain, verify_segment, Chain, Finding, RotationPolicy,
    SealPolicy, SealSigner,
};
use crate::endpoints::CONFIG_IRI as CONFIG;
use crate::segments::VERIFY_IRI;
use crate::vocabulary::{CHAIN_BROKEN_CLASS, ROTATION_CLASS};

/// A signer that is not cryptography — it is the SEAM. What is asserted is that
/// the seam is reached with the tagged chain hash and that its answer round-trips
/// through the line and into the graph; whether Ed25519 works is `ikigai-sign`'s
/// test, and duplicating it here would test that crate from this one.
struct TestSigner;

impl SealSigner for TestSigner {
    fn algorithm(&self) -> &str {
        "Ed25519"
    }

    fn sign(&self, tagged_hash: &str) -> Option<String> {
        // Deterministic and dependent on the input, so a seal signed over the
        // wrong hash would show up as the wrong token rather than as no token.
        Some(format!("SIG{}", &tagged_hash[tagged_hash.len() - 8..]))
    }
}

/// A file-destination handle over `dir`, at `level`, under `instance`.
fn chained_handle(dir: &Path, instance: &str, level: &str, now: u64) -> Arc<LogHandle> {
    let config = LogConfig::default()
        .with_instance(instance)
        .with_level(level)
        .expect("a real level")
        .with_destination(Destination::File)
        .with_directory(dir);
    let handle = Arc::new(LogHandle::new(Some(dir.to_path_buf()), None, config));
    handle
        .open(Vocabulary::shared_builtin(), at(now))
        .expect("the segment opens");
    handle
}

fn message(now: u64, text: &str) -> Entry {
    Entry::new(at(now), MESSAGE_CLASS, "urn:agent:test").with("msg", text)
}

/// Every segment file in `dir`, as `(IRI, bytes)`, oldest first.
fn segments_on_disk(dir: &Path) -> Vec<(String, String)> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("the scratch dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "log"))
        .collect();
    paths.sort();
    let mut found: Vec<(String, String)> = paths
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("readable");
            let (header, _) = Header::parse(&text).expect("a segment");
            (header.name, text)
        })
        .collect();
    found.sort_by(|(a, _), (b, _)| a.cmp(b));
    found
}

fn path_of(dir: &Path, segment: &str) -> PathBuf {
    std::fs::read_dir(dir)
        .expect("the scratch dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "log"))
        .find(|p| {
            let text = std::fs::read_to_string(p).unwrap_or_default();
            Header::parse(&text).is_ok_and(|(h, _)| h.name == segment)
        })
        .unwrap_or_else(|| panic!("a file for <{segment}>"))
}

#[test]
fn a_segment_chains_and_seals_and_the_seal_is_the_chain_head() {
    // Layers 1 and 2. The seal is not decoration over the entries: it states the
    // running hash, which is what makes "between seal K and K+1" a range that
    // means something.
    let (mut writer, captured) = writer_at("info");
    writer.write(message(1, "one")).expect("writes");
    writer.write(message(2, "two")).expect("writes");
    let seal = writer
        .seal(at(3))
        .expect("the seal lands")
        .expect("there was something to seal");
    assert_eq!((seal.first, seal.last), (1, 3), "ProcessStart is seq 1");

    let text = captured.text();
    let (header, offset) = Header::parse(&text).expect("a segment");
    let mut recomputed = Chain::open(&header);
    for raw in text[offset..].lines() {
        if let Ok(Line::Entry(_)) = Line::parse(raw, &header.prefixes) {
            recomputed.advance(raw);
        }
    }
    assert_eq!(
        seal.hash,
        recomputed.head(),
        "a reader recomputes exactly what the writer committed — the same two \
         functions, not two implementations of one rule"
    );
    assert!(
        seal.hash.starts_with("sha256:"),
        "tagged at the boundary: {}",
        seal.hash
    );
    assert_eq!(
        seal.signature, None,
        "no signer was installed, and that is a supported posture — an unsigned \
         seal still localizes tampering"
    );
    assert!(
        !text
            .lines()
            .filter(|l| !l.starts_with("#seal"))
            .any(|l| l.contains("sha256:")),
        "NOT a hash per line: that column is exactly the noise that would wreck \
         grep, which is a first-order requirement of this format\n{text}"
    );
}

#[test]
fn the_seal_cadence_fires_on_entries_and_on_time_and_both_are_needed() {
    // The time bound is not optional. N alone leaves a quiet log unsealed for
    // days, and the unsealed tail is precisely what an attacker rewrites for free.
    let captured = Captured::default();
    let mut writer = Writer::open_with_sink_and(
        &config_at("info"),
        Vocabulary::shared_builtin(),
        at(0),
        captured.sink(),
        crate::writer::WriterOptions {
            seals: SealPolicy {
                every_entries: 3,
                every_millis: 10_000,
            },
            rotation: RotationPolicy::manual(),
            prev: None,
            signer: None,
        },
    )
    .expect("the segment opens");

    // Three entries including the ProcessStart: the count bound fires.
    writer.write(message(1, "a")).expect("writes");
    writer.write(message(2, "b")).expect("writes");
    let seals: Vec<Seal> = captured
        .text()
        .lines()
        .filter_map(|l| Seal::parse(l).ok())
        .collect();
    assert_eq!(seals.len(), 1, "3 entries reached the count bound");
    assert_eq!((seals[0].first, seals[0].last), (1, 3));

    // One more entry, far too few for the count bound — but past the time bound.
    writer.write(message(20_000, "c")).expect("writes");
    let seals: Vec<Seal> = captured
        .text()
        .lines()
        .filter_map(|l| Seal::parse(l).ok())
        .collect();
    assert_eq!(
        seals.len(),
        2,
        "the TIME bound sealed a tail the count bound would have left open for \
         as long as the log stayed quiet"
    );
    assert_eq!((seals[1].first, seals[1].last), (4, 4));
}

#[test]
fn a_signer_signs_the_tagged_hash_and_the_token_splits_into_the_graph() {
    let captured = Captured::default();
    let mut writer = Writer::open_with_sink_and(
        &config_at("info"),
        Vocabulary::shared_builtin(),
        at(0),
        captured.sink(),
        crate::writer::WriterOptions {
            seals: SealPolicy::manual(),
            rotation: RotationPolicy::manual(),
            prev: None,
            signer: Some(Box::new(TestSigner)),
        },
    )
    .expect("the segment opens");
    writer.write(message(1, "signed")).expect("writes");
    let seal = writer
        .seal(at(2))
        .expect("seals")
        .expect("something to seal");

    let token = seal.signature.clone().expect("the signer was reached");
    let (algorithm, value) = split_signature(&token).expect("the token is tagged");
    assert_eq!(algorithm, "Ed25519");
    assert_eq!(
        value,
        format!("SIG{}", &seal.hash[seal.hash.len() - 8..]),
        "what was signed is the TAGGED CHAIN HASH — which is what a verifier \
         reconstructs, and what `urn:sign:verify in=<that>` would be handed"
    );

    // And the graph splits it, so a seal's signature joins with a signature-graph
    // written by ikigai-sign rather than meaning something different here.
    let triples = reparse(
        &crate::graph::to_turtle(
            &captured.text(),
            Vocabulary::builtin(),
            &crate::graph::Options::all(),
        )
        .expect("the segment transrepts"),
    );
    let (segment, _) = Header::parse(&captured.text())
        .map(|(h, _)| (h.name, ()))
        .expect("a segment");
    let node = format!("{segment}:seal:1-2");
    assert!(
        states(
            &triples,
            &node,
            ikigai_sign::SIG_ALGORITHM,
            string("Ed25519")
        ),
        "sig:algorithm, split out of the line's packed column"
    );
    assert!(
        states(&triples, &node, ikigai_sign::SIG_VALUE, string(value)),
        "sig:value is the signature ALONE, as it is in a signature-graph"
    );
    assert!(
        states(
            &triples,
            &node,
            ikigai_sign::SIG_CONTENT_HASH,
            string(&seal.hash)
        ),
        "sig:contentHash is tagged at both ends, so the two producers join"
    );
}

#[test]
fn a_tampered_entry_inside_a_sealed_range_fails_and_the_failure_names_the_range() {
    // ★ The localization claim, which IS the product. "This segment is broken" is
    // not an answer; "between sequence 1 and 5 of this segment" is.
    let dir = Scratch::new("tamper");
    let handle = chained_handle(dir.path(), "bug:tamper", "info", 1_700_000_000_000);
    let (segment, _) = handle.open_segment().expect("a segment is open");
    handle.write(message(1_700_000_001_000, "before")).ok();
    handle.write(message(1_700_000_002_000, "middle")).ok();
    handle.write(message(1_700_000_003_000, "after")).ok();
    handle
        .close(at(1_700_000_004_000))
        .expect("an orderly close");

    let path = path_of(dir.path(), &segment);
    let honest = std::fs::read_to_string(&path).expect("readable");
    assert!(
        verify_segment(&honest, Vocabulary::builtin(), None).ok(),
        "the untampered segment verifies"
    );

    // The attacker rewrites one message and leaves everything else alone — the
    // subtlest edit there is, and the one a log's own reader would never notice.
    let tampered = honest.replace(r#"msg=middle"#, r#"msg=innocent"#);
    assert_ne!(tampered, honest, "the tamper actually applied");
    std::fs::write(&path, &tampered).expect("writable");

    let report = verify_segment(&tampered, Vocabulary::builtin(), None);
    assert!(!report.ok(), "a tampered entry does not verify");
    let named = report
        .findings
        .iter()
        .find_map(|f| match f {
            Finding::SealMismatch { first, last, .. } => Some((*first, *last)),
            _ => None,
        })
        .expect("the failure is a seal mismatch");
    assert_eq!(
        named,
        (1, 5),
        "and it NAMES the range: ProcessStart, three messages, ProcessStop"
    );
    assert!(
        report
            .render_findings()
            .contains("between sequence 1 and 5"),
        "the range is in the words, not only in the struct: {}",
        report.render_findings()
    );
}

#[test]
fn a_forged_replacement_segment_fails_because_at_prev_does_not_match() {
    // ★★ LAYER 3, and the test a naive implementation passes silently. Every
    // other check here is satisfied by the forgery — its chain recomputes, its
    // seals agree, its sequences are dense, it ends on a rotation marker. A
    // per-file chain would call it perfect. What it cannot forge is the
    // SUCCESSOR's @prev, which was written before the forgery existed.
    let dir = Scratch::new("forge");
    let handle = chained_handle(dir.path(), "bug:forge", "info", 1_700_000_000_000);
    let (first, _) = handle.open_segment().expect("a segment is open");
    handle.write(message(1_700_000_001_000, "damning")).ok();
    handle.write(message(1_700_000_002_000, "ordinary")).ok();
    handle
        .rotate(at(1_700_000_060_000))
        .expect("the rotation completes")
        .expect("a file destination rotates");
    handle.write(message(1_700_000_061_000, "later")).ok();
    handle
        .close(at(1_700_000_062_000))
        .expect("an orderly close");

    let on_disk = segments_on_disk(dir.path());
    assert_eq!(on_disk.len(), 2, "one rotation makes two segments");
    assert!(
        verify_chain(&on_disk, Vocabulary::builtin()).ok(),
        "the honest chain verifies:\n{}",
        verify_chain(&on_disk, Vocabulary::builtin()).render()
    );

    // The forgery: the damning entry is gone, and everything a per-file check
    // could look at has been made consistent again.
    let path = path_of(dir.path(), &first);
    let honest = std::fs::read_to_string(&path).expect("readable");
    let forged = forge_without(&honest, "damning");
    std::fs::write(&path, &forged).expect("writable");

    assert!(
        verify_segment(&forged, Vocabulary::builtin(), None).ok(),
        "the forgery is INTERNALLY perfect — this is the point of the test:\n{}",
        verify_segment(&forged, Vocabulary::builtin(), None).render_findings()
    );
    assert!(
        !forged.contains("damning"),
        "and the entry is genuinely gone"
    );

    let report = verify_chain(&segments_on_disk(dir.path()), Vocabulary::builtin());
    assert!(
        !report.ok(),
        "★ the chain spans the rotation, so the forgery is caught:\n{}",
        report.render()
    );
    let successor = report
        .segments
        .iter()
        .find(|s| s.name != first)
        .expect("the successor is in the report");
    assert!(
        successor
            .findings
            .iter()
            .any(|f| matches!(f, Finding::PrevMismatch { .. })),
        "and it is caught at the SEAM — @prev, and nowhere a per-file chain \
         would look: {:?}",
        successor.findings
    );
}

/// Rebuild a segment without the entries matching `drop`, as a competent forger
/// would: sequences renumbered densely, every seal recomputed over the surviving
/// chain, header untouched.
///
/// In the tests rather than in the crate, obviously — but written from the crate's
/// OWN primitives, because a forgery built by a weaker method would prove nothing
/// about what the verifier catches.
fn forge_without(text: &str, drop: &str) -> String {
    let (header, offset) = Header::parse(text).expect("a segment");
    let mut out = header.render().expect("the header renders");
    let mut chain = Chain::open(&header);
    let mut seq = 0u64;
    let mut sealed = 0u64;
    for raw in text[offset..].lines() {
        match Line::parse(raw, &header.prefixes) {
            Ok(Line::Entry(entry)) => {
                if raw.contains(drop) {
                    continue;
                }
                seq += 1;
                let mut fields = vec![("seq".to_string(), seq.to_string())];
                fields.extend(
                    entry
                        .fields
                        .iter()
                        .filter(|(k, _)| k != "seq")
                        .cloned()
                        .collect::<Vec<_>>(),
                );
                let line = Entry {
                    time: entry.time,
                    class: entry.class,
                    subject: entry.subject,
                    fields,
                }
                .render(&header.prefixes)
                .expect("renders");
                chain.advance(&line);
                out.push_str(&line);
                out.push('\n');
            }
            Ok(Line::Seal(_)) if seq > sealed => {
                out.push_str(
                    &Seal {
                        first: sealed + 1,
                        last: seq,
                        hash: chain.head().to_string(),
                        signature: None,
                    }
                    .render(),
                );
                out.push('\n');
                sealed = seq;
            }
            _ => {}
        }
    }
    out
}

#[test]
fn intact_rotations_do_not_record_chain_broken() {
    let dir = Scratch::new("intact-rotations");
    let handle = chained_handle(dir.path(), "bug:intact", "info", 1_700_000_000_000);
    for now in [1_700_000_060_000, 1_700_000_120_000] {
        handle
            .rotate(at(now))
            .expect("rotates")
            .expect("file destination");
    }
    handle.close(at(1_700_000_121_000)).expect("closes");
    let segments = segments_on_disk(dir.path());
    assert_eq!(segments.len(), 3);
    for (name, text) in &segments {
        assert!(
            !text.contains("log:ChainBroken"),
            "an intact rotation must not report a broken chain in {name}:\n{text}"
        );
    }
    let report = verify_chain(&segments, Vocabulary::builtin());
    assert!(report.ok(), "{}", report.render());
}

#[test]
fn a_rotation_that_cannot_verify_its_predecessor_lands_chain_broken_and_does_not_panic() {
    // Layer 4. The failure belongs in the record it is a failure of — an entry,
    // not an exception, because an exception would be caught by whatever was
    // rotating and the fact would leave no trace at all.
    let dir = Scratch::new("broken");
    let handle = chained_handle(dir.path(), "bug:broken", "info", 1_700_000_000_000);
    let (first, _) = handle.open_segment().expect("a segment is open");
    handle.write(message(1_700_000_001_000, "one")).ok();
    handle
        .rotate(at(1_700_000_060_000))
        .expect("the first rotation completes")
        .expect("a file destination rotates");

    // Tamper the now-sealed first segment while the process runs on. This is the
    // realistic attack: nobody edits a file the writer holds open.
    let path = path_of(dir.path(), &first);
    let text = std::fs::read_to_string(&path).expect("readable");
    std::fs::write(&path, text.replace("msg=one", "msg=two")).expect("writable");

    handle.write(message(1_700_000_061_000, "second")).ok();
    let third = handle
        .rotate(at(1_700_000_120_000))
        .expect("the rotation completes rather than throwing")
        .expect("a file destination rotates");

    let opened = std::fs::read_to_string(path_of(dir.path(), &third)).expect("readable");
    assert!(
        opened.contains("log:ChainBroken"),
        "the rotation recorded what it found, in the log:\n{opened}"
    );
    assert!(
        opened.contains(&first),
        "and it names the segment that failed, not merely that something did"
    );
    assert!(
        opened.contains("finding="),
        "with what was wrong, in the words verify uses:\n{opened}"
    );

    // Not fatal, and that is deliberate: a rotation that refused to complete
    // because a predecessor was tampered with would stop the log, which is
    // exactly what a tamperer wants.
    assert!(handle.is_open(), "the log kept logging");
    handle.close(at(1_700_000_121_000)).expect("closes");
}

#[test]
fn the_chain_survives_a_restart_and_a_different_instance_starts_its_own() {
    // The chain spans process RESTARTS as well as rotations: a writer opening on
    // a file destination reads the newest segment of its own instance and chains
    // from its head. Per INSTANCE, because the instance is the attribution key.
    let dir = Scratch::new("restart");
    let first = chained_handle(dir.path(), "bug:restart", "info", 1_700_000_000_000);
    let (first_segment, _) = first.open_segment().expect("open");
    first.write(message(1_700_000_001_000, "run one")).ok();
    first.close(at(1_700_000_002_000)).expect("closes");
    let head = head_of(&std::fs::read_to_string(path_of(dir.path(), &first_segment)).unwrap())
        .expect("a chain head");

    let second = chained_handle(dir.path(), "bug:restart", "info", 1_700_000_060_000);
    let (second_segment, _) = second.open_segment().expect("open");
    second.close(at(1_700_000_061_000)).expect("closes");
    let (header, _) = Header::parse(
        &std::fs::read_to_string(path_of(dir.path(), &second_segment)).expect("readable"),
    )
    .expect("a segment");
    assert_eq!(
        header.prev,
        Prev::Seal(head),
        "a new PROCESS continues the chain — @prev names the predecessor's final \
         seal, so a segment cannot be dropped between two runs either"
    );

    // A different instance is a different chain, and starts at genesis. That is
    // the right reading rather than a limitation: it is a different process, and
    // it never claimed to continue anyone.
    let other = chained_handle(dir.path(), "bug:other", "info", 1_700_000_120_000);
    let (other_segment, _) = other.open_segment().expect("open");
    other.close(at(1_700_000_121_000)).expect("closes");
    let (header, _) = Header::parse(
        &std::fs::read_to_string(path_of(dir.path(), &other_segment)).expect("readable"),
    )
    .expect("a segment");
    assert_eq!(header.prev, Prev::Genesis);
}

#[test]
fn a_bracketed_gap_verifies_and_an_unexplained_one_does_not() {
    // ★ THE omission check, and the reason verify is not just a hash walk. A hash
    // chain is tamper-evident and NOT omission-evident: it proves nothing was
    // ALTERED and cannot prove nothing was LEFT OUT. Lowering the level is
    // sanctioned omission, and the chain would bless the hole as perfectly intact.
    //
    // A level change through a handle is ALWAYS recorded now, by one of two
    // brackets: the `urn:log:config` write lands one in the segment open at the
    // time, and the writer that opens at a different level lands its own in the
    // new segment and seals it (#904 item 13). Both runs below verify.
    for recorded_by_the_endpoint in [true, false] {
        let dir = Scratch::new(if recorded_by_the_endpoint {
            "bracketed"
        } else {
            "writer-bracketed"
        });
        let handle = chained_handle(dir.path(), "bug:level", "debug", 1_700_000_000_000);
        handle.write(message(1_700_000_001_000, "at debug")).ok();
        if recorded_by_the_endpoint {
            // What a `urn:log:config` write lands: always-land, in the segment
            // that was open when the change was made, effective at the next one.
            handle
                .write(
                    Entry::new(at(1_700_000_002_000), LEVEL_CHANGE_CLASS, CONFIG)
                        .with("key", "level")
                        .with("from", "https://ikigai-rs.dev/ns/log#debug")
                        .with("to", "https://ikigai-rs.dev/ns/log#info")
                        .with("effective", "next-segment"),
                )
                .expect("an always-land entry lands at every level");
        }
        handle.set_config(
            handle
                .config()
                .with_level("info")
                .expect("a level the vocabulary defines"),
        );
        handle
            .rotate(at(1_700_000_060_000))
            .expect("rotates")
            .expect("a file destination rotates");
        handle.close(at(1_700_000_061_000)).expect("closes");

        let segments = segments_on_disk(dir.path());
        let report = verify_chain(&segments, Vocabulary::builtin());
        assert!(
            report.ok(),
            "a level change that left a marker is EXPLAINED absence:\n{}",
            report.render()
        );
        assert!(
            segments[1].1.contains("effective=this-segment"),
            "the successor records the change it opened with, whoever asked for it:\n{}",
            segments[1].1
        );
    }

    // The unexplained case needs a writer that does not know its predecessor —
    // the sink path, chained by hand — because every handle-driven change is
    // now recorded by one bracket or the other.
    let (mut debug, debug_lines) = writer_at("debug");
    debug.write(message(1, "at debug")).expect("writes");
    let closed = debug.close(at(2)).expect("closes");
    let info_lines = Captured::default();
    let info = Writer::open_with_sink_and(
        &config_at("info"),
        Vocabulary::shared_builtin(),
        at(60_000),
        info_lines.sink(),
        crate::WriterOptions {
            prev: Some(Prev::Seal(closed.head)),
            ..crate::WriterOptions::default()
        },
    )
    .expect("opens");
    info.close(at(61_000)).expect("closes");
    let report = verify_chain(
        &[
            (String::from("a"), debug_lines.text()),
            (String::from("b"), info_lines.text()),
        ],
        Vocabulary::builtin(),
    );
    assert!(
        !report.ok()
            && report.segments.iter().any(|s| s
                .findings
                .iter()
                .any(|f| matches!(f, Finding::UnbracketedLevelChange { .. }))),
        "★ the level dropped from debug to info and nothing recorded it — the hashes \
         all agree, and that is exactly the point:\n{}",
        report.render()
    );
}

#[test]
fn a_removed_entry_is_caught_by_the_sequence_even_where_a_level_would_not_explain_it() {
    // Emission advances the counter only for entries actually WRITTEN, so a
    // level-filtered entry consumes no sequence number. That is what makes a jump
    // mean "removed" rather than "filtered", and it is why the check is worth
    // making at all.
    let (mut writer, captured) = writer_at("info");
    writer.write(message(1, "kept")).expect("writes");
    writer
        .write(Entry::new(at(2), log("Resolution"), "urn:x"))
        .expect("filtered at info");
    writer.write(message(3, "also kept")).expect("writes");
    let text = captured.text();
    assert!(
        text.contains("seq=2") && text.contains("seq=3") && !text.contains("Resolution"),
        "the filtered entry consumed no sequence number:\n{text}"
    );

    let gutted = text
        .lines()
        .filter(|l| !l.contains("msg=kept"))
        .collect::<Vec<_>>()
        .join("\n");
    let report = verify_segment(&format!("{gutted}\n"), Vocabulary::builtin(), None);
    assert!(
        report
            .findings
            .iter()
            .any(|f| matches!(f, Finding::SequenceGap { after: 1, next: 3 })),
        "{:?}",
        report.findings
    );
}

#[test]
fn a_crashed_tail_is_noted_and_not_called_broken() {
    // The split that decides whether anyone reads this verifier. A daemon that
    // was killed leaves an unmarked end on every restart, and a tool that called
    // that BROKEN would train its operator to disregard the word.
    let (mut writer, captured) = writer_at("info");
    writer
        .write(message(1, "and then nothing"))
        .expect("writes");
    let report = verify_segment(&captured.text(), Vocabulary::builtin(), None);
    assert!(
        report.ok(),
        "a crash is not tampering:\n{}",
        report.render_findings()
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| matches!(f, Finding::UnmarkedEnd { .. })),
        "but it is REPORTED — silence about it would be the other failure: {:?}",
        report.findings
    );
    assert!(report
        .findings
        .iter()
        .any(|f| matches!(f, Finding::UnsealedTail { from: 1, to: 2 })));
}

#[test]
fn a_rotated_segment_is_finished_and_therefore_cacheable() {
    // ★★ THE cacheability trap, and the single highest-value line in this
    // milestone. `is_finished` keyed on log:ProcessStop ALONE leaves every
    // ROTATED segment — the common case for analysis, since a daemon writes one
    // stop marker in its life and a rotation every day — permanently uncacheable,
    // at 196 ms live versus 40 µs cached, ~4,900×, with NO test failing either
    // way, because expiry is not something an assertion about the graph can see.
    let dir = Scratch::new("rotated-cacheable");
    let handle = chained_handle(dir.path(), "bug:rot", "info", 1_700_000_000_000);
    let (first, _) = handle.open_segment().expect("a segment is open");
    handle.write(message(1_700_000_001_000, "before")).ok();
    let second = handle
        .rotate(at(1_700_000_060_000))
        .expect("rotates")
        .expect("a file destination rotates");
    assert_ne!(first, second, "a rotation opens a new segment");

    let kernel = kernel(handle.clone());
    let rotated = source(&kernel, &first, &[]);
    assert_eq!(
        rotated.expiry,
        Expiry::Never,
        "a ROTATED segment is as immutable as a stopped one, and nothing will \
         ever append to it again"
    );
    assert!(rotated
        .threads()
        .iter()
        .any(|t| t.as_str().starts_with("urn:file:")));

    // The successor is live, and stays uncached — this process is appending to it.
    assert_eq!(source(&kernel, &second, &[]).expiry, Expiry::Always);

    // And the rotation marker is the LAST entry, which is what `is_finished`
    // reads: a rotation is followed by its final seal and nothing else.
    let text = std::fs::read_to_string(path_of(dir.path(), &first)).expect("readable");
    let last_entry = text
        .lines()
        .rfind(|l| Line::parse(l, &prefixes()).is_ok_and(|l| matches!(l, Line::Entry(_))))
        .expect("entries");
    assert!(last_entry.contains("log:Rotation"), "{text}");
    assert!(
        text.lines().last().is_some_and(|l| l.starts_with("#seal")),
        "and the seal covers it — a rotation marker outside every checkpoint \
         would be the one entry removable for free:\n{text}"
    );
    handle.close(at(1_700_000_120_000)).expect("closes");
}

#[test]
fn the_rotation_marker_names_its_successor() {
    let dir = Scratch::new("successor");
    let handle = chained_handle(dir.path(), "bug:next", "info", 1_700_000_000_000);
    let (first, _) = handle.open_segment().expect("open");
    let second = handle
        .rotate(at(1_700_000_060_000))
        .expect("rotates")
        .expect("rotates");
    let text = std::fs::read_to_string(path_of(dir.path(), &first)).expect("readable");
    assert!(
        text.contains(&format!("next={second}")),
        "the successor's IRI is derivable at the moment of rotation, which is the \
         only reason it can be named before the segment exists:\n{text}"
    );
    handle.close(at(1_700_000_061_000)).expect("closes");

    // And it transrepts as an edge, not as a string — log:successor's range is
    // log:Segment, so the forward link joins.
    let triples = reparse(
        &crate::graph::to_turtle(&text, Vocabulary::builtin(), &crate::graph::Options::all())
            .expect("transrepts"),
    );
    assert!(
        objects(
            &triples,
            &format!("{first}:2"),
            "https://ikigai-rs.dev/ns/log#successor"
        )
        .contains(&&node(&second)),
        "log:successor is an IRI"
    );
}

#[test]
fn a_rotation_policy_rolls_the_segment_over_without_being_asked() {
    let dir = Scratch::new("auto-rotate");
    let config = LogConfig::default()
        .with_instance("bug:auto")
        .with_level("info")
        .expect("a real level")
        .with_destination(Destination::File)
        .with_directory(dir.path());
    let handle = Arc::new(LogHandle::new(Some(dir.path().to_path_buf()), None, config));
    handle.set_policies(
        SealPolicy::default(),
        RotationPolicy {
            max_entries: Some(3),
            max_age_millis: None,
        },
    );
    handle
        .open(Vocabulary::shared_builtin(), at(1_700_000_000_000))
        .expect("opens");

    // ProcessStart is seq 1; two more reaches the bound and rolls over.
    handle
        .write(message(1_700_000_001_000, "a"))
        .expect("writes");
    handle
        .write(message(1_700_000_002_000, "b"))
        .expect("writes");
    assert_eq!(
        segments_on_disk(dir.path()).len(),
        2,
        "the segment rolled over on its own — a log has no tick of its own, so \
         the write is the only moment there is to judge the policy at"
    );
    handle.close(at(1_700_000_003_000)).expect("closes");
    let report = verify_chain(&segments_on_disk(dir.path()), Vocabulary::builtin());
    assert!(
        report.ok(),
        "and the chain is intact across it:\n{}",
        report.render()
    );
}

#[test]
fn verify_identifies_this_process_open_segment() {
    let dir = Scratch::new("verify-open-ending");
    let handle = chained_handle(dir.path(), "bug:open", "info", 1_700_000_000_000);
    let (segment, _) = handle.open_segment().expect("open");
    let kernel = kernel(handle);
    let body = text_of(&source(&kernel, VERIFY_IRI, &[]));
    assert!(body.contains(&format!("segment {segment} OK")), "{body}");
    assert!(
        body.contains("noted is open: this process is writing it"),
        "{body}"
    );
    assert!(body.contains("verified 1 segment(s), 0 broken"), "{body}");
}

#[test]
fn verify_without_writer_reports_uncertain_end() {
    let (mut writer, captured) = writer_at("info");
    writer.write(message(1, "still here")).expect("writes");
    let report = verify_segment(&captured.text(), Vocabulary::builtin(), None);
    let text = report.render_findings();
    assert!(
        text.contains("not an orderly stop or a rotation: its process died or is still writing"),
        "{text}"
    );
    assert!(report.ok());
}

#[test]
fn verify_reports_crash_when_successor_names_unmarked_head() {
    let dir = Scratch::new("verify-crash-successor");
    let handle = chained_handle(dir.path(), "bug:crash", "info", 1_700_000_000_000);
    let (first, _) = handle.open_segment().expect("open");
    handle
        .write(message(1_700_000_001_000, "last"))
        .expect("writes");
    let first_text = std::fs::read_to_string(path_of(dir.path(), &first)).unwrap();
    let first_report = verify_segment(&first_text, Vocabulary::builtin(), None);
    let (mut header, _) = Header::parse(&first_text).unwrap();
    header.name = "urn:log:bug:crash:2023-11-14T22-13-22Z".into();
    header.prev = Prev::Seal(first_report.head.clone());
    let successor = header.render().unwrap();
    std::fs::write(dir.path().join("successor.log"), &successor).unwrap();
    let report = verify_chain(
        &[
            (first.clone(), first_text),
            (header.name.clone(), successor),
        ],
        Vocabulary::builtin(),
    );
    let finding = report.segments[0].render_findings();
    assert!(
        finding.contains("not an orderly stop or a rotation: the process died"),
        "{finding}"
    );
    assert!(report.ok(), "{}", report.render());
    // A separate verifier has no handle on the first segment's writer.
    let other = Arc::new(LogHandle::new(
        Some(dir.path().to_path_buf()),
        None,
        LogConfig::default()
            .with_destination(Destination::File)
            .with_directory(dir.path()),
    ));
    let kernel = kernel(other);
    let targeted = text_of(&source(&kernel, VERIFY_IRI, &[("segment", &first)]));
    assert!(
        targeted.contains("not an orderly stop or a rotation: the process died"),
        "{targeted}"
    );
    assert!(
        targeted.contains("verified 1 segment(s), 0 broken"),
        "{targeted}"
    );
}

#[test]
fn verify_binds_above_the_template_and_reports_through_the_kernel() {
    // ★ `urn:log:{segment}` is a template that matches EVERY urn:log: IRI. Bound
    // below it, `urn:log:verify` resolves as a segment named `verify` and the
    // failure is "no segment <urn:log:verify>" — an error that says nothing about
    // what actually went wrong, so nothing but this test would catch it.
    let dir = Scratch::new("verify-endpoint");
    let handle = chained_handle(dir.path(), "bug:vrfy", "info", 1_700_000_000_000);
    let (segment, _) = handle.open_segment().expect("open");
    handle.write(message(1_700_000_001_000, "one")).ok();
    handle.close(at(1_700_000_002_000)).expect("closes");

    let kernel = kernel(handle);
    let body = text_of(&source(&kernel, VERIFY_IRI, &[]));
    assert!(
        !body.contains("no segment"),
        "resolved as the verifier, not as a segment named `verify`: {body}"
    );
    assert!(
        body.contains(&format!("segment {segment} OK")),
        "one greppable line per segment: {body}"
    );
    assert!(body.contains("verified 1 segment(s), 0 broken"), "{body}");

    // The piped face verifies a blob in isolation — everything except the link,
    // because a segment arriving over a wire has no predecessor to check against.
    let honest = std::fs::read_to_string(path_of(dir.path(), &segment)).expect("readable");
    let piped = text_of(&source(&kernel, VERIFY_IRI, &[("content", &honest)]));
    assert!(piped.contains("OK"), "{piped}");
    let tampered = honest.replace("msg=one", "msg=two");
    let piped = text_of(&source(&kernel, VERIFY_IRI, &[("content", &tampered)]));
    assert!(piped.contains("BROKEN"), "{piped}");
}

#[test]
fn verify_checks_an_instance_chain_against_an_expected_head() {
    // Ledger #4510: link verification alone passes any valid prefix, so the
    // verifier takes a head held elsewhere (`head=`, a seal hash) or a stated
    // length (`entries=`) and says BROKEN when the chain ends before it.
    let dir = Scratch::new("verify-expected");
    let handle = chained_handle(dir.path(), "bug:xpct", "info", 1_700_000_000_000);
    let (segment, _) = handle.open_segment().expect("open");
    handle.write(message(1_700_000_001_000, "one")).ok();
    handle.close(at(1_700_000_002_000)).expect("closes");
    let text = std::fs::read_to_string(path_of(dir.path(), &segment)).expect("readable");
    let head = crate::chain::head_of(&text).expect("a head");
    let entries = crate::chain::verify_segment(&text, Vocabulary::builtin(), None).entries;
    let instance = "urn:ikigai:instance:bug:xpct";

    let kernel = kernel(handle);
    let body = text_of(&source(
        &kernel,
        VERIFY_IRI,
        &[("instance", instance), ("head", &head)],
    ));
    assert!(
        body.contains(&format!("expected OK head={head}\n")),
        "{body}"
    );
    assert!(
        body.ends_with("verified 1 segment(s), 0 broken\n"),
        "{body}"
    );

    // A head this chain never reached: what a chain cut short looks like.
    let ahead = format!("sha256:{}", "0".repeat(64));
    let body = text_of(&source(
        &kernel,
        VERIFY_IRI,
        &[("instance", instance), ("head", &ahead)],
    ));
    assert!(
        body.contains(&format!(
            "  BROKEN no seal in this chain states its expected head {ahead}: the chain \
             ends before it, or was rewritten before it\n"
        )),
        "{body}"
    );
    assert!(
        body.ends_with("verified 1 segment(s), 0 broken, expected head not reached\n"),
        "{body}"
    );

    let more = (entries + 1).to_string();
    let body = text_of(&source(
        &kernel,
        VERIFY_IRI,
        &[("instance", instance), ("entries", &more)],
    ));
    assert!(
        body.contains(&format!("expected BROKEN entries={more}\n")),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "the chain holds {entries} entries but {more} were expected"
        )),
        "{body}"
    );

    // A head is one chain's, so it needs `instance` and refuses `segment`.
    for args in [
        vec![("head", head.as_str())],
        vec![
            ("instance", instance),
            ("segment", segment.as_str()),
            ("head", head.as_str()),
        ],
    ] {
        let refused = futures::executor::block_on(
            kernel.issue(source_request(VERIFY_IRI, &args), &Capability::root()),
        )
        .expect_err("refused");
        assert!(
            refused
                .to_string()
                .contains("an expected head is one chain's"),
            "{refused}"
        );
    }
    let refused = futures::executor::block_on(kernel.issue(
        source_request(VERIFY_IRI, &[("instance", instance), ("entries", "many")]),
        &Capability::root(),
    ))
    .expect_err("refused");
    assert!(
        refused
            .to_string()
            .contains("a count of entries is a whole number, not many"),
        "{refused}"
    );
}

#[test]
fn verify_streams_a_directory_larger_than_the_old_total_budget() {
    // ★ The claim of ledger #4099, reproduced: verification read the whole
    // directory under one 64 MiB budget, so a host that never prunes answered
    // `over budget` to `urn:log:verify` — and to `segment=`, which read every
    // file before filtering — for good. Generated, never committed: a chain of
    // seven segments of ~10 MiB each, about 70 MiB in all.
    let dir = Scratch::new("verify-streams");
    let handle = chained_handle(dir.path(), "bug:big", "info", 1_700_000_000_000);
    let chunk = "x".repeat(256 * 1024);
    let mut now = 1_700_000_001_000;
    let mut names = Vec::new();
    for _ in 0..7 {
        names.push(handle.open_segment().expect("open").0);
        for _ in 0..40 {
            handle.write(message(now, &chunk)).expect("writes");
            now += 1;
        }
        handle.rotate(at(now)).expect("rotates");
        now += 1;
    }
    handle.close(at(now)).expect("closes");
    let total: u64 = std::fs::read_dir(dir.path())
        .expect("the scratch dir")
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum();
    assert!(
        total > 64 * 1024 * 1024,
        "the fixture exceeds 64 MiB: {total}"
    );

    let kernel = kernel(handle);
    let body = text_of(&source(&kernel, VERIFY_IRI, &[]));
    assert!(
        body.contains("verified 8 segment(s), 0 broken"),
        "every segment, one at a time, with its link checked: {body}"
    );
    for name in &names {
        assert!(body.contains(&format!("segment {name} OK")), "{body}");
    }

    // `segment=` names one segment and reads it and its predecessor, never the
    // directory — and still checks the link across the rotation.
    let middle = &names[3];
    let body = text_of(&source(&kernel, VERIFY_IRI, &[("segment", middle)]));
    assert!(body.contains(&format!("segment {middle} OK")), "{body}");
    assert!(body.contains("verified 1 segment(s), 0 broken"), "{body}");

    // Tampering past the old budget is still found, and localized.
    let path = path_of(dir.path(), &names[5]);
    let honest = std::fs::read_to_string(&path).expect("readable");
    std::fs::write(&path, honest.replacen("msg=xxxx", "msg=yxxx", 1)).expect("tampers");
    let body = text_of(&source(&kernel, VERIFY_IRI, &[]));
    assert!(
        body.contains(&format!("segment {} BROKEN", names[5])),
        "{body}"
    );
    assert!(body.contains("verified 8 segment(s), 1 broken"), "{body}");
    let body = text_of(&source(&kernel, VERIFY_IRI, &[("segment", &names[6])]));
    assert!(
        body.contains(&format!("segment {} OK", names[6])),
        "a successor's own chain and link still hold; the damage is its predecessor's: {body}"
    );
}

#[test]
fn verifying_without_the_capability_is_refused() {
    let dir = Scratch::new("verify-cap");
    let handle = chained_handle(dir.path(), "bug:cap", "info", 1_700_000_000_000);
    let described =
        crate::segments::VerifyEndpoint::new(handle, Vocabulary::shared_builtin()).describe();
    let read = described
        .action_specs()
        .into_iter()
        .find(|a| a.verb == Verb::Source)
        .expect("a Source action");
    assert_eq!(
        read.requires,
        vec![CAP_READ.to_string()],
        "declared = enforced: a verdict about the log is at least as sensitive as \
         the log"
    );
}

#[test]
fn the_always_land_classes_the_chain_depends_on_are_all_declared() {
    // Every legitimate source of absence must leave a marker, and rotation and
    // chain breaks are two of them. Asserted because the emission rule is
    // arithmetic over the vocabulary — a class that lost its log:always would go
    // quiet at `error` and nothing else would say so.
    let vocab = Vocabulary::builtin();
    for class in [ROTATION_CLASS, CHAIN_BROKEN_CLASS] {
        assert!(
            vocab.emits(class, rank(vocab, "error")),
            "{class} lands whatever the dial says"
        );
    }
    assert_eq!(
        vocab.key("next").map(|k| k.property.as_str()),
        Some("https://ikigai-rs.dev/ns/log#successor")
    );
    assert_eq!(
        vocab.key("next").and_then(|k| k.range.clone()),
        Some("https://ikigai-rs.dev/ns/log#Segment".to_string()),
        "the forward link is an EDGE, so it joins"
    );
}

/// The measurement behind [`a_rotated_segment_is_finished_and_therefore_cacheable`]
/// and behind the ★ note in [`crate::segments`], kept so the number can be
/// re-derived rather than believed.
///
/// `#[ignore]`d because it is a measurement and not an assertion: a timing
/// threshold in CI is a flake generator, and the thing worth asserting — that a
/// rotated segment is `Expiry::Never` — is asserted in the test above, where it
/// cannot be flaky. Run it with
/// `cargo test measure_rotated -- --ignored --nocapture`.
///
/// Debug build, so read the RATIO and not the absolute numbers. Measured
/// 2026-08-23 over a 585 KB / 5,002-entry rotated segment: **133 ms** to
/// transrept, which is what an uncached read pays EVERY time, against **29 µs**
/// served from cache — ~4,600×, matching T3's ~4,900× on a comparable segment.
#[test]
#[ignore = "measurement, not an assertion — see the doc comment"]
fn measure_rotated_segment_read_either_side_of_the_is_finished_fix() {
    let dir = Scratch::new("measure");
    let handle = chained_handle(dir.path(), "bug:measure", "info", 1_700_000_000_000);
    let (first, _) = handle.open_segment().expect("open");
    for i in 0..5_000u64 {
        handle
            .write(message(
                1_700_000_000_000 + i,
                "a representative line of prose about a resolution",
            ))
            .expect("writes");
    }
    let second = handle
        .rotate(at(1_700_001_000_000))
        .expect("rotates")
        .expect("rotates");
    let path = path_of(dir.path(), &first);
    let bytes = std::fs::metadata(&path).unwrap().len();
    let text = std::fs::read_to_string(&path).unwrap();
    let entries = text.lines().filter(|l| l.starts_with("20")).count();
    println!("segment: {bytes} bytes, {entries} entries, successor {second}");

    let kernel = kernel(handle.clone());

    // BEFORE the fix: `is_finished` keyed on log:ProcessStop alone, so a ROTATED
    // segment read as live and EVERY read re-transrepted it. That per-read cost
    // is exactly `to_turtle` over the whole segment — the same work the cold
    // read below does once and then never again.
    let start = std::time::Instant::now();
    let turtle =
        crate::graph::to_turtle(&text, Vocabulary::builtin(), &crate::graph::Options::all())
            .expect("transrepts");
    let live = start.elapsed();
    println!(
        "BEFORE (uncached, every read): {live:?} -> {} bytes",
        turtle.len()
    );

    // AFTER: the rotation marker ends the segment, so it is cacheable.
    let first_read = std::time::Instant::now();
    let cold = source(&kernel, &first, &[]);
    let cold_time = first_read.elapsed();
    // Best of ten: the first cached read pays allocation the later ones do not,
    // and what is being measured is the steady state a query hits.
    let mut warm_time = std::time::Duration::MAX;
    let mut warm = cold.clone();
    for _ in 0..10 {
        let read = std::time::Instant::now();
        warm = source(&kernel, &first, &[]);
        warm_time = warm_time.min(read.elapsed());
    }
    println!("AFTER  (cold): {cold_time:?}  expiry={:?}", cold.expiry);
    println!("AFTER  (cached): {warm_time:?}  expiry={:?}", warm.expiry);
    println!(
        "ratio: {:.0}x",
        live.as_secs_f64() / warm_time.as_secs_f64()
    );
    handle.close(at(1_700_002_000_000)).expect("closes");
}

#[test]
fn exists_answers_a_chain_walk_without_reading_a_segment() {
    let dir = Scratch::new("exists");
    let handle = chained_handle(dir.path(), "bug:exists", "info", 1_700_000_000_000);
    let (segment, _) = handle.open_segment().expect("open");
    let kernel = kernel(handle.clone());

    let found = futures::executor::block_on(kernel.issue(
        Request::new(Verb::Exists, Iri::parse(&segment).expect("a valid IRI")),
        &Capability::root(),
    ))
    .expect("Exists resolves");
    assert_eq!(text_of(&found), "true");
    assert!(
        found
            .threads()
            .iter()
            .any(|t| t.as_str().starts_with("urn:file:")),
        "a found segment declares its file's thread, so a caller caching \
         downstream of this is not caching a stale yes"
    );

    let absent = futures::executor::block_on(kernel.issue(
        Request::new(
            Verb::Exists,
            Iri::parse("urn:log:bug:exists:1999-01-01T00-00-00Z").expect("a valid IRI"),
        ),
        &Capability::root(),
    ))
    .expect("Exists resolves for an absent segment too");
    assert_eq!(
        text_of(&absent),
        "false",
        "an absent segment is an ANSWER, not an error: following a @prev into a \
         segment retention removed should say so"
    );
    handle.close(at(1_700_000_001_000)).expect("closes");
}

#[test]
fn deleting_the_newest_segment_is_caught_by_the_rotation_marker() {
    // The hole @prev cannot close. @prev catches a segment removed from the
    // MIDDLE — the one after it still points at what should have been there. But
    // nothing points forward at the LAST segment, so truncating the chain at its
    // head would be free, and the head is the recent past: the part worth
    // erasing. The rotation marker's `next=` is the forward link that notices.
    let dir = Scratch::new("truncate");
    let handle = chained_handle(dir.path(), "bug:trunc", "info", 1_700_000_000_000);
    let (first, _) = handle.open_segment().expect("open");
    let second = handle
        .rotate(at(1_700_000_060_000))
        .expect("rotates")
        .expect("rotates");
    handle.write(message(1_700_000_061_000, "recent")).ok();
    handle.close(at(1_700_000_062_000)).expect("closes");
    assert!(
        verify_chain(&segments_on_disk(dir.path()), Vocabulary::builtin()).ok(),
        "the intact chain verifies"
    );

    std::fs::remove_file(path_of(dir.path(), &second)).expect("the attacker deletes it");
    let report = verify_chain(&segments_on_disk(dir.path()), Vocabulary::builtin());
    assert!(!report.ok(), "{}", report.render());
    assert!(
        report.segments.iter().any(|s| s.findings.iter().any(|f| {
            matches!(f, Finding::MissingSuccessor { after, successor }
                if after == &first && successor == &second)
        })),
        "and it names both ends of the cut:\n{}",
        report.render()
    );
}

#[test]
fn a_writer_with_no_file_does_not_rotate_and_is_not_lost() {
    // Rotation is judged on the WRITER, not on the config: a console segment has
    // no successor to open, and rotating it would mean discarding the chain
    // rather than continuing it. The writer must come back either way — a
    // rotation that could not proceed must leave the log logging.
    let home = Scratch::new("no-rotate");
    let (handle, captured) = open_handle(home.path(), None, "info");
    assert!(
        handle
            .rotate(at(1_700_000_001_000))
            .expect("asking is not an error")
            .is_none(),
        "there is no file to roll"
    );
    assert!(handle.is_open(), "and the writer came back");
    handle
        .write(message(1_700_000_002_000, "still logging"))
        .expect("writes");
    assert!(captured.text().contains("still logging"));
}

// =====================================================================================
// T5 — the kernel writes the log
// =====================================================================================

use ikigai_core::{
    ActionSpec, Description, EndpointSpace, Exact, FnEndpoint, ReprType, TraceEvent, Tracer,
    DENIED_NOTE,
};

use crate::tracer::{class_for, entry_for, LogTracer, DROP_REASONS};
use crate::vocabulary::{
    CACHE_HIT_CLASS, CAPABILITY_DENIED_CLASS, DROPPED_CLASS, RESOLUTION_CLASS,
};

const TRACED_IRI: &str = "urn:traced:thing";
const GATED_IRI: &str = "urn:traced:gated";
const CAP_TRACED: &str = "urn:cap:traced:read";

/// A space with nothing to do with logging: two endpoints, one public and
/// cacheable, one behind a declared capability. Resolving THESE is what the
/// tracer observes, so nothing in these tests can pass by accident because the
/// log happened to be resolving itself.
fn traced_space() -> EndpointSpace {
    let thing = FnEndpoint::new("tracedThing", |_inv| {
        Ok(
            Representation::new(ReprType::new("text/plain"), b"thing".to_vec())
                // Cacheable, so a second resolution is a CACHE HIT and the class
                // changes — which is the whole reason cache_hit is not a column.
                .cacheable(),
        )
    });
    let gated = FnEndpoint::new("tracedGated", |_inv| {
        Ok(Representation::new(
            ReprType::new("text/plain"),
            b"gated".to_vec(),
        ))
    })
    .with_description(
        Description::new("tracedGated").action(ActionSpec::new(Verb::Source).requires(CAP_TRACED)),
    );
    EndpointSpace::new()
        .bind(Exact::new(TRACED_IRI), thing)
        .bind(Exact::new(GATED_IRI), gated)
}

/// A kernel over [`traced_space`] with `tracer` installed and the same clock the
/// tracer stamps from — the arrangement a host builds.
fn traced_kernel(tracer: Arc<LogTracer>, millis: u64) -> Kernel {
    let kernel = Kernel::new(Arc::new(traced_space())).with_clock(Arc::new(Fixed(millis)));
    kernel.set_tracer(tracer);
    kernel
}

fn tracer_for(handle: Arc<LogHandle>, millis: u64) -> Arc<LogTracer> {
    Arc::new(LogTracer::new(handle, Arc::new(Fixed(millis))))
}

fn get(iri: &str) -> Request {
    Request::new(Verb::Source, Iri::parse(iri).expect("a valid IRI"))
}

/// Every entry line of a capture, parsed back through the T1 grammar — the
/// oracle. String matching would pass on a line that does not parse, which is
/// exactly the failure worth catching.
fn entries(captured: &Captured) -> Vec<Entry> {
    let text = captured.text();
    let (header, _) = Header::parse(&text).expect("the header parses");
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('@') && !line.starts_with('#'))
        .map(|line| match Line::parse(line, &header.prefixes) {
            Ok(Line::Entry(entry)) => entry,
            other => panic!("{line}\nis not an entry: {other:?}"),
        })
        .collect()
}

/// The entries of one class.
fn of_class(captured: &Captured, class: &str) -> Vec<Entry> {
    entries(captured)
        .into_iter()
        .filter(|entry| entry.class == class)
        .collect()
}

#[test]
fn a_real_resolution_lands_as_one_resolution_entry_with_the_facts_the_kernel_had() {
    let home = Scratch::new("tracer-resolution");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let tracer = tracer_for(handle, 1_700_000_000_000);
    let kernel = traced_kernel(tracer, 1_700_000_000_000);

    futures::executor::block_on(kernel.issue(get(TRACED_IRI), &Capability::root()))
        .expect("it resolves");

    let resolutions = of_class(&captured, RESOLUTION_CLASS);
    assert_eq!(resolutions.len(), 1, "{:#?}", entries(&captured));
    let entry = &resolutions[0];
    assert_eq!(entry.subject, TRACED_IRI, "the subject IS the target");
    assert_eq!(entry.time, at(1_700_000_000_000), "stamped from the kernel");
    assert!(
        entry.get("worker").is_some(),
        "the worker column: {entry:?}"
    );
    assert_eq!(entry.get("span"), Some("0"), "the root span");
    assert_eq!(entry.get("parent"), None, "which has no parent");
    assert_eq!(entry.get("dur"), Some("0"), "a fixed clock does not move");
    assert_eq!(
        entry.get("cap"),
        None,
        "root authority is stated by ABSENCE — the vocabulary says so, and an \
         empty scope set is a different fact from full authority"
    );
}

#[test]
fn one_resolution_is_exactly_one_entry_because_nothing_in_the_write_path_resolves() {
    // ★ THE catastrophic case. A tracer that wrote by RESOLVING would produce a
    // TraceEvent for its own write, which would produce another, forever. The
    // write path is `std::fs` (or a sink) and touches no kernel — this is what
    // catches the day that stops being true, before production does.
    let home = Scratch::new("tracer-recursion");
    let (handle, captured) = open_handle(home.path(), None, "trace");
    let tracer = tracer_for(handle, 1_700_000_000_000);
    let kernel = traced_kernel(tracer.clone(), 1_700_000_000_000);

    futures::executor::block_on(kernel.issue(get(TRACED_IRI), &Capability::root()))
        .expect("it resolves");

    // `trace` is the top of the dial: nothing is excluded here, so a second
    // entry would be a second EVENT rather than a filtered one.
    let written = entries(&captured);
    let resolutions: Vec<_> = written
        .iter()
        .filter(|e| e.class == RESOLUTION_CLASS || e.class == CACHE_HIT_CLASS)
        .collect();
    assert_eq!(
        resolutions.len(),
        1,
        "one resolution, one entry — anything more is the write path resolving:\n{written:#?}"
    );
    assert_eq!(
        tracer.pending_drops()[2],
        0,
        "and the re-entrancy guard never fired, so the count is a real one \
         rather than recursion being silently absorbed"
    );
}

#[test]
fn a_cache_hit_is_its_own_class_and_the_dial_can_therefore_exclude_it() {
    let home = Scratch::new("tracer-cachehit");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let tracer = tracer_for(handle, 1_700_000_000_000);
    let kernel = traced_kernel(tracer, 1_700_000_000_000);

    for _ in 0..2 {
        futures::executor::block_on(kernel.issue(get(TRACED_IRI), &Capability::root()))
            .expect("it resolves");
    }

    assert_eq!(
        of_class(&captured, RESOLUTION_CLASS).len(),
        1,
        "the computed one: {:#?}",
        entries(&captured)
    );
    assert!(
        of_class(&captured, CACHE_HIT_CLASS).is_empty(),
        "and at `debug` the cache hit is EXCLUDED — which is only possible \
         because it is a class and not a boolean column: {:#?}",
        entries(&captured)
    );

    // The same two resolutions one notch up the dial.
    let home = Scratch::new("tracer-cachehit-trace");
    let (handle, captured) = open_handle(home.path(), None, "trace");
    let tracer = tracer_for(handle, 1_700_000_000_000);
    let kernel = traced_kernel(tracer, 1_700_000_000_000);
    for _ in 0..2 {
        futures::executor::block_on(kernel.issue(get(TRACED_IRI), &Capability::root()))
            .expect("it resolves");
    }
    let hits = of_class(&captured, CACHE_HIT_CLASS);
    assert_eq!(hits.len(), 1, "{:#?}", entries(&captured));
    assert_eq!(hits[0].subject, TRACED_IRI);
    assert_eq!(
        of_class(&captured, RESOLUTION_CLASS).len(),
        1,
        "and log:CacheHit is a SUBCLASS, so it does not double-count as one"
    );
}

#[test]
fn the_kernel_reports_a_refusal_the_denied_action_could_never_write() {
    // ★★ The entry T2 could not write. `error` is the bottom of the dial: a
    // refused authority is a security fact, so log:CapabilityDenied is
    // always-land and landing HERE means it lands everywhere.
    let home = Scratch::new("tracer-denied");
    let (handle, captured) = open_handle(home.path(), None, "error");
    let tracer = tracer_for(handle, 1_700_000_000_777);
    let kernel = traced_kernel(tracer, 1_700_000_000_777);

    let error = futures::executor::block_on(kernel.issue(
        get(GATED_IRI),
        &Capability::scoped(["urn:cap:something:else"]),
    ))
    .expect_err("the floor refuses it before dispatch");
    assert!(matches!(error, Error::Denied(_)), "{error:?}");

    let denials = of_class(&captured, CAPABILITY_DENIED_CLASS);
    assert_eq!(denials.len(), 1, "{:#?}", entries(&captured));
    let entry = &denials[0];
    assert_eq!(entry.subject, GATED_IRI, "what the caller was refused");
    assert_eq!(
        entry.get("denied"),
        Some(CAP_TRACED),
        "the scope the caller LACKED, under the kernel's own note key"
    );
    assert_eq!(
        entry.get("cap"),
        Some("urn:cap:something:else"),
        "and the authority it HELD — two different facts, two columns"
    );
    assert_eq!(
        entry.get("dur"),
        None,
        "nothing ran, so there is no duration to state; dur=0 would claim it \
         ran and finished instantly"
    );
    assert_eq!(
        entry.time,
        at(1_700_000_000_777),
        "stamped when the refusal was observed — the kernel had nothing to \
         stamp with, having run nothing"
    );

    // At `error` the resolutions themselves are excluded, which is what makes
    // the always-land set worth having.
    assert!(of_class(&captured, RESOLUTION_CLASS).is_empty());

    // And it reaches the graph as two distinguishable facts — which is the only
    // reason to have spent a second column on it.
    let triples = reparse(
        &to_turtle(&captured.text(), Vocabulary::builtin(), &Options::all()).expect("transrepts"),
    );
    let object_of = |predicate: &str| {
        triples
            .iter()
            .find(|t| t.predicate.as_str() == format!("{LOG_NS}{predicate}"))
            .map(|t| t.object.to_string())
    };
    assert_eq!(
        object_of("refused").as_deref(),
        Some(format!("<{GATED_IRI}>").as_str()),
        "the subject reads through the class-declared log:subjectPredicate:\n{triples:#?}"
    );
    assert_eq!(
        object_of("deniedScope").as_deref(),
        Some(format!("<{CAP_TRACED}>").as_str()),
        "an IRI, not a string — the range says so, so a query can join on it"
    );
}

#[test]
fn a_denial_is_a_refusal_whatever_the_level_and_at_every_level() {
    for level in ["error", "warn", "info", "debug", "trace"] {
        let home = Scratch::new(&format!("tracer-denied-{level}"));
        let (handle, captured) = open_handle(home.path(), None, level);
        let tracer = tracer_for(handle, 1_700_000_000_000);
        let kernel = traced_kernel(tracer, 1_700_000_000_000);
        let _ = futures::executor::block_on(
            kernel.issue(get(GATED_IRI), &Capability::scoped(["urn:cap:nope"])),
        );
        assert_eq!(
            of_class(&captured, CAPABILITY_DENIED_CLASS).len(),
            1,
            "log:always means every level, and {level} is a level"
        );
    }
}

#[test]
fn a_failing_sink_does_not_panic_does_not_fail_the_resolution_and_leaves_a_marker() {
    // ★ record() returns unit, so a write failure is invisible upward BY
    // DESIGN. That is a silent-loss hazard, and the marker is the answer: a
    // chain is tamper-evident and NOT omission-evident.
    let home = Scratch::new("tracer-drops");
    let failing = Arc::new(Mutex::new(false));
    let lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = {
        let failing = failing.clone();
        let lines = lines.clone();
        Box::new(ClosureSink(move |line: &str| {
            if *failing.lock().expect("flag") {
                // A ClosureSink cannot report an error, so a sink that fails is
                // modelled the way a host's really would: by panicking out of
                // somebody else's resolution.
                panic!("the disk is full");
            }
            lines.lock().expect("lines").push(line.to_string());
        }))
    };
    let config = crate::load::complete_in(
        home.path(),
        None,
        LogConfig::default()
            .with_instance("bug:test")
            .with_level("debug")
            .expect("a real level"),
    )
    .expect("the layers parse");
    let handle = Arc::new(LogHandle::new(
        Some(home.path().to_path_buf()),
        None,
        config,
    ));
    handle
        .open_with_sink(Vocabulary::shared_builtin(), at(1_700_000_000_000), sink)
        .expect("the segment opens");

    let tracer = tracer_for(handle, 1_700_000_000_000);
    let kernel = traced_kernel(tracer.clone(), 1_700_000_000_000);

    *failing.lock().expect("flag") = true;
    let repr = futures::executor::block_on(kernel.issue(get(TRACED_IRI), &Capability::root()))
        .expect("★ THE claim: a broken log does not break the resolution it observes");
    assert_eq!(text(&repr), "thing");
    assert_eq!(
        tracer.pending_drops(),
        [1, 0, 0, 0],
        "counted as an ordinary write failure, not as a panic: the WRITER turns \
         a panicking sink into a write error, because a panic unwinding from \
         there would poison the handle's mutex and kill the log for the rest of \
         the run — with no marker, since the marker is itself a write"
    );

    // The sink comes back, and the loss lands in the chain rather than staying
    // a number nobody sees.
    *failing.lock().expect("flag") = false;
    futures::executor::block_on(kernel.issue(get("urn:traced:gated"), &Capability::root())).ok();
    let written = lines.lock().expect("lines").join("\n");
    assert!(
        written.contains("log:Dropped") && written.contains("count=1"),
        "a drop that leaves no marker is the one thing the design forbids:\n{written}"
    );
    assert!(
        written.contains("reason=write-failed"),
        "and it says WHICH way the fact was lost:\n{written}"
    );
    assert_eq!(
        tracer.pending_drops(),
        [0; DROP_REASONS.len()],
        "the counter is cleared by the marker, not by time"
    );
}

#[test]
fn the_span_tree_round_trips_through_the_transreptor_as_log_invoked() {
    // T3 materializes log:invoked from span/parent, so the honest end-to-end
    // check of "the tree is right" is the graph, not the columns.
    let home = Scratch::new("tracer-spans");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let tracer = tracer_for(handle.clone(), 1_700_000_000_000);

    // A fan-out, stated as the events the kernel would report: a root and two
    // children. Driving a real re-entrant fan-out would need a scheduler this
    // crate does not depend on; the MAPPING is what is under test, and it is
    // the same `record` either way.
    let event = |target: &str, span: u64, parent: Option<u64>| TraceEvent {
        target: target.to_string(),
        thread: format!("ikigai-sched-{span}"),
        started: Some(Time::from_millis(1_700_000_000_000 + span)),
        ended: Some(Time::from_millis(1_700_000_000_010 + span)),
        cache_hit: false,
        span,
        parent,
        capability: None,
        notes: Vec::new(),
    };
    tracer.record(event("urn:traced:root", 0, None));
    tracer.record(event("urn:traced:left", 1, Some(0)));
    tracer.record(event("urn:traced:right", 2, Some(0)));

    let triples = reparse(
        &to_turtle(&captured.text(), Vocabulary::builtin(), &Options::all()).expect("transrepts"),
    );
    let invoked: Vec<_> = triples
        .iter()
        .filter(|t| t.predicate.as_str() == format!("{LOG_NS}invoked"))
        .collect();
    assert_eq!(
        invoked.len(),
        2,
        "the root informed both branches:\n{triples:#?}"
    );
    let workers: Vec<_> = triples
        .iter()
        .filter(|t| t.predicate.as_str() == format!("{LOG_NS}worker"))
        .collect();
    assert_eq!(
        workers.len(),
        3,
        "a fan-out's branches show up on different workers — and the column is \
         `worker`, never `thread`, because in ikigai a thread is a GOLDEN thread"
    );
}

#[test]
fn the_mapping_states_full_authority_by_absence_and_attenuation_by_repetition() {
    let now = at(1_700_000_000_000);
    let base = TraceEvent {
        target: "urn:traced:thing".to_string(),
        thread: "ikigai-sched-1".to_string(),
        started: Some(Time::from_millis(1_700_000_000_000)),
        ended: Some(Time::from_millis(1_700_000_000_012)),
        cache_hit: false,
        span: 4,
        parent: Some(1),
        capability: None,
        notes: Vec::new(),
    };
    let root = entry_for(&base, class_for(&base), now);
    assert_eq!(root.get("dur"), Some("12"));
    assert_eq!(root.get("parent"), Some("1"));
    assert_eq!(root.all("cap").count(), 0, "None = full authority");

    let attenuated = TraceEvent {
        capability: Some(vec!["urn:cap:a".to_string(), "urn:cap:b".to_string()]),
        ..base.clone()
    };
    let entry = entry_for(&attenuated, class_for(&attenuated), now);
    assert_eq!(
        entry.all("cap").collect::<Vec<_>>(),
        vec!["urn:cap:a", "urn:cap:b"],
        "repeated per scope — a key may repeat in a line, which is why fields \
         is a list and not a map"
    );

    let empty = TraceEvent {
        capability: Some(Vec::new()),
        ..base.clone()
    };
    assert_eq!(
        entry_for(&empty, class_for(&empty), now).all("cap").count(),
        0,
        "an empty scope set writes no column — but it is a DIFFERENT fact from \
         None, and the class/subject still land, so nothing is dropped"
    );

    // The class is chosen by the note before anything else: a refusal is a
    // refusal whatever the rest of the event says.
    let denied = TraceEvent {
        cache_hit: true,
        started: None,
        ended: None,
        notes: vec![(DENIED_NOTE.to_string(), "urn:cap:fs:read".to_string())],
        ..base.clone()
    };
    assert_eq!(class_for(&denied), CAPABILITY_DENIED_CLASS);
    let entry = entry_for(&denied, class_for(&denied), now);
    assert_eq!(entry.time, now, "no started, so the observer's own clock");
    assert_eq!(entry.get("dur"), None);
    assert_eq!(entry.get("denied"), Some("urn:cap:fs:read"));
}

#[test]
fn an_excluded_class_costs_no_entry_and_the_dial_is_read_once_at_open() {
    // The claim the docs make about cost, made checkable: at `error` a
    // resolution produces NOTHING here — the kernel still built the TraceEvent,
    // which is the coupling that cannot be filtered from this side.
    let home = Scratch::new("tracer-error-level");
    let (handle, captured) = open_handle(home.path(), None, "error");
    assert!(!handle.emits(RESOLUTION_CLASS), "the dial excludes it");
    assert!(
        handle.emits(DROPPED_CLASS) && handle.emits(CAPABILITY_DENIED_CLASS),
        "and never the always-land set"
    );
    let tracer = tracer_for(handle.clone(), 1_700_000_000_000);
    let kernel = traced_kernel(tracer, 1_700_000_000_000);
    for _ in 0..5 {
        futures::executor::block_on(kernel.issue(get(TRACED_IRI), &Capability::root()))
            .expect("it resolves");
    }
    assert!(
        entries(&captured)
            .iter()
            .all(|e| e.class == PROCESS_START_CLASS),
        "nothing but the segment's own start marker: {:#?}",
        entries(&captured)
    );

    // A closed handle emits nothing at all — the two reasons collapse into one
    // answer on purpose, because a caller deciding whether to BUILD an entry
    // does not care which.
    let closed = LogHandle::new(None, None, LogConfig::default());
    assert!(!closed.emits(CAPABILITY_DENIED_CLASS));
}

// =====================================================================================
// The cadences as config keys
// =====================================================================================

use crate::config::{Bound, RotationPatch, SealPatch};

#[test]
fn the_cadence_defaults_do_not_move_now_that_they_are_configurable() {
    // ★ The regression pin. Making four numbers settable must not change what
    // an operator who sets nothing gets — and the way to guarantee that is for
    // the config's defaults to BE the policy defaults rather than a second set
    // of numbers written down twice.
    let default = LogConfig::default();
    assert_eq!(default.seals, SealPolicy::default());
    assert_eq!(default.rotation, RotationPolicy::default());
    assert_eq!(default.seals.every_entries, 1_000);
    assert_eq!(default.seals.every_millis, 60_000);
    assert_eq!(default.rotation.max_entries, Some(100_000));
    assert_eq!(default.rotation.max_age_millis, Some(86_400_000));

    // An empty layer, and a layer that states something else, both leave them
    // exactly where they were.
    let mut config = LogConfig::default();
    config.apply(&Patch::parse("", None).expect("an empty layer parses"));
    config.apply(&Patch::parse("level = \"debug\"\n", None).expect("parses"));
    assert_eq!(config.seals, SealPolicy::default());
    assert_eq!(config.rotation, RotationPolicy::default());

    // And through the real layering, from a home with no files in it.
    let home = Scratch::new("cadence-defaults");
    let layered = crate::load::complete_in(home.path(), None, LogConfig::default())
        .expect("no files is the host defaults");
    assert_eq!(layered.seals, SealPolicy::default());
    assert_eq!(layered.rotation, RotationPolicy::default());
}

#[test]
fn the_cadence_tables_merge_key_wise_inside_the_table() {
    // The outer merge is key-wise so one app's destination cannot drop the
    // shared level. One level down, the same rule: a layer that states one
    // bound must not reset its neighbour.
    let mut config = LogConfig::default();
    config.apply(&Patch::parse("[seal]\nevery_millis = 5000\n", None).expect("parses"));
    assert_eq!(config.seals.every_millis, 5_000, "the stated one changed");
    assert_eq!(
        config.seals.every_entries,
        SealPolicy::default().every_entries,
        "and the unstated one survived from below"
    );

    let home = Scratch::new("cadence-layers");
    home.write(
        "log.toml",
        "[seal]\nevery_entries = 250\nevery_millis = 5000\n\n[rotation]\nmax_entries = 20000\n",
    );
    home.write("serve.log.toml", "[seal]\nevery_millis = 1000\n");
    let layered = crate::load::complete_in(home.path(), Some("serve"), LogConfig::default())
        .expect("the layers parse");
    assert_eq!(layered.seals.every_millis, 1_000, "the app layer wins");
    assert_eq!(layered.seals.every_entries, 250, "the shared one survives");
    assert_eq!(layered.rotation.max_entries, Some(20_000));
    assert_eq!(
        layered.rotation.max_age_millis,
        RotationPolicy::default().max_age_millis
    );
}

#[test]
fn never_disables_a_trigger_and_zero_is_refused_rather_than_read_as_off() {
    let mut config = LogConfig::default();
    config.apply(
        &Patch::parse(
            "[rotation]\nmax_entries = \"never\"\nmax_age_millis = 3600000\n",
            None,
        )
        .expect("parses"),
    );
    assert_eq!(
        config.rotation.max_entries, None,
        "roll over on age alone — and the operator said so in a word"
    );
    assert_eq!(config.rotation.max_age_millis, Some(3_600_000));

    let mut config = LogConfig::default();
    config.apply(&Patch::parse("[seal]\nevery_entries = \"never\"\n", None).expect("parses"));
    assert_eq!(
        config.seals.every_entries,
        SealPolicy::manual().every_entries,
        "a seal cadence disables the same way"
    );

    // Zero is a bound met before anything happened, so it stops — loudly, and
    // naming the key, because the operator's next move is to edit that line.
    for (text, key) in [
        ("[seal]\nevery_entries = 0\n", "seal.every_entries"),
        ("[seal]\nevery_millis = -1\n", "seal.every_millis"),
        ("[rotation]\nmax_entries = 0\n", "rotation.max_entries"),
        (
            "[rotation]\nmax_age_millis = \"forever\"\n",
            "rotation.max_age_millis",
        ),
    ] {
        match Patch::parse(text, None) {
            Err(ConfigError::BadValue { key: blamed, .. }) => assert_eq!(blamed, key),
            other => panic!("{text:?} should be refused naming {key}, got {other:?}"),
        }
    }

    // And a misspelled key inside a table is blamed on the table it was written
    // in, which is what `deny_unknown_fields` on each one buys.
    let err = Patch::parse("[seal]\nevery_entrys = 10\n", None).expect_err("a typo is loud");
    assert!(
        matches!(err, ConfigError::Parse { .. }),
        "an unknown key stops rather than being ignored: {err:?}"
    );
}

#[test]
fn both_faces_carry_the_cadences_and_the_toml_face_round_trips() {
    // ★ A key that parses from TOML but is invisible in the graph face is a
    // half-landed change. Both faces, or it did not land.
    let config = LogConfig::default()
        .with_seals(SealPolicy {
            every_entries: 250,
            every_millis: 5_000,
        })
        .with_rotation(RotationPolicy {
            max_entries: None,
            max_age_millis: Some(3_600_000),
        });

    let toml = config.to_toml();
    assert!(
        toml.contains("[seal]\nevery_entries = 250\nevery_millis = 5000\n"),
        "{toml}"
    );
    assert!(
        toml.contains("[rotation]\nmax_entries = \"never\"\nmax_age_millis = 3600000\n"),
        "a disabled trigger comes back as the WORD, not as 18 quintillion: {toml}"
    );
    let mut round_tripped = LogConfig::default();
    round_tripped.apply(&Patch::parse(&toml, None).expect("the face is a config file"));
    assert_eq!(round_tripped.seals, config.seals);
    assert_eq!(round_tripped.rotation, config.rotation);

    let turtle = config.to_turtle(CONFIG_IRI, None);
    let triples = reparse(&turtle);
    let has = |subject: &str, predicate: &str, object: &str| {
        triples.iter().any(|t| {
            t.subject.to_string() == format!("<{subject}>")
                && t.predicate.as_str() == format!("{LOG_NS}{predicate}")
                && t.object.to_string() == object
        })
    };
    assert!(
        has(CONFIG_IRI, "sealCadence", &format!("<{CONFIG_IRI}#seal>")),
        "{turtle}"
    );
    assert!(
        has(
            &format!("{CONFIG_IRI}#seal"),
            "everyEntries",
            "\"250\"^^<http://www.w3.org/2001/XMLSchema#integer>"
        ),
        "{turtle}"
    );
    assert!(
        has(
            &format!("{CONFIG_IRI}#rotation"),
            "unbounded",
            &format!("<{LOG_NS}everyEntries>")
        ),
        "a disabled trigger is stated POSITIVELY — an omitted property and an \
         explicit never must not read alike: {turtle}"
    );
    assert!(
        !turtle.contains("[]"),
        "skolemized; no blank nodes: {turtle}"
    );
}

#[test]
fn a_cadence_change_takes_effect_at_the_next_segment_and_lands_an_always_land_entry() {
    // `error` is the bottom of the dial: a config change brackets a gap, so it
    // has to land wherever the dial is set.
    let home = Scratch::new("cadence-sink");
    let (handle, captured) = open_handle(home.path(), None, "error");
    let opened_with = handle.policies();
    let kernel = kernel(handle.clone());

    let repr = futures::executor::block_on(kernel.issue(
        sink_request(
            CONFIG_IRI,
            &[
                ("seal_every_entries", "7"),
                ("rotation_max_entries", "never"),
            ],
        ),
        &Capability::scoped([CAP_CONFIG]),
    ))
    .expect("the change lands");
    assert!(
        text(&repr).contains("seal.every_entries"),
        "{}",
        text(&repr)
    );

    // Recorded now…
    let changes: Vec<_> = entries(&captured)
        .into_iter()
        .filter(|e| e.class == CONFIG_CHANGE_CLASS)
        .collect();
    let keys: Vec<_> = changes
        .iter()
        .filter_map(|e| e.get("key").map(str::to_string))
        .collect();
    assert!(
        keys.contains(&"seal.every_entries".to_string())
            && keys.contains(&"rotation.max_entries".to_string()),
        "one entry per key that actually changed, named the way the config file \
         names them: {keys:?}"
    );
    let rotation = changes
        .iter()
        .find(|e| e.get("key") == Some("rotation.max_entries"))
        .expect("it changed");
    assert_eq!(rotation.get("to"), Some("never"));
    assert_eq!(rotation.get("effective"), Some("next-segment"));

    // …and effective at the NEXT segment. The open one keeps what it opened
    // with, for the same reason its level is fixed for its life: a verifier
    // reasons per sealed segment, and a cadence that shifted inside sealed
    // content would make "was this sealed on schedule?" unanswerable.
    assert_eq!(
        handle.policies().0.every_entries,
        7,
        "queued for the next one"
    );
    assert_eq!(
        opened_with.0.every_entries,
        SealPolicy::default().every_entries,
        "and the segment being written was opened with the old cadence"
    );

    // The persisted layer says the same thing, in the operator's own spelling.
    let written = home.read("log.toml");
    assert!(written.contains("[seal]\nevery_entries = 7\n"), "{written}");
    assert!(written.contains("max_entries = \"never\""), "{written}");

    // A bad cadence over the wire stops, on the same rule as a bad one in a file.
    let err = futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("seal_every_millis", "0")]),
        &Capability::scoped([CAP_CONFIG]),
    ))
    .expect_err("zero is not a cadence");
    assert!(
        matches!(&err, Error::InvalidArgument { detail, .. }
            if detail.contains("seal.every_millis")),
        "{err:?}"
    );
}

#[test]
fn a_configured_cadence_is_what_the_writer_actually_runs_on() {
    // The whole point of the keys: the numbers reach the writer, not just the
    // config resource. Seven entries at `seal.every_entries = 7` is one seal.
    let home = Scratch::new("cadence-effective");
    home.write(
        "log.toml",
        "[seal]\nevery_entries = 3\nevery_millis = \"never\"\n",
    );
    let (handle, captured) = open_handle(home.path(), None, "info");
    for i in 0..3u64 {
        handle
            .write(message(1_700_000_000_000 + i, "tick"))
            .expect("writes");
    }
    let seals = captured
        .text()
        .lines()
        .filter(|line| line.starts_with("#seal"))
        .count();
    assert_eq!(
        seals,
        1,
        "three entries plus the always-land ProcessStart crossed the bound \
         exactly once:\n{}",
        captured.text()
    );
}

#[test]
fn a_patch_states_only_what_it_states_and_writes_back_only_that() {
    let patch = Patch {
        seal: Some(SealPatch {
            every_entries: Some(Bound::Count(250)),
            every_millis: None,
        }),
        rotation: Some(RotationPatch::default()),
        ..Patch::default()
    };
    let toml = patch.to_toml();
    assert!(toml.contains("[seal]\nevery_entries = 250\n"), "{toml}");
    assert!(
        !toml.contains("every_millis"),
        "a bound this layer did not state is not invented: {toml}"
    );
    assert!(
        !toml.contains("[rotation]"),
        "and an empty table is omitted rather than written back as a statement \
         the operator never made: {toml}"
    );
    assert!(!patch.is_empty(), "it does state one thing");
    assert!(
        Patch {
            rotation: Some(RotationPatch::default()),
            ..Patch::default()
        }
        .is_empty(),
        "an empty table states nothing, which is what the write endpoint asks"
    );
    // The scalars come first: in TOML a bare key after a table header belongs to
    // that table, so this ordering is what makes the face round-trip.
    let full = LogConfig::default().to_toml();
    assert!(
        full.find("instance").expect("stated") < full.find("[seal]").expect("stated"),
        "{full}"
    );
    assert_eq!(
        Patch::parse(&full, None)
            .expect("round-trips")
            .level
            .as_deref(),
        Some("info")
    );
}

/// What an installed tracer costs, and what resolution volume does to the
/// rotation defaults.
///
/// `#[ignore]`d for the same reason as the measurement above: a timing threshold
/// in CI is a flake generator, and the claims worth asserting are asserted where
/// they cannot be flaky. Run it with
/// `cargo test --release measure_tracer -- --ignored --nocapture`.
///
/// Two numbers it exists to produce, both of which the docs state as fact and
/// should therefore be re-derivable rather than believed:
///
/// 1. **The level dial filters what is WRITTEN, not what is BUILT.** At `error`
///    a resolution writes nothing, and the cost that remains is the kernel's
///    `TraceEvent` — which it builds whether or not this side will keep it.
/// 2. **Resolution volume is a different order from hand-written entries**, so
///    the number here is what the rotation defaults have to be judged against.
///
/// Measured 2026-08-31, release build, M-series laptop, 50,000 computed (never
/// cached) resolutions, min of three runs:
///
/// | arm | ns/resolution |
/// |---|---|
/// | no tracer | 566 |
/// | a tracer that DISCARDS every event | 628 (+62, +11%) |
/// | `LogTracer` at `error` — writes nothing | 692 (+126, +22%) |
/// | `LogTracer` at `debug` — one flushed line | 2,177 (+1,611, +285%) |
///
/// The second row is the coupling the module docs state: the kernel builds the
/// event whether or not anybody keeps it, so a low level is **not** free. The
/// third row is what this crate adds on top of that to decide it does not want
/// it — one lock and one integer comparison, no allocation.
///
/// And the volume: a segment of exactly the default `max_entries` (100,000) is
/// **13.1 MB** at ~138 B/entry, written in 535 ms and transrepting to 49.3 MB of
/// Turtle in **596 ms**. Which means the entry bound beats the 24-hour age bound
/// above **1.16 resolutions per second sustained** — see the README.
#[test]
#[ignore = "measurement, not an assertion — see the doc comment"]
fn measure_tracer_cost_and_the_volume_the_rotation_defaults_face() {
    const N: u64 = 50_000;

    /// A tracer that throws every event away — the arm that isolates what the
    /// KERNEL pays from what this crate pays.
    struct Discard;
    impl Tracer for Discard {
        fn record(&self, _event: TraceEvent) {}
    }

    // Each arm three times, min taken: the cost being measured is ~hundreds of
    // nanoseconds against a scheduler and a filesystem, so a single run is
    // noise with a number attached.
    let run_bare = |tracer: Option<Arc<dyn Tracer>>| -> std::time::Duration {
        let mut best = std::time::Duration::MAX;
        for _ in 0..3 {
            let kernel = Kernel::new(Arc::new(traced_space())).with_clock(Arc::new(Fixed(1)));
            if let Some(tracer) = &tracer {
                kernel.set_tracer(tracer.clone());
            }
            let cap = Capability::scoped([CAP_TRACED]);
            let request = || Request::new(Verb::Source, Iri::parse(GATED_IRI).expect("iri"));
            futures::executor::block_on(kernel.issue(request(), &cap)).unwrap();
            let start = std::time::Instant::now();
            for _ in 0..N {
                futures::executor::block_on(kernel.issue(request(), &cap)).unwrap();
            }
            best = best.min(start.elapsed());
        }
        best
    };
    let run = |level: &str, install: bool| -> (std::time::Duration, usize) {
        let mut best = std::time::Duration::MAX;
        let mut written = 0;
        for attempt in 0..3 {
            let home = Scratch::new(&format!("measure-{level}-{install}-{attempt}"));
            let (handle, captured) = open_handle(home.path(), None, level);
            let kernel = Kernel::new(Arc::new(traced_space())).with_clock(Arc::new(Fixed(1)));
            if install {
                kernel.set_tracer(tracer_for(handle.clone(), 1));
            }
            // ★ `urn:traced:gated` is UNCACHEABLE, so every iteration is a real
            // COMPUTED resolution rather than a cache hit — otherwise this would
            // be measuring the cache and calling it the tracer.
            let request = || Request::new(Verb::Source, Iri::parse(GATED_IRI).expect("iri"));
            let cap = Capability::scoped([CAP_TRACED]);
            futures::executor::block_on(kernel.issue(request(), &cap)).unwrap();
            let start = std::time::Instant::now();
            for _ in 0..N {
                futures::executor::block_on(kernel.issue(request(), &cap)).unwrap();
            }
            best = best.min(start.elapsed());
            written = entries(&captured).len();
        }
        (best, written)
    };

    let per = |d: std::time::Duration| d.as_nanos() as f64 / N as f64;
    let (none, _) = run("error", false);
    let discard = run_bare(Some(Arc::new(Discard)));
    let (at_error, wrote_at_error) = run("error", true);
    let (at_debug, wrote_at_debug) = run("debug", true);
    println!("{N} computed resolutions (release, min of 3):");
    println!(
        "  no tracer       {none:?}   {:.0} ns/resolution",
        per(none)
    );
    println!(
        "  tracer, discards  {discard:?}   {:.0} ns/resolution  ← the kernel's \
         TraceEvent alone: BUILT for every resolution, filtered by nobody",
        per(discard)
    );
    println!(
        "  tracer @ error  {at_error:?}   {:.0} ns/resolution  ({wrote_at_error} written)",
        per(at_error)
    );
    println!(
        "  tracer @ debug  {at_debug:?}   {:.0} ns/resolution  ({wrote_at_debug} written)",
        per(at_debug)
    );
    println!(
        "  ⇒ installing a tracer costs {:.0} ns/resolution at `error`, where it \
         writes nothing — that is the TraceEvent the kernel builds either way, \
         plus this side's emits() check",
        per(at_error) - per(none)
    );
    println!(
        "  ⇒ and {:.0} ns/resolution at `debug`, where it writes one flushed line",
        per(at_debug) - per(none)
    );

    // Volume, against T4's rotation defaults — measured on a real file, because
    // the bytes per entry are what the entry bound is really a bound on.
    let home = Scratch::new("measure-volume");
    let handle = chained_handle(home.path(), "bug:volume", "debug", 1_700_000_000_000);
    let (segment, _) = handle.open_segment().expect("open");
    let tracer = tracer_for(handle.clone(), 1_700_000_000_000);
    let event = |span: u64| TraceEvent {
        target: "urn:calendar:today".to_string(),
        thread: "ikigai-sched-2".to_string(),
        started: Some(Time::from_millis(1_700_000_000_000 + span)),
        ended: Some(Time::from_millis(1_700_000_000_012 + span)),
        cache_hit: false,
        span,
        parent: Some(0),
        capability: Some(vec!["urn:cap:fs:read".to_string()]),
        notes: Vec::new(),
    };
    let default_max = RotationPolicy::default().max_entries.expect("bounded");
    let start = std::time::Instant::now();
    for span in 0..default_max {
        tracer.record(event(span));
    }
    let elapsed = start.elapsed();
    let path = path_of(home.path(), &segment);
    let bytes = std::fs::metadata(&path).unwrap().len();
    println!(
        "\na segment of exactly the default max_entries ({default_max}): {elapsed:?} to write, \
         {:.1} MB ({:.0} B/entry)",
        bytes as f64 / 1_048_576.0,
        bytes as f64 / default_max as f64
    );
    println!(
        "  write throughput ≈ {:.0} entries/s, flushed per entry",
        default_max as f64 / elapsed.as_secs_f64()
    );
    let day = RotationPolicy::default().max_age_millis.expect("bounded") / 1_000;
    println!(
        "  ⇒ the entry bound beats the {day}s age bound above {:.2} resolutions/s sustained",
        default_max as f64 / day as f64
    );

    // And what reading one of those costs, since a segment is the unit a query
    // names: rotation is a READ-side dial as much as a write-side one.
    let text = std::fs::read_to_string(&path).unwrap();
    let start = std::time::Instant::now();
    let turtle = to_turtle(&text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    println!(
        "  transrepting it: {:?} → {:.1} MB of Turtle",
        start.elapsed(),
        turtle.len() as f64 / 1_048_576.0
    );
}

// =====================================================================================
// T6 — per-tenant tracing: attribution, and N tracers through one writer
// =====================================================================================

use std::sync::atomic::{AtomicU64, Ordering};

use crate::tracer::{entry_for_principal, Principal, PrincipalError, MAX_PRINCIPAL_LEN};
use crate::vocabulary::{ON_BEHALF_OF_PROPERTY, PRINCIPAL_KEY};
use crate::writer::WriterOptions;

fn prov(term: &str) -> String {
    format!("{PROV}{term}")
}

/// A resolution of `target`, as the kernel would report it.
fn resolution(target: &str, span: u64, millis: u64) -> TraceEvent {
    TraceEvent {
        target: target.to_string(),
        thread: format!("ikigai-sched-{span}"),
        started: Some(Time::from_millis(millis)),
        ended: Some(Time::from_millis(millis + 3)),
        cache_hit: false,
        span,
        parent: None,
        capability: None,
        notes: Vec::new(),
    }
}

#[test]
fn a_principal_is_refused_unless_it_renders_as_a_bare_greppable_column() {
    // ★ The rule is about the OUTPUT, so every case here is a statement about a
    // line: not "this character is dangerous" but "this value does not come
    // back out of a line as what went in, or does not come back bare".
    for offered in [
        "urn:agent:two words", // would be quoted — invisible to grep
        "urn:agent:tab\there",
        "urn:agent:newline\nhere", // would be escaped, not split — still refused
        "urn:agent:quote\"here",
        "urn:agent:back\\slash",
        "urn:agent:angle<bracket>",
        "#seal 1-9 sha256:deadbeef", // seal-shaped, and quoted for the space
        "",
        "no-scheme",
        "   ",
    ] {
        assert!(
            Principal::new(offered).is_err(),
            "{offered:?} must be refused, never escaped and never truncated"
        );
    }

    // A bound that refuses. The value lands on EVERY entry of a connection, so
    // an unbounded one is an unbounded line.
    let long = format!("urn:agent:{}", "x".repeat(MAX_PRINCIPAL_LEN));
    assert_eq!(
        Principal::new(&long),
        Err(PrincipalError::TooLong { length: long.len() }),
        "and the refusal says how long it was, so an operator can see what was asked for"
    );

    for accepted in [
        "urn:agent:calendar",
        "urn:peer:plasma",
        "https://example.org/people/1",
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        // A certificate fingerprint, which is where a wire server's answer
        // actually comes from today.
        "urn:ikigai:client:sha256:9f86d081884c7d659a2feaa0c55ad015",
    ] {
        assert!(
            Principal::new(accepted).is_ok(),
            "{accepted} is exactly the shape a host will hand over"
        );
    }
}

#[test]
fn an_accepted_principal_is_still_the_value_after_the_line_it_was_written_into() {
    // The constructor's own claim, re-checked against a REAL entry rather than
    // the probe: a principal that displaced a column or needed quoting would
    // show up here even if the probe somehow did not.
    for iri in [
        "urn:agent:calendar",
        "https://example.org/people/1",
        "urn:ikigai:client:sha256:9f86d081884c7d659a2feaa0c55ad015",
    ] {
        let principal = Principal::new(iri).expect("a writable principal");
        let event = resolution("urn:traced:thing", 4, 1_700_000_000_000);
        let entry = entry_for_principal(
            &event,
            class_for(&event),
            at(1_700_000_000_000),
            Some(&principal),
        );
        let line = entry.render(&prefixes()).expect("it renders");
        assert!(
            line.contains(&format!(" {PRINCIPAL_KEY}={iri} ")),
            "bare and greppable, or the format has given up half its query surface:\n{line}"
        );
        let back = Entry::parse(&line, &prefixes()).expect("it parses back");
        assert_eq!(back.get(PRINCIPAL_KEY), Some(iri));
        assert_eq!(back.subject, "urn:traced:thing", "no column was displaced");
        assert_eq!(back.class, RESOLUTION_CLASS);
        assert_eq!(back.get("worker"), Some("ikigai-sched-4"));
    }
}

#[test]
fn the_process_tracer_writes_no_principal_column_at_all() {
    let event = resolution("urn:traced:thing", 1, 1_700_000_000_000);
    let entry = entry_for(&event, class_for(&event), at(1_700_000_000_000));
    assert_eq!(
        entry.get(PRINCIPAL_KEY),
        None,
        "the host's own work is not work done for an unknown principal, and an \
         empty column would conflate the two"
    );
}

#[test]
fn two_principals_through_one_handle_are_each_attributed() {
    let home = Scratch::new("tenant-attribution");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let base = LogTracer::new(handle.clone(), Arc::new(Fixed(1_700_000_000_000)));
    let alice = base.on_behalf_of(Principal::new("urn:agent:alice").expect("writable"));
    let bob = base.on_behalf_of(Principal::new("urn:agent:bob").expect("writable"));

    alice.record(resolution("urn:traced:one", 0, 1_700_000_000_001));
    bob.record(resolution("urn:traced:two", 0, 1_700_000_000_002));
    base.record(resolution("urn:traced:three", 0, 1_700_000_000_003));

    let text = captured.text();
    let entries: Vec<Entry> = text
        .lines()
        .filter(|line| line.contains("log:Resolution"))
        .map(|line| Entry::parse(line, &prefixes()).expect("parses"))
        .collect();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].get(PRINCIPAL_KEY), Some("urn:agent:alice"));
    assert_eq!(entries[1].get(PRINCIPAL_KEY), Some("urn:agent:bob"));
    assert_eq!(
        entries[2].get(PRINCIPAL_KEY),
        None,
        "the base tracer is the process's own, and stays so after deriving from it"
    );
    assert_eq!(entries[0].subject, "urn:traced:one");
    assert_eq!(entries[1].subject, "urn:traced:two");
}

#[test]
fn the_drop_ledger_is_shared_so_a_closed_connection_cannot_carry_a_loss_away() {
    let home = Scratch::new("tenant-drops");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let base = LogTracer::new(handle.clone(), Arc::new(Fixed(1_700_000_000_000)));

    {
        let tenant = base.on_behalf_of(Principal::new("urn:agent:gone").expect("writable"));
        // An unwritable note: the key is free text an endpoint supplied, and
        // `x y` is not a column. The entry is lost and the loss is counted.
        let mut event = resolution("urn:traced:thing", 0, 1_700_000_000_001);
        event.notes.push(("not a key".to_string(), "v".to_string()));
        tenant.record(event);
        assert_ne!(
            tenant.pending_drops(),
            [0; DROP_REASONS.len()],
            "something was lost"
        );
    } // the connection goes away, and with it that tracer

    assert_ne!(
        base.pending_drops(),
        [0; DROP_REASONS.len()],
        "★ the ledger is the HANDLE's, not the connection's — a per-tracer count \
         would have walked out of the process with the tenant that lost the entry"
    );
    base.record(resolution("urn:traced:next", 0, 1_700_000_000_002));
    let text = captured.text();
    let dropped: Vec<Entry> = text
        .lines()
        .filter(|line| line.contains("log:Dropped"))
        .map(|line| Entry::parse(line, &prefixes()).expect("parses"))
        .collect();
    assert_eq!(dropped.len(), 1, "the marker landed:\n{text}");
    assert_eq!(
        dropped[0].get(PRINCIPAL_KEY),
        None,
        "and it is the PROCESS's loss: the ledger is shared, so naming whichever \
         tenant happened to flush it would be a fact this crate does not have"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ★ Write concurrency: N tracers, one segment, one hash chain
// ─────────────────────────────────────────────────────────────────────────────

/// The number of principals the concurrency tests run at once, and how many
/// resolutions each records. Enough that any unserialized append would land in
/// the middle of another; small enough to stay a unit test.
const TENANTS: u64 = 8;
const PER_TENANT: u64 = 60;

/// Every assertion the concurrency tests make about a finished segment, in one
/// place so that the SAME predicate can be aimed at a deliberately broken
/// segment and shown to fail. A check that cannot fail is not a check.
///
/// Three properties, one per way a lost lock would show up:
///
/// * every line still parses and the chain still verifies (a spliced line, or
///   entries folded in an order the seal does not agree with),
/// * sequence numbers are dense and strictly increasing from 1 (two appends
///   that read the same counter),
/// * every entry that names a principal names one of the expected ones, and the
///   target it carries belongs to that principal (a line assembled from two
///   writers' columns).
fn a_sound_segment(text: &str, expected: &[String]) -> Result<u64, String> {
    let report = verify_segment(text, Vocabulary::builtin(), None);
    if !report.ok() {
        return Err(format!("verification: {:?}", report.findings));
    }
    let (header, offset) = Header::parse(text).map_err(|e| format!("header: {e}"))?;
    let mut expect_seq = 0u64;
    let mut attributed = 0u64;
    for raw in text[offset..].lines() {
        let entry = match Line::parse(raw, &header.prefixes) {
            Ok(Line::Entry(entry)) => entry,
            Ok(_) => continue,
            Err(e) => return Err(format!("line {raw:?}: {e}")),
        };
        let seq: u64 = entry
            .get("seq")
            .ok_or("an entry with no seq=")?
            .parse()
            .map_err(|_| "a seq that is not a number")?;
        expect_seq += 1;
        if seq != expect_seq {
            return Err(format!("sequence: expected {expect_seq}, found {seq}"));
        }
        let Some(principal) = entry.get(PRINCIPAL_KEY) else {
            continue;
        };
        if !expected.iter().any(|p| p == principal) {
            return Err(format!("an unexpected principal: {principal}"));
        }
        // The target's own text names the tenant that asked for it, so a line
        // assembled from two writers' columns is caught rather than merely
        // suspected.
        let tenant = principal.rsplit(':').next().unwrap_or_default();
        if !entry.subject.contains(tenant) {
            return Err(format!(
                "{principal} is attributed a target it did not ask for: {}",
                entry.subject
            ));
        }
        attributed += 1;
    }
    Ok(attributed)
}

/// Drive `TENANTS` derived tracers at one handle from `TENANTS` threads and
/// hand back the segment they wrote.
fn a_concurrently_written_segment() -> (String, Vec<String>) {
    let home = Scratch::new("tenant-race");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let base = Arc::new(LogTracer::new(
        handle.clone(),
        Arc::new(Fixed(1_700_000_000_000)),
    ));
    let principals: Vec<String> = (0..TENANTS).map(|t| format!("urn:agent:t{t}")).collect();

    // One barrier so the threads start together rather than in sequence — a
    // race that never happens proves nothing either.
    let gate = Arc::new(std::sync::Barrier::new(TENANTS as usize));
    let threads: Vec<_> = principals
        .iter()
        .map(|iri| {
            let tracer = base.on_behalf_of(Principal::new(iri).expect("writable"));
            let gate = Arc::clone(&gate);
            let tenant = iri.rsplit(':').next().expect("a tenant").to_string();
            std::thread::spawn(move || {
                gate.wait();
                for i in 0..PER_TENANT {
                    tracer.record(resolution(
                        &format!("urn:traced:{tenant}:{i}"),
                        i,
                        1_700_000_000_000 + i,
                    ));
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("a tracer thread");
    }
    // Close, so the tail is sealed and the whole segment is under a checkpoint —
    // otherwise the mutation cases below would be caught only by the sequence
    // check and the chain would never be consulted.
    handle.close(at(1_700_000_100_000)).expect("closes");
    (captured.text(), principals)
}

#[test]
fn concurrent_per_tenant_tracers_write_one_sound_segment() {
    let (text, principals) = a_concurrently_written_segment();
    let attributed = a_sound_segment(&text, &principals).expect("a sound segment");
    assert_eq!(
        attributed,
        TENANTS * PER_TENANT,
        "every resolution landed, attributed to the tenant that asked for it"
    );

    // And each tenant's own count, which is the fact the arc exists for: an
    // audit that cannot say WHICH principal is an audit of nothing.
    for principal in &principals {
        let seen = text
            .lines()
            .filter(|line| line.contains(&format!("{PRINCIPAL_KEY}={principal} ")))
            .count() as u64;
        assert_eq!(seen, PER_TENANT, "{principal} is short");
    }
}

#[test]
fn the_soundness_check_fails_against_a_segment_a_lost_lock_would_have_written() {
    // ★ The other half of the test above. `a_sound_segment` passes on what this
    // crate writes; that is worth nothing unless it FAILS on what an
    // unserialized writer would have written. Each mutation below is one
    // symptom of a lost lock, applied to a segment that was otherwise sound.
    //
    // (The unserialized writer itself cannot be built to compare against:
    // `Writer` is not `Sync` and is reachable only through `LogHandle`'s mutex,
    // so the broken variant does not compile. These are its output.)
    let (sound, principals) = a_concurrently_written_segment();
    assert!(a_sound_segment(&sound, &principals).is_ok());

    let lines: Vec<&str> = sound.lines().collect();
    let entry_at = |n: usize| {
        lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.contains("log:Resolution"))
            .nth(n)
            .map(|(i, l)| (i, *l))
            .expect("an entry line")
    };

    // 1. Two appends that read the same sequence counter.
    let (index, line) = entry_at(20);
    let (before, _) = entry_at(19);
    let duplicated = {
        let mut copy = lines.clone();
        let previous_seq = lines[before]
            .split_whitespace()
            .find_map(|t| t.strip_prefix("seq="))
            .expect("a seq column")
            .to_string();
        let own_seq = line
            .split_whitespace()
            .find_map(|t| t.strip_prefix("seq="))
            .expect("a seq column")
            .to_string();
        let rewritten = line.replace(&format!("seq={own_seq}"), &format!("seq={previous_seq}"));
        copy[index] = &rewritten;
        copy.join("\n")
    };
    assert!(
        a_sound_segment(&duplicated, &principals).is_err(),
        "a repeated sequence number must be caught — it is what two writers \
         sharing one counter produce"
    );

    // 2. One write landing in the middle of another.
    let spliced = {
        let mut copy = lines.clone();
        let (first, _) = entry_at(30);
        let (second, _) = entry_at(31);
        let half = lines[first].len() / 2;
        let joined = format!("{}{}", &lines[first][..half], &lines[second][half..]);
        copy[first] = &joined;
        copy.join("\n")
    };
    assert!(
        a_sound_segment(&spliced, &principals).is_err(),
        "a spliced line must be caught — it is what an append that did not hold \
         the lock across write_line produces"
    );

    // 3. Two entries folded into the chain in the order they did not land in.
    let transposed = {
        let mut copy = lines.clone();
        let (first, _) = entry_at(40);
        let (second, _) = entry_at(41);
        copy.swap(first, second);
        copy.join("\n")
    };
    assert!(
        a_sound_segment(&transposed, &principals).is_err(),
        "a transposition must be caught — the chain folds lines in file order, \
         so an out-of-order fold is a seal that no longer agrees"
    );
}

#[test]
fn concurrent_writers_rotate_a_segment_exactly_once() {
    // ★ Rotation is the sharp edge, for two reasons that pull in opposite
    // directions: `write` cannot hold the state lock across `rotate` (rotate
    // takes it), and a writer landing mid-rotation would produce a
    // `log:ChainBroken` nobody caused. What makes it safe is that `rotate`
    // holds the lock for its WHOLE body — verify, seal, reserve, reopen — so
    // nothing lands in the middle of one; what makes it correct is that the
    // decision to rotate is re-made under that lock, or two threads roll the
    // same segment twice and the second successor is one entry old.
    let dir = Scratch::new("tenant-rotation");
    let config = LogConfig::default()
        .with_instance("bug:rotating")
        .with_level("debug")
        .expect("a real level")
        .with_destination(Destination::File)
        .with_directory(dir.path());
    let handle = Arc::new(LogHandle::new(Some(dir.path().to_path_buf()), None, config));
    // Policies take effect at the next segment, so they are set before the
    // first one opens.
    handle.set_policies(
        SealPolicy::default(),
        RotationPolicy {
            max_entries: Some(25),
            max_age_millis: None,
        },
    );
    handle
        .open(Vocabulary::shared_builtin(), at(1_700_000_000_000))
        .expect("the segment opens");
    let base = Arc::new(LogTracer::new(
        handle.clone(),
        Arc::new(Fixed(1_700_000_000_000)),
    ));

    // One shared clock reading per entry, advancing a second at a time: segment
    // file names carry a one-second stamp, so this is what keeps the segments
    // distinguishable and their order on disk the order they were written in.
    let tick = Arc::new(AtomicU64::new(1_700_000_000_000));
    let gate = Arc::new(std::sync::Barrier::new(TENANTS as usize));
    let threads: Vec<_> = (0..TENANTS)
        .map(|t| {
            let tracer = base.on_behalf_of(Principal::new(format!("urn:agent:t{t}")).expect("ok"));
            let gate = Arc::clone(&gate);
            let tick = Arc::clone(&tick);
            std::thread::spawn(move || {
                gate.wait();
                for i in 0..PER_TENANT {
                    let now = tick.fetch_add(1_000, Ordering::SeqCst);
                    tracer.record(resolution(&format!("urn:traced:t{t}:{i}"), i, now));
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("a tracer thread");
    }
    handle
        .close(at(tick.load(Ordering::SeqCst) + 1_000))
        .expect("closes");

    let segments = segments_on_disk(dir.path());
    let report = verify_chain(&segments, Vocabulary::builtin());
    assert!(
        report.ok(),
        "★ the whole chain verifies across every rotation that happened under \
         concurrent writers:\n{}",
        report.render()
    );
    // HOW MANY segments there are is scheduling, not policy (ledger #2912).
    // Between the writer that wins a rotation setting `rotating` and its
    // `rotate` taking the state lock, the other writers keep landing entries in
    // the segment being rolled, each deferring to the rotation in flight, so a
    // rotator that is descheduled lets a segment grow far past the threshold.
    // Idle, this test writes 21 segments; under load it has written 17, and CI
    // once saw 4. What timing cannot change is stated instead: the log rolled
    // at least once (the writer that crosses the threshold rotates, or defers
    // to the one already rotating), and never more often than once per
    // threshold crossed, the total of the per-segment check below.
    let entries: u64 = report.segments.iter().map(|s| s.entries).sum();
    assert!(
        segments.len() >= 2,
        "the policy rolled the log at least once: {} segment(s)",
        segments.len()
    );
    assert!(
        segments.len() as u64 <= entries / 25 + 1,
        "★ {} segment(s) for {entries} entries: more rotations than thresholds \
         crossed, so some segment rolled twice",
        segments.len()
    );
    for segment in &report.segments[..report.segments.len() - 1] {
        assert!(
            segment.entries >= 25,
            "★ {} holds only {} entries — a segment rolled before it was due is \
             the signature of two writers judging the same segment due and both \
             acting on it",
            segment.name,
            segment.entries
        );
    }
    // Nothing was lost across the rotations, and everything is still attributed.
    let attributed: usize = segments
        .iter()
        .map(|(_, text)| {
            text.lines()
                .filter(|line| line.contains(&format!(" {PRINCIPAL_KEY}=urn:agent:t")))
                .count()
        })
        .sum();
    assert_eq!(attributed as u64, TENANTS * PER_TENANT);
}

// ─────────────────────────────────────────────────────────────────────────────
// The graph face: delegation in standard terms
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_principal_transrepts_to_log_on_behalf_of_and_a_qualified_prov_delegation() {
    let home = Scratch::new("tenant-graph");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let base = LogTracer::new(handle.clone(), Arc::new(Fixed(1_700_000_000_000)));
    let alice = base.on_behalf_of(Principal::new("urn:agent:alice").expect("writable"));
    alice.record(resolution("urn:traced:one", 0, 1_700_000_000_001));
    base.record(resolution("urn:traced:two", 1, 1_700_000_000_002));

    let text = captured.text();
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    let (header, _) = Header::parse(&text).expect("a segment");
    // The tenant's entry is the second line written (log:ProcessStart is first).
    let entry = format!("{}:2", header.name);
    let delegation = format!("{entry}:delegation");

    assert!(
        triples
            .iter()
            .any(|t| t.subject.to_string() == format!("<{entry}>")
                && t.predicate.as_str() == ON_BEHALF_OF_PROPERTY
                && t.object.to_string() == "<urn:agent:alice>"),
        "the precise fact, ours, one triple per entry:\n{triples:#?}"
    );
    // ★ And the SAME fact in PROV, for a consumer that has neither a reasoner
    // nor a copy of this vocabulary. It has to be the qualified form: PROV's
    // prov:actedOnBehalfOf is agent-to-agent and cannot name the activity, so
    // one instance serving three tenants would read as three blanket
    // delegations with no way back to the entries.
    for (subject, predicate, object) in [
        (
            header.instance.clone(),
            prov("qualifiedDelegation"),
            delegation.clone(),
        ),
        (delegation.clone(), RDF_TYPE.to_string(), prov("Delegation")),
        (
            delegation.clone(),
            prov("agent"),
            "urn:agent:alice".to_string(),
        ),
        (delegation.clone(), prov("hadActivity"), entry.clone()),
        (
            "urn:agent:alice".to_string(),
            RDF_TYPE.to_string(),
            prov("Agent"),
        ),
        (
            header.instance.clone(),
            prov("actedOnBehalfOf"),
            "urn:agent:alice".to_string(),
        ),
    ] {
        assert!(
            triples
                .iter()
                .any(|t| t.subject.to_string() == format!("<{subject}>")
                    && t.predicate.as_str() == predicate
                    && t.object.to_string() == format!("<{object}>")),
            "missing <{subject}> <{predicate}> <{object}>:\n{triples:#?}"
        );
    }

    // The instance is still on every entry — both facts are real and neither
    // replaces the other.
    assert!(
        triples
            .iter()
            .any(|t| t.subject.to_string() == format!("<{entry}>")
                && t.predicate.as_str() == prov("wasAssociatedWith")
                && t.object.to_string() == format!("<{}>", header.instance)),
        "the PROCESS attribution survives the tenant one"
    );
    // And the principal is NOT stated as prov:wasAssociatedWith: an inference
    // that made the two indistinguishable would undo the whole distinction.
    assert!(
        !triples
            .iter()
            .any(|t| t.predicate.as_str() == prov("wasAssociatedWith")
                && t.object.to_string() == "<urn:agent:alice>"),
        "the tenant and the process must not collapse into one predicate"
    );

    // The host's own entry carries none of it.
    let own = format!("{}:3", header.name);
    assert!(
        !triples
            .iter()
            .any(|t| t.subject.to_string() == format!("<{own}>")
                && t.predicate.as_str() == ON_BEHALF_OF_PROPERTY),
        "an entry with no principal says nothing about one"
    );
}

#[test]
fn a_principal_no_rdf_parser_would_accept_cannot_reach_the_graph_in_the_first_place() {
    // The graph face degrades an unusable IRI to a literal rather than dropping
    // the triple — right for a segment already on disk, and the reason the
    // constructor refuses one rather than relying on it: a degraded principal
    // is an entry whose delegation cannot be stated at all.
    assert!(matches!(
        Principal::new("urn:agent:{brace}"),
        Err(PrincipalError::NotAnRdfIri { .. })
    ));
    // It passes the line grammar — which is exactly why parsing the line back
    // is not, on its own, enough.
    assert!(crate::line::is_iri("urn:agent:{brace}"));
}

#[test]
fn the_verify_walk_follows_the_chain_rather_than_the_file_names() {
    // ★ The other half of the rotation fix, and the half that matters for a log
    // ALREADY ON DISK. The writer now clamps a successor's stamp so IRI order
    // stays chain order; a segment written before that clamp existed is on disk
    // forever, and verifying one in name order reports a PrevMismatch on every
    // link of a chain that is perfectly intact — the alarm that cries wolf.
    //
    // So: two segments whose chain is sound and whose NAMES are backwards,
    // assembled the only way that is now possible, by writing the files
    // directly. The `@name` is hashed into h₀, so relabelling a segment is not
    // an option — these are genuine segments that were genuinely stamped out of
    // order.
    let dir = Scratch::new("verify-chain-order");
    let config = LogConfig::default()
        .with_instance("bug:backwards")
        .with_level("info")
        .expect("a real level")
        .with_destination(Destination::File)
        .with_directory(dir.path());

    let first = Captured::default();
    let mut writer = Writer::open_with_sink_and(
        &config,
        Vocabulary::shared_builtin(),
        at(1_700_000_060_000), // the LATER stamp, on the EARLIER segment
        first.sink(),
        WriterOptions::default(),
    )
    .expect("opens");
    writer
        .write(message(1_700_000_061_000, "one"))
        .expect("writes");
    let closed = writer
        .rotate_out(at(1_700_000_062_000), None)
        .expect("rotates out");

    let second = Captured::default();
    let mut writer = Writer::open_with_sink_and(
        &config,
        Vocabulary::shared_builtin(),
        at(1_700_000_000_000), // the EARLIER stamp, on the LATER segment
        second.sink(),
        WriterOptions {
            prev: Some(Prev::Seal(closed.head.clone())),
            ..WriterOptions::default()
        },
    )
    .expect("opens");
    writer
        .write(message(1_700_000_001_000, "two"))
        .expect("writes");
    writer.close(at(1_700_000_002_000)).expect("closes");

    dir.write("a.log", &first.text());
    dir.write("b.log", &second.text());

    let handle = Arc::new(LogHandle::new(Some(dir.path().to_path_buf()), None, config));
    let kernel = kernel(handle);
    let body = text_of(&source(&kernel, VERIFY_IRI, &[]));
    assert!(
        body.contains("verified 2 segment(s), 0 broken"),
        "★ the chain is intact and must verify, however the stamps sort — \
         `@prev` names the predecessor's seal and that is what order means \
         here:\n{body}"
    );
}

#[test]
fn a_second_racer_does_not_roll_the_successor_the_first_one_just_opened() {
    // ★ The rotation window, tested as the DECISION rather than as a race.
    //
    // `write` must release the state lock before rotating, and in that window a
    // second writer can judge the same segment due. Both then call into
    // rotation; the first rolls the segment, and the second — unless the
    // decision is re-made under the lock — force-rolls the successor it just
    // opened, one entry old. What the second racer calls is exactly this, so
    // this is exactly what it must do: nothing.
    //
    // Stated as a unit rather than as a thread race on purpose. The race itself
    // did not reproduce in twenty runs of the eight-tracer rotation test with
    // the guard removed — the window between the unlock and the relock is a few
    // instructions wide — so a test built on it would have been a test that
    // passes either way, which is worth nothing.
    let dir = Scratch::new("rotate-racer");
    let config = LogConfig::default()
        .with_instance("bug:racer")
        .with_level("info")
        .expect("a real level")
        .with_destination(Destination::File)
        .with_directory(dir.path());
    let handle = Arc::new(LogHandle::new(Some(dir.path().to_path_buf()), None, config));
    handle.set_policies(
        SealPolicy::default(),
        RotationPolicy {
            max_entries: Some(5),
            max_age_millis: None,
        },
    );
    handle
        .open(Vocabulary::shared_builtin(), at(1_700_000_000_000))
        .expect("opens");
    for i in 1..=5 {
        handle
            .write(message(1_700_000_000_000 + i, "filler"))
            .expect("writes");
    }
    let successor = handle.open_segment().expect("a successor is open").0;
    assert_eq!(
        segments_on_disk(dir.path()).len(),
        2,
        "the policy rolled it once"
    );

    // The second racer.
    assert!(
        handle
            .rotate_if_due(at(1_700_000_000_010))
            .expect("asking is not an error")
            .is_none(),
        "the successor is one entry old and is not due"
    );
    assert_eq!(
        handle.open_segment().expect("still open").0,
        successor,
        "★ and nothing rolled: a segment that rolled before it was due is a \
         segment of two always-land markers and nothing else"
    );

    // The operator's path is unconditional, and stays so — asking for a
    // rotation is not asking whether one is due.
    assert!(handle
        .rotate(at(1_700_000_000_020))
        .expect("rotates")
        .is_some());
    assert_eq!(segments_on_disk(dir.path()).len(), 3);
}

#[test]
fn a_rotation_never_stamps_a_successor_before_its_predecessor_started() {
    // ★ The measured half of the concurrency work, and the one that was really
    // broken. A rotation is triggered from inside a write and stamped from that
    // entry's own time; under concurrent writers an entry's time is not
    // monotonic, because a thread reads the clock and THEN waits for the write
    // lock. Segments came out stamped tens of seconds out of order, and since
    // IRI order is what `urn:log:verify` and the restart chain fall back to
    // as chain order, an intact chain verified as five broken links.
    let dir = Scratch::new("rotate-clamp");
    let handle = chained_handle(dir.path(), "bug:clamp", "info", 1_700_000_060_000);
    let first = handle.open_segment().expect("open").0;

    // A rotation triggered by an entry stamped a minute before the segment it is
    // rotating even opened — a thread that read the clock early and got the lock
    // late.
    let second = handle
        .rotate(at(1_700_000_000_000))
        .expect("rotates")
        .expect("a successor");
    assert!(
        second > first,
        "★ {second} must not sort before {first}: half this crate reads IRI \
         order as chain order"
    );
    let segments = segments_on_disk(dir.path());
    assert!(
        verify_chain(&segments, Vocabulary::builtin()).ok(),
        "and the chain verifies in the order the file names give"
    );
}

// =====================================================================================
// ledger #1077 — the principal comes from the capability the request ran under
// =====================================================================================

use ikigai_core::AsyncFnEndpoint;

const ALICE: &str = "urn:agent:alice";
const BOB: &str = "urn:agent:bob";
const PARENT_IRI: &str = "urn:traced:parent";
const KEPT_IRI: &str = "urn:traced:kept";
const SHED_IRI: &str = "urn:traced:shed";

/// [`traced_space`] plus a parent that issues two sub-requests: one under its own
/// capability (`issue`, which passes it verbatim, principal included) and one
/// attenuated to nothing (`issue_attenuated`, the documented way a sub-request that
/// does not depend on identity sheds the principal).
fn principal_space() -> EndpointSpace {
    let plain = |name: &'static str| {
        FnEndpoint::new(name, |_inv| {
            Ok(Representation::new(
                ReprType::new("text/plain"),
                b"x".to_vec(),
            ))
        })
    };
    let parent = AsyncFnEndpoint::new("tracedParent", |inv| {
        Box::pin(async move {
            inv.issue(get(KEPT_IRI)).await?;
            inv.issue_attenuated(get(SHED_IRI), Vec::<String>::new())
                .await?;
            Ok(Representation::new(
                ReprType::new("text/plain"),
                b"parent".to_vec(),
            ))
        })
    });
    traced_space()
        .bind(Exact::new(PARENT_IRI), parent)
        .bind(Exact::new(KEPT_IRI), plain("tracedKept"))
        .bind(Exact::new(SHED_IRI), plain("tracedShed"))
}

/// A kernel over [`principal_space`] whose GLOBAL tracer is `tracer`: the
/// single-tenant slot, where a principal could only ever come from the request.
fn principal_kernel(tracer: Arc<LogTracer>) -> Kernel {
    let kernel =
        Kernel::new(Arc::new(principal_space())).with_clock(Arc::new(Fixed(1_700_000_000_000)));
    kernel.set_tracer(tracer);
    kernel
}

/// `scopes` as a door would hand them out, carrying `who` as the principal.
fn session(scopes: &[&str], who: &str) -> Capability {
    Capability::scoped(scopes.iter().copied())
        .with_principal(who)
        .expect("a principal core will carry")
}

/// The one entry for `target` of `class`.
fn the_entry(captured: &Captured, class: &str, target: &str) -> Entry {
    let found: Vec<Entry> = of_class(captured, class)
        .into_iter()
        .filter(|entry| entry.subject == target)
        .collect();
    assert_eq!(found.len(), 1, "{target}: {:#?}", entries(captured));
    found.into_iter().next().expect("one")
}

#[test]
fn a_request_under_a_principal_bearing_capability_is_attributed_with_no_separate_argument() {
    // ★ The claim of ledger #1077, reproduced: a door mints the principal into the
    // capability, and the PROCESS tracer (the one `set_tracer` slot, no per-call
    // tracer, no name supplied out of band) attributes the work to it.
    let home = Scratch::new("cap-principal");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let kernel = principal_kernel(tracer_for(handle, 1_700_000_000_000));

    futures::executor::block_on(kernel.issue(get(GATED_IRI), &session(&[CAP_TRACED], ALICE)))
        .expect("it resolves");

    let entry = the_entry(&captured, RESOLUTION_CLASS, GATED_IRI);
    assert_eq!(entry.get(PRINCIPAL_KEY), Some(ALICE), "{entry:?}");
    assert!(
        entry
            .all("cap")
            .any(|scope| scope == format!("urn:cap:principal:{ALICE}")),
        "and the scope it came from is still in the cap= columns, verbatim: {entry:?}"
    );
}

#[test]
fn root_authority_logs_no_principal() {
    // Root holds every principal and names none: it is the host's own authority,
    // not a party's.
    let home = Scratch::new("cap-principal-root");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let kernel = principal_kernel(tracer_for(handle, 1_700_000_000_000));

    futures::executor::block_on(kernel.issue(get(GATED_IRI), &Capability::root()))
        .expect("it resolves");

    let entry = the_entry(&captured, RESOLUTION_CLASS, GATED_IRI);
    assert_eq!(entry.get(PRINCIPAL_KEY), None, "{entry:?}");
}

#[test]
fn an_ambiguous_capability_logs_no_principal() {
    // Two principal scopes, reachable through `Capability::scoped` or a
    // deserialized peer capability: core reads that as NOBODY, and the log's one
    // column must not pick one of the two.
    let home = Scratch::new("cap-principal-ambiguous");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let kernel = principal_kernel(tracer_for(handle, 1_700_000_000_000));
    let both = Capability::scoped([
        CAP_TRACED.to_string(),
        format!("urn:cap:principal:{ALICE}"),
        format!("urn:cap:principal:{BOB}"),
    ]);
    assert_eq!(both.principal(), None, "core's own answer");

    futures::executor::block_on(kernel.issue(get(GATED_IRI), &both)).expect("it resolves");

    let entry = the_entry(&captured, RESOLUTION_CLASS, GATED_IRI);
    assert_eq!(entry.get(PRINCIPAL_KEY), None, "{entry:?}");
}

#[test]
fn a_wildcard_principal_scope_is_never_an_identity() {
    let home = Scratch::new("cap-principal-wildcard");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let kernel = principal_kernel(tracer_for(handle, 1_700_000_000_000));
    let wildcard = Capability::scoped([CAP_TRACED, "urn:cap:principal:*"]);

    futures::executor::block_on(kernel.issue(get(GATED_IRI), &wildcard)).expect("it resolves");

    let entry = the_entry(&captured, RESOLUTION_CLASS, GATED_IRI);
    assert_eq!(entry.get(PRINCIPAL_KEY), None, "{entry:?}");
}

#[test]
fn a_refusal_is_attributed_to_the_principal_that_was_refused() {
    // A denial is the entry an audit most wants attributed, and the kernel hands
    // the refused capability to the tracer with it.
    let home = Scratch::new("cap-principal-denied");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let kernel = principal_kernel(tracer_for(handle, 1_700_000_000_000));

    let refused = futures::executor::block_on(
        kernel.issue(get(GATED_IRI), &session(&["urn:cap:other:read"], ALICE)),
    );
    assert!(
        matches!(refused, Err(ikigai_core::Error::Denied(_))),
        "{refused:?}"
    );

    let entry = the_entry(&captured, CAPABILITY_DENIED_CLASS, GATED_IRI);
    assert_eq!(entry.get(PRINCIPAL_KEY), Some(ALICE), "{entry:?}");
    assert_eq!(entry.get(DENIED_NOTE), Some(CAP_TRACED));
}

#[test]
fn a_sub_request_is_attributed_while_it_carries_the_principal_and_not_after_it_sheds_it() {
    // Per NODE, not per tree: `issue` passes the capability verbatim, so the child
    // carries alice; `issue_attenuated` to scopes that do not name her is ordinary
    // narrowing, and the child runs (and is logged) anonymous. That is core's
    // documented escape from the per-principal cache partition, and the log states
    // what actually ran.
    let home = Scratch::new("cap-principal-tree");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let kernel = principal_kernel(tracer_for(handle, 1_700_000_000_000));

    futures::executor::block_on(kernel.issue(get(PARENT_IRI), &session(&[], ALICE)))
        .expect("it resolves");

    for (target, expected) in [
        (PARENT_IRI, Some(ALICE)),
        (KEPT_IRI, Some(ALICE)),
        (SHED_IRI, None),
    ] {
        let entry = the_entry(&captured, RESOLUTION_CLASS, target);
        assert_eq!(entry.get(PRINCIPAL_KEY), expected, "{target}: {entry:?}");
    }
}

#[test]
fn the_explicit_principal_still_attributes_what_the_capability_does_not_name() {
    // The path for a host that has not moved: a per-call tracer built with
    // `on_behalf_of`. It keeps attributing every entry its capability does not
    // name a principal for — including the shed sub-request, which it attributes
    // to the tree's tenant as it always did.
    let home = Scratch::new("cap-principal-explicit");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let base = LogTracer::new(handle, Arc::new(Fixed(1_700_000_000_000)));
    let bob: Arc<dyn Tracer> = Arc::new(base.on_behalf_of(Principal::new(BOB).expect("writable")));
    let kernel =
        Kernel::new(Arc::new(principal_space())).with_clock(Arc::new(Fixed(1_700_000_000_000)));

    futures::executor::block_on(kernel.issue_traced(
        get(PARENT_IRI),
        &Capability::scoped(Vec::<String>::new()),
        bob,
    ))
    .expect("it resolves");

    for target in [PARENT_IRI, KEPT_IRI, SHED_IRI] {
        let entry = the_entry(&captured, RESOLUTION_CLASS, target);
        assert_eq!(entry.get(PRINCIPAL_KEY), Some(BOB), "{target}: {entry:?}");
    }
}

#[test]
fn where_both_name_one_the_capability_wins_over_the_explicit_principal() {
    // The capability is what the kernel enforced for THIS invocation; the explicit
    // name is the host's label for the whole tree. Where they disagree the entry
    // states what the request ran as.
    let home = Scratch::new("cap-principal-precedence");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let base = LogTracer::new(handle, Arc::new(Fixed(1_700_000_000_000)));
    let bob: Arc<dyn Tracer> = Arc::new(base.on_behalf_of(Principal::new(BOB).expect("writable")));
    let kernel =
        Kernel::new(Arc::new(principal_space())).with_clock(Arc::new(Fixed(1_700_000_000_000)));

    futures::executor::block_on(kernel.issue_traced(get(PARENT_IRI), &session(&[], ALICE), bob))
        .expect("it resolves");

    for (target, expected) in [(PARENT_IRI, ALICE), (KEPT_IRI, ALICE), (SHED_IRI, BOB)] {
        let entry = the_entry(&captured, RESOLUTION_CLASS, target);
        assert_eq!(
            entry.get(PRINCIPAL_KEY),
            Some(expected),
            "{target}: {entry:?}"
        );
    }
}

#[test]
fn the_principal_bound_is_cores_bound() {
    // Every principal a door can mint is one this crate can write: one constant,
    // not two that agree today.
    assert_eq!(MAX_PRINCIPAL_LEN, ikigai_core::MAX_PRINCIPAL_LEN);
    assert_eq!(MAX_PRINCIPAL_LEN, 512);

    let longest = format!(
        "urn:agent:{}",
        "x".repeat(MAX_PRINCIPAL_LEN - "urn:agent:".len())
    );
    assert_eq!(longest.len(), MAX_PRINCIPAL_LEN);
    assert!(Principal::new(&longest).is_ok());
    assert!(ikigai_core::principal_scope(&longest).is_ok());
    let over = format!("{longest}x");
    assert!(Principal::new(&over).is_err());
    assert!(ikigai_core::principal_scope(&over).is_err());
}

#[test]
fn every_principal_core_will_mint_is_one_the_log_can_write() {
    // Probe the edges of the two rules against each other. Where core mints a
    // principal the log refuses, the entry would land unattributed (the cap= column
    // still carries the scope), so any such shape is pinned here by name.
    for iri in [
        ALICE,
        "https://example.org/people/brian#me",
        "urn:iki:gonk:passkey:AbC-_x",
        "urn:iki:gonk:client:30a7775e510d048d2344a8a8c48c067e3283cb1573b43155d5f9d0d073a400c9",
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "urn:agent:a=b",
        "urn:agent:%20encoded",
        "urn:agent:{brace}",
        "urn:agent:caf\u{e9}",
        "mailto:someone@example.org",
        "urn:agent:#seal",
    ] {
        let core = ikigai_core::principal_scope(iri).is_ok();
        let log = Principal::new(iri).is_ok();
        assert_eq!(core, log, "{iri}: core mints = {core}, log writes = {log}");
    }
}

// =====================================================================================
// ledger #1062 — a failed invocation has a term, and an endpoint's own refusal lands
// =====================================================================================

use crate::vocabulary::{ENDPOINT_DENIED_CLASS, FAILED_KEY};
use ikigai_core::FAILED_NOTE;

const REFUSING_IRI: &str = "urn:traced:refusing";
const MISSING_IRI: &str = "urn:traced:missing";

/// An endpoint that runs and refuses (`Error::Denied` from the module's own ACL,
/// the real gate for fs and net), and one that runs and finds nothing.
fn failing_space() -> EndpointSpace {
    EndpointSpace::new()
        .bind(
            Exact::new(REFUSING_IRI),
            FnEndpoint::new("tracedRefusing", |_inv| {
                Err(ikigai_core::Error::Denied(
                    "the module's own path rule".into(),
                ))
            }),
        )
        .bind(
            Exact::new(MISSING_IRI),
            FnEndpoint::new("tracedMissing", |_inv| {
                Err(ikigai_core::Error::NotFound(MISSING_IRI.to_string()))
            }),
        )
}

fn failing_kernel(tracer: Arc<LogTracer>) -> Kernel {
    let kernel =
        Kernel::new(Arc::new(failing_space())).with_clock(Arc::new(Fixed(1_700_000_000_000)));
    kernel.set_tracer(tracer);
    kernel
}

#[test]
fn the_failed_column_is_cores_note_key() {
    assert_eq!(FAILED_KEY, FAILED_NOTE);
}

#[test]
fn an_endpoints_own_refusal_is_its_own_class_and_lands_at_every_level() {
    // ★ The claim of ledger #1062, reproduced: core 0.1.92 reports an endpoint's
    // own `Denied` as `failed=denied` on a TIMED event (not DENIED_NOTE, which is
    // the floor's), and a refused authority is a security fact. At `error`, where
    // a `log:Resolution` is filtered, it must still land.
    let home = Scratch::new("endpoint-denied");
    let (handle, captured) = open_handle(home.path(), None, "error");
    let kernel = failing_kernel(tracer_for(handle, 1_700_000_000_000));
    let alice = Capability::scoped(Vec::<String>::new())
        .with_principal(ALICE)
        .expect("carried");

    let refused = futures::executor::block_on(kernel.issue(get(REFUSING_IRI), &alice));
    assert!(
        matches!(refused, Err(ikigai_core::Error::Denied(_))),
        "{refused:?}"
    );
    let missing = futures::executor::block_on(kernel.issue(get(MISSING_IRI), &alice));
    assert!(
        matches!(missing, Err(ikigai_core::Error::NotFound(_))),
        "{missing:?}"
    );

    let entry = the_entry(&captured, ENDPOINT_DENIED_CLASS, REFUSING_IRI);
    assert_eq!(entry.get(FAILED_KEY), Some("denied"));
    assert_eq!(
        entry.get("dur"),
        Some("0"),
        "it RAN, so it is timed: {entry:?}"
    );
    assert_eq!(entry.get(PRINCIPAL_KEY), Some(ALICE), "and attributed");
    assert_eq!(entry.get(DENIED_NOTE), None, "no floor scope was lacking");
    assert!(
        entries(&captured).iter().all(|e| e.subject != MISSING_IRI),
        "an ordinary failure is a log:Resolution, filtered at error like any other"
    );
}

#[test]
fn the_class_order_is_floor_refusal_then_endpoint_refusal_then_the_rest() {
    let event = |notes: Vec<(&str, &str)>, cache_hit: bool| TraceEvent {
        notes: notes
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        cache_hit,
        ..resolution("urn:traced:thing", 0, 1_700_000_000_000)
    };
    assert_eq!(
        class_for(&event(vec![(FAILED_NOTE, "denied")], false)),
        ENDPOINT_DENIED_CLASS
    );
    assert_eq!(
        class_for(&event(vec![(FAILED_NOTE, "not-found")], false)),
        RESOLUTION_CLASS,
        "only a refusal is a security fact; other failures keep their class"
    );
    assert_eq!(
        class_for(&event(
            vec![(DENIED_NOTE, "urn:cap:x"), (FAILED_NOTE, "denied")],
            false
        )),
        CAPABILITY_DENIED_CLASS,
        "the floor's refusal is the more specific fact, should both ever appear"
    );
}

#[test]
fn a_failed_column_transrepts_to_a_declared_term_not_an_undeclared_key() {
    let home = Scratch::new("failed-graph");
    let (handle, captured) = open_handle(home.path(), None, "debug");
    let kernel = failing_kernel(tracer_for(handle, 1_700_000_000_000));
    let _ = futures::executor::block_on(kernel.issue(get(REFUSING_IRI), &Capability::root()));
    let _ = futures::executor::block_on(kernel.issue(get(MISSING_IRI), &Capability::root()));

    let text = captured.text();
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    let has = |p: &str, o: &str| {
        triples
            .iter()
            .any(|t| t.predicate.as_str() == p && t.object.to_string() == o)
    };
    assert!(
        has(&log("failureKind"), "\"denied\""),
        "the refusal's kind: {triples:#?}"
    );
    assert!(has(&log("failureKind"), "\"not-found\""), "the miss's kind");
    assert!(
        !has(&log("undeclaredKey"), "\"failed\""),
        "★ the column is declared now, not flagged: {triples:#?}"
    );
    assert!(
        has(
            "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
            &format!("<{ENDPOINT_DENIED_CLASS}>")
        ),
        "the class is stated"
    );
    assert!(
        has(&log("refused"), &format!("<{REFUSING_IRI}>")),
        "and its subject column means what a denial's does, inherited from \
         log:CapabilityDenied: {triples:#?}"
    );
}

#[test]
fn a_caller_cannot_write_a_failure_or_an_endpoint_refusal() {
    // `failed` is the kernel's column, as `denied` is: a caller holding only the
    // write cap must not state that something failed, or was refused.
    let home = Scratch::new("failed-reserved");
    let (handle, _captured) = open_handle(home.path(), None, "debug");
    let kernel = kernel(handle);
    let cap = Capability::scoped([CAP_WRITE]);
    for args in [
        vec![("msg", "x"), ("fields", "failed=denied")],
        vec![("msg", "x"), ("class", "log:EndpointDenied")],
    ] {
        let wrote = futures::executor::block_on(kernel.issue(sink_request(WRITE_IRI, &args), &cap));
        assert!(
            matches!(wrote, Err(ikigai_core::Error::InvalidArgument { .. })),
            "{args:?}: {wrote:?}"
        );
    }
}

// =====================================================================================
// Ledger #1103: every note core reports has a term, no rdfs:domain types an entry
// into a family it is not in, and urn:log:write attributes its entry
// =====================================================================================

use ikigai_core::{
    ALIAS_MISS_NOTE, ALIAS_NOTE, ANSWERED_NOTE, DEPTH_NOTE, LEVEL_NOTE, LIMITED_NOTE,
    SCOPE_CLOCK_NOTE, SCOPE_MISS_NOTE, SCOPE_NOTE, SEALED_NOTE, UNCACHED_NOTE,
};

use crate::vocabulary::{DEPTH_EXCEEDED_CLASS, LEVEL_CHANGE_REJECTED_CLASS, VOCABULARY_TTL};

const COMPOSITE_IRI: &str = "urn:traced:composite";
const ASKER_IRI: &str = "urn:traced:asker";
const DEEP_IRI: &str = "urn:traced:deep";

/// Every `TraceEvent::notes` key core 0.1.93 defines beside `denied` and `failed`
/// (which have had terms since 0.1.62 and ledger #1062), each with a value shaped
/// as core's own doc comment shapes it. Named through core's constants, so a key
/// spelled differently here than there cannot pass.
const CORE_NOTES: [(&str, &str); 11] = [
    (DEPTH_NOTE, "65"),
    (ALIAS_NOTE, "urn:fn:toUpper -> urn:iki:fn:toUpper"),
    (ALIAS_MISS_NOTE, "urn:iki:fn:toUpper"),
    (SCOPE_NOTE, "urn:ctx:doc:7 severed"),
    (SCOPE_MISS_NOTE, "urn:traced:thing"),
    (LIMITED_NOTE, "urn:personal:calendar"),
    (ANSWERED_NOTE, "urn:example:space:personal"),
    (
        SEALED_NOTE,
        "urn:x is sealed by urn:example:level:owner and answered in urn:example:level:other",
    ),
    (
        LEVEL_NOTE,
        "urn:example:level:inner urn:example:level:outer",
    ),
    (UNCACHED_NOTE, "dependency urn:tags:overlay; declared"),
    (SCOPE_CLOCK_NOTE, "1000000"),
];

/// Each of [`CORE_NOTES`] on its own event, recorded through a real tracer into a
/// segment running at `trace`, so nothing is filtered.
fn noted_segment(tag: &str) -> String {
    let home = Scratch::new(tag);
    let (handle, captured) = open_handle(home.path(), None, "trace");
    let tracer = tracer_for(handle, 1_700_000_000_000);
    for (span, (key, value)) in CORE_NOTES.iter().enumerate() {
        tracer.record(TraceEvent {
            notes: vec![(key.to_string(), value.to_string())],
            ..resolution(TRACED_IRI, span as u64 + 1, 1_700_000_000_000)
        });
    }
    captured.text()
}

#[test]
fn every_note_core_reports_transrepts_to_a_declared_term() {
    // ★ The claim of ledger #1103 (1), reproduced: before this, eleven of core's
    // note keys had no `log:keyName`, so each landed as `log:{key}` flagged
    // `log:undeclaredKey` — and `uncached=` rides on EVERY uncacheable
    // resolution, so the hygiene signal was noise by construction.
    let text = noted_segment("notes-declared");
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    let undeclared: Vec<String> = triples
        .iter()
        .filter(|t| t.predicate.as_str() == log("undeclaredKey"))
        .map(|t| t.object.to_string())
        .collect();
    assert!(
        undeclared.is_empty(),
        "every core note has a term: {undeclared:?}"
    );
    for (key, _) in CORE_NOTES {
        assert!(
            Vocabulary::builtin().key(key).is_some(),
            "{key}= is bound by a log:keyName"
        );
    }
}

#[test]
fn each_note_lands_as_the_kind_of_value_it_is() {
    // An integer is an integer, a name is an IRI (so it joins), and the rest is a
    // string. A name as a string would join to nothing: `answered-by` is the datum
    // a cache keyed on the corridors consulted would key on.
    let text = noted_segment("notes-ranged");
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    let integer = "http://www.w3.org/2001/XMLSchema#integer";
    for (key, value) in CORE_NOTES {
        let property = Vocabulary::builtin()
            .key(key)
            .expect("bound")
            .property
            .clone();
        let object = triples
            .iter()
            .find(|t| t.predicate.as_str() == property)
            .map(|t| t.object.clone())
            .unwrap_or_else(|| panic!("{key}= transrepts to {property}"));
        let expected = match key {
            k if k == DEPTH_NOTE || k == SCOPE_CLOCK_NOTE => typed(value, integer),
            k if k == ALIAS_MISS_NOTE
                || k == SCOPE_MISS_NOTE
                || k == LIMITED_NOTE
                || k == ANSWERED_NOTE =>
            {
                node(value)
            }
            _ => string(value),
        };
        assert_eq!(object, expected, "{key}=");
    }
}

/// The `rdfs:domain` (or `rdfs:range`) of every property the vocabulary types
/// with one of its own classes.
fn declared_classes(predicate: &str) -> BTreeMap<String, String> {
    RdfParser::from_format(RdfFormat::Turtle)
        .for_slice(VOCABULARY_TTL.as_bytes())
        .map(|quad| quad.expect("the vocabulary parses"))
        .filter(|quad| quad.predicate.as_str() == predicate)
        .filter_map(|quad| match (&quad.subject, &quad.object) {
            (NamedOrBlankNode::NamedNode(s), OxTerm::NamedNode(o))
                if o.as_str().starts_with(LOG_NS) =>
            {
                Some((s.as_str().to_string(), o.as_str().to_string()))
            }
            _ => None,
        })
        .collect()
}

/// What an RDFS reasoner would infer from `triples` that is FALSE.
///
/// `rdfs:domain D` on a property says "whatever has this property IS a D", so a
/// column written on an entry outside `D`'s family types that entry into it: a
/// log:CapabilityDenied carrying `span=` became a log:Resolution, the trap the
/// field guide calls the rdfs:domain family. Judged against each node's ASSERTED
/// types: a node that asserts none (a successor segment named but not described
/// here) cannot be contradicted, only described.
fn family_traps(triples: &[Triple]) -> Vec<String> {
    let vocab = Vocabulary::builtin();
    let rdfs = "http://www.w3.org/2000/01/rdf-schema#";
    let domains = declared_classes(&format!("{rdfs}domain"));
    let ranges = declared_classes(&format!("{rdfs}range"));
    let types = |node: &str| -> Vec<String> {
        triples
            .iter()
            .filter(|t| t.predicate.as_str() == RDF_TYPE)
            .filter(|t| matches!(&t.subject, NamedOrBlankNode::NamedNode(n) if n.as_str() == node))
            .filter_map(|t| match &t.object {
                OxTerm::NamedNode(n) => Some(n.as_str().to_string()),
                _ => None,
            })
            .collect()
    };
    let mut traps = Vec::new();
    for t in triples {
        let p = t.predicate.as_str();
        if let (Some(domain), NamedOrBlankNode::NamedNode(subject)) = (domains.get(p), &t.subject) {
            let held = types(subject.as_str());
            if !held.is_empty() && !held.iter().any(|c| vocab.is_a(c, domain)) {
                traps.push(format!("{p} domain ⇒ a {held:?} is a {domain}"));
            }
        }
        match (ranges.get(p), &t.object) {
            (Some(range), OxTerm::NamedNode(object)) => {
                let held = types(object.as_str());
                if !held.is_empty() && !held.iter().any(|c| vocab.is_a(c, range)) {
                    traps.push(format!("{p} range ⇒ a {held:?} is a {range}"));
                }
            }
            // A range that is one of the vocabulary's own classes says the
            // object is an individual of it, which a literal cannot be: the
            // shape the undeclared-key fallback produced when it landed on a
            // declared property's name (ledger #1114).
            (Some(range), OxTerm::Literal(literal)) => {
                traps.push(format!("{p} range ⇒ the literal {literal} is a {range}"));
            }
            _ => {}
        }
    }
    traps.sort();
    traps.dedup();
    traps
}

/// [`traced_space`] and [`failing_space`] together, plus the three shapes that put
/// a refusal under a parent: a composite that propagates its child's own refusal,
/// one that swallows a floor refusal, and one that asks for itself until the
/// depth budget refuses it.
fn family_space() -> EndpointSpace {
    let text = |body: &'static str| {
        Representation::new(ReprType::new("text/plain"), body.as_bytes().to_vec())
    };
    let composite = AsyncFnEndpoint::new("tracedComposite", move |inv| {
        Box::pin(async move {
            inv.issue(get(REFUSING_IRI)).await?;
            Ok(text("unreachable"))
        })
    });
    let asker = AsyncFnEndpoint::new("tracedAsker", move |inv| {
        Box::pin(async move {
            let _swallowed = inv.issue(get(GATED_IRI)).await;
            Ok(text("asked"))
        })
    });
    let deep = AsyncFnEndpoint::new("tracedDeep", move |inv| {
        Box::pin(async move {
            inv.issue(get(DEEP_IRI)).await?;
            Ok(text("unreachable"))
        })
    });
    let space = failing_space()
        .bind(Exact::new(COMPOSITE_IRI), composite)
        .bind(Exact::new(ASKER_IRI), asker)
        .bind(Exact::new(DEEP_IRI), deep);
    // The cacheable thing and the gated one, from the tracer tests' own space.
    let thing = FnEndpoint::new("tracedThing", move |_inv| Ok(text("thing").cacheable()));
    let gated = FnEndpoint::new("tracedGated", move |_inv| Ok(text("gated"))).with_description(
        Description::new("tracedGated").action(ActionSpec::new(Verb::Source).requires(CAP_TRACED)),
    );
    space
        .bind(Exact::new(TRACED_IRI), thing)
        .bind(Exact::new(GATED_IRI), gated)
}

/// Every class the TRACER writes, through a real kernel: a resolution, a cache
/// hit, a floor refusal under a parent, an endpoint refusal under a composite that
/// propagates it, a depth refusal under the invocation that asked once too often,
/// and every core note.
fn traced_family_segment(tag: &str, level: &str) -> (String, Captured) {
    let home = Scratch::new(tag);
    let (handle, captured) = open_handle(home.path(), None, level);
    let tracer = tracer_for(handle, 1_700_000_000_000);
    let kernel = Kernel::new(Arc::new(family_space()))
        .with_clock(Arc::new(Fixed(1_700_000_000_000)))
        .with_max_depth(3);
    kernel.set_tracer(tracer.clone());
    let unprivileged = Capability::scoped(Vec::<String>::new());
    for iri in [TRACED_IRI, TRACED_IRI, ASKER_IRI, COMPOSITE_IRI, DEEP_IRI] {
        let _ = futures::executor::block_on(kernel.issue(get(iri), &unprivileged));
    }
    for (span, (key, value)) in CORE_NOTES.iter().enumerate() {
        tracer.record(TraceEvent {
            notes: vec![(key.to_string(), value.to_string())],
            ..resolution(TRACED_IRI, 1_000 + span as u64, 1_700_000_000_000)
        });
    }
    (captured.text(), captured)
}

#[test]
fn no_column_the_tracer_writes_types_an_entry_into_a_family_it_is_not_in() {
    // ★ The claim of ledger #1103 (2), reproduced on what the tracer actually
    // writes: `span`, `parent` and `worker` were rdfs:domain log:Resolution, and a
    // refusal carries all three, so a reasoner concluded every log:CapabilityDenied
    // and log:EndpointDenied was a log:Resolution. `log:invoked` had the same trap
    // at both ends, because the parent→child edge is materialized to a refused
    // child as readily as to one that ran.
    let (text, captured) = traced_family_segment("family-traced", "trace");
    for class in [
        RESOLUTION_CLASS,
        CACHE_HIT_CLASS,
        CAPABILITY_DENIED_CLASS,
        ENDPOINT_DENIED_CLASS,
        DEPTH_EXCEEDED_CLASS,
    ] {
        assert!(
            !of_class(&captured, class).is_empty(),
            "the fixture writes a {class}: {:#?}",
            entries(&captured)
        );
    }
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    assert!(
        triples
            .iter()
            .any(|t| t.predicate.as_str() == log("invoked")),
        "the fixture materializes call-tree edges"
    );
    let traps = family_traps(&triples);
    assert!(traps.is_empty(), "{traps:#?}");
}

#[test]
fn no_column_the_writer_or_the_config_door_writes_types_an_entry_into_a_family_it_is_not_in() {
    // The same instrument over the always-land markers the writer and
    // `urn:log:config` write: `file=` on a log:ConfigChange, `to=` on a
    // log:LevelChangeRejected, `configured=` on a log:ProcessStart.
    let home = Scratch::new("family-config");
    let (handle, captured) = open_handle(home.path(), Some("serve"), "error");
    let kernel = kernel(handle);
    let config = Capability::scoped([CAP_CONFIG]);
    futures::executor::block_on(
        kernel.issue(sink_request(CONFIG_IRI, &[("level", "debug")]), &config),
    )
    .expect("a level change lands");
    let _rejected = futures::executor::block_on(
        kernel.issue(sink_request(CONFIG_IRI, &[("level", "loud")]), &config),
    );
    assert!(
        !of_class(&captured, LEVEL_CHANGE_REJECTED_CLASS).is_empty(),
        "the fixture writes a rejection: {:#?}",
        entries(&captured)
    );
    let triples =
        to_triples(&captured.text(), Vocabulary::builtin(), &Options::all()).expect("transrepts");
    let traps = family_traps(&triples);
    assert!(traps.is_empty(), "{traps:#?}");

    // And a second process under a held name, whose ProcessStart says which name
    // it asked for.
    let scratch = Scratch::new("family-start");
    let config = LogConfig::default()
        .with_destination(Destination::File)
        .with_directory(scratch.path())
        .with_instance("serve");
    let _first = Writer::open(&config, Vocabulary::shared_builtin(), at(1_700_000_000_000))
        .expect("opens")
        .expect("a writer");
    let second = Writer::open(&config, Vocabulary::shared_builtin(), at(1_700_000_060_000))
        .expect("opens")
        .expect("a writer");
    assert!(second.configured_instance().is_some(), "disambiguated");
    let text = std::fs::read_to_string(second.path().expect("a file")).expect("the segment");
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    assert!(
        triples
            .iter()
            .any(|t| t.predicate.as_str() == log("configuredInstance")),
        "the fixture writes configured="
    );
    let traps = family_traps(&triples);
    assert!(traps.is_empty(), "{traps:#?}");
}

#[test]
fn a_tool_call_and_a_door_line_in_a_session_type_nothing_falsely() {
    // Ledger #3962: `outcome=` is written by log:ToolCall and log:Access alike,
    // and `session=` by any line. A domain narrower than log:Entry on either
    // would make a reasoner call a tool call a door request, or the reverse.
    let session = crate::Session::new("urn:claude:session:4f1c").expect("a session");
    let (_segment, text) = written_segment("info", |writer| {
        let call = crate::ToolCall::new(
            at(1_700_000_001_000),
            session.clone(),
            "Bash",
            "{}",
            crate::ToolOutcome::Refused,
        )
        .duration_ms(3)
        .result("no");
        writer
            .write(call.entry_with(true).expect("an entry"))
            .expect("a tool call at info");
        let door = crate::Access::new(
            at(1_700_000_002_000),
            "urn:cms:page:home",
            "web",
            "GET",
            "ok",
            crate::Caller::Anonymous,
        )
        .session(session.clone());
        writer
            .write(door.entry().expect("an entry"))
            .expect("a door line at info");
    });
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    assert!(
        triples
            .iter()
            .any(|t| t.predicate.as_str() == log("argumentsText")),
        "the fixture writes the opt-in columns too"
    );
    let traps = family_traps(&triples);
    assert!(traps.is_empty(), "{traps:#?}");
}

#[test]
fn an_eval_column_on_a_resolution_types_nothing_falsely() {
    // Ledger #5116: the store's `eval` note, like its `wait` note, lands on the
    // log:Resolution line of the read that reported it as well as in the door
    // line's total. A domain of log:Access would make every such resolution a
    // door request to a reasoner.
    let (_segment, text) = written_segment("trace", |writer| {
        let read = Entry::new(at(1_700_000_001_000), RESOLUTION_CLASS, "urn:cms:page:home")
            .with(crate::WAIT_KEY, "3")
            .with(crate::EVAL_KEY, "31");
        writer.write(read).expect("a resolution at trace");
    });
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    assert!(triples
        .iter()
        .any(|t| t.predicate.as_str() == log("evalMs")));
    let traps = family_traps(&triples);
    assert!(traps.is_empty(), "{traps:#?}");
}

#[test]
fn an_undeclared_key_named_like_a_declared_property_is_not_read_as_it() {
    // ★ The claim of ledger #1114, reproduced: the undeclared-key fallback was
    // `log:{key}`, so a column no property claims but whose NAME is the local name
    // of an existing `log:` property was stated AS that property and inherited its
    // rdfs:domain and rdfs:range. `resolved=` on a message made it a
    // log:Resolution, `destination=` made it a log:Config, `firstSequence=` a
    // log:Seal, and `segment=`/`invoked=` stated a plain literal where the range is
    // a log: class. None of these keys is claimed via log:keyName, so each is a
    // column some future writer may well emit.
    let colliding = [
        "resolved",
        "destination",
        "firstSequence",
        "segment",
        "invoked",
    ];
    let vocab = Vocabulary::builtin();
    for key in colliding {
        assert!(vocab.key(key).is_none(), "{key}= is undeclared");
    }
    let (segment, text) = written_segment("info", |writer| {
        let entry = colliding.iter().fold(
            Entry::new(at(1_700_000_001_000), log("Message"), "urn:agent:calendar"),
            |entry, key| entry.with(*key, "x"),
        );
        writer.write(entry).expect("a message at info");
    });
    let triples = to_triples(&text, vocab, &Options::all()).expect("transrepts");
    let traps = family_traps(&triples);
    assert!(traps.is_empty(), "{traps:#?}");

    // Still lossless and still flagged, each key once — in the reserved fallback
    // namespace, never on the declared property of the same name.
    let entry = format!("{segment}:2");
    let turtle = to_turtle(&text, vocab, &Options::all()).expect("transrepts");
    let reparsed = reparse(&turtle);
    for key in colliding {
        let fallback = format!("{LOG_KEY_NS}{key}");
        assert_eq!(
            objects(&reparsed, &entry, &fallback),
            vec![&string("x")],
            "{key}= lands on {fallback}"
        );
        // `log:segment` IS on every entry — the segment's IRI, stated by the
        // transreptor — so the claim is about the column's value, not the
        // predicate's absence.
        assert!(
            !objects(&reparsed, &entry, &log(key)).contains(&&string("x")),
            "{key}= is not stated as log:{key}"
        );
    }
    let mut flags: Vec<_> = objects(&reparsed, &entry, &log("undeclaredKey"))
        .into_iter()
        .cloned()
        .collect();
    flags.sort_by_key(|t| t.to_string());
    let mut expected: Vec<_> = colliding.iter().map(|k| string(k)).collect();
    expected.sort_by_key(|t| t.to_string());
    assert_eq!(flags, expected);
}

#[test]
fn a_write_under_a_principal_bearing_capability_is_attributed_to_it() {
    // ★ The claim of ledger #1103 (3), reproduced: a door mints the principal into
    // the capability (core 0.1.93), the tracer reads it back for every resolution
    // — and the one entry a caller writes ON PURPOSE was the one left
    // unattributed. `principal=` is reserved, so the caller could not state it
    // either: the capability is the only honest source, and now it is read.
    let home = Scratch::new("write-principal");
    let (handle, captured) = open_handle(home.path(), None, "info");
    let kernel = kernel(handle);
    let alice = Capability::scoped([CAP_WRITE])
        .with_principal(ALICE)
        .expect("carried");
    futures::executor::block_on(
        kernel.issue(sink_request(WRITE_IRI, &[("msg", "for alice")]), &alice),
    )
    .expect("written");
    futures::executor::block_on(kernel.issue(
        sink_request(WRITE_IRI, &[("msg", "for nobody")]),
        &Capability::scoped([CAP_WRITE]),
    ))
    .expect("written");

    let messages = of_class(&captured, MESSAGE_CLASS);
    let by_text = |text: &str| {
        messages
            .iter()
            .find(|e| e.get("msg") == Some(text))
            .unwrap_or_else(|| panic!("{text}: {messages:#?}"))
            .clone()
    };
    assert_eq!(by_text("for alice").get(PRINCIPAL_KEY), Some(ALICE));
    assert_eq!(
        by_text("for nobody").get(PRINCIPAL_KEY),
        None,
        "no principal is no column, never an empty one"
    );
}

#[test]
fn a_depth_refusal_is_its_own_class_and_lands_at_the_default_level_but_not_at_error() {
    // Ledger #1103 (1), the decision: a depth refusal never RAN, so it is not a
    // log:Resolution (log:resolved is a sub-property of prov:used). It is not a
    // refused authority either, so it is not always-land; it is a defect that a
    // runaway tree produces exactly once, so it sits at `warn` and lands at the
    // default `info`.
    let (_, at_info) = traced_family_segment("depth-info", "info");
    // The fixture also records each core note on a synthetic event, `depth=`
    // among them; the kernel's own refusal is the one about the runaway.
    let refused: Vec<Entry> = of_class(&at_info, DEPTH_EXCEEDED_CLASS)
        .into_iter()
        .filter(|entry| entry.subject == DEEP_IRI)
        .collect();
    assert_eq!(
        refused.len(),
        1,
        "one runaway, one refusal: {:#?}",
        entries(&at_info)
    );
    let refusal = &refused[0];
    assert_eq!(refusal.subject, DEEP_IRI);
    assert_eq!(refusal.get(DEPTH_NOTE), Some("4"), "one past a budget of 3");
    assert!(
        refusal.get("parent").is_some(),
        "it hangs under the invocation that asked"
    );
    assert_eq!(refusal.get("dur"), None, "it never ran, so it took no time");
    assert!(
        of_class(&at_info, RESOLUTION_CLASS).is_empty(),
        "the levels above it that ran and failed are resolutions, filtered at info"
    );

    let (_, at_error) = traced_family_segment("depth-error", "error");
    assert!(
        of_class(&at_error, DEPTH_EXCEEDED_CLASS).is_empty(),
        "not a security fact, so not always-land: {:#?}",
        entries(&at_error)
    );
    assert!(
        !of_class(&at_error, CAPABILITY_DENIED_CLASS).is_empty(),
        "while the floor's refusal in the same fixture still lands"
    );

    let event = TraceEvent {
        started: None,
        ended: None,
        notes: vec![(DEPTH_NOTE.to_string(), "65".to_string())],
        ..resolution(DEEP_IRI, 9, 1_700_000_000_000)
    };
    assert_eq!(class_for(&event), DEPTH_EXCEEDED_CLASS);
    assert_eq!(
        Vocabulary::builtin().subject_predicate(DEPTH_EXCEEDED_CLASS),
        Some(log("refused").as_str()),
        "a refusal's subject column means what every refusal's does"
    );
}

// ----- urn:log:config is attributed too (ledger #1116) ---------------------------------
//
// urn:log:write gained a `principal=` column in ledger #1103 (3); the config door writes
// entries on a caller's behalf as well, and an operator asking "who lowered the level?"
// is asking exactly the question that column answers.

#[test]
fn a_config_change_under_a_principal_bearing_capability_is_attributed_to_it() {
    let home = Scratch::new("config-principal");
    let (handle, captured) = open_handle(home.path(), Some("serve"), "error");
    let kernel = kernel(handle);
    let alice = Capability::scoped([CAP_CONFIG])
        .with_principal(ALICE)
        .expect("carried");
    futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("level", "debug"), ("destination", "file")]),
        &alice,
    ))
    .expect("the change lands");
    // And one change with no principal in the capability: no column at all.
    futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("instance", "bug:other")]),
        &Capability::scoped([CAP_CONFIG]),
    ))
    .expect("the change lands");

    let level_change = of_class(&captured, LEVEL_CHANGE_CLASS);
    assert_eq!(level_change.len(), 1, "{level_change:#?}");
    assert_eq!(level_change[0].get(PRINCIPAL_KEY), Some(ALICE));
    let config_changes = of_class(&captured, CONFIG_CHANGE_CLASS);
    let by_key = |key: &str| {
        config_changes
            .iter()
            .find(|e| e.get("key") == Some(key))
            .unwrap_or_else(|| panic!("{key}: {config_changes:#?}"))
            .clone()
    };
    assert_eq!(by_key("destination").get(PRINCIPAL_KEY), Some(ALICE));
    assert_eq!(
        by_key("instance").get(PRINCIPAL_KEY),
        None,
        "no principal is no column, never an empty one"
    );
}

#[test]
fn a_rejected_level_change_is_attributed_through_either_door() {
    let home = Scratch::new("rejected-principal");
    let (handle, captured) = open_handle(home.path(), None, "error");
    let kernel = kernel(handle);
    let alice = Capability::scoped([CAP_CONFIG])
        .with_principal(ALICE)
        .expect("carried");
    // The named argument: a well-formed level the vocabulary does not define.
    futures::executor::block_on(
        kernel.issue(sink_request(CONFIG_IRI, &[("level", "log:loud")]), &alice),
    )
    .expect_err("not a level this vocabulary defines");
    // The body: a level that is not even level-shaped.
    futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("content", "level = \"not a level\"\n")]),
        &alice,
    ))
    .expect_err("not a level");

    let rejected = of_class(&captured, crate::vocabulary::LEVEL_CHANGE_REJECTED_CLASS);
    assert_eq!(rejected.len(), 2, "one per door: {rejected:#?}");
    for entry in &rejected {
        assert_eq!(entry.get(PRINCIPAL_KEY), Some(ALICE), "{entry:#?}");
    }
}

#[test]
fn an_endpoints_own_denial_is_attributed_to_the_principal_that_was_refused() {
    // Under a kernel the floor refuses first and the tracer attributes it; a
    // detached or shimmed invocation reaches the endpoint's own gate, which lands
    // log:CapabilityDenied itself — and must say for whom, as the tracer does.
    let home = Scratch::new("deny-principal");
    let (handle, captured) = open_handle(home.path(), None, "error");
    let alice = Capability::scoped([CAP_READ])
        .with_principal(ALICE)
        .expect("carried");
    let bindings = ikigai_core::Bindings::new();
    for (endpoint, request) in [
        (
            crate::endpoints::write(handle.clone()),
            sink_request(WRITE_IRI, &[("msg", "hello")]),
        ),
        (
            crate::endpoints::config(handle.clone()),
            sink_request(CONFIG_IRI, &[("level", "debug")]),
        ),
    ] {
        let inv = ikigai_core::Invocation::detached(&request, &bindings, &alice)
            .with_clock(Arc::new(Fixed(1_700_000_000_000)));
        let error = futures::executor::block_on(endpoint.invoke(&inv)).expect_err("refused");
        assert!(matches!(error, Error::Denied(_)), "{error:?}");
    }
    let denials = of_class(&captured, CAPABILITY_DENIED_CLASS);
    assert_eq!(denials.len(), 2, "{denials:#?}");
    for entry in &denials {
        assert_eq!(entry.get(PRINCIPAL_KEY), Some(ALICE), "{entry:#?}");
    }
}

// =====================================================================================
// Ledger #1115: an event that never ran is not a resolution
// =====================================================================================
//
// limited=, alias-unresolved=, scope-unresolved= and sealed= each ride on an event core
// records for a resolution that never HAPPENED (`started`/`ended` both `None`). They
// were filed as log:Resolution, whose subject predicate log:resolved is a sub-property
// of prov:used, so every one claimed its target was used.

use ikigai_core::{AliasTable, Limit, Scope};

use crate::tracer::NOT_RESOLVED_NOTES;
use crate::vocabulary::NOT_RESOLVED_CLASS;

const LIMITED_PREFIX: &str = "urn:limited:";
const LIMITED_IRI: &str = "urn:limited:calendar";
const ALIASED_IRI: &str = "urn:old:thing";

/// The never-ran notes the kernel actually writes, each through a real kernel where
/// one can be built in a test: a limiter's hit, a rewrite onto nothing, and a miss
/// inside a severed chain. A seal breach needs a space the build-time seal check
/// cannot see into, so it is recorded on the event core's own code shapes
/// (`kernel.rs`, the `Err(breach)` arm: the note, the alias and chain notes, no
/// start, no end).
fn never_ran_segment(tag: &str, level: &str) -> (String, Captured) {
    let home = Scratch::new(tag);
    let (handle, captured) = open_handle(home.path(), None, level);
    let tracer = tracer_for(handle, 1_700_000_000_000);
    let kernel = Kernel::new(Arc::new(Fallback::new(vec![
        Arc::new(Limit::new(LIMITED_PREFIX)),
        Arc::new(traced_space()),
    ])))
    .with_clock(Arc::new(Fixed(1_700_000_000_000)))
    .with_aliases(Arc::new(AliasTable::new().prefix("urn:old:", "urn:gone:")));
    kernel.set_tracer(tracer.clone());
    let root = Capability::root();
    for iri in [LIMITED_IRI, ALIASED_IRI] {
        let missed = futures::executor::block_on(kernel.issue(get(iri), &root));
        assert!(
            matches!(missed, Err(Error::Unresolved(_))),
            "{iri}: {missed:?}"
        );
    }
    // Bound in the root, and the chain is severed from it.
    let confined = Scope::empty().with(Arc::new(EndpointSpace::new())).sever();
    let missed = futures::executor::block_on(kernel.issue_in(get(TRACED_IRI), &root, confined));
    assert!(matches!(missed, Err(Error::Unresolved(_))), "{missed:?}");
    tracer.record(TraceEvent {
        started: None,
        ended: None,
        notes: vec![(
            SEALED_NOTE.to_string(),
            "urn:x is sealed by urn:example:level:owner and answered in urn:example:level:other"
                .to_string(),
        )],
        ..resolution("urn:x", 77, 1_700_000_000_000)
    });
    (captured.text(), captured)
}

/// The keys that mark an event as never having run, and the entry of each.
fn never_ran_entries(captured: &Captured) -> Vec<(&'static str, Entry)> {
    let all = entries(captured);
    [LIMITED_NOTE, ALIAS_MISS_NOTE, SCOPE_MISS_NOTE, SEALED_NOTE]
        .into_iter()
        .map(|key| {
            let found: Vec<Entry> = all
                .iter()
                .filter(|entry| entry.get(key).is_some())
                .cloned()
                .collect();
            assert_eq!(found.len(), 1, "one {key}= entry: {all:#?}");
            (key, found[0].clone())
        })
        .collect()
}

#[test]
fn an_event_that_never_ran_claims_no_use_of_its_target() {
    // ★ The claim of ledger #1115, reproduced through a real kernel.
    let (text, captured) = never_ran_segment("never-ran", "trace");
    let segment = Header::parse(&text).expect("a segment").0.name;
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    let resolved = log("resolved");
    for (key, entry) in never_ran_entries(&captured) {
        assert_eq!(entry.get("dur"), None, "{key}=: it never ran");
        assert_eq!(entry.class, NOT_RESOLVED_CLASS, "{key}=: {entry:?}");
        assert!(
            !Vocabulary::builtin().is_a(&entry.class, RESOLUTION_CLASS),
            "{key}=: {} is not in the resolution family",
            entry.class
        );
        let entry_iri = format!("{segment}:{}", entry.get("seq").expect("a sequence"));
        assert!(
            states(&triples, &entry_iri, RDF_TYPE, node(NOT_RESOLVED_CLASS)),
            "{key}=: {entry_iri} is typed log:NotResolved"
        );
        assert!(
            states(&triples, &entry_iri, &log("subject"), node(&entry.subject)),
            "{key}=: the subject column still lands, as log:subject"
        );
        assert!(
            objects(&triples, &entry_iri, &resolved).is_empty(),
            "{key}=: no log:resolved on {entry_iri}"
        );
        assert!(
            objects(&triples, &entry_iri, &prov("used")).is_empty(),
            "{key}=: no prov:used on {entry_iri}"
        );
        // And the note's own column, which says WHY it never ran, still lands
        // under its declared term.
        let property = &Vocabulary::builtin().key(key).expect("bound").property;
        assert_eq!(
            objects(&triples, &entry_iri, property).len(),
            1,
            "{key}= → {property}"
        );
    }
    let traps = family_traps(&triples);
    assert!(traps.is_empty(), "{traps:#?}");
}

#[test]
fn the_class_rule_files_every_never_ran_note_as_not_resolved() {
    // The rule on the event alone, for every key, and each beside the notes core
    // attaches to it: the alias hop, the chain, the answering space.
    let never_ran = |notes: Vec<(&str, &str)>| TraceEvent {
        started: None,
        ended: None,
        notes: notes
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        ..resolution(TRACED_IRI, 5, 1_700_000_000_000)
    };
    for key in NOT_RESOLVED_NOTES {
        let event = never_ran(vec![
            (ALIAS_NOTE, "urn:fn:toUpper -> urn:iki:fn:toUpper"),
            (SCOPE_NOTE, "urn:ctx:doc:7 severed"),
            (ANSWERED_NOTE, "urn:example:space:personal"),
            (key, TRACED_IRI),
        ]);
        assert_eq!(class_for(&event), NOT_RESOLVED_CLASS, "{key}=");
    }
    // The refusals keep their own classes, read first.
    let denied = never_ran(vec![(LIMITED_NOTE, TRACED_IRI), (DENIED_NOTE, CAP_TRACED)]);
    assert_eq!(class_for(&denied), CAPABILITY_DENIED_CLASS);
    let depth = never_ran(vec![(ALIAS_MISS_NOTE, TRACED_IRI), (DEPTH_NOTE, "65")]);
    assert_eq!(class_for(&depth), DEPTH_EXCEEDED_CLASS);
    // ★ What did NOT move: a resolution that ran, through a rewrite and in a
    // chain, is still a resolution. The alias and scope notes ride on every event
    // of such a request; only the MISS keys mark one that never ran.
    let ran = TraceEvent {
        notes: vec![
            (
                ALIAS_NOTE.to_string(),
                "urn:fn:toUpper -> urn:iki:fn:toUpper".to_string(),
            ),
            (SCOPE_NOTE.to_string(), "urn:ctx:doc:7 severed".to_string()),
        ],
        ..resolution(TRACED_IRI, 6, 1_700_000_000_000)
    };
    assert_eq!(class_for(&ran), RESOLUTION_CLASS);
    let hit = TraceEvent {
        cache_hit: true,
        ..ran.clone()
    };
    assert_eq!(class_for(&hit), CACHE_HIT_CLASS);
}

#[test]
fn the_family_is_one_class_at_the_level_the_resolutions_were_and_depth_is_in_it() {
    let vocab = Vocabulary::builtin();
    assert!(vocab.is_a(NOT_RESOLVED_CLASS, ENTRY_CLASS));
    assert!(!vocab.is_a(NOT_RESOLVED_CLASS, RESOLUTION_CLASS));
    assert_eq!(
        vocab.min_level(NOT_RESOLVED_CLASS),
        vocab.min_level(RESOLUTION_CLASS),
        "the move changed the class, not the volume"
    );
    assert_eq!(
        vocab.subject_predicate(NOT_RESOLVED_CLASS),
        None,
        "log:subject alone: no PROV property says asked-for-and-not-reached"
    );
    // log:DepthExceeded is folded in, and keeps what ledger #1103 gave it.
    assert!(vocab.is_a(DEPTH_EXCEEDED_CLASS, NOT_RESOLVED_CLASS));
    assert_eq!(vocab.min_level(DEPTH_EXCEEDED_CLASS), log("warn"));
    assert_eq!(
        vocab.subject_predicate(DEPTH_EXCEEDED_CLASS),
        Some(log("refused").as_str())
    );
    // A refused authority is NOT in it: its subclass log:EndpointDenied ran.
    assert!(!vocab.is_a(CAPABILITY_DENIED_CLASS, NOT_RESOLVED_CLASS));
    assert!(!vocab.is_a(ENDPOINT_DENIED_CLASS, NOT_RESOLVED_CLASS));

    // And the dial does what the vocabulary says: present at debug, gone at info,
    // exactly as when these were resolutions.
    let (_, at_debug) = never_ran_segment("never-ran-debug", "debug");
    assert_eq!(never_ran_entries(&at_debug).len(), 4);
    let (_, at_info) = never_ran_segment("never-ran-info", "info");
    assert!(
        of_class(&at_info, NOT_RESOLVED_CLASS).is_empty(),
        "{:#?}",
        entries(&at_info)
    );
}

#[test]
fn a_real_resolution_still_claims_its_target_was_used() {
    // The fix must not take log:resolved away from the events that earned it.
    let (text, captured) = never_ran_segment("never-ran-beside", "trace");
    let segment = Header::parse(&text).expect("a segment").0.name;
    let home = Scratch::new("ran-beside");
    let (handle, ran) = open_handle(home.path(), None, "debug");
    let kernel = traced_kernel(tracer_for(handle, 1_700_000_000_000), 1_700_000_000_000);
    futures::executor::block_on(kernel.issue(get(TRACED_IRI), &Capability::root()))
        .expect("it resolves");
    let resolutions = of_class(&ran, RESOLUTION_CLASS);
    assert_eq!(resolutions.len(), 1, "{:#?}", entries(&ran));
    let text = ran.text();
    let triples = to_triples(&text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    let ran_segment = Header::parse(&text).expect("a segment").0.name;
    let entry_iri = format!(
        "{ran_segment}:{}",
        resolutions[0].get("seq").expect("a sequence")
    );
    assert!(states(
        &triples,
        &entry_iri,
        &log("resolved"),
        node(TRACED_IRI)
    ));
    // And in the never-ran fixture, nothing that never ran is a resolution.
    assert!(
        of_class(&captured, RESOLUTION_CLASS)
            .iter()
            .all(|entry| NOT_RESOLVED_NOTES.iter().all(|k| entry.get(k).is_none())),
        "{segment}: {:#?}",
        entries(&captured)
    );
}

#[test]
fn a_chain_holding_both_the_old_and_the_new_class_still_verifies() {
    // A segment written by 0.5 carries a never-ran event as log:Resolution; one
    // written after carries log:NotResolved. The chain is over the BYTES, so a log
    // that spans the upgrade verifies, within one segment and across a rotation,
    // and each line transrepts as what it says. Nothing rewrites a written line.
    let dir = Scratch::new("never-ran-chain");
    let handle = chained_handle(dir.path(), "bug:upgrade", "debug", 1_700_000_000_000);
    let tracer = tracer_for(handle.clone(), 1_700_000_002_000);
    let old = || {
        Entry::new(at(1_700_000_001_000), RESOLUTION_CLASS, LIMITED_IRI)
            .with("worker", "w")
            .with("span", "1")
            .with(LIMITED_NOTE, LIMITED_IRI)
    };
    let new = || TraceEvent {
        started: None,
        ended: None,
        notes: vec![(LIMITED_NOTE.to_string(), LIMITED_IRI.to_string())],
        ..resolution(LIMITED_IRI, 2, 1_700_000_002_000)
    };
    // The first segment: the old shape, then the new one.
    let (first, _) = handle.open_segment().expect("a segment is open");
    handle.write(old()).expect("the old shape writes");
    tracer.record(new());
    handle
        .rotate(at(1_700_000_060_000))
        .expect("rotates")
        .expect("a successor");
    // The second: the new shape alone.
    tracer.record(new());
    handle
        .close(at(1_700_000_120_000))
        .expect("an orderly close");

    let on_disk = segments_on_disk(dir.path());
    assert_eq!(on_disk.len(), 2, "{on_disk:#?}");
    let report = verify_chain(&on_disk, Vocabulary::builtin());
    assert!(report.ok(), "{}", report.render());
    for (name, text) in &on_disk {
        let segment = verify_segment(text, Vocabulary::builtin(), None);
        assert!(segment.ok(), "{name}: {}", segment.render_findings());
    }

    let text = &on_disk
        .iter()
        .find(|(n, _)| *n == first)
        .expect("the first")
        .1;
    let triples = to_triples(text, Vocabulary::builtin(), &Options::all()).expect("transrepts");
    let (old_node, new_node) = (format!("{first}:2"), format!("{first}:3"));
    assert!(
        states(&triples, &old_node, RDF_TYPE, node(RESOLUTION_CLASS)),
        "{text}"
    );
    assert!(
        states(&triples, &new_node, RDF_TYPE, node(NOT_RESOLVED_CLASS)),
        "{text}"
    );
    assert_eq!(objects(&triples, &old_node, &log("resolved")).len(), 1);
    assert!(objects(&triples, &new_node, &log("resolved")).is_empty());
}

// =====================================================================================
// A stated-but-blank argument is refused (ledger #1080)
// =====================================================================================

/// Every optional named argument of every endpoint, stated blank, is refused as
/// `InvalidArgument` naming it — never read as if it had not been stated. A blank
/// that reads as absent turns a caller's mistake (an empty variable interpolated
/// into `directory=`) into a different answer: a default, another input's value,
/// or a `MissingArgument` that names an argument list instead of the one argument
/// that was wrong (Brian, 2026-10-10).
///
/// `content` is the one exception and is not in the table: the engine sends an
/// EMPTY `content` for a `sink` that carries no body, so an empty body is how "no
/// body" arrives, not a blank the caller typed. The test after this one pins that.
#[test]
fn a_stated_but_blank_argument_is_refused_by_name_on_every_endpoint() {
    let dir = Scratch::new("blank-arguments");
    let handle = file_handle(dir.path(), "info");
    let (segment, _) = handle.open_segment().expect("a segment is open");
    handle
        .write(Entry::new(
            at(1_700_000_001_000),
            MESSAGE_CLASS,
            "urn:agent:calendar",
        ))
        .expect("a message at info");
    let (_, piped) = written_segment("info", |writer| {
        writer
            .write(Entry::new(
                at(1_700_000_001_000),
                MESSAGE_CLASS,
                "urn:agent:calendar",
            ))
            .unwrap();
    });
    let kernel = kernel(handle);

    // (verb, target, the argument stated blank, the other arguments the call
    // needs to reach it). Every optional input each endpoint declares, except
    // `content` (above) and the `{segment}` template binding, which is part of
    // the IRI and cannot be stated blank.
    type Case<'a> = (Verb, &'a str, &'a str, Vec<(&'a str, &'a str)>);
    let cases: Vec<Case> = vec![
        // urn:log:write
        (Verb::Sink, WRITE_IRI, "msg", vec![]),
        (Verb::Sink, WRITE_IRI, "class", vec![("msg", "hello")]),
        (Verb::Sink, WRITE_IRI, "subject", vec![("msg", "hello")]),
        (Verb::Sink, WRITE_IRI, "fields", vec![("msg", "hello")]),
        // urn:log:config, Source
        (Verb::Source, CONFIG_IRI, "as", vec![]),
        // urn:log:config, Sink
        (Verb::Sink, CONFIG_IRI, "level", vec![]),
        (Verb::Sink, CONFIG_IRI, "destination", vec![]),
        (Verb::Sink, CONFIG_IRI, "directory", vec![]),
        (Verb::Sink, CONFIG_IRI, "instance", vec![]),
        (Verb::Sink, CONFIG_IRI, "seal_every_entries", vec![]),
        (Verb::Sink, CONFIG_IRI, "seal_every_millis", vec![]),
        (Verb::Sink, CONFIG_IRI, "rotation_max_entries", vec![]),
        (Verb::Sink, CONFIG_IRI, "rotation_max_age_millis", vec![]),
        // A blank beside a good argument is still refused: the good one does not
        // make the blank one mean "unstated".
        (
            Verb::Sink,
            CONFIG_IRI,
            "directory",
            vec![("level", "debug")],
        ),
        // urn:log:transrept
        (Verb::Source, TRANSREPT_IRI, "as", vec![("content", &piped)]),
        // urn:log:{segment}
        (Verb::Source, &segment, "as", vec![]),
        (Verb::Source, &segment, "since", vec![]),
        (Verb::Source, &segment, "until", vec![]),
        (Verb::Source, &segment, "from_seq", vec![]),
        (Verb::Source, &segment, "to_seq", vec![]),
        // urn:log:verify
        (Verb::Source, VERIFY_IRI, "segment", vec![]),
        (Verb::Source, VERIFY_IRI, "instance", vec![]),
    ];

    // Every case is tried before anything is asserted, so a failure lists the
    // whole set of doors that still read a blank as unstated.
    let mut wrong = Vec::new();
    for (verb, target, blank_arg, others) in &cases {
        for blank in ["", "   ", "\t\n"] {
            let mut request = Request::new(*verb, Iri::parse(*target).expect("a valid IRI"));
            for (name, value) in others {
                request = request.with_arg(*name, ArgRef::Inline(value.as_bytes().to_vec()));
            }
            request = request.with_arg(*blank_arg, ArgRef::Inline(blank.as_bytes().to_vec()));
            let outcome = futures::executor::block_on(kernel.issue(request, &Capability::root()));
            match outcome {
                Err(Error::InvalidArgument { name, detail })
                    if name == *blank_arg && detail.contains("blank") => {}
                other => wrong.push(format!(
                    "{verb:?} <{target}> {blank_arg}={blank:?}: {}",
                    match other {
                        Ok(repr) => format!("answered {:?}", text(&repr)),
                        Err(e) => format!("{e:?}"),
                    }
                )),
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "a stated-but-blank argument must be refused as InvalidArgument naming it and \
         saying it is blank; {} were not:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(
        !dir.path().join("log.toml").exists(),
        "a refused config change writes no layer"
    );
}

/// The exception, pinned: an empty `content` is the engine's "no body", so a
/// write or a config change that carries one alongside its named arguments is
/// read exactly as if no body had been sent.
#[test]
fn an_empty_content_is_no_body_not_a_blank_argument() {
    let dir = Scratch::new("empty-content");
    let handle = file_handle(dir.path(), "info");
    let kernel = kernel(handle);

    let written = futures::executor::block_on(kernel.issue(
        sink_request(WRITE_IRI, &[("content", ""), ("msg", "hello")]),
        &Capability::root(),
    ))
    .expect("an empty body beside msg= is a write");
    assert!(
        text(&written).starts_with("urn:log:bug:seg:"),
        "{}",
        text(&written)
    );

    futures::executor::block_on(kernel.issue(
        sink_request(CONFIG_IRI, &[("content", ""), ("level", "debug")]),
        &Capability::root(),
    ))
    .expect("an empty body beside level= is a config change");
}

// =====================================================================================
// The vocabulary is a published document: its ontology header (ledger #162)
// =====================================================================================

/// The ontology IRI: the document as https://ikigai-rs.dev/ns/log serves it.
const ONTOLOGY_IRI: &str = "https://ikigai-rs.dev/ns/log";
const OWL_ONTOLOGY: &str = "http://www.w3.org/2002/07/owl#Ontology";
const OWL_VERSION_INFO: &str = "http://www.w3.org/2002/07/owl#versionInfo";

/// The deployed /ns/log is a copy of [`VOCABULARY_TTL`], and `owl:versionInfo` is
/// how one deploy is told apart from the last: devtools' `ns-drift` prints it for
/// the live and the repo side. It is the crate version, so the release bump must
/// move it. Read twice, because two kinds of reader depend on it: as RDF (exactly
/// one plain-string value on the ontology), and as the one text line the drift
/// scan's regex finds.
#[test]
fn ontology_version_is_the_crate_version() {
    let ontology = NamedNodeRef::new(ONTOLOGY_IRI).expect("an IRI");
    let triples: Vec<Triple> = RdfParser::from_format(RdfFormat::Turtle)
        .for_slice(VOCABULARY_TTL.as_bytes())
        .map(|quad| Triple::from(quad.expect("the vocabulary parses")))
        .filter(|t| matches!(&t.subject, NamedOrBlankNode::NamedNode(n) if n.as_ref() == ontology))
        .collect();

    assert!(
        triples.iter().any(|t| t.predicate.as_str() == RDF_TYPE
            && matches!(&t.object, OxTerm::NamedNode(n) if n.as_str() == OWL_ONTOLOGY)),
        "{ONTOLOGY_IRI} is declared an owl:Ontology"
    );
    let versions: Vec<&OxTerm> = triples
        .iter()
        .filter(|t| t.predicate.as_str() == OWL_VERSION_INFO)
        .map(|t| &t.object)
        .collect();
    let [OxTerm::Literal(version)] = versions.as_slice() else {
        panic!("the ontology declares exactly one owl:versionInfo literal: {versions:?}");
    };
    assert_eq!(
        version.datatype().as_str(),
        "http://www.w3.org/2001/XMLSchema#string",
        "a plain string, as core's is"
    );
    assert_eq!(
        version.value(),
        env!("CARGO_PKG_VERSION"),
        "vocabulary.ttl's owl:versionInfo must be bumped with the crate version"
    );

    let lines: Vec<&str> = VOCABULARY_TTL
        .lines()
        .filter(|l| l.trim_start().starts_with("owl:versionInfo"))
        .collect();
    assert_eq!(
        lines,
        [format!(
            "    owl:versionInfo \"{}\" .",
            env!("CARGO_PKG_VERSION")
        )],
        "one owl:versionInfo line, in the form ns-drift reads"
    );
}

/// The term table reads classes, levels, ranges and key bindings out of the same
/// file, so a new subject must not become a term: the ontology is no class, binds
/// no key, and leaves the class set exactly the `log:` terms it was.
#[test]
fn the_ontology_header_is_not_a_term() {
    let vocab = Vocabulary::builtin();
    assert!(
        vocab.class(ONTOLOGY_IRI).is_none(),
        "the ontology is not a class"
    );
    assert!(
        vocab.classes().all(|c| c.iri.starts_with(LOG_NS)),
        "every class the table holds is a log: term: {:?}",
        vocab.classes().map(|c| &c.iri).collect::<Vec<_>>()
    );
    assert!(
        vocab.keys().all(|k| k.property != ONTOLOGY_IRI),
        "the ontology binds no key= column"
    );
    assert!(
        vocab.levels().all(|(iri, _)| iri != ONTOLOGY_IRI),
        "the ontology is not a level"
    );
}

#[test]
fn sealed_graph_bytes_match_the_pre_vocabulary_registration_output() {
    let (_, mut text) = written_segment("info", |_| {});
    text.push_str("#seal 1-1 sha256:4c1e0d Ed25519:MEUCIQD\n");
    text.push_str("#seal 2-2 sha256:9ab7\n");
    text.push_str("#seal 3-3 sha256:abcd legacy-signature\n");
    // The fixture was captured before replacing the local signature constants.
    // Fix only the process ID so the writer output is stable across test runs.
    let text = text.replace(&format!("pid={}", std::process::id()), "pid=42");
    let turtle = to_turtle(&text, Vocabulary::builtin(), &Options::all()).unwrap();
    assert_eq!(
        turtle.as_bytes(),
        include_bytes!("../tests/fixtures/sealed-graph.ttl")
    );
}
