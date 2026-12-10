//! Upgrade (ledger #4774): `trace=` is a new column on new lines only.
//!
//! `tests/fixtures/older/` holds one segment per older release, written by that
//! release from crates.io (`generator.rs` says how), and one written by 0.15.2
//! through a recorded trace. This reads each with this build, and pins what
//! each older release did with the new column (`older-readers-of-0.15.2.txt`,
//! the output of running those releases over the 0.15.2 segment).

use ikigai_log::{to_turtle, traces_in_segments, verify_segment, Options, Vocabulary};

const OLDER: [(&str, &str); 4] = [
    ("0.9.2", include_str!("fixtures/older/segment-0.9.2.log")),
    ("0.12.0", include_str!("fixtures/older/segment-0.12.0.log")),
    ("0.15.1", include_str!("fixtures/older/segment-0.15.1.log")),
    ("0.16.0", include_str!("fixtures/older/segment-0.16.0.log")),
];
/// A segment written by this release (0.16.1), and what 0.16.0 does with it.
const NEW_0161: &str = include_str!("fixtures/older/segment-0.16.1.log");
const READERS_0161: &str = include_str!("fixtures/older/older-readers-of-0.16.1.txt");
const NEW: &str = include_str!("fixtures/older/segment-0.15.2.log");
const READERS: &str = include_str!("fixtures/older/older-readers-of-0.15.2.txt");

#[test]
fn a_segment_from_every_older_release_reads_and_verifies_as_before() {
    let vocab = Vocabulary::builtin();
    for (version, text) in OLDER {
        assert!(!text.contains("trace="), "{version} wrote no trace column");
        let report = verify_segment(text, vocab, None);
        assert!(report.ok(), "{version}: {}", report.render_findings());
        let turtle = to_turtle(text, vocab, &Options::all()).expect("it transrepts");
        assert!(turtle.contains("urn:fixture:parent"), "{version}: {turtle}");
        assert!(!turtle.contains("undeclaredKey"), "{version}: {turtle}");
        // No line carries `trace=`, so an older segment holds no trace.
        assert!(traces_in_segments([text], None).is_empty(), "{version}");
    }
}

#[test]
fn a_new_segment_verifies_and_its_trace_reads_back() {
    let vocab = Vocabulary::builtin();
    let report = verify_segment(NEW, vocab, None);
    assert!(report.ok(), "{}", report.render_findings());
    let turtle = to_turtle(NEW, vocab, &Options::all()).unwrap();
    assert!(turtle.contains("log:traceId"), "{turtle}");
    assert!(!turtle.contains("undeclaredKey"), "{turtle}");
    let traces = traces_in_segments([NEW], None);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].spans.len(), 1);
    assert_eq!(traces[0].spans[0].target, "urn:fixture:parent");
    assert_eq!(traces[0].outcome, "ok");
}

#[test]
fn an_older_reader_verifies_the_new_segment_and_keeps_trace_as_an_undeclared_key() {
    for version in ["0.15.1", "0.12.0", "0.9.2"] {
        let section = READERS
            .split("== ")
            .find(|s| s.starts_with(&format!("ikigai-log {version} ")))
            .unwrap_or_else(|| panic!("{version} was run"));
        assert!(section.contains("verify ok: true"), "{section}");
        assert!(section.contains("transrept ok"), "{section}");
        assert!(section.contains("log:undeclaredKey \"trace\""), "{section}");
    }
}

#[test]
fn the_released_0_16_0_verifies_and_reads_this_releases_segment() {
    let vocab = Vocabulary::builtin();
    let report = verify_segment(NEW_0161, vocab, None);
    assert!(report.ok(), "{}", report.render_findings());
    let traces = traces_in_segments([NEW_0161], None);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].outcome, "ok");
    // What 0.16.0, run over it, did: verified, read it, kept `trace=` undeclared.
    assert!(READERS_0161.contains("verify ok: true"), "{READERS_0161}");
    assert!(READERS_0161.contains("transrept ok"), "{READERS_0161}");
    assert!(
        READERS_0161.contains("log:undeclaredKey \"trace\""),
        "{READERS_0161}"
    );
}
