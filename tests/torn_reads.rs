//! A healthy log being written never reads as torn (ledger #4774): each line
//! and its newline go out in one write, and so does the header. A segment cut
//! inside its header is counted; a segment still being made, rotation
//! included, is not.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ikigai_log::{
    scan_directory, traces_in_segments, Destination, Entry, LogConfig, LogHandle, RotationPolicy,
    SealPolicy, Timestamp, Vocabulary,
};

#[test]
fn a_log_being_written_never_reads_as_torn() {
    let dir = std::env::temp_dir().join(format!("ikigai-log-torn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = LogConfig::default()
        .with_instance("torn")
        .with_level("trace")
        .unwrap()
        .with_destination(Destination::File)
        .with_directory(dir.clone());
    let handle = Arc::new(LogHandle::new(Some(dir.clone()), None, config));
    // Rotation every 25 entries: a segment is made while the reader reads.
    handle.set_policies(
        SealPolicy::default(),
        RotationPolicy {
            max_entries: Some(25),
            max_age_millis: None,
        },
    );
    handle
        .open(Vocabulary::shared_builtin(), Timestamp::from_millis(1_000))
        .unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let writer = {
        let (handle, done) = (handle.clone(), done.clone());
        std::thread::spawn(move || {
            for n in 0..3000u64 {
                let mut entry = Entry::new(
                    Timestamp::from_millis(2_000 + n),
                    "https://ikigai-rs.dev/ns/log#Resolution",
                    "urn:test:leaf",
                );
                entry.fields = vec![
                    ("worker".to_string(), "w".to_string()),
                    ("span".to_string(), (n + 1).to_string()),
                    ("trace".to_string(), "abc".to_string()),
                ];
                handle.write(entry).unwrap();
            }
            done.store(true, Ordering::SeqCst);
        })
    };
    let mut reads = 0;
    while !done.load(Ordering::SeqCst) {
        let (_, scan) = scan_directory(&dir, None);
        assert_eq!(scan.lines_torn, 0, "read {reads} saw a torn line");
        assert_eq!(scan.headers_cut, 0, "read {reads} saw a cut header");
        assert_eq!(scan.segments_unreadable, 0, "read {reads}");
        reads += 1;
    }
    writer.join().unwrap();
    assert!(reads > 0);
    let segments = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "log"))
        .count();
    assert!(segments > 100, "the log rotated: {segments} segments");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A real segment's header, as the writer wrote it, and one traced line.
fn real_segment(tag: &str) -> String {
    let dir = std::env::temp_dir().join(format!("ikigai-log-hdr-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = LogConfig::default()
        .with_instance("cut")
        .with_level("trace")
        .unwrap()
        .with_destination(Destination::File)
        .with_directory(dir.clone());
    let handle = LogHandle::new(Some(dir.clone()), None, config);
    handle
        .open(Vocabulary::shared_builtin(), Timestamp::from_millis(1_000))
        .unwrap();
    handle.write(traced(1)).unwrap();
    let file = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "log"))
        .unwrap();
    let text = std::fs::read_to_string(file).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    text
}

fn traced(n: u64) -> Entry {
    let mut entry = Entry::new(
        Timestamp::from_millis(2_000 + n),
        "https://ikigai-rs.dev/ns/log#Resolution",
        "urn:test:leaf",
    );
    entry.fields = vec![
        ("worker".to_string(), "w".to_string()),
        ("span".to_string(), "1".to_string()),
        ("trace".to_string(), format!("t{n}")),
    ];
    entry
}

/// Fails if `assemble` stops counting a header cut before its blank line:
/// the read is of texts, with no directory listing to count it instead.
#[test]
fn a_header_cut_before_its_blank_line_is_counted_by_the_read() {
    let whole = real_segment("assemble");
    let end = whole
        .find("\n\n")
        .unwrap_or_else(|| panic!("a header ends with a blank line: {whole:?}"));
    let cut = &whole[..=end];
    let traces = traces_in_segments([whole.as_str(), cut], None);
    assert_eq!(traces.len(), 1);
    let scan = &traces[0].log_scan;
    assert_eq!(scan.headers_cut, 1, "{scan:?}");
    assert!(
        traces[0].is_incomplete(),
        "a cut header marks the read shortened"
    );
}

/// In a directory: a header cut before its blank line, and one cut inside a
/// line, are each counted; a file of zero bytes (a segment being made) and a
/// `.log` file of another program are not.
#[test]
fn a_segment_cut_inside_its_header_is_counted() {
    let whole = real_segment("dir");
    let end = whole
        .find("\n\n")
        .unwrap_or_else(|| panic!("a header ends with a blank line: {whole:?}"));
    for (what, text, want) in [
        ("cut before its blank line", &whole[..=end], 1),
        ("cut inside a header line", &whole[..end - 5], 1),
        ("cut inside the format line", &whole[..4], 1),
        ("being made", "", 0),
        ("another program's", "level=info msg=hello\n", 0),
    ] {
        let dir = std::env::temp_dir().join(format!(
            "ikigai-log-cut-{}-{}",
            std::process::id(),
            text.len()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.log"), text).unwrap();
        let (_, scan) = scan_directory(&dir, None);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(scan.headers_cut, want, "{what}: {scan:?}");
        assert_eq!(scan.segments_unreadable, 0, "{what}: {scan:?}");
        if want == 1 {
            assert!(
                scan.words().iter().any(|w| w.contains("cut inside")),
                "{what}: {:?}",
                scan.words()
            );
        }
    }
}
