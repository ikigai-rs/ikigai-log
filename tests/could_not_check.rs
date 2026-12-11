//! Could-not-check is not tampering (ledger #4924).
//!
//! A segment whose digest does not match is tampering, reported `BROKEN`. A segment
//! or retention record that could not be read (permission, a failed read, gone
//! between listing and opening) was never checked: verify reports it as
//! `UNCHECKED`, with an `unchecked` finding that says so, and never as a mismatch.
//! The five tests that read something they cannot failed on 2be3286, where an
//! unreadable segment was a `BROKEN` malformed segment, its neighbors' links were
//! `BROKEN` mismatches, and an unreadable retention record read as segments
//! "removed by hand or lost". The two that read bytes that are there and wrong
//! (a changed entry, a damaged header) passed then, and pin that they still say
//! `BROKEN`.
//!
//! An unreadable path qualifies a failed link only when it could be the segment
//! missing from it: a regular file named for the same instance and stamped inside
//! the gap. The last three tests (a deletion beside an unreadable directory,
//! beside another instance's unreadable file, beside one stamped outside the gap)
//! failed on the first head of PR 74, a5e0faf, where any unreadable file turned
//! every failed link into `unchecked` and silenced the deletion.
//!
//! Public API only.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ikigai_core::{ArgRef, Capability, Clock, Iri, Kernel, Request, Time, Verb};
use ikigai_log::{
    Destination, Entry, LogConfig, LogHandle, RetentionPolicy, Timestamp, Vocabulary,
    MESSAGE_CLASS, VERIFY_IRI,
};

const T0: u64 = 1_700_000_000_000;

struct Fixed(u64);
impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new(tag: &str) -> Scratch {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ikl-4924-{}-{}-{tag}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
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

fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}

fn config(dir: &Path, retention: RetentionPolicy) -> LogConfig {
    LogConfig::default()
        .with_instance("bug:cnc")
        .with_destination(Destination::File)
        .with_directory(dir)
        .with_retention(retention)
}

/// Open at T0, then write one entry and rotate `rotations` times: `rotations`
/// closed segments and one open one.
fn build(dir: &Path, retention: RetentionPolicy, rotations: u64) {
    let handle = Arc::new(LogHandle::new(None, None, config(dir, retention)));
    assert!(handle
        .open(Vocabulary::shared_builtin(), at(T0))
        .expect("open"));
    for i in 1..=rotations {
        handle
            .write(
                Entry::new(
                    at(T0 + i * 10_000 - 5_000),
                    MESSAGE_CLASS,
                    "urn:ikigai:instance:bug:cnc",
                )
                .with("msg", "hello"),
            )
            .unwrap();
        handle.rotate(at(T0 + i * 10_000)).unwrap();
    }
}

fn segments(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "log"))
        .collect();
    v.sort();
    v
}

fn verify(dir: &Path, args: &[(&str, &str)]) -> String {
    let handle = Arc::new(LogHandle::new(
        None,
        None,
        config(dir, RetentionPolicy::default()),
    ));
    let kernel =
        Kernel::new(Arc::new(ikigai_log::endpoints::space(handle))).with_clock(Arc::new(Fixed(T0)));
    let mut r = Request::new(Verb::Source, Iri::parse(VERIFY_IRI).unwrap());
    for (k, v) in args {
        r = r.with_arg(*k, ArgRef::Inline(v.as_bytes().to_vec()));
    }
    let repr = futures::executor::block_on(kernel.issue(r, &Capability::root())).unwrap();
    String::from_utf8(repr.bytes.to_vec()).unwrap()
}

/// Take away read permission. False when that does not stop this process
/// reading the file (running as root), in which case the caller skips.
#[cfg(unix)]
fn deny_read(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(path).is_ok() {
        eprintln!("skipped: this process reads a file with mode 000 (root?)");
        return false;
    }
    true
}

/// Change one sealed entry's payload: the seal's digest no longer matches.
fn tamper(path: &Path) {
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains("msg=hello"), "{text}");
    std::fs::write(path, text.replacen("msg=hello", "msg=hullo", 1)).unwrap();
}

/// A segment's `@name`, read from its file.
fn name_of(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("@name").map(|n| n.trim().to_string()))
        .expect("@name")
}

/// The report's line for the segment in `path`: by its `@name` when the file
/// can be read, by its path when it cannot (the report has nothing else to
/// call it).
fn segment_line<'a>(report: &'a str, path: &Path) -> &'a str {
    let name = match std::fs::File::open(path) {
        Ok(_) if path.is_file() => name_of(path),
        _ => path.display().to_string(),
    };
    report
        .lines()
        .find(|l| l.starts_with(&format!("segment {name} ")))
        .unwrap_or_else(|| panic!("no segment line for {name}:\n{report}"))
}

#[test]
fn a_digest_mismatch_is_broken_and_not_unchecked() {
    let dir = Scratch::new("mismatch");
    build(dir.path(), RetentionPolicy::default(), 3);
    let files = segments(dir.path());
    tamper(&files[1]);
    let report = verify(dir.path(), &[]);
    assert!(
        report
            .lines()
            .any(|l| l.starts_with("  BROKEN seal ") && l.contains("but the entries hash to")),
        "{report}"
    );
    assert!(
        report.contains("verified 4 segment(s), 1 broken\n"),
        "{report}"
    );
    assert!(!report.contains("UNCHECKED"), "{report}");
    assert!(!report.contains("unchecked"), "{report}");
    assert!(!report.contains("could not be checked"), "{report}");
}

#[cfg(unix)]
#[test]
fn an_unreadable_segment_is_unchecked_not_broken() {
    let dir = Scratch::new("denied");
    build(dir.path(), RetentionPolicy::default(), 3);
    let files = segments(dir.path());
    if !deny_read(&files[1]) {
        return;
    }
    let report = verify(dir.path(), &[]);
    // Nothing was found altered, so nothing says it was.
    assert!(!report.contains("BROKEN"), "{report}");
    assert!(!report.contains("hash to"), "{report}");
    assert!(
        segment_line(&report, &files[1]).ends_with(" UNCHECKED could not be read"),
        "{report}"
    );
    assert!(
        report.lines().any(|l| l.starts_with("  unchecked ")
            && l.contains("could not be read")
            && l.contains("Permission denied")),
        "{report}"
    );
    // Its neighbors' links run through it, so they could not be checked either.
    assert!(
        segment_line(&report, &files[2]).contains(" UNCHECKED entries="),
        "{report}"
    );
    assert!(
        report.lines().any(|l| l.starts_with(
            "  unchecked the chain link could not be \
                                              checked: @prev does not match"
        )),
        "{report}"
    );
    // The last segment's own link holds.
    assert!(
        segment_line(&report, &files[3]).contains(" OK "),
        "{report}"
    );
    // The totals say it in words, apart from broken.
    assert!(
        report.contains(", 0 broken, 2 could not be checked\n"),
        "{report}"
    );
    assert!(
        report.contains(", 0 broken, 1 could not be checked\n"),
        "{report}"
    );
}

#[cfg(unix)]
#[test]
fn tampering_beside_an_unreadable_segment_is_still_broken() {
    let dir = Scratch::new("both");
    build(dir.path(), RetentionPolicy::default(), 3);
    let files = segments(dir.path());
    tamper(&files[2]);
    if !deny_read(&files[1]) {
        return;
    }
    let report = verify(dir.path(), &[]);
    assert!(
        segment_line(&report, &files[2]).contains(" BROKEN entries="),
        "{report}"
    );
    assert!(
        report
            .lines()
            .any(|l| l.starts_with("  BROKEN seal ") && l.contains("but the entries hash to")),
        "{report}"
    );
    assert!(
        segment_line(&report, &files[1]).ends_with(" UNCHECKED could not be read"),
        "{report}"
    );
    assert!(
        report.contains(", 1 broken, 1 could not be checked\n"),
        "{report}"
    );
}

#[test]
fn a_read_that_fails_is_unchecked_not_broken() {
    // A directory with a segment's name: it opens, and every read of it fails.
    let dir = Scratch::new("eisdir");
    build(dir.path(), RetentionPolicy::default(), 1);
    let odd = dir.path().join("zz-unreadable.log");
    std::fs::create_dir(&odd).unwrap();
    let report = verify(dir.path(), &[]);
    assert!(!report.contains("BROKEN"), "{report}");
    assert!(
        segment_line(&report, &odd).ends_with(" UNCHECKED could not be read"),
        "{report}"
    );
    assert!(
        report.contains(", 0 broken, 1 could not be checked\n"),
        "{report}"
    );
}

#[test]
fn a_damaged_header_is_still_broken() {
    // Bytes that were read and are wrong are damage, not could-not-check.
    let dir = Scratch::new("header");
    build(dir.path(), RetentionPolicy::default(), 1);
    let files = segments(dir.path());
    let text = std::fs::read_to_string(&files[0]).unwrap();
    std::fs::write(
        &files[0],
        text.replacen("# ikigai-log v1", "# ikigai-log v9", 1),
    )
    .unwrap();
    let report = verify(dir.path(), &[]);
    let path = files[0].display().to_string();
    assert!(
        report
            .lines()
            .any(|l| l == format!("segment {path} BROKEN unreadable")),
        "{report}"
    );
    assert!(!report.contains("UNCHECKED"), "{report}");
}

#[cfg(unix)]
#[test]
fn one_segment_after_an_unreadable_predecessor_is_unchecked() {
    let dir = Scratch::new("one");
    build(dir.path(), RetentionPolicy::default(), 3);
    let files = segments(dir.path());
    let name = name_of(&files[2]);
    if !deny_read(&files[1]) {
        return;
    }
    let report = verify(dir.path(), &[("segment", &name)]);
    assert!(!report.contains("BROKEN"), "{report}");
    assert!(
        report.lines().any(|l| l.starts_with("segment ")
            && l.contains(&name)
            && l.contains(" UNCHECKED entries=")),
        "{report}"
    );
}

#[cfg(unix)]
#[test]
fn an_unreadable_retention_record_is_not_called_a_loss() {
    let dir = Scratch::new("record");
    let archive = Scratch::new("record-archive");
    build(
        dir.path(),
        RetentionPolicy {
            max_segments: Some(2),
            archive: Some(archive.path().to_path_buf()),
            ..RetentionPolicy::default()
        },
        4,
    );
    let record = ikigai_log::retention::record_path(dir.path(), "urn:ikigai:instance:bug:cnc");
    assert!(record.exists());
    if !deny_read(&record) {
        return;
    }
    let report = verify(dir.path(), &[]);
    assert!(!report.contains("BROKEN"), "{report}");
    assert!(!report.contains("removed by hand or lost"), "{report}");
    assert!(
        report.lines().any(
            |l| l.starts_with("unchecked retention: the retention record for ")
                && l.contains("could not be read")
                && l.contains("could not be checked")
        ),
        "{report}"
    );
}

/// The `{slug}-{stamp}` file name of the segment at `ms`, for instance `slug`.
fn file_named(dir: &Path, slug: &str, ms: u64) -> PathBuf {
    let stamp = Timestamp::from_millis(ms).render()[..19].replace(':', "-");
    dir.join(format!("{slug}-{stamp}Z.log"))
}

#[test]
fn a_deletion_beside_an_unreadable_directory_is_still_broken() {
    // Rework of PR 74: a directory cannot be the missing segment, so it must
    // not silence the deletion of a real one.
    let dir = Scratch::new("deleted");
    build(dir.path(), RetentionPolicy::default(), 2);
    let files = segments(dir.path());
    assert_eq!(files.len(), 3);
    std::fs::remove_file(&files[1]).unwrap();
    let odd = dir.path().join("zz-other.log");
    std::fs::create_dir(&odd).unwrap();
    let report = verify(dir.path(), &[]);
    // The directory is still said to be unreadable…
    assert!(
        segment_line(&report, &odd).ends_with(" UNCHECKED could not be read"),
        "{report}"
    );
    // …but the removed segment is the alarm it always was.
    assert!(
        segment_line(&report, &files[2]).contains(" BROKEN entries="),
        "{report}"
    );
    assert!(
        report.lines().any(|l| l.starts_with("  BROKEN @prev is ")),
        "{report}"
    );
    assert!(
        !report.contains("the chain link could not be checked"),
        "{report}"
    );
    assert!(
        report.contains("verified 2 segment(s), 2 broken\n"),
        "{report}"
    );
}

#[cfg(unix)]
#[test]
fn an_unreadable_file_of_another_instance_does_not_qualify_this_chain() {
    let dir = Scratch::new("other");
    build(dir.path(), RetentionPolicy::default(), 2);
    let files = segments(dir.path());
    std::fs::remove_file(&files[1]).unwrap();
    // Stamped inside this chain's gap, but named for another instance.
    let other = file_named(dir.path(), "someone-else", T0 + 10_000);
    std::fs::write(&other, "# ikigai-log v1\n").unwrap();
    if !deny_read(&other) {
        return;
    }
    let report = verify(dir.path(), &[]);
    assert!(
        segment_line(&report, &other).ends_with(" UNCHECKED could not be read"),
        "{report}"
    );
    assert!(
        segment_line(&report, &files[2]).contains(" BROKEN entries="),
        "{report}"
    );
    assert!(
        !report.contains("the chain link could not be checked"),
        "{report}"
    );
    assert!(
        report.contains("verified 2 segment(s), 2 broken\n"),
        "{report}"
    );
}

#[cfg(unix)]
#[test]
fn an_unreadable_file_outside_the_gap_does_not_qualify_the_link() {
    let dir = Scratch::new("outside");
    build(dir.path(), RetentionPolicy::default(), 2);
    let files = segments(dir.path());
    std::fs::remove_file(&files[1]).unwrap();
    // This instance's name, but stamped before the chain began.
    let early = file_named(dir.path(), "bug-cnc", T0 - 60_000);
    std::fs::write(&early, "# ikigai-log v1\n").unwrap();
    if !deny_read(&early) {
        return;
    }
    let report = verify(dir.path(), &[]);
    assert!(
        segment_line(&report, &files[2]).contains(" BROKEN entries="),
        "{report}"
    );
    assert!(
        !report.contains("the chain link could not be checked"),
        "{report}"
    );
}
