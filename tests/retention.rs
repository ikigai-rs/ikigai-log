//! Retention (ledger #4812): bounds, the three-step retire, crash recovery,
//! verify's sentences, config refusals, and the older parser's refusal.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ikigai_core::{ArgRef, Capability, Clock, Iri, Kernel, Request, Time, Verb};
use ikigai_log::retention::record_path;
use ikigai_log::{
    head_of, Destination, Entry, LogConfig, LogHandle, RetentionPolicy, Timestamp, Vocabulary,
    LOG_NS, MESSAGE_CLASS, RETENTION_IRI, TOMBSTONE_CLASS, VERIFY_IRI,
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
            "ikl-4812-{}-{}-{tag}",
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
        .with_instance("bug:ret")
        .with_destination(Destination::File)
        .with_directory(dir)
        .with_retention(retention)
}

fn policy(archive: &Path) -> RetentionPolicy {
    RetentionPolicy {
        archive: Some(archive.to_path_buf()),
        ..RetentionPolicy::default()
    }
}

fn files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == ext))
            .collect(),
        Err(_) => Vec::new(),
    };
    v.sort();
    v
}

fn msg(ms: u64) -> Entry {
    Entry::new(at(ms), MESSAGE_CLASS, "urn:ikigai:instance:bug:ret").with("msg", "hello")
}

/// Open at T0, then write one entry and rotate at T0 + 10s, 20s, … `rotations`
/// times. Leaves `rotations` closed segments and one open one.
fn build(dir: &Path, retention: RetentionPolicy, rotations: u64) -> Arc<LogHandle> {
    let handle = Arc::new(LogHandle::new(None, None, config(dir, retention)));
    assert!(handle
        .open(Vocabulary::shared_builtin(), at(T0))
        .expect("open"));
    for i in 1..=rotations {
        handle.write(msg(T0 + i * 10_000 - 5_000)).unwrap();
        handle.rotate(at(T0 + i * 10_000)).unwrap();
    }
    handle
}

fn issue(handle: &Arc<LogHandle>, iri: &str, args: &[(&str, &str)]) -> String {
    let kernel = Kernel::new(Arc::new(ikigai_log::endpoints::space(handle.clone())))
        .with_clock(Arc::new(Fixed(T0)));
    let mut r = Request::new(Verb::Source, Iri::parse(iri).unwrap());
    for (k, v) in args {
        r = r.with_arg(*k, ArgRef::Inline(v.as_bytes().to_vec()));
    }
    let repr = futures::executor::block_on(kernel.issue(r, &Capability::root())).unwrap();
    String::from_utf8(repr.bytes.to_vec()).unwrap()
}

fn verify(dir: &Path) -> String {
    let handle = Arc::new(LogHandle::new(
        None,
        None,
        config(dir, RetentionPolicy::default()),
    ));
    issue(&handle, VERIFY_IRI, &[])
}

fn tombstones(dir: &Path) -> usize {
    files(dir, "log")
        .iter()
        .map(|p| {
            std::fs::read_to_string(p)
                .unwrap()
                .lines()
                .filter(|l| l.contains("log:Tombstone"))
                .count()
        })
        .sum()
}

fn record_lines(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(record_path(dir, "urn:ikigai:instance:bug:ret"))
        .map(|t| t.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

fn assert_ok(report: &str) {
    assert!(!report.contains("BROKEN"), "{report}");
    assert!(report.contains(" OK "), "{report}");
}

// ---- each bound ----------------------------------------------------------

#[test]
fn nothing_is_retired_by_default() {
    let dir = Scratch::new("default");
    build(dir.path(), RetentionPolicy::default(), 4);
    assert_eq!(files(dir.path(), "log").len(), 5);
    assert!(record_lines(dir.path()).is_empty());
    assert_eq!(tombstones(dir.path()), 0);
    let report = verify(dir.path());
    assert_ok(&report);
    assert!(!report.contains("retention"), "{report}");
}

#[test]
fn a_count_bound_keeps_that_many_closed_segments() {
    let dir = Scratch::new("count");
    let archive = Scratch::new("count-archive");
    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(archive.path())
    };
    build(dir.path(), p, 5);
    // 5 closed, keep 2, plus the open one.
    assert_eq!(files(dir.path(), "log").len(), 3);
    assert_eq!(files(archive.path(), "log").len(), 3);
    assert_eq!(record_lines(dir.path()).len(), 3);
    assert_eq!(tombstones(dir.path()), 3);
    let report = verify(dir.path());
    assert_ok(&report);
    assert!(
        report.contains("3 segments of urn:ikigai:instance:bug:ret were moved out by retention"),
        "{report}"
    );
    assert!(report.contains("equals the last recorded seal"), "{report}");
}

#[test]
fn an_age_bound_retires_segments_whose_last_entry_is_older() {
    let dir = Scratch::new("age");
    let archive = Scratch::new("age-archive");
    let p = RetentionPolicy {
        max_age_millis: Some(25_000),
        ..policy(archive.path())
    };
    // The last entry of closed segment i is its rotation, at T0 + 10s * i; the
    // clock ends at T0 + 50s, so segments 1 and 2 are older than 25s.
    build(dir.path(), p, 5);
    assert_eq!(files(archive.path(), "log").len(), 2);
    assert_eq!(files(dir.path(), "log").len(), 4);
    assert_ok(&verify(dir.path()));
}

#[test]
fn a_size_bound_retires_down_to_the_segment_the_open_one_follows() {
    let dir = Scratch::new("size");
    let archive = Scratch::new("size-archive");
    let p = RetentionPolicy {
        max_bytes: Some(1),
        ..policy(archive.path())
    };
    build(dir.path(), p, 5);
    // Everything closed goes except the one the open segment chains from.
    assert_eq!(files(archive.path(), "log").len(), 4);
    assert_eq!(files(dir.path(), "log").len(), 2);
    let lines = record_lines(dir.path());
    assert!(lines.iter().all(|l| l.contains("bound=size")), "{lines:?}");
    assert_ok(&verify(dir.path()));
}

#[test]
fn two_bounds_together_retire_what_either_says() {
    let dir = Scratch::new("two");
    let archive = Scratch::new("two-archive");
    let p = RetentionPolicy {
        max_segments: Some(4),
        max_age_millis: Some(25_000),
        ..policy(archive.path())
    };
    build(dir.path(), p, 5);
    assert_eq!(files(archive.path(), "log").len(), 2);
    assert_eq!(files(dir.path(), "log").len(), 4);
    assert_ok(&verify(dir.path()));
}

#[test]
fn the_record_never_lists_the_open_segment_or_its_predecessor() {
    let dir = Scratch::new("never-open");
    let archive = Scratch::new("never-open-archive");
    let p = RetentionPolicy {
        max_segments: Some(1),
        max_bytes: Some(1),
        ..policy(archive.path())
    };
    let handle = build(dir.path(), p, 3);
    let (open, _) = handle.open_segment().unwrap();
    assert!(!record_lines(dir.path()).iter().any(|l| l.contains(&open)));
    // The open segment and the one it chains from remain.
    assert_eq!(files(dir.path(), "log").len(), 2);
}

// ---- crashes -------------------------------------------------------------

/// Three closed segments, retention off, then the first one's tombstone
/// written by hand into the open segment the way step 1 would leave it.
struct Crashed {
    dir: Scratch,
    archive: Scratch,
    moved_name: String,
    record_line: String,
}

fn crashed() -> Crashed {
    let dir = Scratch::new("crash");
    let archive = Scratch::new("crash-archive");
    let handle = build(dir.path(), RetentionPolicy::default(), 3);
    let first = files(dir.path(), "log").remove(0);
    let text = std::fs::read_to_string(&first).unwrap();
    let name = text
        .lines()
        .find_map(|l| l.strip_prefix("@name"))
        .unwrap()
        .trim()
        .to_string();
    let seal = head_of(&text).unwrap();
    let file = first.file_name().unwrap().to_str().unwrap().to_string();
    let moved_to = archive.path().join(&file).display().to_string();
    let tomb = Entry::new(at(T0 + 40_000), TOMBSTONE_CLASS, name)
        .with("seal", seal)
        .with("entries", "2")
        .with("first", at(T0).render())
        .with("last", at(T0 + 10_000).render())
        .with("bound", "count")
        .with("moved-to", moved_to);
    // Step 1: in the chain, sealed (a stop seals).
    handle.write(tomb.clone()).unwrap();
    handle.close(at(T0 + 41_000)).unwrap();
    let prefixes = BTreeMap::from([("log".to_string(), LOG_NS.to_string())]);
    let record_line = tomb.render(&prefixes).unwrap();
    Crashed {
        dir,
        archive,
        moved_name: file,
        record_line,
    }
}

fn restart(c: &Crashed) {
    let handle = LogHandle::new(None, None, config(c.dir.path(), policy(c.archive.path())));
    handle
        .open(Vocabulary::shared_builtin(), at(T0 + 50_000))
        .unwrap();
    assert_eq!(handle.retention_error(), None);
    handle.close(at(T0 + 51_000)).unwrap();
}

fn finished(c: &Crashed) {
    assert_eq!(
        files(c.archive.path(), "log")
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
            .collect::<Vec<_>>(),
        vec![c.moved_name.clone()]
    );
    assert!(!c.dir.path().join(&c.moved_name).exists());
    assert_eq!(tombstones(c.dir.path()), 1);
    let lines = record_lines(c.dir.path());
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("log:Tombstone"));
    let report = verify(c.dir.path());
    assert_ok(&report);
    assert!(report.contains("1 segment of"), "{report}");
}

#[test]
fn a_crash_after_the_tombstone_is_finished_by_the_next_start() {
    let c = crashed();
    assert!(record_lines(c.dir.path()).is_empty());
    assert!(c.dir.path().join(&c.moved_name).exists());
    restart(&c);
    finished(&c);
}

#[test]
fn a_crash_after_the_record_line_is_finished_by_the_next_start() {
    let c = crashed();
    std::fs::write(
        record_path(c.dir.path(), "urn:ikigai:instance:bug:ret"),
        format!("{}\n", c.record_line),
    )
    .unwrap();
    // The unfinished move is said in a sentence, and the verdict is unchanged.
    let report = verify(c.dir.path());
    assert!(!report.contains("BROKEN"), "{report}");
    assert!(
        report.contains("is named by the retention record but is still in the directory"),
        "{report}"
    );
    restart(&c);
    finished(&c);
}

#[test]
fn a_crash_after_the_move_leaves_nothing_to_do() {
    let c = crashed();
    std::fs::write(
        record_path(c.dir.path(), "urn:ikigai:instance:bug:ret"),
        format!("{}\n", c.record_line),
    )
    .unwrap();
    std::fs::rename(
        c.dir.path().join(&c.moved_name),
        c.archive.path().join(&c.moved_name),
    )
    .unwrap();
    restart(&c);
    restart(&c);
    finished(&c);
}

// ---- verify --------------------------------------------------------------

#[test]
fn a_directory_pruned_by_hand_verifies_ok_with_a_sentence() {
    let dir = Scratch::new("hand");
    build(dir.path(), RetentionPolicy::default(), 3);
    std::fs::remove_file(files(dir.path(), "log").remove(0)).unwrap();
    let report = verify(dir.path());
    assert_ok(&report);
    assert!(
        report.contains(
            "no retention record accounts for it: older segments were removed by hand or lost"
        ),
        "{report}"
    );
}

#[test]
fn more_removed_than_recorded_is_a_sentence_and_still_ok() {
    let dir = Scratch::new("more");
    let archive = Scratch::new("more-archive");
    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(archive.path())
    };
    build(dir.path(), p, 4);
    assert_eq!(record_lines(dir.path()).len(), 2);
    std::fs::remove_file(files(dir.path(), "log").remove(0)).unwrap();
    let report = verify(dir.path());
    assert_ok(&report);
    assert!(
        report.contains("more was removed than retention recorded"),
        "{report}"
    );
}

#[test]
fn a_segment_removed_from_the_middle_is_still_broken() {
    let dir = Scratch::new("middle");
    let archive = Scratch::new("middle-archive");
    let p = RetentionPolicy {
        max_segments: Some(10),
        ..policy(archive.path())
    };
    build(dir.path(), p, 4);
    std::fs::remove_file(files(dir.path(), "log").remove(2)).unwrap();
    assert!(verify(dir.path()).contains("BROKEN"));
}

// ---- config --------------------------------------------------------------

fn write_layer(home: &Path, text: &str) -> PathBuf {
    let path = ikigai_core::config::layered_paths_in(home, ikigai_log::STEM, None)
        .into_iter()
        .next()
        .unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
fn a_live_bound_with_no_archive_is_refused_naming_the_key() {
    let home = Scratch::new("cfg-home");
    write_layer(home.path(), "[retention]\nmax_segments = 3\n");
    let err = ikigai_log::load::complete_in(home.path(), None, LogConfig::default()).unwrap_err();
    assert!(err.to_string().contains("retention.archive"), "{err}");
}

#[test]
fn a_zero_bound_is_refused_naming_the_key() {
    for key in ["max_segments", "max_age_millis", "max_bytes"] {
        let home = Scratch::new("cfg-zero");
        write_layer(
            home.path(),
            &format!("[retention]\n{key} = 0\narchive = \"/tmp/a\"\n"),
        );
        let err =
            ikigai_log::load::complete_in(home.path(), None, LogConfig::default()).unwrap_err();
        assert!(
            err.to_string().contains(&format!("retention.{key}")),
            "{err}"
        );
    }
}

#[test]
fn archive_may_come_from_another_layer_and_the_table_round_trips() {
    let home = Scratch::new("cfg-ok");
    write_layer(
        home.path(),
        "[retention]\nmax_segments = 3\nmax_bytes = \"never\"\narchive = \"/tmp/ark\"\n",
    );
    let cfg = ikigai_log::load::complete_in(home.path(), None, LogConfig::default()).unwrap();
    assert_eq!(cfg.retention.max_segments, Some(3));
    assert_eq!(cfg.retention.max_bytes, None);
    assert_eq!(cfg.retention.archive, Some(PathBuf::from("/tmp/ark")));
    let back = ikigai_log::config::Patch::parse(&cfg.to_toml(), None).unwrap();
    let mut again = LogConfig::default();
    again.apply(&back);
    assert_eq!(again.retention, cfg.retention);
}

#[test]
fn an_unknown_key_in_the_table_is_refused() {
    let err = ikigai_log::config::Patch::parse("[retention]\nmax_files = 3\n", None).unwrap_err();
    assert!(err.to_string().contains("max_files"), "{err}");
}

#[test]
fn a_live_bound_with_no_archive_at_runtime_lands_once_and_the_log_keeps_writing() {
    let dir = Scratch::new("noarchive");
    let p = RetentionPolicy {
        max_segments: Some(1),
        ..RetentionPolicy::default()
    };
    let handle = build(dir.path(), p, 2);
    let why = handle.retention_error().expect("an error is readable");
    assert!(why.contains("retention.archive"), "{why}");
    handle.write(msg(T0 + 99_000)).unwrap();
    let errors: usize = files(dir.path(), "log")
        .iter()
        .map(|p| {
            std::fs::read_to_string(p)
                .unwrap()
                .lines()
                .filter(|l| l.contains("log:Error") && l.contains("reason=retention-failed"))
                .count()
        })
        .sum();
    assert!(errors >= 1);
    assert_eq!(files(dir.path(), "log").len(), 3, "nothing was retired");
}

// ---- the older parser ----------------------------------------------------

/// The `log.toml` schema of ikigai-log 0.15.1, before `[retention]`: every
/// table denies unknown fields, so a new table is refused by name.
#[test]
fn an_older_parser_refuses_the_retention_table_by_name() {
    #![allow(dead_code)]
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OldSeal {
        every_entries: Option<toml::Value>,
        every_millis: Option<toml::Value>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OldRotation {
        max_entries: Option<toml::Value>,
        max_age_millis: Option<toml::Value>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OldPatch {
        level: Option<String>,
        destination: Option<String>,
        directory: Option<String>,
        instance: Option<String>,
        seal: Option<OldSeal>,
        rotation: Option<OldRotation>,
    }
    let text = "level = \"info\"\n\n[retention]\nmax_segments = 3\narchive = \"/tmp/a\"\n";
    let err = toml::from_str::<OldPatch>(text).err().expect("refused");
    assert!(err.message().contains("retention"), "{}", err.message());
    // And today's parser accepts what the old one refused.
    assert!(ikigai_log::config::Patch::parse(text, None).is_ok());
}

// ---- urn:log:retention ---------------------------------------------------

#[test]
fn the_retention_resource_states_policy_preview_and_record() {
    let dir = Scratch::new("res");
    let archive = Scratch::new("res-archive");
    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(archive.path())
    };
    let handle = build(dir.path(), p, 4);
    let text = issue(&handle, RETENTION_IRI, &[("instance", "bug:ret")]);
    assert!(text.contains("policy max_segments=2 max_age_millis=never max_bytes=never"));
    assert!(text.contains("would retire nothing now"), "{text}");
    assert!(text.contains("record 2 segments retired"), "{text}");

    // A preview with a tighter bound set after the fact retires nothing.
    let mut cfg = handle.config();
    cfg.retention.max_segments = Some(1);
    handle.set_config(cfg);
    let text = issue(&handle, RETENTION_IRI, &[]);
    assert!(text.contains("would retire 1 segment now"), "{text}");
    assert_eq!(files(dir.path(), "log").len(), 3, "reading retired nothing");

    let turtle = issue(&handle, RETENTION_IRI, &[("as", "text/turtle")]);
    assert!(turtle.contains("wouldRetire"), "{turtle}");
}
