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
fn recovery_finds_a_seal_before_a_tail_over_the_read_budget() {
    use std::io::Write;
    let c = crashed();
    let path = c.dir.path().join(&c.moved_name);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    file.write_all(b"# ").unwrap();
    for _ in 0..272 {
        file.write_all(&[b'x'; 64 * 1024]).unwrap();
    }
    file.write_all(b"\n").unwrap();
    drop(file);
    assert!(std::fs::metadata(&path).unwrap().len() > 16 * 1024 * 1024);
    restart(&c);
    assert!(
        !path.exists(),
        "recovery skipped the segment with a long tail"
    );
    assert!(c.archive.path().join(&c.moved_name).exists());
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
    // The open and two failing rotations: one entry for the whole run of
    // failures, not one per attempt.
    assert_eq!(errors, 1);
    assert_eq!(files(dir.path(), "log").len(), 3, "nothing was retired");
}

// ---- the older parser ----------------------------------------------------

/// The `log.toml` schema of ikigai-log 0.15.1, before `[retention]`: every
/// table denies unknown fields, so a new table is refused by name.
#[test]
fn an_older_parser_refuses_the_retention_table_by_name() {
    #![allow(
        dead_code,
        reason = "the fields mirror the old schema for serde; only the refusal is read"
    )]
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
    // Keyed by the instance's name, not the instance IRI glued on (point 5).
    assert!(
        turtle.contains("<urn:log:retention:instance:bug:ret>"),
        "{turtle}"
    );
    assert!(!turtle.contains("urn:log:retention:urn:"), "{turtle}");
}

// ---- rework of PR 69 -----------------------------------------------------

fn kernel(handle: &Arc<LogHandle>) -> Kernel {
    Kernel::new(Arc::new(ikigai_log::endpoints::space(handle.clone())))
        .with_clock(Arc::new(Fixed(T0 + 100_000)))
}

fn sink(handle: &Arc<LogHandle>, iri: &str, args: &[(&str, &str)]) -> Result<String, String> {
    let mut r = Request::new(Verb::Sink, Iri::parse(iri).unwrap());
    for (k, v) in args {
        r = r.with_arg(*k, ArgRef::Inline(v.as_bytes().to_vec()));
    }
    futures::executor::block_on(kernel(handle).issue(r, &Capability::root()))
        .map(|repr| String::from_utf8(repr.bytes.to_vec()).unwrap())
        .map_err(|e| e.to_string())
}

fn lines_with(dir: &Path, needle: &[&str]) -> Vec<String> {
    files(dir, "log")
        .iter()
        .flat_map(|p| {
            std::fs::read_to_string(p)
                .unwrap()
                .lines()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|l| needle.iter().all(|n| l.contains(n)))
        .collect()
}

/// Point 1: the Sink judges `[retention]` on the merged result before anything
/// takes effect, writes it to the layer key-wise, records it, and the graph
/// face states it.
#[test]
fn the_config_sink_treats_retention_like_seal_and_rotation() {
    let home = Scratch::new("sink-home");
    let dir = Scratch::new("sink-dir");
    let archive = Scratch::new("sink-archive");
    let handle = Arc::new(LogHandle::new(
        Some(home.path().to_path_buf()),
        None,
        config(dir.path(), RetentionPolicy::default()),
    ));
    assert!(handle
        .open(Vocabulary::shared_builtin(), at(T0))
        .expect("open"));
    let layer = ikigai_log::load::target_layer(home.path(), None).unwrap();

    // No archive: refused naming the key, and nothing took effect.
    let err = sink(
        &handle,
        ikigai_log::CONFIG_IRI,
        &[("content", "[retention]\nmax_segments = 3\n")],
    )
    .unwrap_err();
    assert!(err.contains("retention.archive"), "{err}");
    assert_eq!(handle.config().retention, RetentionPolicy::default());
    assert!(!layer.exists(), "nothing was written");
    assert!(lines_with(dir.path(), &["log:ConfigChange"]).is_empty());

    // The archive equal to the log directory: refused too.
    let body = format!(
        "[retention]\nmax_segments = 3\narchive = {:?}\n",
        dir.path().display().to_string()
    );
    let err = sink(&handle, ikigai_log::CONFIG_IRI, &[("content", &body)]).unwrap_err();
    assert!(err.contains("retention.archive"), "{err}");
    assert_eq!(handle.config().retention, RetentionPolicy::default());

    // With an archive: in force, in the file, recorded.
    let body = format!(
        "[retention]\nmax_segments = 3\narchive = {:?}\n",
        archive.path().display().to_string()
    );
    let said = sink(&handle, ikigai_log::CONFIG_IRI, &[("content", &body)]).unwrap();
    assert!(said.contains("retention.max_segments"), "{said}");
    assert!(!said.contains("nothing changed"), "{said}");
    assert_eq!(handle.config().retention.max_segments, Some(3));
    let text = std::fs::read_to_string(&layer).unwrap();
    assert!(
        text.contains("[retention]") && text.contains("max_segments = 3"),
        "{text}"
    );
    let changes = lines_with(dir.path(), &["log:ConfigChange"]);
    assert!(
        changes
            .iter()
            .any(|l| l.contains("key=retention.max_segments") && l.contains("to=3")),
        "{changes:?}"
    );
    assert!(
        changes.iter().any(|l| l.contains("key=retention.archive")),
        "{changes:?}"
    );

    // Key-wise inside the table: a later write of one bound keeps the other.
    sink(
        &handle,
        ikigai_log::CONFIG_IRI,
        &[("content", "[retention]\nmax_bytes = 1000\n")],
    )
    .unwrap();
    let text = std::fs::read_to_string(&layer).unwrap();
    assert!(
        text.contains("max_segments = 3") && text.contains("max_bytes = 1000"),
        "{text}"
    );

    // The config's graph face states the policy, one property per bound.
    let turtle = issue(&handle, ikigai_log::CONFIG_IRI, &[("as", "text/turtle")]);
    for term in [
        "retentionPolicy",
        "RetentionPolicy",
        "maxSegments",
        "maxBytes",
        "archiveDirectory",
    ] {
        assert!(turtle.contains(term), "{term} in {turtle}");
    }
    assert!(
        turtle.contains("log:unbounded log:maxAgeMillis"),
        "{turtle}"
    );
}

/// Point 4: every `log:` term the retention graph and the config graph use is
/// defined in the vocabulary, with a label.
#[test]
fn the_retention_graphs_use_only_terms_the_vocabulary_defines() {
    let dir = Scratch::new("terms");
    let archive = Scratch::new("terms-archive");
    let p = RetentionPolicy {
        max_segments: Some(1),
        ..policy(archive.path())
    };
    let handle = build(dir.path(), p, 3);
    let mut cfg = handle.config();
    cfg.retention.max_segments = None;
    cfg.retention.max_bytes = Some(1);
    handle.set_config(cfg);
    let vocabulary = include_str!("../src/vocabulary.ttl");
    let ns = LOG_NS;
    for face in [
        issue(&handle, RETENTION_IRI, &[("as", "text/turtle")]),
        issue(&handle, ikigai_log::CONFIG_IRI, &[("as", "text/turtle")]),
    ] {
        let mut used: Vec<String> = Vec::new();
        for (i, _) in face.match_indices(ns) {
            let rest = &face[i + ns.len()..];
            let local: String = rest.chars().take_while(|c| c.is_alphanumeric()).collect();
            if !local.is_empty() {
                used.push(local);
            }
        }
        for (i, _) in face.match_indices(" log:") {
            let rest = &face[i + 5..];
            let local: String = rest.chars().take_while(|c| c.is_alphanumeric()).collect();
            if !local.is_empty() {
                used.push(local);
            }
        }
        used.sort();
        used.dedup();
        assert!(
            used.contains(&"retired".to_string()) || face.contains("Config"),
            "{face}"
        );
        for local in used {
            let defined = vocabulary.lines().any(|l| {
                l.strip_prefix(&format!("log:{local}"))
                    .is_some_and(|rest| rest.trim_start().starts_with("a "))
            });
            assert!(defined, "log:{local} is used but not defined:\n{face}");
        }
    }
    // The tombstone's columns are bound, so they transrept as claimed keys.
    let vocab = Vocabulary::builtin();
    for key in ["seal", "entries", "first", "last", "bound", "moved-to"] {
        assert!(vocab.key(key).is_some(), "{key}= is not bound");
    }
}

#[test]
fn repeated_failed_moves_retry_without_duplicate_tombstones() {
    let dir = Scratch::new("retry-move");
    let archive = Scratch::new("retry-move-archive");
    let target = archive.path().join("blocked");
    std::fs::write(&target, b"not a directory").unwrap();
    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(&target)
    };
    let handle = build(dir.path(), p, 3);
    assert!(handle.retention_error().is_some());
    assert_eq!(record_lines(dir.path()).len(), 1);
    assert_eq!(tombstones(dir.path()), 1);
    handle.rotate(at(T0 + 40_000)).unwrap();
    assert!(handle.retention_error().is_some());
    assert_eq!(record_lines(dir.path()).len(), 1);
    assert_eq!(tombstones(dir.path()), 1);
    std::fs::remove_file(&target).unwrap();
    std::fs::create_dir(&target).unwrap();
    handle.rotate(at(T0 + 50_000)).unwrap();
    assert_eq!(handle.retention_error(), None);
    let first = record_lines(dir.path())[0]
        .split_whitespace()
        .nth(2)
        .unwrap()
        .to_string();
    assert_eq!(
        record_lines(dir.path())
            .iter()
            .filter(|l| l.split_whitespace().nth(2) == Some(first.as_str()))
            .count(),
        1
    );
    let count = files(dir.path(), "log")
        .iter()
        .map(|p| {
            std::fs::read_to_string(p)
                .unwrap()
                .lines()
                .filter(|l| {
                    l.contains("log:Tombstone")
                        && l.split_whitespace().nth(2) == Some(first.as_str())
                })
                .count()
        })
        .sum::<usize>();
    assert_eq!(count, 1);
    assert_ok(&verify(dir.path()));
}

/// Point 3: a move that failed is finished into the archive configured now,
/// with one more record line saying where it went; the last line wins.
#[test]
fn a_failed_move_is_finished_into_the_archive_configured_now() {
    let dir = Scratch::new("moved-archive");
    let bad = Scratch::new("bad-archive");
    let good = Scratch::new("good-archive");
    // An archive "directory" that is a file: the move cannot create it.
    let not_a_dir = bad.path().join("file");
    std::fs::write(&not_a_dir, b"x").unwrap();
    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(&not_a_dir)
    };
    let handle = build(dir.path(), p, 3);
    let why = handle.retention_error().expect("the move failed");
    assert!(why.contains("would leave a hole in the chain"), "{why}");
    let lines = record_lines(dir.path());
    assert_eq!(lines.len(), 1, "steps 1 and 2 were done: {lines:?} {why}");
    handle.close(at(T0 + 60_000)).unwrap();

    // The operator corrects the archive; the next start finishes the move there.
    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(good.path())
    };
    let handle = LogHandle::new(None, None, config(dir.path(), p));
    handle
        .open(Vocabulary::shared_builtin(), at(T0 + 70_000))
        .unwrap();
    assert_eq!(handle.retention_error(), None);
    // The stuck segment, then the next one the bound now reaches (the close
    // above made a fourth closed segment).
    assert_eq!(files(good.path(), "log").len(), 2);
    assert!(files(bad.path(), "log").is_empty());
    let lines = record_lines(dir.path());
    assert_eq!(lines.len(), 3, "{lines:?}");
    let stuck = lines[0].split_whitespace().nth(2).unwrap().to_string();
    assert!(lines[1].contains(&stuck), "{lines:?}");
    assert!(
        lines[1].contains(&good.path().display().to_string()),
        "{lines:?}"
    );
    let handle = Arc::new(handle);
    let text = issue(&handle, RETENTION_IRI, &[]);
    // The last line for a segment wins: two segments, both in the good archive.
    assert!(text.contains("record 2 segments retired"), "{text}");
    assert!(!text.contains(&not_a_dir.display().to_string()), "{text}");
    handle.close(at(T0 + 71_000)).unwrap();
    let report = verify(dir.path());
    assert_ok(&report);
    assert!(report.contains("2 segments of"), "{report}");
    assert!(!report.contains("still in the directory"), "{report}");
}

/// Point 6: the archive may not be the log directory, at load and at runtime.
#[test]
fn an_archive_equal_to_the_log_directory_is_refused_naming_the_key() {
    let dir = Scratch::new("same-dir");
    let home = Scratch::new("same-dir-home");
    write_layer(
        home.path(),
        &format!(
            "directory = {:?}\n[retention]\nmax_segments = 1\narchive = {:?}\n",
            dir.path().display().to_string(),
            dir.path().join(".").display().to_string()
        ),
    );
    let err = ikigai_log::load::complete_in(home.path(), None, LogConfig::default()).unwrap_err();
    assert!(err.to_string().contains("retention.archive"), "{err}");

    // Through a directory that does not exist yet and back (send-back C).
    write_layer(
        home.path(),
        &format!(
            "directory = {:?}\n[retention]\nmax_segments = 1\narchive = {:?}\n",
            dir.path().display().to_string(),
            dir.path().join("missing").join("..").display().to_string()
        ),
    );
    let err = ikigai_log::load::complete_in(home.path(), None, LogConfig::default()).unwrap_err();
    assert!(err.to_string().contains("retention.archive"), "{err}");

    // A policy built in code reaches the writer without the loader: refused
    // there, once, and nothing moves.
    let p = RetentionPolicy {
        max_segments: Some(1),
        ..policy(dir.path())
    };
    let handle = build(dir.path(), p, 5);
    let why = handle.retention_error().expect("refused");
    assert!(why.contains("retention.archive"), "{why}");
    assert_eq!(files(dir.path(), "log").len(), 6);
    assert_eq!(tombstones(dir.path()), 0);
    assert!(record_lines(dir.path()).is_empty());
}

/// Point 7, end to end: the archive already holds the name.
#[test]
fn an_archive_that_already_holds_the_name_is_compared_by_content() {
    for same in [false, true] {
        let dir = Scratch::new("holds");
        let archive = Scratch::new("holds-archive");
        let handle = build(dir.path(), RetentionPolicy::default(), 3);
        handle.close(at(T0 + 40_000)).unwrap();
        let oldest = files(dir.path(), "log").remove(0);
        let name = oldest.file_name().unwrap().to_owned();
        let mut bytes = std::fs::read(&oldest).unwrap();
        if !same {
            // Same length, other bytes.
            let last = bytes.len() - 2;
            bytes[last] = if bytes[last] == b'x' { b'y' } else { b'x' };
        }
        std::fs::write(archive.path().join(&name), &bytes).unwrap();
        let p = RetentionPolicy {
            max_segments: Some(3),
            ..policy(archive.path())
        };
        let handle = LogHandle::new(None, None, config(dir.path(), p));
        handle
            .open(Vocabulary::shared_builtin(), at(T0 + 50_000))
            .unwrap();
        if same {
            assert_eq!(handle.retention_error(), None);
            assert!(!oldest.exists());
            assert_eq!(std::fs::read(archive.path().join(&name)).unwrap(), bytes);
        } else {
            let why = handle.retention_error().expect("refused");
            assert!(why.contains("already holds a different file"), "{why}");
            assert!(oldest.exists(), "nothing was overwritten or removed");
            assert_eq!(std::fs::read(archive.path().join(&name)).unwrap(), bytes);
        }
    }
}

/// Point 8: a segment a crash left (no `log:ProcessStop`) is closed once a
/// later segment names it, and is retired like any other.
#[test]
fn a_segment_a_crash_left_is_retired_like_any_other() {
    let dir = Scratch::new("crash-left");
    let archive = Scratch::new("crash-left-archive");
    let handle = build(dir.path(), RetentionPolicy::default(), 0);
    handle.write(msg(T0 + 1_000)).unwrap();
    handle.write(msg(T0 + 2_000)).unwrap();
    handle.close(at(T0 + 3_000)).unwrap();
    // Cut the ending away, as a crash before the stop would have left it.
    let crashed = files(dir.path(), "log").remove(0);
    let text = std::fs::read_to_string(&crashed).unwrap();
    let cut = text.find("log:ProcessStop").unwrap();
    let cut = text[..cut].rfind('\n').unwrap() + 1;
    std::fs::write(&crashed, &text[..cut]).unwrap();
    assert!(!std::fs::read_to_string(&crashed)
        .unwrap()
        .contains("ProcessStop"));

    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(archive.path())
    };
    let handle = Arc::new(LogHandle::new(None, None, config(dir.path(), p)));
    handle
        .open(Vocabulary::shared_builtin(), at(T0 + 10_000))
        .unwrap();
    for i in 1..=12 {
        handle.write(msg(T0 + 10_000 + i * 10_000 - 5_000)).unwrap();
        handle.rotate(at(T0 + 10_000 + i * 10_000)).unwrap();
    }
    assert_eq!(handle.retention_error(), None);
    assert_eq!(
        files(dir.path(), "log").len(),
        3,
        "two closed and the open one"
    );
    assert!(archive.path().join(crashed.file_name().unwrap()).exists());
    let lines = record_lines(dir.path());
    assert_eq!(lines.len(), 11, "{lines:?}");
    assert!(lines[0].contains("entries=3"), "{lines:?}");
    let text = issue(&handle, RETENTION_IRI, &[]);
    assert!(text.contains("would retire nothing now"), "{text}");
    handle.close(at(T0 + 200_000)).unwrap();
    let report = verify(dir.path());
    assert_ok(&report);
    assert!(report.contains("11 segments of"), "{report}");
}

/// Point 10: two instances in one directory; only the bounded one retires.
#[test]
fn only_the_bounded_instance_in_a_shared_directory_retires() {
    let dir = Scratch::new("two-instances");
    let archive = Scratch::new("two-instances-archive");
    let other = LogConfig::default()
        .with_instance("bug:other")
        .with_destination(Destination::File)
        .with_directory(dir.path());
    let handle = LogHandle::new(None, None, other);
    handle.open(Vocabulary::shared_builtin(), at(T0)).unwrap();
    for i in 1..=3 {
        handle.rotate(at(T0 + i * 1_000)).unwrap();
    }
    handle.close(at(T0 + 4_000)).unwrap();
    let theirs = files(dir.path(), "log");
    assert_eq!(theirs.len(), 4);

    let p = RetentionPolicy {
        max_segments: Some(1),
        ..policy(archive.path())
    };
    build(dir.path(), p, 5);
    for path in &theirs {
        assert!(path.exists(), "{} was touched", path.display());
    }
    assert_eq!(files(archive.path(), "log").len(), 4);
    assert!(!record_path(dir.path(), "urn:ikigai:instance:bug:other").exists());
    assert_eq!(record_lines(dir.path()).len(), 4);
}

fn folded_log(dir: &Path, name: &str, retention: RetentionPolicy) -> LogHandle {
    LogHandle::new(None, None, config(dir, retention).with_instance(name))
}

fn assert_collision(handle: &LogHandle) {
    let error = handle.retention_error().expect("retention stopped");
    assert!(
        error.contains("bug-a")
            && error.contains("bug:a")
            && error.contains("retention record")
            && error.contains("choose a different instance name"),
        "{error}"
    );
}

#[test]
fn folded_instances_open_and_write_without_retention() {
    let dir = Scratch::new("folded-no-record");
    for (i, name) in ["bug:a", "bug-a"].into_iter().enumerate() {
        let handle = folded_log(dir.path(), name, RetentionPolicy::default());
        let t = T0 + i as u64 * 100_000;
        handle.open(Vocabulary::shared_builtin(), at(t)).unwrap();
        assert!(handle.write(msg(t + 1)).unwrap().is_some());
        handle.rotate(at(t + 10_000)).unwrap();
        handle.close(at(t + 20_000)).unwrap();
    }
    assert_eq!(files(dir.path(), "log").len(), 4);
    assert!(!record_path(dir.path(), "bug-a").exists());
}

#[test]
fn folded_instances_stop_a_normal_pass_before_the_tombstone() {
    let dir = Scratch::new("folded-normal");
    let archive = Scratch::new("folded-normal-archive");
    let handle = folded_log(
        dir.path(),
        "bug:a",
        RetentionPolicy {
            max_segments: Some(1),
            ..policy(archive.path())
        },
    );
    handle.open(Vocabulary::shared_builtin(), at(T0)).unwrap();
    handle.rotate(at(T0 + 10_000)).unwrap();
    assert_eq!(handle.retention_error(), None);
    // Restore a closed segment between passes. Simultaneous writers sharing
    // a lock would get distinct names.
    let restored = Scratch::new("restored");
    let other = folded_log(restored.path(), "bug-a", RetentionPolicy::default());
    other
        .open(Vocabulary::shared_builtin(), at(T0 + 15_000))
        .unwrap();
    other.close(at(T0 + 16_000)).unwrap();
    let path = files(restored.path(), "log").remove(0);
    std::fs::rename(&path, dir.path().join(path.file_name().unwrap())).unwrap();
    let before = files(dir.path(), "log");
    handle.rotate(at(T0 + 20_000)).unwrap();
    assert_collision(&handle);
    assert!(before.iter().all(|p| p.exists()));
    assert!(files(archive.path(), "log").is_empty());
    assert_eq!(tombstones(dir.path()), 0);
    assert!(!record_path(dir.path(), "bug-a").exists());
    assert!(handle.write(msg(T0 + 21_000)).unwrap().is_some());
    handle.close(at(T0 + 22_000)).unwrap();
}

#[test]
fn folded_instances_stop_recovery_before_append_or_move() {
    for recorded in [false, true] {
        let dir = Scratch::new("folded-recover");
        let archive = Scratch::new("folded-recover-archive");
        let target = archive.path().join("blocked");
        std::fs::write(&target, b"blocked").unwrap();
        let p = RetentionPolicy {
            max_segments: Some(1),
            ..policy(&target)
        };
        let handle = folded_log(dir.path(), "bug:a", p);
        handle.open(Vocabulary::shared_builtin(), at(T0)).unwrap();
        handle.rotate(at(T0 + 10_000)).unwrap();
        handle.rotate(at(T0 + 20_000)).unwrap();
        handle.close(at(T0 + 21_000)).unwrap();
        let record = record_path(dir.path(), "bug:a");
        let original = std::fs::read(&record).unwrap();
        assert_eq!(tombstones(dir.path()), 1);
        if !recorded {
            std::fs::remove_file(&record).unwrap();
        }
        std::fs::remove_file(&target).unwrap();
        std::fs::create_dir(&target).unwrap();
        let other = folded_log(dir.path(), "bug-a", RetentionPolicy::default());
        other
            .open(Vocabulary::shared_builtin(), at(T0 + 25_000))
            .unwrap();
        other.close(at(T0 + 26_000)).unwrap();
        let before = files(dir.path(), "log");
        handle
            .open(Vocabulary::shared_builtin(), at(T0 + 30_000))
            .unwrap();
        assert_collision(&handle);
        assert!(before.iter().all(|p| p.exists()));
        assert!(files(&target, "log").is_empty());
        assert_eq!(tombstones(dir.path()), 1);
        assert_eq!(std::fs::read(&record).ok(), recorded.then_some(original));
        assert!(handle.write(msg(T0 + 31_000)).unwrap().is_some());
        handle.close(at(T0 + 32_000)).unwrap();
    }
}

#[test]
fn folded_instance_stops_retention_when_only_the_old_record_remains() {
    let dir = Scratch::new("folded-record-only");
    let archive = Scratch::new("folded-record-only-archive");
    let first = Arc::new(folded_log(
        dir.path(),
        "bug:a",
        RetentionPolicy {
            max_segments: Some(1),
            ..policy(archive.path())
        },
    ));
    first.open(Vocabulary::shared_builtin(), at(T0)).unwrap();
    for i in 1..=3 {
        first.rotate(at(T0 + i * 10_000)).unwrap();
    }
    first.close(at(T0 + 40_000)).unwrap();
    let report = issue(
        &first,
        VERIFY_IRI,
        &[("instance", "urn:ikigai:instance:bug:a")],
    );
    assert_ok(&report);
    assert!(
        report.contains("2 segments of urn:ikigai:instance:bug:a were moved out"),
        "{report}"
    );
    let record = record_path(dir.path(), "bug:a");
    let original = std::fs::read(&record).unwrap();
    for path in files(dir.path(), "log") {
        std::fs::remove_file(path).unwrap();
    }
    let second = folded_log(dir.path(), "bug-a", RetentionPolicy::default());
    second
        .open(Vocabulary::shared_builtin(), at(T0 + 100_000))
        .unwrap();
    assert_collision(&second);
    assert!(second.write(msg(T0 + 100_001)).unwrap().is_some());
    assert_eq!(std::fs::read(record).unwrap(), original);
}

fn damaged_header(bytes: &[u8]) {
    let dir = Scratch::new("damaged-header");
    let archive = Scratch::new("damaged-header-archive");
    build(dir.path(), RetentionPolicy::default(), 0)
        .close(at(T0 + 1))
        .unwrap();
    let bad = dir.path().join("bug-ret-2023-11-14T22-13-25Z.log");
    std::fs::write(&bad, bytes).unwrap();
    let handle = LogHandle::new(
        None,
        None,
        config(
            dir.path(),
            RetentionPolicy {
                max_segments: Some(1),
                ..policy(archive.path())
            },
        ),
    );
    handle
        .open(Vocabulary::shared_builtin(), at(T0 + 10_000))
        .unwrap();
    assert!(handle.write(msg(T0 + 11_000)).unwrap().is_some());
    handle.rotate(at(T0 + 20_000)).unwrap();
    assert_eq!(handle.retention_error(), None);
    handle.close(at(T0 + 21_000)).unwrap();
    assert_eq!(std::fs::read(bad).unwrap(), bytes);
    assert_eq!(files(archive.path(), "log").len(), 1);
    assert!(verify(dir.path()).contains("BROKEN"));
}

#[test]
fn damaged_header_empty() {
    damaged_header(b"");
}
#[test]
fn damaged_header_partial() {
    damaged_header(b"@name urn:log:bug:ret:2023-11");
}
#[test]
fn damaged_header_zero_bytes() {
    damaged_header(&[0; 4096]);
}

#[test]
fn damaged_header_error_is_short() {
    let dir = Scratch::new("short-error");
    std::fs::write(
        dir.path().join("bug-ret-2023-11-14T22-13-25Z.log"),
        [0; 4096],
    )
    .unwrap();
    let report = verify(dir.path());
    let error = report
        .lines()
        .find(|l| l.contains("bad timestamp"))
        .unwrap();
    assert!(
        error.len() < 160 && error.contains("cut"),
        "error length {}",
        error.len()
    );
}

#[test]
fn unreadable_record_stops_retention_but_writing_continues() {
    let dir = Scratch::new("unreadable-record");
    let archive = Scratch::new("unreadable-record-archive");
    let record = record_path(dir.path(), "bug:ret");
    std::fs::create_dir(&record).unwrap();
    let reason = std::fs::read(&record).unwrap_err().to_string();
    let handle = build(
        dir.path(),
        RetentionPolicy {
            max_segments: Some(1),
            ..policy(archive.path())
        },
        2,
    );
    let error = handle.retention_error().unwrap();
    assert!(
        error.contains(&reason) && error.contains("record"),
        "{error}"
    );
    assert_eq!(tombstones(dir.path()), 0);
    assert!(files(archive.path(), "log").is_empty());
    assert!(handle.write(msg(T0 + 21_000)).unwrap().is_some());
}

// ---- second rework of PR 69 ----------------------------------------------

/// The `@name` of every segment file in `dir`.
fn names(dir: &Path) -> Vec<String> {
    files(dir, "log")
        .iter()
        .map(|p| {
            std::fs::read_to_string(p)
                .unwrap()
                .lines()
                .find_map(|l| l.strip_prefix("@name"))
                .unwrap()
                .trim()
                .to_string()
        })
        .collect()
}

fn file_names(dir: &Path) -> Vec<String> {
    files(dir, "log")
        .iter()
        .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
        .collect()
}

/// No segment IRI and no file name is both archived and live.
fn assert_disjoint(dir: &Path, archive: &Path) {
    let live = names(dir);
    for name in names(archive) {
        assert!(!live.contains(&name), "{name} is archived and live");
    }
    let live = file_names(dir);
    for file in file_names(archive) {
        assert!(!live.contains(&file), "{file} is archived and live");
    }
}

fn source(handle: &Arc<LogHandle>, iri: &str, args: &[(&str, &str)]) -> Result<String, String> {
    let mut r = Request::new(Verb::Source, Iri::parse(iri).unwrap());
    for (k, v) in args {
        r = r.with_arg(*k, ArgRef::Inline(v.as_bytes().to_vec()));
    }
    futures::executor::block_on(kernel(handle).issue(r, &Capability::root()))
        .map(|repr| String::from_utf8(repr.bytes.to_vec()).unwrap())
        .map_err(|e| e.to_string())
}

/// Point A, first reproduction: rotations a fraction of a second apart with a
/// bound of 2. A segment is retired only once the clock has left the second
/// it opened in, so its name is never taken again.
#[test]
fn rotations_inside_one_second_never_reuse_a_retired_name() {
    let dir = Scratch::new("one-second");
    let archive = Scratch::new("one-second-archive");
    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(archive.path())
    };
    let handle = Arc::new(LogHandle::new(None, None, config(dir.path(), p)));
    handle.open(Vocabulary::shared_builtin(), at(T0)).unwrap();
    // Four rotations inside one second: nothing may be retired yet.
    for i in 1..=4 {
        handle.write(msg(T0 + i * 100 - 50)).unwrap();
        handle.rotate(at(T0 + i * 100)).unwrap();
        assert_eq!(handle.retention_error(), None);
    }
    assert!(files(archive.path(), "log").is_empty());
    let text = issue(&handle, RETENTION_IRI, &[]);
    assert!(
        text.contains("a log whose clock is held back retires nothing until the clock moves on"),
        "{text}"
    );
    // Then on, four rotations a fraction of a second apart in each of the
    // next three seconds.
    for second in 1..=3 {
        for i in 1..=4 {
            let t = T0 + second * 1_000 + i * 100;
            handle.write(msg(t - 50)).unwrap();
            handle.rotate(at(t)).unwrap();
            assert_eq!(handle.retention_error(), None, "retention is not stuck");
            assert_disjoint(dir.path(), archive.path());
        }
    }
    let retired = files(archive.path(), "log").len();
    assert!(retired >= 12, "{retired}");
    assert_eq!(record_lines(dir.path()).len(), retired);
    handle.close(at(T0 + 4_000)).unwrap();
    let report = verify(dir.path());
    assert_ok(&report);
    // Every sentence is true: this many were moved out, none was lost, none
    // is half moved.
    assert!(
        report.contains(&format!(
            "{retired} segments of urn:ikigai:instance:bug:ret were moved out by retention"
        )),
        "{report}"
    );
    assert!(!report.contains("removed by hand or lost"), "{report}");
    assert!(!report.contains("a move did not finish"), "{report}");
    assert!(!report.contains("more was removed"), "{report}");
}

/// Point A, second reproduction: four rotations in one second with a bound of
/// 2, close, the operator empties the archive, start again.
#[test]
fn an_emptied_archive_and_a_restart_move_nothing_without_a_tombstone() {
    let dir = Scratch::new("emptied");
    let archive = Scratch::new("emptied-archive");
    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(archive.path())
    };
    let handle = LogHandle::new(None, None, config(dir.path(), p.clone()));
    handle.open(Vocabulary::shared_builtin(), at(T0)).unwrap();
    for i in 1..=4 {
        handle.write(msg(T0 + i * 100 - 50)).unwrap();
        handle.rotate(at(T0 + i * 100)).unwrap();
    }
    handle.close(at(T0 + 500)).unwrap();
    for f in files(archive.path(), "log") {
        std::fs::remove_file(f).unwrap();
    }
    let before = file_names(dir.path());
    let tombs = tombstones(dir.path());

    let handle = LogHandle::new(None, None, config(dir.path(), p));
    handle
        .open(Vocabulary::shared_builtin(), at(T0 + 600))
        .unwrap();
    assert_eq!(handle.retention_error(), None);
    handle.close(at(T0 + 700)).unwrap();
    assert!(files(archive.path(), "log").is_empty(), "nothing moved");
    for f in &before {
        assert!(dir.path().join(f).exists(), "{f} was moved");
    }
    assert_eq!(tombstones(dir.path()), tombs);
    let report = verify(dir.path());
    assert_ok(&report);
    assert!(report.contains(", 0 broken"), "{report}");
    assert!(!report.contains("a move did not finish"), "{report}");
}

/// Point A: a record line that names a live segment by name, but with another
/// seal (what the release before this fix could leave), is a different
/// segment. Recovery leaves it; verify does not call it an unfinished move.
#[test]
fn recovery_matches_a_segment_by_its_seal_not_its_name() {
    let dir = Scratch::new("by-seal");
    let archive = Scratch::new("by-seal-archive");
    let handle = build(dir.path(), RetentionPolicy::default(), 3);
    handle.close(at(T0 + 40_000)).unwrap();
    let live = names(dir.path());
    let prefixes = BTreeMap::from([("log".to_string(), LOG_NS.to_string())]);
    let mut text = String::new();
    for name in &live {
        let line = Entry::new(at(T0 + 40_500), TOMBSTONE_CLASS, name.clone())
            .with("seal", format!("sha256:{}", "0".repeat(64)))
            .with("entries", "1")
            .with("first", at(T0).render())
            .with("last", at(T0).render())
            .with("bound", "count")
            .with(
                "moved-to",
                archive.path().join("x.log").display().to_string(),
            )
            .render(&prefixes)
            .unwrap();
        text.push_str(&line);
        text.push('\n');
    }
    std::fs::write(record_path(dir.path(), "urn:ikigai:instance:bug:ret"), text).unwrap();
    let before = file_names(dir.path());
    let p = RetentionPolicy {
        max_segments: Some(100),
        ..policy(archive.path())
    };
    let handle = LogHandle::new(None, None, config(dir.path(), p));
    handle
        .open(Vocabulary::shared_builtin(), at(T0 + 50_000))
        .unwrap();
    assert_eq!(handle.retention_error(), None);
    handle.close(at(T0 + 51_000)).unwrap();
    assert!(files(archive.path(), "log").is_empty());
    for f in &before {
        assert!(dir.path().join(f).exists(), "{f} was moved");
    }
    let report = verify(dir.path());
    assert_ok(&report);
    assert!(!report.contains("a move did not finish"), "{report}");
}

/// Point A: a clock held back clamps every new segment to the second the
/// open one started in; nothing is retired, the preview says why, and it is
/// not an error.
#[test]
fn a_held_back_clock_retires_nothing_and_says_so() {
    let dir = Scratch::new("held-back");
    let archive = Scratch::new("held-back-archive");
    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(archive.path())
    };
    let handle = Arc::new(LogHandle::new(None, None, config(dir.path(), p)));
    handle
        .open(Vocabulary::shared_builtin(), at(T0 + 100_000))
        .unwrap();
    for i in 1..=5 {
        handle.write(msg(T0 + i * 1_000)).unwrap();
        handle.rotate(at(T0 + i * 1_000 + 500)).unwrap();
    }
    assert_eq!(handle.retention_error(), None);
    assert!(files(archive.path(), "log").is_empty());
    assert!(record_lines(dir.path()).is_empty());
    assert_eq!(tombstones(dir.path()), 0);
    let text = issue(&handle, RETENTION_IRI, &[]);
    assert!(text.contains("would retire nothing now"), "{text}");
    assert!(
        text.contains("deferred: a segment that opened in the same second as the open segment"),
        "{text}"
    );
    assert!(
        text.contains("a log whose clock is held back retires nothing until the clock moves on"),
        "{text}"
    );
}

/// Point B: a segment over the 16 MiB read budget is summarized by streaming,
/// lines longer than the line budget included, and retired.
#[test]
fn a_segment_over_the_read_budget_is_retired() {
    let dir = Scratch::new("big");
    let archive = Scratch::new("big-archive");
    let handle = build(dir.path(), RetentionPolicy::default(), 0);
    let long = "x".repeat(100_000);
    for i in 0..170 {
        handle
            .write(
                Entry::new(at(T0 + 1 + i), MESSAGE_CLASS, "urn:ikigai:instance:bug:ret")
                    .with("msg", long.clone()),
            )
            .unwrap();
        handle.write(msg(T0 + 1 + i)).unwrap();
    }
    handle.close(at(T0 + 1_000)).unwrap();
    let big = files(dir.path(), "log").remove(0);
    let size = std::fs::metadata(&big).unwrap().len();
    assert!(size > 16_777_216, "{size}");
    let text = std::fs::read_to_string(&big).unwrap();
    let body = &text[text.find("\n\n").unwrap() + 2..];
    let entries = body
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .count();
    drop(text);

    let p = RetentionPolicy {
        max_bytes: Some(1_000_000),
        ..policy(archive.path())
    };
    let handle = LogHandle::new(None, None, config(dir.path(), p));
    handle
        .open(Vocabulary::shared_builtin(), at(T0 + 10_000))
        .unwrap();
    for i in 1..=4 {
        handle.rotate(at(T0 + 10_000 + i * 10_000)).unwrap();
    }
    assert_eq!(handle.retention_error(), None);
    assert!(archive.path().join(big.file_name().unwrap()).exists());
    let lines = record_lines(dir.path());
    assert!(
        lines[0].contains(&format!("entries={entries} ")),
        "{entries}: {lines:?}"
    );
}

/// Point C: an archive with a `..` component is refused naming the key, at
/// load and at runtime, and nothing is written or created.
#[test]
fn an_archive_with_a_parent_component_is_refused_naming_the_key() {
    let dir = Scratch::new("dotdot");
    let home = Scratch::new("dotdot-home");
    let sneaky = dir.path().join("missing").join("..");
    write_layer(
        home.path(),
        &format!(
            "directory = {:?}\n[retention]\nmax_segments = 1\narchive = {:?}\n",
            dir.path().display().to_string(),
            sneaky.display().to_string()
        ),
    );
    let err = ikigai_log::load::complete_in(home.path(), None, LogConfig::default()).unwrap_err();
    assert!(err.to_string().contains("retention.archive"), "{err}");

    let p = RetentionPolicy {
        max_segments: Some(1),
        ..policy(&sneaky)
    };
    let handle = build(dir.path(), p, 3);
    let why = handle.retention_error().expect("refused");
    assert!(why.contains("retention.archive"), "{why}");
    assert!(!dir.path().join("missing").exists());
    assert_eq!(tombstones(dir.path()), 0);
    assert!(record_lines(dir.path()).is_empty());
    assert_ok(&verify(dir.path()));
}

/// Point D.1: twelve segments that share one start time (a held-back clock)
/// are ordered by their `@prev` links, not by an unpadded name suffix.
#[test]
fn segments_sharing_one_start_time_retire_in_chain_order() {
    let dir = Scratch::new("ties");
    let archive = Scratch::new("ties-archive");
    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(archive.path())
    };
    let handle = Arc::new(LogHandle::new(None, None, config(dir.path(), p)));
    handle
        .open(Vocabulary::shared_builtin(), at(T0 + 100_000))
        .unwrap();
    for _ in 1..=11 {
        handle.write(msg(T0)).unwrap();
        handle.rotate(at(T0)).unwrap();
    }
    assert_eq!(handle.retention_error(), None);
    // The clock moves on: the twelve are older than the open segment's second.
    handle.write(msg(T0 + 200_000)).unwrap();
    handle.rotate(at(T0 + 200_000)).unwrap();
    assert_eq!(handle.retention_error(), None);
    assert_eq!(files(archive.path(), "log").len(), 10);
    assert_eq!(files(dir.path(), "log").len(), 3);
    handle.close(at(T0 + 201_000)).unwrap();
    let report = verify(dir.path());
    assert_ok(&report);
    assert!(report.contains("10 segments of"), "{report}");
}

/// Point D.2: one invalid byte in the record skips that line only, and
/// verify says the record is damaged and how many lines it could not read.
#[test]
fn a_damaged_record_line_is_skipped_and_said() {
    let dir = Scratch::new("damaged");
    let archive = Scratch::new("damaged-archive");
    let p = RetentionPolicy {
        max_segments: Some(2),
        ..policy(archive.path())
    };
    let handle = build(dir.path(), p, 5);
    handle.close(at(T0 + 60_000)).unwrap();
    let path = record_path(dir.path(), "urn:ikigai:instance:bug:ret");
    let mut bytes = std::fs::read(&path).unwrap();
    let at_byte = bytes.iter().position(|&b| b == b'/').unwrap();
    bytes[at_byte] = 0xFF; // inside the first line's moved-to path
    std::fs::write(&path, bytes).unwrap();
    let report = verify(dir.path());
    assert_ok(&report);
    assert!(
        report.contains("is damaged: 1 line could not be read and was skipped"),
        "{report}"
    );
    assert!(
        report.contains("2 segments of urn:ikigai:instance:bug:ret were moved out by retention"),
        "{report}"
    );
    assert!(!report.contains("removed by hand or lost"), "{report}");
    let handle = Arc::new(handle);
    let text = issue(&handle, RETENTION_IRI, &[]);
    assert!(
        text.contains("record damaged: 1 line could not be read"),
        "{text}"
    );
}

/// Point D.3: the record is read in one indexed pass.
#[test]
fn a_record_of_a_hundred_thousand_lines_is_read_in_one_pass() {
    let dir = Scratch::new("long-record");
    build(dir.path(), RetentionPolicy::default(), 1)
        .close(at(T0 + 20_000))
        .unwrap();
    let prefixes = BTreeMap::from([("log".to_string(), LOG_NS.to_string())]);
    let mut text = String::new();
    for i in 0..100_000u64 {
        let line = Entry::new(at(T0 - 1_000), TOMBSTONE_CLASS, format!("urn:log:old:{i}"))
            .with("seal", format!("sha256:{i:064x}"))
            .with("entries", "1")
            .with("first", at(T0 - 2_000).render())
            .with("last", at(T0 - 2_000).render())
            .with("bound", "count")
            .with("moved-to", format!("/archive/{i}.log"))
            .render(&prefixes)
            .unwrap();
        text.push_str(&line);
        text.push('\n');
    }
    std::fs::write(record_path(dir.path(), "urn:ikigai:instance:bug:ret"), text).unwrap();
    let report = verify(dir.path());
    assert!(report.contains(" OK "), "{report}");
}

/// Point E.1: an `instance=` that is not a valid IRI part is refused naming
/// `instance`, on both faces.
#[test]
fn an_instance_that_is_not_an_iri_is_refused_on_both_faces() {
    let dir = Scratch::new("bad-instance");
    let handle = build(dir.path(), RetentionPolicy::default(), 0);
    for bad in ["a b", "a>b", "a\u{0}b"] {
        for face in ["text/plain", "text/turtle"] {
            let err =
                source(&handle, RETENTION_IRI, &[("instance", bad), ("as", face)]).unwrap_err();
            assert!(err.contains("instance"), "{bad:?} {face}: {err}");
        }
    }
}

/// Point E.2: a segment that cannot be retired says what this run did and
/// did not do.
#[test]
fn a_segment_that_does_not_chain_halts_with_what_was_done() {
    for (corrupt, done) in [
        (0usize, "this run retired nothing before it"),
        (1, "this run retired 1 older segment first"),
    ] {
        let dir = Scratch::new("halt");
        let archive = Scratch::new("halt-archive");
        build(dir.path(), RetentionPolicy::default(), 4)
            .close(at(T0 + 50_000))
            .unwrap();
        // Drop the last seal of one closed segment: its head no longer is
        // what its successor's @prev names.
        let victim = files(dir.path(), "log").remove(corrupt);
        let text = std::fs::read_to_string(&victim).unwrap();
        let cut = text.rfind("#seal ").unwrap();
        std::fs::write(&victim, &text[..cut]).unwrap();
        let p = RetentionPolicy {
            max_segments: Some(1),
            ..policy(archive.path())
        };
        let handle = LogHandle::new(None, None, config(dir.path(), p));
        handle
            .open(Vocabulary::shared_builtin(), at(T0 + 60_000))
            .unwrap();
        let why = handle.retention_error().expect("halted");
        assert!(why.contains("was not retired"), "{why}");
        assert!(why.contains("does not chain from it"), "{why}");
        assert!(why.contains(done), "{why}");
        assert!(
            why.contains("no newer segment is retired until it is"),
            "{why}"
        );
        assert_eq!(files(archive.path(), "log").len(), corrupt);
        assert!(victim.exists());
    }
}
