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
    persisted_note, to_triples, verify_segment, ConfigError, Destination, LogConfig, LogHandle,
    LogTracer, Options, Patch, Timestamp, Vocabulary, CORE_NOTES, LOG_NS,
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

// ---------------------------------------------------------------------------------------
// The operator's keep-list: `[notes] keep` in log.toml (ledger #4852 rework).
// ---------------------------------------------------------------------------------------

/// Resolve `urn:note:answers` once with `log_toml` layered over the defaults,
/// and return the segment file's text.
fn traced_with_log_toml(tag: &str, log_toml: &str) -> String {
    let patch = Patch::parse(log_toml, None).expect("the layer parses");
    let mut config = LogConfig::default();
    config.apply(&patch);
    traced_with_config(tag, config)
}

fn traced_with_config(tag: &str, config: LogConfig) -> String {
    let dir = Scratch::new(tag);
    let config = config
        .with_instance("note:keep")
        .with_level("debug")
        .unwrap()
        .with_destination(Destination::File)
        .with_directory(dir.path());
    let handle = Arc::new(LogHandle::new(None, None, config));
    handle
        .open(Vocabulary::shared_builtin(), Timestamp::from_millis(T0))
        .unwrap();
    let answers = FnEndpoint::new("answers", |inv| {
        inv.trace_note("detail", format!("read /home/alice/{MARKER}"));
        inv.trace_note("model", format!("model-{MARKER}"));
        inv.trace_note("provider", format!("provider-{MARKER}"));
        Ok(Representation::new(
            ReprType::new("text/plain"),
            b"ok".to_vec(),
        ))
    });
    let space = EndpointSpace::new().bind(Exact::new("urn:note:answers"), answers);
    let kernel = Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(T0)));
    let tracer: Arc<dyn Tracer> =
        Arc::new(LogTracer::new(Arc::clone(&handle), Arc::new(Fixed(T0 + 1))));
    let _ = block_on(kernel.issue_traced(
        Request::new(Verb::Source, Iri::parse("urn:note:answers").unwrap()),
        &Capability::scoped(Vec::<String>::new()),
        tracer,
    ));
    handle.close(Timestamp::from_millis(T0 + 10)).unwrap();
    segment_text(dir.path())
}

/// A key the operator keeps is written as text; the keys it does not keep are
/// still digests.
#[test]
fn a_kept_key_is_written_as_text_and_the_rest_are_digested() {
    let text = traced_with_log_toml("keep", "[notes]\nkeep = [\"model\"]\n");
    assert!(text.contains(&format!(" model=model-{MARKER} ")), "{text}");
    let provider_text = format!("provider-{MARKER}");
    let provider = persisted_note("provider", &provider_text, Vocabulary::builtin());
    assert!(
        text.contains(&format!(" provider={provider} ")),
        "a key not kept is a digest:\n{text}"
    );
    let detail_text = format!("read /home/alice/{MARKER}");
    let detail = persisted_note("detail", &detail_text, Vocabulary::builtin());
    assert!(text.contains(&format!(" detail={detail} ")), "{text}");
    assert!(!text.contains("/home/alice"), "{text}");
}

/// With no `[notes]` table, nothing an endpoint notes under its own key is text.
#[test]
fn without_a_keep_list_every_endpoint_key_is_digested() {
    let text = traced_with_log_toml("no-keep", "level = \"debug\"\n");
    assert!(!text.contains(MARKER), "{text}");
}

/// The builder and the file are one setting.
#[test]
fn the_builder_keeps_a_key_like_the_file_does() {
    let config = LogConfig::default()
        .with_kept_notes(["model", "provider"])
        .unwrap();
    let text = traced_with_config("builder", config);
    assert!(text.contains(&format!(" model=model-{MARKER} ")), "{text}");
    assert!(
        text.contains(&format!(" provider=provider-{MARKER} ")),
        "{text}"
    );
    assert!(!text.contains("/home/alice"), "{text}");
    let refused = LogConfig::default().with_kept_notes(["model name"]);
    assert!(refused.is_err());
}

/// A kept key is declared in the segment's vocabulary, so the lifted graph
/// says it is text by policy: its predicate is a sub-property of
/// `log:keptNote`, not an undeclared key. The segment verifies.
#[test]
fn a_kept_key_is_declared_in_the_segments_vocabulary_and_lifts() {
    let text = traced_with_log_toml("declared-kept", "[notes]\nkeep = [\"model\"]\n");
    let vocabulary = Vocabulary::builtin()
        .keeping_notes(["model"])
        .expect("model is not declared yet, so it is declared");
    let def = vocabulary.key("model").expect("model is declared");
    assert_eq!(def.property, format!("{LOG_NS}keptNote-model"));
    assert!(Vocabulary::builtin().keeping_notes(["wait"]).is_none());

    let report = verify_segment(&text, &vocabulary, None);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    let triples = to_triples(&text, &vocabulary, &Options::default()).unwrap();
    assert!(
        triples.iter().any(|t| {
            t.predicate.as_str() == format!("{LOG_NS}keptNote-model")
                && t.object.to_string().contains(MARKER)
        }),
        "the kept text lifts under log:keptNote-model"
    );
}

/// A malformed entry is refused with a sentence that names the key and says
/// what to write instead, like the rest of log.toml.
#[test]
fn a_malformed_keep_entry_is_refused() {
    for bad in ["1model", "model name", "", "mo=del", "model\u{202e}"] {
        let toml = format!("[notes]\nkeep = [{}]\n", toml_quoted(bad));
        let err = Patch::parse(&toml, None).expect_err(bad);
        assert!(
            matches!(&err, ConfigError::BadValue { key: "notes.keep", value, .. } if value == bad),
            "{bad:?}: {err:?}"
        );
        let message = err.to_string();
        assert!(message.starts_with("notes.keep: "), "{message}");
        assert!(message.contains("is not a note key: a letter"), "{message}");
        assert!(
            !message.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "one printable line that reads in order: {message:?}"
        );
    }
    // Not a list of strings: refused naming the key and the form to write.
    for bad in ["keep = \"model\"", "keep = [1]", "keep = [[\"model\"]]"] {
        let err = Patch::parse(&format!("[notes]\n{bad}\n"), None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "notes.keep: write a list of note keys in quotes, like keep = [\"model\", \"provider\"]",
            "{bad}"
        );
    }
}

/// An unknown table, or an unknown key in `[notes]`, is refused naming it.
#[test]
fn an_unknown_table_or_key_is_refused() {
    let err = Patch::parse("[note]\nkeep = [\"model\"]\n", None).unwrap_err();
    assert!(err.to_string().contains("note"), "{err}");
    assert!(err.to_string().contains("notes"), "lists the tables: {err}");
    let err = Patch::parse("[notes]\nkept = [\"model\"]\n", None).unwrap_err();
    assert!(err.to_string().contains("kept"), "{err}");
    assert!(
        err.to_string().contains("keep"),
        "says the right key: {err}"
    );
}

/// The list is one value: a higher layer that states `keep` replaces it, and
/// `keep = []` keeps nothing. Both faces round-trip it.
#[test]
fn the_keep_list_layers_and_round_trips() {
    let mut config = LogConfig::default();
    config.apply(&Patch::parse("[notes]\nkeep = [\"model\", \"cost\"]\n", None).unwrap());
    config.apply(&Patch::parse("level = \"debug\"\n", None).unwrap());
    assert_eq!(
        config
            .kept_notes
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["cost", "model"]
    );
    let face = config.to_toml();
    assert!(
        face.contains("[notes]\nkeep = [\"cost\", \"model\"]\n"),
        "{face}"
    );
    let mut back = LogConfig::default();
    back.apply(&Patch::parse(&face, None).unwrap());
    assert_eq!(back.kept_notes, config.kept_notes);

    let empty = Patch::parse("[notes]\nkeep = []\n", None).unwrap();
    assert!(!empty.is_empty());
    let again = Patch::parse(&empty.to_toml(), None).unwrap();
    assert_eq!(again, empty);
    config.apply(&empty);
    assert!(config.kept_notes.is_empty());

    let turtle = LogConfig::default()
        .with_kept_notes(["model"])
        .unwrap()
        .to_turtle("urn:log:config", None);
    assert!(turtle.contains("keepsNote"), "{turtle}");
}

/// What an older release does with a `log.toml` holding the new table: the
/// published 0.16.0 (and 0.15.1) REFUSE it, as they refuse any unknown table,
/// naming `notes`. The downgrade step is to delete the `[notes]` table.
#[test]
fn an_older_release_refuses_the_notes_table() {
    let toml = "level = \"debug\"\n\n[notes]\nkeep = [\"model\"]\n";
    let err = ikigai_log_released::Patch::parse(toml, None).unwrap_err();
    assert!(err.to_string().contains("notes"), "0.16.0: {err}");
    let err = ikigai_log_prev::Patch::parse(toml, None).unwrap_err();
    assert!(err.to_string().contains("notes"), "0.15.1: {err}");
    // Without the table, the same file is fine on both.
    let without = "level = \"debug\"\n";
    assert!(ikigai_log_released::Patch::parse(without, None).is_ok());
    assert!(ikigai_log_prev::Patch::parse(without, None).is_ok());
}

fn toml_quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_ascii_graphic() || c == ' ' => out.push(c),
            c => out.push_str(&format!("\\u{:04X}", c as u32)),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------------------
// Drift: CORE_NOTES against the note constants the resolved ikigai-core exports.
// ---------------------------------------------------------------------------------------

/// `CORE_NOTES` is a hand-kept copy of core's `*_NOTE` keys. A key a later core
/// adds would be digested silently, so this reads the ikigai-core this build
/// actually resolved (through `cargo metadata`), collects every `*_NOTE` name
/// its `lib.rs` re-exports and the value each is defined as, and requires the
/// two sets to be equal.
#[test]
fn core_notes_matches_the_note_constants_core_exports() {
    let output = std::process::Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--manifest-path"])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let root = metadata["resolve"]["root"]
        .as_str()
        .expect("a root package");
    let node = metadata["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == root)
        .expect("the root's node");
    let core_id = node["deps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "ikigai_core")
        .and_then(|d| d["pkg"].as_str())
        .expect("ikigai-core is a direct dependency");
    let manifest = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == core_id)
        .and_then(|p| p["manifest_path"].as_str())
        .expect("ikigai-core's manifest");
    let src = Path::new(manifest).parent().unwrap().join("src");

    // The `*_NOTE` names lib.rs re-exports.
    let lib = std::fs::read_to_string(src.join("lib.rs")).unwrap();
    let exported: std::collections::BTreeSet<String> = lib
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| w.ends_with("_NOTE") && w.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
        .map(str::to_string)
        .collect();
    assert!(!exported.is_empty(), "core exports note constants");

    // Their values, from `pub const NAME: &str = "value";` anywhere in src.
    let mut values = std::collections::BTreeMap::new();
    let mut stack = vec![src.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                for line in text.lines() {
                    let line = line.trim();
                    let Some(rest) = line.strip_prefix("pub const ") else {
                        continue;
                    };
                    let Some((name, rest)) = rest.split_once(": &str = \"") else {
                        continue;
                    };
                    if let Some((value, _)) = rest.split_once('"') {
                        if exported.contains(name) {
                            values.insert(name.to_string(), value.to_string());
                        }
                    }
                }
            }
        }
    }
    let missing: Vec<_> = exported
        .iter()
        .filter(|n| !values.contains_key(*n))
        .collect();
    assert!(
        missing.is_empty(),
        "no value found for {missing:?} in {}",
        src.display()
    );

    let from_core: std::collections::BTreeSet<&str> = values.values().map(String::as_str).collect();
    let ours: std::collections::BTreeSet<&str> = CORE_NOTES.iter().copied().collect();
    assert_eq!(ours.len(), CORE_NOTES.len(), "CORE_NOTES has no duplicates");
    assert_eq!(
        ours,
        from_core,
        "CORE_NOTES must list exactly the *_NOTE keys ikigai-core at {} exports",
        src.display()
    );
}

/// A segment this release wrote, with a digest and a kept key, still verifies
/// and lifts on the published 0.16.0 and 0.15.1: a digest is a plain value, and
/// a kept key is a column they lift as an undeclared key.
#[test]
fn an_older_release_verifies_and_lifts_a_segment_with_digests_and_kept_text() {
    let text = traced_with_log_toml("older-reads", "[notes]\nkeep = [\"model\"]\n");
    assert!(text.contains(" detail=sha256:"), "{text}");

    let report = ikigai_log_released::verify_segment(
        &text,
        ikigai_log_released::Vocabulary::builtin(),
        None,
    );
    assert!(report.findings.is_empty(), "0.16.0: {:?}", report.findings);
    let turtle = ikigai_log_released::to_turtle(
        &text,
        ikigai_log_released::Vocabulary::builtin(),
        &ikigai_log_released::Options::default(),
    )
    .expect("0.16.0 lifts it");
    assert!(turtle.contains(&format!("model-{MARKER}")), "{turtle}");

    let report =
        ikigai_log_prev::verify_segment(&text, ikigai_log_prev::Vocabulary::builtin(), None);
    assert!(report.findings.is_empty(), "0.15.1: {:?}", report.findings);
    ikigai_log_prev::to_turtle(
        &text,
        ikigai_log_prev::Vocabulary::builtin(),
        &ikigai_log_prev::Options::default(),
    )
    .expect("0.15.1 lifts it");
}

/// Resolve `urn:note:answers` once through `handle`, the tracer's clock at `at`.
fn resolve_answers(handle: &Arc<LogHandle>, at: u64) {
    let answers = FnEndpoint::new("answers", |inv| {
        inv.trace_note("model", format!("model-{MARKER}"));
        Ok(Representation::new(
            ReprType::new("text/plain"),
            b"ok".to_vec(),
        ))
    });
    let space = EndpointSpace::new().bind(Exact::new("urn:note:answers"), answers);
    let kernel = Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(at)));
    let tracer: Arc<dyn Tracer> = Arc::new(LogTracer::new(Arc::clone(handle), Arc::new(Fixed(at))));
    let _ = block_on(kernel.issue_traced(
        Request::new(Verb::Source, Iri::parse("urn:note:answers").unwrap()),
        &Capability::scoped(Vec::<String>::new()),
        tracer,
    ));
}

/// `urn:log:config` takes `[notes]` like the other tables: a malformed entry is
/// refused naming `notes.keep` and nothing takes effect; a good one is written
/// to the layer, recorded as a `log:ConfigChange`, and takes effect at the next
/// segment, as a level does.
#[test]
fn the_config_sink_takes_the_keep_list_at_the_next_segment() {
    let home = Scratch::new("sink-home");
    let dir = Scratch::new("sink-dir");
    let config = LogConfig::default()
        .with_instance("note:sink")
        .with_level("debug")
        .unwrap()
        .with_destination(Destination::File)
        .with_directory(dir.path());
    let handle = Arc::new(LogHandle::new(
        Some(home.path().to_path_buf()),
        None,
        config,
    ));
    handle
        .open(Vocabulary::shared_builtin(), Timestamp::from_millis(T0))
        .unwrap();
    let kernel = Kernel::new(Arc::new(ikigai_log::endpoints::space(handle.clone())))
        .with_clock(Arc::new(Fixed(T0 + 1)));
    let sink = |body: &str| {
        let request = Request::new(Verb::Sink, Iri::parse(ikigai_log::CONFIG_IRI).unwrap())
            .with_arg(
                "content",
                ikigai_core::ArgRef::Inline(body.as_bytes().to_vec()),
            );
        block_on(kernel.issue(request, &Capability::root()))
            .map(|repr| String::from_utf8(repr.bytes.to_vec()).unwrap())
            .map_err(|e| e.to_string())
    };

    let err = sink("[notes]\nkeep = [\"model name\"]\n").unwrap_err();
    assert!(err.contains("notes.keep"), "{err}");
    assert!(handle.config().kept_notes.is_empty());

    let said = sink("[notes]\nkeep = [\"model\"]\n").unwrap();
    assert!(
        said.contains("notes.keep: effective at the next segment"),
        "{said}"
    );
    let layer = ikigai_log::load::target_layer(home.path(), None).unwrap();
    let written = std::fs::read_to_string(&layer).unwrap();
    assert!(written.contains("[notes]\nkeep = [\"model\"]"), "{written}");

    // This segment keeps the policy it opened with.
    resolve_answers(&handle, T0 + 2);
    let before = segment_text(dir.path());
    assert!(!before.contains(MARKER), "{before}");
    assert!(
        before.lines().any(|l| l.contains("log:ConfigChange")
            && l.contains("key=notes.keep")
            && l.contains("from=none")
            && l.contains("to=model")),
        "{before}"
    );

    // The next one keeps `model` as text.
    handle.rotate(Timestamp::from_millis(T0 + 2_000)).unwrap();
    resolve_answers(&handle, T0 + 2_001);
    handle.close(Timestamp::from_millis(T0 + 2_010)).unwrap();
    let after = segment_text(dir.path());
    assert!(
        after.contains(&format!(" model=model-{MARKER} ")),
        "{after}"
    );
}
