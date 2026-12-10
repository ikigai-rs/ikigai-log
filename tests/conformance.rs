//! The module recipe as one test: `ikigai-conformance` walks the seven endpoints
//! [`ikigai_log::endpoints::space`] binds and reports every violation at once.
//!
//! ## The fixture is a log directory, and the walk WRITES to it
//!
//! The suite fires the actions it checks — `urn:log:write` included — so the
//! kernel under test is built over a scratch directory holding one segment this
//! file opens, with the kernel's clock fixed (an entry is stamped from the
//! kernel's clock and nowhere else). Two walks, because a segment has two lives:
//!
//! - **live** ([`conforms`]): the handle is open, so `urn:log:{segment}` serves
//!   the tail of a file that is still being appended to — uncacheable, but
//!   carrying the file's golden thread (`urn:file:<path>`) so a reader that
//!   caches downstream of it is cut by a watcher on the log directory;
//! - **finished** ([`a_finished_segment_conforms_and_caches_under_its_file`]):
//!   the handle was closed, the segment ends in `log:ProcessStop` and a `#seal`,
//!   and the same endpoint serves it `.cacheable()` under that thread. The walk
//!   cannot append to it (the Sink answers `closed:`), and the file is
//!   byte-identical afterwards.
//!
//! ★ **Both lives are SEALED, and that is a fixture decision with a reason.** The
//! fixture opens its segment under a seal cadence of one entry
//! ([`SEAL_EVERY_ENTRY`]), so the `log:ProcessStart` that `open` writes is
//! checkpointed immediately and the segment carries a `#seal` from its first line
//! onward. A finished segment seals at close whatever the cadence is; a LIVE one
//! under the default cadence (1,000 entries or 60s, and the kernel's clock here
//! does not move) would never reach one, and then the whole `sig:` half of the
//! segment face — `sig:contentHash`, `sig:algorithm`, `sig:value` — is
//! unexercised. Conformance 0.2.0's DECLARATIONS check is what found that:
//! `Suite::namespace(SIG_NS)` accounted for no term in the live walk, because no
//! probed face had one. A live segment that has checkpointed is also the ordinary
//! production shape — a long-running log seals and keeps going — so this makes
//! the fixture more representative, not less.
//! `urn:log:transrept` is the one pure function here — Turtle from bytes, no
//! file, no clock — so it is declared `pure` and `cacheable`. Everything else
//! that reads is live by design (`urn:log:config` carries process state no
//! thread tracks; `urn:log:segments` and `urn:log:verify` read a directory
//! nothing cuts a thread on), and the suite has no declaration for "live on
//! purpose", so those decisions are stated here and in the module docs rather
//! than held by a check.
//!
//! ## What the suite cannot hold and this file pins by hand
//!
//! - **A finished segment's Source is cacheable under its file; its Exists is
//!   not.** `Suite::cacheable(id)` is per ENDPOINT and holds every cacheable
//!   verb to it, and `Exists` is deliberately live (the directory changes under
//!   rotation and retention). So the declaration cannot be made for `Source`
//!   alone; the second test resolves the segment by hand, asserts the thread
//!   name and the cache hit, then makes the declaration anyway to show the one
//!   finding it produces — `Exists`, and nothing else.
//! - **Declared outputs are the media types served, both directions, with `as`
//!   omitted** ([`declared_outputs_are_the_media_types_served`]): the suite
//!   compares the two only for RDF faces.
//! - **The registered namespace is a promise**
//!   ([`the_faces_emit_only_terms_the_vocabulary_defines`]): `Suite::namespace`
//!   waives VOCABULARY for every `log:` term, so this file parses both Turtle
//!   faces and requires every `log:` term to be a subject of
//!   [`ikigai_log::VOCABULARY_TTL`]. The `sig:` terms are checked by the suite
//!   against [`ikigai_sign::VOCABULARY_TTL`], without a namespace waiver.
//! - **Each Sink is fired exactly once under root, and a refused write lands
//!   nowhere** (in [`conforms`]): the kernel refuses `ENFORCED`'s no-grants call
//!   before dispatch and this kernel has no tracer, so the only entry the walk
//!   adds is PIPELINE's `log:Message msg=x`. `urn:log:config`'s Sink is fired
//!   through its `content` door with [`CONFIG_BODY`], a layer restating the level
//!   the fixture already runs at: the layer file is written and nothing is
//!   recorded, because a write that changes nothing is not a change.
//!
//! ## Spaces: both constructors are HOST-named
//!
//! `SPACE-NAME` (conformance 0.6.0, ledger #987) holds a module to what each of
//! its space constructors claims. Both of this crate's are instance-built:
//! [`ikigai_log::endpoints::space`] and
//! [`ikigai_log::endpoints::space_with_vocabulary`] take the `LogHandle` that
//! decides which process logs where, and the latter a host-assembled vocabulary
//! besides. Two hosts calling `space(..)` hold different logs behind the same
//! doors, so a name would be a false cache claim; only the host knows which
//! instance it passed in. Both are declared `host_named_space` and the walk holds
//! each to claiming no name (`id()` is `None`, the topology root anonymous). The
//! walked kernel is built over the SAME `Arc` the suite is handed for `space`,
//! so the declaration is about the space under test rather than a twin of it.
//!
//! ## REQUIRED reaches one input, and the mutating verbs reach none
//!
//! `REQUIRED` (conformance 0.8.0) drops each input an action declares required,
//! by value and with no default, and wants the call refused typed. Over these six
//! endpoints exactly ONE input qualifies: `log-transrept`'s `content` (its `as`
//! has a default, and `log-segment`'s `segment` is a template binding, not a value).
//! The walk drops it and the transreptor refuses with `MissingArgument`, so the
//! check is not vacuous here, though it is narrow. Every input of the two Sinks
//! (`log-write`, `log-config`) is declared optional, because no single one is
//! needed (a write's prose arrives as `msg` OR a piped `content`; a config write
//! names any subset of its keys, by argument or in a `content` layer), so
//! `Suite::required_on_mutating()` would reach nothing and
//! `DECLARATIONS` would report it as inert. It is not declared.
//! [`required_reaches_exactly_the_inputs_this_file_names`] holds both facts to the
//! descriptions, so the day a Sink gains a required input this file says to
//! declare `required_on_mutating`.
//!
//! ## Names
//!
//! The six ids (`log-write`, `log-config`, `log-segments`, `log-verify`,
//! `log-segment`, `log-transrept`) are kebab-case nouns, so NAMES runs here like
//! every other check. They were camelCase (`logWrite` and so on) until 0.8.0,
//! renamed in the ecosystem's naming wave (ledger #11); they are live MCP tool
//! names, so the rename is a breaking change for anyone matching on them. Every
//! check runs, including DATATYPES and FAILURES (on by default since conformance
//! 0.11.0) and BODIES and BODY-INPUTS (since 0.12.0), with no opt-outs.
//!
//! ## BODIES probes the deterministic Sources, and BODY-INPUTS has nothing to probe
//!
//! `BODIES` compares an endpoint's `invoke` with its collected `invoke_body`, which
//! no kernel call can do (both dispatch `invoke_body`), so the suite is handed the
//! module space through `Suite::body_space` — the same `Arc` the kernel was built
//! from. Without it every Source is `unprobed: … the module space is unavailable`.
//! With it, `log-transrept` is compared in both walks and `log-segment` in the
//! finished one, and each is refused `OverBudget` one byte short. What stays
//! unprobed is exactly the volatile answers, for the suite's own reason (independent
//! calls of an uncacheable answer cannot establish agreement): `log-config`,
//! `log-segments` and `log-verify` always, and `log-segment` while it is live.
//! [`assert_unprobed`] pins that set, so the wiring cannot silently fall off.
//!
//! `BODY-INPUTS` probes only arguments declared `ArgSpec::reads_body`, and none
//! is: the transreptor's `content` is read as a body because its description is
//! an INCREMENTAL transreption, which core routes as a body reader without the
//! declaration (`tests/stream_bodies.rs` covers its inline, reference and
//! content-id doors). So no content store is handed to the suite: it would be
//! scope nothing uses.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ikigai_conformance::{rdf, Check, Checks, Fixture, Report, Suite};
use ikigai_core::{
    ArgRef, Capability, Clock, EndpointSpace, InputSource, Iri, Kernel, Representation, Request,
    Time, Verb,
};
use ikigai_log::{
    Destination, LogConfig, LogHandle, SealPolicy, Session, Timestamp, ToolCall, ToolCallLog,
    ToolOutcome, Vocabulary, CAP_READ, CONFIG_IRI, LOG_NS, SEGMENTS_IRI, SIG_NS, TRANSREPT_IRI,
    VERIFY_IRI, VOCABULARY_TTL, WRITE_IRI,
};

/// The six endpoints `space()` binds, by description id — pinned against the
/// kernel in [`the_fixture_ids_are_the_description_ids`], because a `Fixture`
/// is matched BY ID and one that drifts is silently never applied.
const WRITE: &str = "log-write";
const TRANSREPT: &str = "log-transrept";
const CONFIG: &str = "log-config";
const SEGMENTS: &str = "log-segments";
const VERIFY: &str = "log-verify";
const RETENTION: &str = "log-retention";
const SEGMENT: &str = "log-segment";
const SESSION_TRAIL: &str = "log-trail";

/// The session the fixture's one tool-call line is written in, so the trail
/// endpoint the walk probes has an entry to answer with.
const SESSION: &str = "urn:conformance:session:1";

/// What `SPACE-NAME` findings and the report's `space:` lines call the two
/// constructors — the call, as the conformance README asks.
const SPACE_LABEL: &str = "ikigai_log::endpoints::space(handle)";
const WITH_VOCABULARY_LABEL: &str =
    "ikigai_log::endpoints::space_with_vocabulary(handle, vocabulary)";

/// The instance every fixture segment is attributed to.
const INSTANCE: &str = "conformance";

/// When the segment opens; the kernel's clock sits a little after it.
const T0: u64 = 1_700_000_000_000;

/// The layer the walk pipes into `urn:log:config`'s Sink: the level the fixture
/// opens at, restated. PIPELINE's own sample (`x`) is not TOML, and a body that
/// is not a layer is refused by name — correctly, and then OUTPUTS has nothing
/// to observe — so the fixture supplies one that is. Restating rather than
/// changing keeps the walk from recording a `log:LevelChange` in the segment
/// under test.
const CONFIG_BODY: &str = "level = \"info\"\n";

/// Checkpoint on every entry, and never on time.
///
/// The time bound is disabled because the kernel's clock here is [`Fixed`] and a
/// time-based seal could never come due; the entry bound is 1 so the
/// `log:ProcessStart` that `Writer::open_with` writes is sealed before the walk
/// starts, and every face the walk probes over the segment carries the seal's
/// digest term. Without this the live walk would not exercise the published
/// signature vocabulary.
const SEAL_EVERY_ENTRY: SealPolicy = SealPolicy {
    every_entries: 1,
    every_millis: u64::MAX,
};

/// A scratch directory that removes itself.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        // ⚠ The counter is not belt-and-braces over the nanoseconds: two tests
        // starting together really do read the same `SystemTime` (the clock's
        // resolution is coarser than its unit), and then two fixtures share one
        // directory, the second is disambiguated because the first holds the
        // instance lock, and `segment_file` finds two segments where it demands
        // one. Seen 2026-09-13, in a suite that had passed for days.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ikigai-log-conformance-{}-{}-{}-{tag}",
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
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A clock that does not move — the only kind a test should reason against.
struct Fixed(u64);

impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

/// The fixture: one segment in a scratch directory, and the module's space over
/// it. Held together so the directory outlives the kernel.
struct Log {
    kernel: Kernel,
    /// The segment's IRI, `urn:log:conformance:<stamp>`.
    iri: String,
    /// The segment file — the golden thread a read declares.
    path: PathBuf,
    /// `space(handle)`: the space the kernel walks, the same `Arc` the suite's
    /// `host_named_space` declaration is handed.
    space: Arc<EndpointSpace>,
    /// `space_with_vocabulary(handle, vocabulary)` over the same handle, the
    /// other constructor, declared host-named beside it.
    with_vocabulary: Arc<EndpointSpace>,
    _scratch: Scratch,
}

impl Log {
    /// Open a segment under `INSTANCE`; `finished` closes it again so it ends in
    /// `log:ProcessStop` and a final seal.
    ///
    /// Either way the segment is sealed before the walk sees it
    /// ([`SEAL_EVERY_ENTRY`]), which is what puts `sig:` terms in the faces the
    /// walk probes.
    fn new(finished: bool) -> Log {
        let scratch = Scratch::new(if finished { "finished" } else { "live" });
        let dir = scratch.0.clone();
        let config = LogConfig::default()
            .with_instance(INSTANCE)
            .with_level("info")
            .expect("a real level")
            .with_destination(Destination::File)
            .with_directory(dir.clone())
            .with_seals(SEAL_EVERY_ENTRY);
        let handle = Arc::new(LogHandle::new(Some(dir.clone()), None, config));
        let opened = handle
            .open(Vocabulary::shared_builtin(), Timestamp::from_millis(T0))
            .expect("the segment opens");
        assert!(opened, "destination = file opens a segment");
        let (iri, _) = handle.open_segment().expect("a segment is open");
        ToolCallLog::new(handle.clone())
            .record(
                &ToolCall::new(
                    Timestamp::from_millis(T0 + 10),
                    Session::new(SESSION).expect("a session IRI"),
                    "Bash",
                    "{\"command\":\"ls\"}",
                    ToolOutcome::Ok,
                )
                .duration_ms(5),
            )
            .expect("the tool-call line is written")
            .expect("info admits log:ToolCall");
        if finished {
            handle
                .close(Timestamp::from_millis(T0 + 1_000))
                .expect("the segment closes");
        }
        let path = segment_file(&dir);
        // The fixture's whole point, stated where it is cheap to see fail: an
        // unsealed segment emits no `sig:` term, leaving the published signature
        // vocabulary unexercised.
        assert!(
            std::fs::read_to_string(&path)
                .expect("the segment file reads")
                .contains("\n#seal "),
            "the fixture segment is checkpointed before the walk: {}",
            path.display()
        );
        let with_vocabulary = Arc::new(ikigai_log::endpoints::space_with_vocabulary(
            handle.clone(),
            Vocabulary::shared_builtin(),
        ));
        let space = Arc::new(ikigai_log::endpoints::space(handle));
        let kernel = Kernel::new(space.clone()).with_clock(Arc::new(Fixed(T0 + 2_000)));
        Log {
            kernel,
            iri,
            path,
            space,
            with_vocabulary,
            _scratch: scratch,
        }
    }

    /// The `{segment}` a fixture binds: the IRI without `urn:log:`.
    fn tail(&self) -> &str {
        self.iri
            .strip_prefix("urn:log:")
            .expect("a segment IRI is under urn:log:")
    }

    /// The segment's bytes right now.
    fn text(&self) -> String {
        std::fs::read_to_string(&self.path).expect("the segment file reads")
    }

    /// The golden thread every read of this segment declares.
    fn thread(&self) -> String {
        format!("urn:file:{}", self.path.display())
    }
}

/// The one `.log` file in `dir`.
fn segment_file(dir: &Path) -> PathBuf {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("the scratch dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "log"))
        .collect();
    assert_eq!(files.len(), 1, "exactly one segment: {files:?}");
    files.pop().expect("one file")
}

fn request(verb: Verb, iri: &str, args: &[(&str, &str)]) -> Request {
    let mut request = Request::new(verb, Iri::parse(iri).expect("a valid IRI"));
    for (name, value) in args {
        request = request.with_arg(*name, ArgRef::Inline(value.as_bytes().to_vec()));
    }
    request
}

fn issue(kernel: &Kernel, request: Request, capability: &Capability) -> Representation {
    futures::executor::block_on(kernel.issue(request, capability))
        .unwrap_or_else(|e| panic!("resolution failed: {e}"))
}

/// A reader's capability: `urn:cap:log:read` and nothing else — a different cache
/// key from the root the suite walks under, so a hand check starts cold.
fn reader() -> Capability {
    Capability::scoped([CAP_READ])
}

/// The suite, configured for this module (the file docs say why each line): the
/// log namespace and published signature vocabulary, a real segment for
/// the transreptor and the segment's own tail for the template, the one pure
/// function declared as such, and both space constructors declared host-named.
fn suite(log: &Log) -> Suite {
    Suite::new()
        .checks(Checks::all())
        .namespace(LOG_NS)
        .vocabulary(ikigai_sign::VOCABULARY_TTL)
        .fixture(Fixture::new(TRANSREPT, Verb::Source).arg("content", log.text()))
        .fixture(Fixture::new(CONFIG, Verb::Sink).arg("content", CONFIG_BODY))
        .fixture(Fixture::new(SEGMENT, Verb::Source).binding("segment", log.tail()))
        .fixture(Fixture::new(SEGMENT, Verb::Exists).binding("segment", log.tail()))
        .fixture(Fixture::new(SESSION_TRAIL, Verb::Source).binding("session", SESSION))
        .pure(TRANSREPT)
        .cacheable(TRANSREPT)
        .host_named_space(SPACE_LABEL, log.space.clone())
        .host_named_space(WITH_VOCABULARY_LABEL, log.with_vocabulary.clone())
        .body_space(log.space.clone())
}

/// The walk saw the eight endpoints and their ten actions (config and the
/// segment declare two each), and skipped nothing. An eighth
/// endpoint bound without a line here would be held to a weaker standard; a
/// declared action that binds nothing is a stale list.
fn assert_shape(report: &Report) {
    assert_eq!(
        report.endpoints, 8,
        "write, transrept, config, segments, verify, retention, session trail, segment: {report}"
    );
    assert_eq!(
        report.actions, 10,
        "one action each, two for config (Source/Sink) and the segment (Exists/Source): {report}"
    );
    let skipped: Vec<String> = report.checks.skipped().map(|c| c.to_string()).collect();
    assert!(skipped.is_empty(), "every check runs: {report}");
    // Both constructors reached SPACE-NAME (a declaration that reached nothing
    // would be a DECLARATIONS finding, but a report that silently dropped the
    // `space:` lines would not).
    let printed = report.to_string();
    for label in [SPACE_LABEL, WITH_VOCABULARY_LABEL] {
        assert!(
            printed.contains(&format!("space: {label} host-named")),
            "{label} is checked as host-named: {report}"
        );
    }
}

/// The `BODIES` probes the walk could not make, and nothing else unprobed: each
/// of `ids` is a Source whose answer is volatile, unprobed for that reason.
fn assert_unprobed(report: &Report, ids: &[&str]) {
    let mut unprobed: Vec<(&str, Verb, Check)> = report
        .unprobed
        .iter()
        .map(|u| (u.endpoint.as_str(), u.verb, u.check))
        .collect();
    unprobed.sort();
    let mut expected: Vec<(&str, Verb, Check)> = ids
        .iter()
        .map(|id| (*id, Verb::Source, Check::Bodies))
        .collect();
    expected.sort();
    assert_eq!(unprobed, expected, "{report}");
    for u in report.unprobed.iter() {
        assert!(
            u.reason.contains("uncacheable"),
            "{} is unprobed only because its answer is volatile: {report}",
            u.endpoint
        );
    }
}

#[test]
fn conforms() {
    let log = Log::new(false);
    let report = suite(&log).run_blocking(&log.kernel);
    // Printed even when clean (`--nocapture`): the report is the record.
    eprintln!("[live segment]\n{report}");
    assert!(report.is_clean(), "{report}");
    assert_shape(&report);
    assert_unprobed(
        &report,
        &[CONFIG, SEGMENTS, VERIFY, RETENTION, SESSION_TRAIL, SEGMENT],
    );

    // The live tail is never served from the cache — the walk resolved it under
    // root more than once, and nothing stuck.
    assert!(
        !log.kernel
            .is_cached(&request(Verb::Source, &log.iri, &[]), &Capability::root()),
        "a live segment is uncacheable"
    );

    // The config Sink was fired through its content door: the body landed as a
    // layer in the fixture's own config home, and restated rather than changed.
    let layer = std::fs::read_to_string(log._scratch.0.join("log.toml"))
        .expect("the walk's config write persisted its layer");
    assert_eq!(layer, CONFIG_BODY, "the piped layer, as written");

    // The write Sink was fired exactly once under root (PIPELINE, `content=x`), and
    // ENFORCED's refused call reached nothing: the kernel denies before dispatch,
    // this kernel has no tracer, so no `log:CapabilityDenied` can land — the one
    // entry the walk added is the message.
    let after = log.text();
    let messages: Vec<&str> = after
        .lines()
        .filter(|line| line.contains(" log:Message "))
        .collect();
    assert_eq!(
        messages.len(),
        1,
        "one message from the pipeline probe:\n{after}"
    );
    assert!(
        messages[0].contains("msg=x") || messages[0].contains("msg=\"x\""),
        "the piped `content` is the message: {}",
        messages[0]
    );
    assert!(
        !after.contains("log:CapabilityDenied"),
        "a pre-dispatch refusal with no tracer lands nowhere:\n{after}"
    );
    assert!(
        !after.contains(" log:LevelChange ") && !after.contains(" log:ConfigChange "),
        "the config write restated the level, so it recorded nothing:\n{after}"
    );
}

/// The other life of a segment: closed, sealed, immutable. The walk is clean
/// over it too, cannot change it, and the segment's Source is cached under its
/// file — which the suite can only be told per endpoint (PENDING #1), so the
/// cache facts are pinned by hand and the declaration is then made to show the
/// exact finding it costs.
#[test]
fn a_finished_segment_conforms_and_caches_under_its_file() {
    let log = Log::new(true);
    let before = log.text();
    assert!(
        before.contains(" log:ProcessStop ") && before.contains("\n#seal "),
        "closed: a stop marker and a final seal:\n{before}"
    );

    let report = suite(&log).run_blocking(&log.kernel);
    eprintln!("[finished segment]\n{report}");
    assert!(report.is_clean(), "{report}");
    assert_shape(&report);
    assert_unprobed(
        &report,
        &[CONFIG, SEGMENTS, VERIFY, RETENTION, SESSION_TRAIL],
    );
    assert_eq!(
        log.text(),
        before,
        "a finished segment is immutable under the walk: the Sink answers `closed:` and writes nothing"
    );

    // By hand: the Source is cached under the file's IRI — the name a watcher on
    // the log directory must cut. Since ikigai-core 0.1.73 the kernel also hangs
    // every cacheable answer on its OWN name's thread (ledger #549), so the set
    // is the file plus `log.iri` on a newer core and the file alone on an older
    // one. Any third thread is foreign and still refused.
    let source = request(Verb::Source, &log.iri, &[]);
    assert!(
        !log.kernel.is_cached(&source, &reader()),
        "cold under a fresh key"
    );
    let repr = issue(&log.kernel, source.clone(), &reader());
    let threads: Vec<String> = repr.threads().iter().map(|t| t.to_string()).collect();
    assert!(
        threads.contains(&log.thread()),
        "the segment file is a thread: {threads:?}"
    );
    assert!(
        threads.iter().all(|t| *t == log.thread() || *t == log.iri),
        "no thread but the segment file and the segment's own name: {threads:?}"
    );
    assert!(
        log.kernel.is_cached(&source, &reader()),
        "a finished segment is served from the cache the second time"
    );

    // Exists stays live by design (the directory changes under rotation and
    // retention), though a found segment declares the same thread.
    let exists = issue(&log.kernel, request(Verb::Exists, &log.iri, &[]), &reader());
    assert_eq!(String::from_utf8(exists.bytes.clone()).unwrap(), "true");
    assert!(
        exists
            .threads()
            .iter()
            .any(|t| t.to_string() == log.thread()),
        "a found segment names its file"
    );
    assert!(
        !log.kernel
            .is_cached(&request(Verb::Exists, &log.iri, &[]), &reader()),
        "Exists is not cached"
    );

    // Declared, the suite holds BOTH cacheable verbs to it: Source passes, and
    // the one finding is Exists — the per-endpoint limit, shown rather than
    // worked around.
    let report = suite(&log).cacheable(SEGMENT).run_blocking(&log.kernel);
    eprintln!("[finished segment, log-segment declared cacheable]\n{report}");
    let findings: Vec<(&str, Option<Verb>, Check)> = report
        .findings
        .iter()
        .map(|f| (f.endpoint.as_str(), f.verb, f.check))
        .collect();
    assert_eq!(
        findings,
        [(SEGMENT, Some(Verb::Exists), Check::Cacheable)],
        "{report}"
    );
    assert!(
        report.findings[0].detail.contains("declared cacheable"),
        "the finding names the declaration: {report}"
    );
}

/// One action to fire: its IRI, its verb, and the arguments that make the call
/// valid with `as` omitted.
type Case<'a> = (&'a str, Verb, Vec<(&'a str, &'a str)>);

/// What `ikigai-conformance` 0.1.0 does not check (its PENDING #11/#31): a
/// declared output that is not an RDF face is never compared with what the
/// action serves. Both directions, by hand, for every action: resolved with `as`
/// omitted the served type is one of the declared outputs, and each declared
/// output is what `as=<output>` serves. `urn:log:config`'s Sink is fired here
/// through its named-argument door, with a level it already has, so the layer
/// file is written and nothing is recorded; the walk fires the other door
/// (`content`, [`CONFIG_BODY`]).
#[test]
fn declared_outputs_are_the_media_types_served() {
    let log = Log::new(false);
    let text = log.text();
    let cases: [Case<'_>; 8] = [
        (WRITE_IRI, Verb::Sink, vec![("content", "served")]),
        (
            TRANSREPT_IRI,
            Verb::Source,
            vec![("content", text.as_str())],
        ),
        (CONFIG_IRI, Verb::Source, vec![]),
        (CONFIG_IRI, Verb::Sink, vec![("level", "info")]),
        (SEGMENTS_IRI, Verb::Source, vec![]),
        (VERIFY_IRI, Verb::Source, vec![]),
        (log.iri.as_str(), Verb::Source, vec![]),
        (log.iri.as_str(), Verb::Exists, vec![]),
    ];
    for (iri, verb, args) in cases {
        let description = log
            .kernel
            .describe(&Iri::parse(iri).unwrap())
            .unwrap_or_else(|| panic!("{iri} describes itself"));
        let spec = description
            .action_specs()
            .into_iter()
            .find(|a| a.verb == verb)
            .unwrap_or_else(|| panic!("{iri} declares {verb:?}"));
        let declared: BTreeSet<String> = spec
            .outputs
            .iter()
            .map(|o| rdf::bare_media_type(o))
            .collect();
        assert!(!declared.is_empty(), "{iri} {verb:?} declares an output");

        let served = issue(&log.kernel, request(verb, iri, &args), &Capability::root());
        let got = rdf::bare_media_type(&served.repr_type.media_type);
        assert!(
            declared.contains(&got),
            "{iri} {verb:?} served `{got}` with `as` omitted, declared only {declared:?}"
        );

        for output in &declared {
            let mut with_as = args.clone();
            with_as.push(("as", output));
            let served = issue(
                &log.kernel,
                request(verb, iri, &with_as),
                &Capability::root(),
            );
            let got = rdf::bare_media_type(&served.repr_type.media_type);
            assert_eq!(&got, output, "{iri} {verb:?} as={output}");
        }
    }
}

/// `Suite::namespace(LOG_NS)` waives VOCABULARY for every `log:` term, defined
/// or not, so the promise it makes is checked here: every `log:` predicate and
/// class either Turtle face emits is a subject of [`VOCABULARY_TTL`]. The suite
/// checks `sig:` against its published vocabulary. Over the finished segment,
/// so the face has a seal in it.
#[test]
fn the_faces_emit_only_terms_the_vocabulary_defines() {
    let log = Log::new(true);
    let defined: BTreeSet<String> = rdf::parse("text/turtle", VOCABULARY_TTL.as_bytes())
        .expect("vocabulary.ttl parses")
        .iter()
        .filter_map(|t| match &t.subject {
            oxrdf::NamedOrBlankNode::NamedNode(n) if n.as_str().starts_with(LOG_NS) => {
                Some(n.as_str().to_string())
            }
            _ => None,
        })
        .collect();
    assert!(
        defined.len() > 20,
        "the vocabulary defines its terms: {defined:?}"
    );

    let faces = [
        (
            "config",
            issue(
                &log.kernel,
                request(Verb::Source, CONFIG_IRI, &[("as", "text/turtle")]),
                &Capability::root(),
            ),
        ),
        (
            "segment",
            issue(
                &log.kernel,
                request(Verb::Source, &log.iri, &[]),
                &Capability::root(),
            ),
        ),
    ];
    for (name, repr) in faces {
        let triples = rdf::parse(&repr.repr_type.media_type, &repr.bytes)
            .unwrap_or_else(|e| panic!("the {name} face parses: {e}"));
        assert!(
            !triples.is_empty(),
            "the {name} face has triples (PENDING #26)"
        );
        assert!(rdf::blank_nodes(&triples).is_empty(), "{name}: skolemized");
        let terms = rdf::terms(&triples);
        for term in &terms {
            if let Some(local) = term.strip_prefix(LOG_NS) {
                assert!(
                    defined.contains(term),
                    "the {name} face emits log:{local}, which vocabulary.ttl does not define"
                );
            } else if !term.starts_with(SIG_NS) {
                assert!(rdf::is_defined(term, &[]), "{name}: `{term}` is nobody's");
            }
        }
        if name == "segment" {
            assert!(
                terms.contains(ikigai_sign::SIG_CONTENT_HASH),
                "a sealed segment's face carries the seal's digest: {terms:?}"
            );
        }
    }
}

/// `REQUIRED` drops what an action declares required, by value, with no default,
/// and is skipped on a Sink unless the suite declares `required_on_mutating`. The
/// report does not print what it dropped, so the reach is held here against the
/// descriptions: exactly `log-transrept`'s `content` on the read side, nothing on
/// the mutating side (the module docs say why `required_on_mutating` is therefore
/// not declared). And the one drop, by hand: refused as `MissingArgument`, the
/// typed refusal the check accepts.
#[test]
fn required_reaches_exactly_the_inputs_this_file_names() {
    let log = Log::new(false);
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    for iri in [
        WRITE_IRI,
        TRANSREPT_IRI,
        CONFIG_IRI,
        SEGMENTS_IRI,
        VERIFY_IRI,
        log.iri.as_str(),
    ] {
        let description = log
            .kernel
            .describe(&Iri::parse(iri).unwrap())
            .unwrap_or_else(|| panic!("{iri} describes itself"));
        for spec in description.action_specs() {
            for input in &spec.inputs {
                if input.required
                    && input.source == InputSource::Argument
                    && input.default.is_none()
                {
                    let entry = (description.id.clone(), spec.verb, input.name.clone());
                    if spec.verb.is_mutating() {
                        writes.push(entry);
                    } else {
                        reads.push(entry);
                    }
                }
            }
        }
    }
    assert_eq!(
        reads,
        [(TRANSREPT.to_string(), Verb::Source, "content".to_string())],
        "what REQUIRED drops on Source/Exists"
    );
    assert!(
        writes.is_empty(),
        "a Sink declares a required by-value input, so REQUIRED would reach it under \
         `Suite::required_on_mutating()`: declare it in `suite` and update the module docs: \
         {writes:?}"
    );

    match futures::executor::block_on(log.kernel.issue(
        request(Verb::Source, TRANSREPT_IRI, &[]),
        &Capability::root(),
    )) {
        Err(ikigai_core::Error::MissingArgument(detail)) => {
            assert!(detail.starts_with("content"), "names the input: {detail}")
        }
        other => panic!("a transrept without `content` is a typed MissingArgument: {other:?}"),
    }
}

/// `Fixture::new(id, …)` is looked up by description id, and an id that does not
/// match any description is not an error — the fixture is silently unused and
/// the action runs with the derived minimal inputs instead. So the ids this file
/// uses are held to what the kernel serves, exact IRIs and the template alike.
#[test]
fn the_fixture_ids_are_the_description_ids() {
    let log = Log::new(false);
    for (iri, id) in [
        (WRITE_IRI, WRITE),
        (TRANSREPT_IRI, TRANSREPT),
        (CONFIG_IRI, CONFIG),
        (SEGMENTS_IRI, SEGMENTS),
        (VERIFY_IRI, VERIFY),
        (log.iri.as_str(), SEGMENT),
    ] {
        let description = log
            .kernel
            .describe(&Iri::parse(iri).unwrap())
            .unwrap_or_else(|| panic!("{iri} describes itself"));
        assert_eq!(description.id, id, "{iri}");
    }
}

/// Exercise all three seal predicates, and prove the published vocabulary does
/// not waive a misspelled signature term as the old namespace registration did.
#[test]
fn signature_vocabulary_checks_signed_seals_and_rejects_unknown_terms() {
    use ikigai_core::{Description, Exact, FnEndpoint, Invocation, ReprType};

    let golden = include_str!("fixtures/sealed-graph.ttl");
    for (text, expected_findings) in [
        (golden.to_string(), 0),
        (golden.replace("sig:contentHash", "sig:contentHahs"), 1),
    ] {
        let endpoint = FnEndpoint::new("sealed-graph", move |_inv: &Invocation<'_>| {
            Ok(Representation::new(
                ReprType::new("text/turtle"),
                text.as_bytes(),
            ))
        })
        .with_description(
            Description::new("sealed-graph")
                .verb(Verb::Source)
                .output("text/turtle"),
        );
        let kernel = Kernel::new(Arc::new(
            EndpointSpace::new().bind(Exact::new("urn:test:sealed-graph"), endpoint),
        ));
        let report = Suite::new()
            .checks(Checks::VOCABULARY)
            .namespace(LOG_NS)
            .vocabulary(ikigai_sign::VOCABULARY_TTL)
            .run_blocking(&kernel);
        assert_eq!(
            report.of(Check::Vocabulary).count(),
            expected_findings,
            "{report}"
        );
        if expected_findings != 0 {
            assert!(report
                .of(Check::Vocabulary)
                .next()
                .unwrap()
                .detail
                .contains("contentHahs"));
        }
    }
}

/// The trace space (ledger #4774) walked on its own: the set (Source and
/// Sink), one trace, one span, both partitions and the diff, over a recorder
/// holding one trace, with `urn:rdf:diff` and a target for the Sink bound
/// beside it. Instance-built (it takes the host's recorder), so host-named.
#[test]
fn the_trace_space_conforms() {
    use ikigai_log::{trace_space, TraceRecorder, CAP_TRACE_READ};
    let recorder = Arc::new(TraceRecorder::new([42; 32]));
    let trace_only = Arc::new(trace_space(recorder.clone()));
    let leaf = ikigai_core::FnEndpoint::new("conformance-leaf", |_| {
        Ok(Representation::new(
            ikigai_core::ReprType::new("text/plain"),
            b"leaf".to_vec(),
        ))
    })
    .with_description(
        ikigai_core::Description::new("conformance-leaf")
            .title("A leaf to record")
            .summary("answers leaf")
            .action(
                ikigai_core::ActionSpec::new(Verb::Source)
                    .summary("leaf")
                    .output("text/plain")
                    .fails(ikigai_core::FailureClass::Permanent),
            ),
    );
    let space = Arc::new(
        trace_space(recorder.clone())
            .bind(ikigai_core::Exact::new("urn:conformance:leaf"), leaf)
            .bind(
                ikigai_core::Exact::new("urn:rdf:diff"),
                RdfDiff(Kernel::new(Arc::new(ikigai_rdf::space()))),
            ),
    );
    let kernel = Arc::new(Kernel::new(space.clone()).with_clock(Arc::new(Fixed(T0))));
    recorder.attach(&kernel);
    let owner = Capability::root();
    let (id, _) = futures::executor::block_on(recorder.record(
        &kernel,
        request(Verb::Source, "urn:conformance:leaf", &[]),
        &owner,
        None,
    ));
    let suite = Suite::new()
        .checks(Checks::all())
        .namespace(LOG_NS)
        .fixture(Fixture::new("log-trace-id", Verb::Source).binding("id", &id))
        .fixture(
            Fixture::new("log-trace-span", Verb::Source)
                .binding("id", &id)
                .binding("n", "0"),
        )
        .fixture(
            Fixture::new("log-trace-target", Verb::Source).binding("iri", "urn:conformance:leaf"),
        )
        .fixture(
            Fixture::new("log-trace-principal", Verb::Source).binding("p", "urn:agent:conformance"),
        )
        .fixture(
            Fixture::new("log-trace-diff", Verb::Source)
                .arg("a", &id)
                .arg("b", &id),
        )
        .fixture(
            Fixture::new("log-trace", Verb::Sink)
                .arg("content", "urn:conformance:leaf")
                .arg("verb", "source"),
        )
        .fixture(
            Fixture::new("rdf-diff", Verb::Source)
                .arg(
                    "content",
                    "<urn:x:a> a <http://www.w3.org/ns/prov#Activity> .",
                )
                .arg("with", "<urn:x:b> a <http://www.w3.org/ns/prov#Activity> ."),
        )
        .pure("rdf-diff")
        .host_named_space("ikigai_log::trace_space(recorder)", trace_only)
        .body_space(space.clone());
    let report = suite.run_blocking(&kernel);
    eprintln!("[trace space]\n{report}");
    assert!(report.is_clean(), "{report}");
    let _ = CAP_TRACE_READ;
}

/// `urn:rdf:diff`, answered by ikigai-rdf's own space.
struct RdfDiff(Kernel);

#[async_trait::async_trait]
impl ikigai_core::Endpoint for RdfDiff {
    async fn invoke(
        &self,
        inv: &ikigai_core::Invocation<'_>,
    ) -> ikigai_core::Result<Representation> {
        self.0.issue(inv.request.clone(), &Capability::root()).await
    }
    fn name(&self) -> &str {
        "rdf-diff"
    }
    fn describe(&self) -> ikigai_core::Description {
        ikigai_core::Description::new("rdf-diff")
            .title("Graph difference")
            .summary("ikigai-rdf's urn:rdf:diff, through its own kernel")
            .action(
                ikigai_core::ActionSpec::new(Verb::Source)
                    .summary("the triples on one side only")
                    .open_arguments("content, with and mode, as urn:rdf:diff reads them")
                    .output("text/turtle")
                    .fails(ikigai_core::FailureClass::Permanent),
            )
    }
}
