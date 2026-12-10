//! The `urn:log:*` endpoints — and the handle that decides whether this
//! process logs at all.
//!
//! ## Binding is not opening
//!
//! [`space`] binds `urn:log:write` and `urn:log:config` and starts **nothing**.
//! A segment exists only once a host calls [`LogHandle::open`]. That separation
//! is the deliverable: the module cannot judge whether it is inside a daemon or
//! a one-shot `ikigai -c`, and a one-shot that opened a segment would put a
//! process that did nothing into the journal beside the servers. The host
//! decides who logs; this crate makes sure that when several do, their segments
//! neither collide nor interleave.
//!
//! ## Three capabilities, declared AND enforced
//!
//! * [`CAP_WRITE`] — append an entry. Gating a write looks over-careful until
//!   you name the threat: a forged entry. This log is meant to be evidence, and
//!   evidence anyone may append to is not evidence. A denial is itself a
//!   `log:CapabilityDenied` entry, which lands at every level.
//! * [`CAP_READ`] — read the log's own configuration. What it protects is the
//!   *whereabouts* of the log: an attacker who wants to silence one first has to
//!   find it.
//! * [`CAP_CONFIG`] — change that configuration. Strictly the sharper authority:
//!   lowering the level makes a hole, and repointing the destination silences
//!   the log outright.
//!
//! Each is declared on its action AND checked in the endpoint body. The kernel
//! already enforces a declared `requires` **before dispatch** (core 0.1.49
//! onward), so under a kernel the body check is a backstop that never fires;
//! it earns its keep on the paths where no kernel gate ran — a detached
//! invocation, a module shim — and it costs one string comparison.
//!
//! ## ★ A denied action cannot log its own denial — so the KERNEL reports it
//!
//! `log:CapabilityDenied` is an always-land class precisely because a refused
//! authority is a security fact. But the kernel returns `Denied` *without
//! entering the endpoint*, so `urn:log:write` never runs and never writes the
//! entry — the one action that could record the refusal is the one that was
//! refused. No module can fix that from inside; it needed a kernel seam.
//!
//! **Core 0.1.62 grew it.** A pre-dispatch refusal is now reported to the
//! installed `Tracer` as a `TraceEvent` whose `notes` carry
//! `(ikigai_core::DENIED_NOTE, scope)`, and [`crate::LogTracer`] turns that into
//! the entry. A process with a tracer installed records its refusals with
//! nobody catching anything.
//!
//! [`LogHandle::record_denial`] — T2's workaround, for a host that catches an
//! `Error::Denied` — remains, because it still covers what the kernel cannot
//! see: a module's own runtime gate ABOVE the declared floor (a path or host
//! ACL), and the body checks below on the detached paths where no kernel gate
//! ran. What it should no longer be used for is a kernel denial in a process
//! that has a tracer, which would land the entry twice.
//!
//! ## Turtle in, SHACL on write
//!
//! Out of scope here (T7). `urn:log:write` takes a class, a subject and
//! `key=value` fields; a caller with a graph does not yet have a door.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(not(target_family = "wasm"))]
use ikigai_core::UriTemplate;
use ikigai_core::{
    ActionSpec, ArgSpec, Description, EndpointSpace, Error, Exact, FnEndpoint, Invocation,
    ReprType, Representation, Result, Verb,
};

use crate::chain::{RotationPolicy, SealPolicy, SealSigner};
use crate::config::LogConfig;
#[cfg(not(target_family = "wasm"))]
use crate::config::{level_iri, ConfigError, Destination, Patch};
use crate::line::{parse_fields, shown, Entry, Timestamp};
#[cfg(not(target_family = "wasm"))]
use crate::segments::{
    SegmentEndpoint, SegmentsEndpoint, SessionTrailEndpoint, VerifyEndpoint, SEGMENTS_IRI,
    SEGMENT_TEMPLATE, SESSION_TEMPLATE, VERIFY_IRI,
};
use crate::segments::{TransreptEndpoint, TRANSREPT_IRI};
#[cfg(not(target_family = "wasm"))]
use crate::vocabulary::CHAIN_BROKEN_CLASS;
#[cfg(not(target_family = "wasm"))]
use crate::vocabulary::ERROR_CLASS;
use crate::vocabulary::{Vocabulary, CAPABILITY_DENIED_CLASS, LOG_NS, MESSAGE_CLASS};
#[cfg(not(target_family = "wasm"))]
use crate::vocabulary::{CONFIG_CHANGE_CLASS, LEVEL_CHANGE_CLASS, LEVEL_CHANGE_REJECTED_CLASS};
#[cfg(not(target_family = "wasm"))]
use crate::writer::Predecessor;
use crate::writer::{LineSink, WriteError, Writer, WriterOptions};

/// Appending an entry.
pub const CAP_WRITE: &str = "urn:cap:log:write";
/// Reading the log's own state.
pub const CAP_READ: &str = "urn:cap:log:read";
/// Changing the log's configuration.
pub const CAP_CONFIG: &str = "urn:cap:log:config";

/// The append point.
pub const WRITE_IRI: &str = "urn:log:write";

/// The columns `urn:log:write` refuses from a caller, because something other
/// than the caller owns them.
///
/// * `seq` — the writer's. It numbers every line, a seal range names it, and
///   verify checks the run is dense; a second `seq=` on one line is two
///   sequence numbers for one entry.
/// * `principal` — the capability's: every entry an endpoint here writes on a
///   caller's behalf carries it from the one `urn:cap:principal:<iri>` the call
///   ran under, as the tracer does for every resolution — `urn:log:write`'s
///   entry, `urn:log:config`'s `log:LevelChange`, `log:ConfigChange` and
///   `log:LevelChangeRejected`, and an endpoint's own `log:CapabilityDenied`. A
///   caller stating it would be one tenant attributing work to another, with a
///   `prov:Delegation` in the graph to prove it.
/// * `cap`, `denied`, `failed` — the kernel's: the authority a resolution ran
///   under, the scope a refusal lacked, and the kind of error an invocation that
///   ran returned. A caller holding only [`CAP_WRITE`] must not be able to say
///   it ran under `urn:cap:root`, or that something failed or was refused.
/// * `pid`, `configured`, `next` — the writer's own markers': which process,
///   which name it was asked for, which segment a rotation rolled into.
///
/// Refused rather than stripped: a write that silently lost a column it was
/// given would be a quieter lie than the one it prevents.
pub const RESERVED_COLUMNS: [&str; 8] = [
    "seq",
    crate::vocabulary::PRINCIPAL_KEY,
    "cap",
    ikigai_core::DENIED_NOTE,
    ikigai_core::FAILED_NOTE,
    "pid",
    "configured",
    "next",
];
/// The effective configuration.
pub const CONFIG_IRI: &str = "urn:log:config";

const TEXT_PLAIN: &str = "text/plain;charset=utf-8";
#[cfg(not(target_family = "wasm"))]
const TURTLE: &str = "text/turtle";
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
const RDFS_CLASS: &str = "http://www.w3.org/2000/01/rdf-schema#Class";
const RDFS_RESOURCE: &str = "http://www.w3.org/2000/01/rdf-schema#Resource";

fn plain(body: impl Into<Vec<u8>>) -> Representation {
    Representation::new(
        ReprType::new("text/plain").with_param("charset", "utf-8"),
        body,
    )
}

#[cfg(not(target_family = "wasm"))]
#[path = "append.rs"]
mod append;
#[cfg(not(target_family = "wasm"))]
pub use append::AppendCut;

/// This process's log: its effective configuration, and its segment if one is
/// open.
///
/// Shared by the endpoints and by whatever host code writes entries directly,
/// so there is exactly one segment per process and exactly one answer to "what
/// level are we at".
pub struct LogHandle {
    home: Option<PathBuf>,
    app: Option<String>,
    state: Mutex<State>,
    #[cfg(not(target_family = "wasm"))]
    append_cutter: Mutex<Option<append::AppendState>>,
    #[cfg(not(target_family = "wasm"))]
    append_cuts_enabled: std::sync::atomic::AtomicBool,
    /// How far back `urn:log:trail:session:{session}` reads, in milliseconds; `None`
    /// reads every entry still on disk. See [`LogHandle::set_session_retention_ms`].
    session_retention_ms: Mutex<Option<u64>>,
}

struct State {
    config: LogConfig,
    writer: Option<Writer>,
    /// The vocabulary the open segment was opened with, kept so a rotation can
    /// open the successor without the caller handing it over again — rotation is
    /// triggered from inside a write, where no caller is present to.
    vocabulary: Option<Arc<Vocabulary>>,
    /// The signer, parked here between segments. It moves INTO the writer at
    /// open and back out at close or rotation, so one key seam serves a whole
    /// chain rather than one segment.
    signer: Option<Box<dyn SealSigner>>,
    /// Set while a write-triggered rotation is under way.
    ///
    /// ★ [`LogHandle::write`] must release the state lock before rotating —
    /// [`LogHandle::rotate`] takes it itself — and in that window a second
    /// writer can judge the SAME segment due and roll it again, producing a
    /// successor one entry old for no reason. The decision is therefore made
    /// under the lock, and this flag is what makes it a decision rather than an
    /// observation: without it both threads pass the due check before either
    /// acts.
    ///
    /// Native only: a browser has no segment files, so there is nothing to
    /// rotate into and the whole trigger is `cfg`'d out there.
    #[cfg(not(target_family = "wasm"))]
    rotating: bool,
    /// Why the last attempted rotation failed, until one succeeds.
    rotation_error: Option<String>,
    /// Why the last retention run failed, until one succeeds.
    retention_error: Option<String>,
}

/// The vocabulary a segment opens with: the host's `base`, with each
/// `[notes] keep` key it does not already declare declared as a kept note
/// (ledger #4852). The same `Arc` when there is nothing to declare.
fn segment_vocabulary(base: &Arc<Vocabulary>, config: &LogConfig) -> Arc<Vocabulary> {
    match base.keeping_notes(config.kept_notes.iter().map(String::as_str)) {
        Some(extended) => Arc::new(extended),
        None => Arc::clone(base),
    }
}

impl LogHandle {
    /// A closed handle over `config`, layered from `home` for `app`.
    ///
    /// `home` is the config home this handle reads and writes — passed in
    /// rather than read from the environment, because `$HOME` is process-global
    /// and an endpoint that consulted it ambiently could not be exercised
    /// hermetically. [`ambient`](Self::ambient) is the sugar for a host that
    /// wants the machine's own.
    pub fn new(home: Option<PathBuf>, app: Option<String>, config: LogConfig) -> LogHandle {
        LogHandle {
            #[cfg(not(target_family = "wasm"))]
            append_cutter: append::empty(),
            #[cfg(not(target_family = "wasm"))]
            append_cuts_enabled: std::sync::atomic::AtomicBool::new(false),
            session_retention_ms: Mutex::new(None),
            home,
            app,
            state: Mutex::new(State {
                config,
                writer: None,
                vocabulary: None,
                signer: None,
                #[cfg(not(target_family = "wasm"))]
                rotating: false,
                rotation_error: None,
                retention_error: None,
            }),
        }
    }

    /// Set how far back a session's trail is served, in milliseconds before
    /// the reader's clock: `urn:log:trail:session:{session}` leaves out every entry
    /// older than that. `None`, the default, serves every entry still on disk.
    ///
    /// A limit on what the trail READS, which is the host's to set: it removes
    /// nothing from a segment, so the chain and `urn:log:verify` are untouched,
    /// and an older entry stays readable to whoever holds `urn:cap:log:read`
    /// at the segment's own IRI.
    pub fn set_session_retention_ms(&self, retention_ms: Option<u64>) {
        *self
            .session_retention_ms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = retention_ms;
    }

    /// How far back a session's trail is served, as
    /// [`set_session_retention_ms`](Self::set_session_retention_ms) set it.
    pub fn session_retention_ms(&self) -> Option<u64> {
        *self
            .session_retention_ms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A closed handle over the machine's own config home, with `base` as the
    /// host's defaults and the layer files folded in.
    #[cfg(not(target_family = "wasm"))]
    pub fn ambient(
        app: Option<String>,
        base: LogConfig,
    ) -> std::result::Result<LogHandle, crate::config::ConfigError> {
        let home = ikigai_core::config::config_home();
        let config = match &home {
            Some(home) => crate::load::complete_in(home, app.as_deref(), base)?,
            None => base,
        };
        Ok(LogHandle::new(home, app, config))
    }

    /// The config home this handle layers within.
    pub fn home(&self) -> Option<&Path> {
        self.home.as_deref()
    }

    /// The application whose override layer applies.
    pub fn app(&self) -> Option<&str> {
        self.app.as_deref()
    }

    /// Open this process's segment, per the effective config.
    ///
    /// `Ok(false)` means the configured destination is `off` and nothing was
    /// opened — the quiet default, not a failure.
    #[cfg(not(target_family = "wasm"))]
    pub fn open(
        &self,
        vocabulary: Arc<Vocabulary>,
        now: Timestamp,
    ) -> std::result::Result<bool, WriteError> {
        #[cfg(not(target_family = "wasm"))]
        let _append = self.append_guard();
        let mut state = self.state.lock().expect("log state");
        if state.writer.is_some() {
            return Ok(true);
        }
        let options = WriterOptions {
            seals: state.config.seals,
            rotation: state.config.rotation,
            // Discovered, not stated: the writer reads the newest segment of this
            // same instance and chains from its head, so the chain spans process
            // restarts and not merely rotations.
            prev: None,
            signer: state.signer.take(),
        };
        let segment_vocabulary = segment_vocabulary(&vocabulary, &state.config);
        state.writer = Writer::open_with(&state.config, segment_vocabulary, now, options)?;
        state.vocabulary = Some(vocabulary);
        Self::retain(&mut state, now, true);
        Ok(state.writer.is_some())
    }

    /// Install what signs this log's seals, before a segment is opened.
    ///
    /// A trait object rather than a key, because **keys resolve as resources**: a
    /// host wires this to `urn:sign:sign` over `key=urn:file:…` today and
    /// `key=urn:secret:…` or an Enclave slot tomorrow, and nothing here changes.
    /// Installed on the HANDLE rather than on a writer so it survives rotation —
    /// a chain signed by two different arrangements would be two chains.
    ///
    /// **Not installing one is a supported posture**, not a degraded mode: an
    /// unsigned seal still localizes tampering to a range, which is most of what
    /// a seal is for.
    pub fn set_signer(&self, signer: Option<Box<dyn SealSigner>>) {
        self.state.lock().expect("log state").signer = signer;
    }

    /// Set when checkpoints land and when segments roll over. Takes effect at the
    /// next segment; the open one keeps what it was opened with, for the same
    /// reason its level is fixed for its life.
    ///
    /// The cadences live **in the config** ([`LogConfig::seals`],
    /// [`LogConfig::rotation`]) and this writes them there, so an operator's
    /// `[seal]` / `[rotation]` tables and a host's programmatic call are one
    /// setting with one answer rather than two that quietly disagree — and
    /// `urn:log:config` reports whichever won.
    pub fn set_policies(&self, seals: SealPolicy, rotation: RotationPolicy) {
        let mut state = self.state.lock().expect("log state");
        state.config.seals = seals;
        state.config.rotation = rotation;
    }

    /// The policies in force for the next segment.
    pub fn policies(&self) -> (SealPolicy, RotationPolicy) {
        let state = self.state.lock().expect("log state");
        (state.config.seals, state.config.rotation)
    }

    /// Open this process's segment onto a sink the caller supplies — the
    /// browser's `console.log`, or a test's buffer.
    pub fn open_with_sink(
        &self,
        vocabulary: Arc<Vocabulary>,
        now: Timestamp,
        sink: Box<dyn LineSink>,
    ) -> std::result::Result<(), WriteError> {
        let mut state = self.state.lock().expect("log state");
        if state.writer.is_none() {
            let options = WriterOptions {
                seals: state.config.seals,
                rotation: state.config.rotation,
                prev: None,
                signer: state.signer.take(),
            };
            state.writer = Some(Writer::open_with_sink_and(
                &state.config,
                segment_vocabulary(&vocabulary, &state.config),
                now,
                sink,
                options,
            )?);
            state.vocabulary = Some(vocabulary);
        }
        Ok(())
    }

    /// Write `log:ProcessStop` and close the segment. A no-op when nothing is
    /// open.
    pub fn close(&self, now: Timestamp) -> std::result::Result<(), WriteError> {
        #[cfg(not(target_family = "wasm"))]
        let _append = self.append_guard();
        let writer = self.state.lock().expect("log state").writer.take();
        let Some(writer) = writer else { return Ok(()) };
        let closed = writer.close(now)?;
        // The signer goes back on the handle rather than dropping with the
        // writer: a host that closes and reopens is continuing one chain, and
        // the key seam it wired should not have to be wired twice.
        self.state.lock().expect("log state").signer = closed.signer;
        Ok(())
    }

    /// ★ **Rotate: verify, seal, validate — one operation.**
    ///
    /// Three things happen together because doing any of them without the others
    /// is worse than doing none:
    ///
    /// 1. **Seal.** The open segment gets a `log:Rotation` entry naming its
    ///    successor and a final `#seal` over whatever tail was uncommitted, so
    ///    nothing in it sits outside a checkpoint and its chain head is settled.
    /// 2. **Open the successor**, chained: its `@prev` names that head. This is
    ///    the layer that makes rotation something other than a seam — without it,
    ///    a whole segment can be deleted and replaced and every other check still
    ///    passes.
    /// 3. **Verify the predecessor**, and where it does not verify, land a
    ///    `log:ChainBroken` entry in the SUCCESSOR — an entry, not an exception.
    ///    The failure belongs in the record it is a failure of, and by the time
    ///    it is known the segment it is about has already been sealed, so the
    ///    successor is where it can still be written. An exception would be
    ///    caught by whatever was rotating and leave no trace at all.
    ///
    /// "Validate" is the structural validation the walk already performs — the
    /// header is complete, every line parses, sequence numbers are dense, seal
    /// coverage is contiguous. **SHACL shapes are not run**: they are T7 and this
    /// crate mounts no validator. Said here rather than implied, because
    /// "rotation validates" would otherwise read as more than it is.
    ///
    /// ★ **Never fatal.** Everything that can make the successor fail to open —
    /// a level the vocabulary does not define, a name RDF would refuse, a
    /// directory that will not take a file — is judged BEFORE the predecessor is
    /// sealed, and a failure there puts the predecessor back, still writing. A
    /// rotation that sealed its predecessor and then could not open a successor
    /// would leave the log closed, which is the outcome a tamperer (or a typo)
    /// wants. The residue is an I/O failure writing the successor's first lines
    /// into the file that was just created for it: rare, and loud.
    ///
    /// **A rotation stays where the writer is.** The successor lands in the
    /// predecessor's own directory, under its own instance name and lock; a
    /// `directory`, `instance` or `destination` change waits for the next process
    /// start, as its documentation says. Moving on a rotation used to leave the
    /// instance lock behind in the old directory, so a second process could take
    /// the same name in the new one while this one wrote there (#904 item 8). The
    /// level and the cadences do take effect at the rotation: they are the
    /// segment's, and the new segment records the level change itself.
    ///
    /// `Ok(None)` when nothing is open, or when the destination has no files to
    /// roll — a console segment has no successor to open and rotating it would
    /// mean discarding the chain rather than continuing it.
    #[cfg(not(target_family = "wasm"))]
    pub fn rotate(&self, now: Timestamp) -> std::result::Result<Option<String>, WriteError> {
        #[cfg(not(target_family = "wasm"))]
        let _append = self.append_guard();
        let mut state = self.state.lock().expect("log state");
        let Some(writer) = state.writer.take() else {
            return Ok(None);
        };
        // ★ A successor may not be STAMPED before its predecessor started.
        //
        // Segment IRIs end in a UTC stamp and name order is the fallback for
        // chain order — `urn:log:verify`'s walk and the restart's chain tail
        // both use it when the links do not form one chain. Rotation is
        // triggered from inside a write and stamped from that entry's own time,
        // and under concurrent writers an entry's time is NOT monotonic: a
        // thread reads the clock, then waits for the write lock, and can land
        // its entry — and trigger a rotation — long after a thread that read the
        // clock later. Measured 2026-09-13 with eight tracers: segments stamped
        // tens of seconds out of order, `urn:log:verify` reporting five
        // `PrevMismatch`es on a chain that was perfectly intact, and a
        // `log:ChainBroken` entry written during rotation about a predecessor
        // that was not the predecessor.
        //
        // Clamping costs the stamp its exactness (it can name the instant the
        // predecessor opened rather than the instant the trigger entry was
        // stamped) and buys back an invariant the whole module rests on. Two
        // rotations inside one second then share a base and `reserve_segment`
        // disambiguates them in order. The restart path clamps the same way.
        let now = now.max(writer.header().started);
        // Judged on the WRITER, not on the config: the config can have been
        // repointed since the segment opened, and what decides whether there is
        // something to roll is whether this writer has a file — a console
        // segment has no successor to open, and rotating it would mean
        // discarding the chain rather than continuing it.
        let Some(directory) = writer
            .path()
            .and_then(|p| p.parent())
            .map(Path::to_path_buf)
        else {
            state.writer = Some(writer);
            return Ok(None);
        };
        // The successor's vocabulary is the host's, with the keep-list in force
        // NOW declared: `[notes] keep` takes effect at the next segment.
        let vocabulary = match &state.vocabulary {
            Some(base) => segment_vocabulary(base, &state.config),
            None => writer.vocabulary().clone(),
        };
        let name = crate::writer::instance_name_of(writer.instance()).to_string();
        // Everything that can fail while the predecessor is still WRITABLE runs
        // first, and puts it back: a rotation that could not open a successor
        // must leave the log logging, not closed.
        if let Err(e) = Writer::check_opens(&state.config, &vocabulary, now, &name) {
            state.writer = Some(writer);
            return Err(e);
        }
        let reserved = match crate::writer::reserve_segment(&directory, &name, now) {
            Ok(reserved) => reserved,
            Err(e) => {
                state.writer = Some(writer);
                return Err(e);
            }
        };
        // The successor's FILE is created before the predecessor is sealed,
        // because the rotation marker names the successor and only the file can
        // settle its identity: two rotations inside one second disambiguate the
        // stamp, and a marker naming the undisambiguated IRI would point at a
        // segment that does not exist.
        let successor = reserved.iri.clone();
        // What the predecessor followed, and what it ran at — read before it is
        // consumed, for the verify below and the successor's own bracket.
        let before = writer.predecessor().cloned();
        let level = writer.level().to_string();
        let started = writer.header().started;
        let closed = writer.rotate_out(now, Some(&successor))?;

        // VERIFY, between sealing and opening: the segment just sealed is final
        // now and nothing has been written to the successor yet, so this is the
        // one moment at which the verdict can still be written down.
        //
        // TWO segments, not one. Verifying only what this process just wrote
        // would be verifying our own arithmetic — it cannot fail. What can fail
        // is the segment BEFORE it, edited on disk while this process ran, and
        // the LINK between the two. Verifying the pair as a window checks both
        // chains, the `@prev` link, and the level bracket, in one call. The
        // segment before is the one this writer actually followed, recorded at
        // open — not whichever file sorts just before it by name.
        //
        // Bounded at two on purpose: walking all of history on every rotation
        // would make rotation cost grow with the log. The full walk is
        // `urn:log:verify`. The just-sealed segment names the successor that
        // will open below, outside this window; its absence is expected.
        let verdict = closed.path.as_ref().map(|sealed_path| {
            let mut walk = Vec::new();
            let mut unreadable = Vec::new();
            if let Some(Predecessor {
                name,
                path: Some(path),
                ..
            }) = &before
            {
                match crate::segments::read_segment(path) {
                    Ok(text) => walk.push((name.clone(), text)),
                    Err(e) => {
                        unreadable.push(crate::chain::unreadable(name.clone(), e.to_string()))
                    }
                }
            }
            match crate::segments::read_segment(sealed_path) {
                Ok(text) => walk.push((closed.segment.clone(), text)),
                Err(e) => unreadable.push(crate::chain::unreadable(
                    closed.segment.clone(),
                    e.to_string(),
                )),
            }
            let mut report = crate::chain::verify_chain_walk(
                &walk,
                &vocabulary,
                crate::chain::WalkExtent::Window,
            );
            // Rotation remains best-effort, but an unreadable or over-budget
            // segment must leave a ChainBroken entry rather than vanish.
            report.segments.extend(unreadable);
            report
        });

        let options = WriterOptions {
            seals: state.config.seals,
            rotation: state.config.rotation,
            prev: Some(crate::line::Prev::Seal(closed.head.clone())),
            signer: closed.signer,
        };
        let lock = closed.lock.ok_or_else(|| WriteError::InstanceInUse {
            name: name.clone(),
            tried: name.clone(),
        })?;
        let mut writer = Writer::open_file_on(
            &state.config,
            vocabulary,
            now,
            options,
            name,
            lock,
            reserved,
            Some(Predecessor {
                name: closed.segment.clone(),
                level,
                started,
                path: closed.path.clone(),
            }),
        )?;

        if let Some(report) = verdict {
            // ONE ENTRY PER BROKEN SEGMENT, subject = the segment that failed.
            // An entry, not an exception: an exception would be caught by
            // whatever was rotating and the fact would leave no trace, and the
            // failure belongs in the record it is a failure of.
            for broken in report.segments.iter().filter(|s| !s.ok()) {
                let mut entry = Entry::new(now, CHAIN_BROKEN_CLASS, broken.name.clone())
                    .with("expected", broken.head.clone())
                    .with(
                        "stated",
                        match &broken.prev {
                            crate::line::Prev::Genesis => "genesis".to_string(),
                            crate::line::Prev::Seal(hash) => hash.clone(),
                        },
                    );
                for finding in broken.findings.iter().filter(|f| f.is_breaking()) {
                    entry = entry.with("finding", finding.to_string());
                }
                // Best-effort, and deliberately not fatal: a rotation that
                // refused to complete because a predecessor was tampered with
                // would stop the log — which is exactly what a tamperer wants.
                let _ = writer.write(entry);
            }
        }

        let opened = writer.segment().to_string();
        state.writer = Some(writer);
        state.rotation_error = None;
        let recover = state.retention_error.is_some();
        Self::retain(&mut state, now, recover);
        Ok(Some(opened))
    }

    /// Run retention for the open segment, under the lock the caller holds.
    /// `recover` finishes what a crash or an earlier failure left: at process
    /// start, and at a rotation only after a failure. Never fatal: a failure
    /// lands once as `log:Error` and is kept for
    /// [`retention_error`](Self::retention_error); the log keeps writing.
    #[cfg(not(target_family = "wasm"))]
    fn retain(state: &mut State, now: Timestamp, recover: bool) {
        let policy = state.config.retention.clone();
        let Some(writer) = state.writer.as_mut() else {
            return;
        };
        match crate::retention::run(writer, &policy, now, recover) {
            Ok(_) => state.retention_error = None,
            Err(message) => {
                let first = state.retention_error.is_none();
                state.retention_error = Some(message.clone());
                if first {
                    let entry = Entry::new(now, ERROR_CLASS, writer.segment().to_string())
                        .with("reason", crate::retention::RETENTION_FAILED)
                        .with("msg", message);
                    let _ = writer.write(entry);
                }
            }
        }
    }

    /// Why the last retention run failed, until one succeeds. The log records it
    /// too: one `log:Error` with `reason=retention-failed` per run of failures.
    pub fn retention_error(&self) -> Option<String> {
        self.state
            .lock()
            .expect("log state")
            .retention_error
            .clone()
    }

    /// The segment the open one chains from, which retention never retires.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn predecessor_name(&self) -> Option<String> {
        let state = self.state.lock().expect("log state");
        state
            .writer
            .as_ref()
            .and_then(|w| w.predecessor())
            .map(|p| p.name.clone())
    }

    /// Why the last rotation this handle attempted failed, while the segment it
    /// was rolling is still being written — `None` once one succeeds.
    ///
    /// A write that triggers a failed rotation still returns `Ok` (the entry
    /// landed; `Err` from a write means it did not), so this is where a host
    /// that wants the failure without reading the log finds it. The log itself
    /// records it too: one `log:Error` entry with `reason=rotation-failed` per
    /// run of failures.
    pub fn rotation_error(&self) -> Option<String> {
        self.state.lock().expect("log state").rotation_error.clone()
    }

    /// Whether a segment is being written right now.
    pub fn is_open(&self) -> bool {
        self.state.lock().expect("log state").writer.is_some()
    }

    /// The vocabulary the open segment was opened with, `[notes] keep` keys
    /// declared, or `None` when nothing is open. [`crate::LogTracer`] reads it
    /// to tell a declared note key from an endpoint's free text (ledger #4852).
    pub(crate) fn open_vocabulary(&self) -> Option<Arc<Vocabulary>> {
        let state = self.state.lock().expect("log state");
        state
            .writer
            .as_ref()
            .map(|writer| writer.vocabulary().clone())
            .or_else(|| state.vocabulary.clone())
    }

    /// Whether an entry of `class_iri` would land right now: a segment is open
    /// **and** its level includes the class. `false` for both reasons at once,
    /// which is exactly what a caller deciding whether to BUILD an entry wants
    /// to know.
    ///
    /// The rank was resolved once, at open, so this is one integer comparison
    /// over the vocabulary graph behind one lock — cheap enough to ask before
    /// every candidate entry, which is the point: [`crate::LogTracer`] asks it
    /// per resolution so that an excluded class costs no allocation here.
    pub fn emits(&self, class_iri: &str) -> bool {
        self.state
            .lock()
            .expect("log state")
            .writer
            .as_ref()
            .is_some_and(|writer| writer.emits(class_iri))
    }

    /// Append one entry. `Ok(None)` when nothing is open or the level dial
    /// excluded the class — the two are distinguished by [`is_open`](Self::is_open).
    ///
    /// **This is also where rotation is triggered**, after the entry has landed
    /// and been flushed: [`RotationPolicy`] is judged against the open segment,
    /// and a segment that has met either bound rolls over here. Nowhere else is
    /// there a moment to judge it — a log has no tick of its own, and a timer
    /// that rotated a segment nothing was writing to would replace a quiet file
    /// with a quieter one.
    ///
    /// **`Err` means the entry did not land**, and nothing else does. If the
    /// rotation the entry triggered fails, the entry is already durable, so this
    /// returns `Ok` and the failure goes where it can be found without being
    /// mistaken for a loss: one `log:Error reason=rotation-failed` entry in the
    /// segment still being written, and [`rotation_error`](Self::rotation_error)
    /// on the handle. It used to return the rotation's error, and the tracer
    /// read that as a dropped entry — counting losses that never happened and
    /// writing `log:Dropped` markers that said so (#904 item 10).
    pub fn write(&self, entry: Entry) -> std::result::Result<Option<u64>, WriteError> {
        Ok(self.write_landed(entry)?.map(|(_, seq)| seq))
    }

    /// [`write`](Self::write), naming the segment the entry LANDED in.
    ///
    /// Read under the same lock as the append, because a write can trigger a
    /// rotation before it returns: the segment open afterwards is the
    /// successor, and an entry IRI built from it would name a segment the entry
    /// is not in.
    pub(crate) fn write_landed(
        &self,
        entry: Entry,
    ) -> std::result::Result<Option<(String, u64)>, WriteError> {
        #[cfg(not(target_family = "wasm"))]
        let _append = self.append_guard();
        let now = entry.time;
        // Underscored because on wasm there is nothing to rotate INTO — a browser
        // has no segment files — so the whole trigger is `cfg`'d out there and
        // the answer goes unread rather than being computed differently.
        let (seq, _rotation_due) = {
            let mut state = self.state.lock().expect("log state");
            match &mut state.writer {
                Some(writer) => {
                    let seq = writer
                        .write(entry)?
                        .map(|seq| (writer.segment().to_string(), seq));
                    (seq, writer.rotation_due(now))
                }
                None => (None, false),
            }
        };
        // The lock is released before rotating: `rotate` takes it itself, and a
        // rotation under an already-held lock would deadlock the log. That
        // window is exactly why the decision is re-made under the lock — see
        // `rotate_if_due`.
        #[cfg(not(target_family = "wasm"))]
        if _rotation_due {
            if let Err(e) = self.rotate_if_due(now) {
                // ★ The entry was already flushed, so a rotation failure must
                // not turn it into a write error. A caller (the tracer above
                // all) that read a rotation failure as a lost entry counted
                // drops that never happened and wrote `log:Dropped` markers that
                // lied (#904 item 10). The failure is recorded instead — once per
                // run of failures, in the log it is about, and on the handle.
                self.note_rotation_failure(now, &e);
            }
        }
        Ok(seq)
    }

    /// Record a rotation that failed: on the handle for
    /// [`rotation_error`](Self::rotation_error), and as one `log:Error` entry in
    /// the segment still being written — the first time only, until a rotation
    /// succeeds, because a failing rotation is retried on every write and one
    /// entry per write would bury the log in its own complaint.
    #[cfg(not(target_family = "wasm"))]
    fn note_rotation_failure(&self, now: Timestamp, error: &WriteError) {
        #[cfg(not(target_family = "wasm"))]
        let _append = self.append_guard();
        let mut state = self.state.lock().expect("log state");
        let first = state.rotation_error.is_none();
        state.rotation_error = Some(error.to_string());
        if !first {
            return;
        }
        if let Some(writer) = state.writer.as_mut() {
            let entry = Entry::new(now, ERROR_CLASS, writer.segment().to_string())
                .with("reason", "rotation-failed")
                .with("msg", error.to_string());
            let _ = writer.write(entry);
        }
    }

    /// [`rotate`](Self::rotate), but only when the segment that is open **now**
    /// still meets its policy, and only once at a time.
    ///
    /// ★ The concurrency half of rotation. `write` cannot hold the state lock
    /// across `rotate`, so between deciding that a segment is due and rolling it
    /// there is a window in which another writer decides the same thing about
    /// the same segment. Re-judging under the lock closes most of it — the
    /// successor is not due — and the `rotating` flag closes the rest, which is
    /// the part re-judging alone cannot: two threads can both pass the check
    /// before either has rotated anything.
    ///
    /// `rotate` itself stays unconditional and public: an operator asking for a
    /// rotation is not asking whether one is due.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn rotate_if_due(
        &self,
        now: Timestamp,
    ) -> std::result::Result<Option<String>, WriteError> {
        {
            let mut state = self.state.lock().expect("log state");
            if state.rotating {
                return Ok(None);
            }
            if !state
                .writer
                .as_ref()
                .is_some_and(|writer| writer.rotation_due(now))
            {
                return Ok(None);
            }
            state.rotating = true;
        }
        let outcome = self.rotate(now);
        // Cleared on failure as well: a rotation that could not complete left
        // the predecessor writable and open, and a flag stuck on would mean the
        // segment never rolls again for the life of the process.
        self.state.lock().expect("log state").rotating = false;
        outcome
    }

    /// The effective configuration.
    pub fn config(&self) -> LogConfig {
        self.state.lock().expect("log state").config.clone()
    }

    /// Replace the effective configuration. Takes effect for the **next**
    /// segment: the open one keeps the level its header states, for its whole
    /// life.
    pub fn set_config(&self, config: LogConfig) {
        self.state.lock().expect("log state").config = config;
    }

    /// `(segment IRI, effective instance IRI)` when a segment is open.
    pub fn open_segment(&self) -> Option<(String, String)> {
        let state = self.state.lock().expect("log state");
        state
            .writer
            .as_ref()
            .map(|w| (w.segment().to_string(), w.instance().to_string()))
    }

    /// The vocabulary entries are judged against: the open segment's, else the
    /// built-in one.
    fn vocabulary(&self) -> Arc<Vocabulary> {
        let state = self.state.lock().expect("log state");
        state
            .writer
            .as_ref()
            .map(|writer| writer.vocabulary().clone())
            .or_else(|| state.vocabulary.clone())
            .unwrap_or_else(Vocabulary::shared_builtin)
    }

    /// Land a `log:CapabilityDenied` entry: someone was refused `capability`
    /// while attempting `action`.
    ///
    /// **Largely superseded by [`crate::LogTracer`]**, which lands the same
    /// class from the kernel's own report and needs nobody to catch anything.
    /// Kept, and still public, for the two places that report a refusal the
    /// kernel never saw: an endpoint's own runtime gate above the declared floor
    /// (a path or host ACL), and the body checks below, which run on the
    /// detached paths where no kernel gate did. A host with a tracer installed
    /// should not also call this for a kernel denial, or the entry lands twice.
    ///
    /// Best-effort by nature: a log with no open segment cannot record that
    /// something was refused, and the refusal still has to reach the caller.
    ///
    /// **Unattributed**: this door has no invocation to read a principal from.
    /// The endpoints here refuse through a private twin that has one, so their own
    /// denials carry `principal=` as the tracer's do.
    ///
    /// The scope goes in `denied=`, not `cap=`. They are different facts —
    /// `log:deniedScope` is what the caller LACKED and `log:capability` is what
    /// it HELD — and the kernel reports both, so one column could not carry
    /// them both without making every query about refusals ambiguous.
    pub fn record_denial(&self, now: Timestamp, capability: &str, action: &str) -> Option<u64> {
        self.write(self.denial(now, None, capability, action))
            .ok()
            .flatten()
    }

    /// The `log:CapabilityDenied` entry, attributed when the refused invocation
    /// is in hand.
    fn denial(
        &self,
        now: Timestamp,
        inv: Option<&Invocation<'_>>,
        capability: &str,
        action: &str,
    ) -> Entry {
        let entry = Entry::new(now, CAPABILITY_DENIED_CLASS, subject_for_denial(self));
        match inv {
            Some(inv) => attributed(entry, inv),
            None => entry,
        }
        .with("denied", capability)
        .with("reason", action)
    }

    /// Land a `log:CapabilityDenied` for `inv`, attributed to the principal it
    /// ran under (the tracer attributes the kernel's own refusals the same way),
    /// then return the error. Only an endpoint's own gate reaches this: under a
    /// kernel the declared floor refuses first. Best-effort, as
    /// [`record_denial`](Self::record_denial) is; with no clock there is no stamp,
    /// so nothing lands and the refusal still reaches the caller.
    fn deny(&self, inv: &Invocation<'_>, capability: &str, action: &str) -> Error {
        if let Some(now) = inv.now().map(|t| Timestamp::from_millis(t.as_millis())) {
            let _ = self.write(self.denial(now, Some(inv), capability, action));
        }
        Error::Denied(format!("{action} requires `{capability}`").into())
    }
}

/// `entry`, attributed to the principal `inv` ran under — the one
/// `urn:cap:principal:<iri>` in its capability, read by core's rule
/// (`Capability::principal`) through [`crate::Principal::new`], the same source
/// and the same rule the tracer reads (`principal_of`). Every entry this crate's
/// endpoints write on a caller's behalf goes through here: `urn:log:write`'s,
/// `urn:log:config`'s changes and rejections, and an endpoint's own denial.
///
/// The column goes first, where the tracer puts it, so the eye finds it in one
/// place on every line. No principal is no column, never an empty one; a
/// principal core carries and the line cannot hold bare is left off rather than
/// written quoted (no tested shape reaches that; see `principal_of`).
fn attributed(entry: Entry, inv: &Invocation<'_>) -> Entry {
    match inv
        .capability
        .principal()
        .and_then(|iri| crate::Principal::new(iri).ok())
    {
        Some(principal) => entry.with(crate::vocabulary::PRINCIPAL_KEY, principal.as_str()),
        None => entry,
    }
}

/// What a `log:CapabilityDenied` entry is about: the resource the caller was
/// refused, which is the fact worth querying later.
fn subject_for_denial(handle: &LogHandle) -> String {
    handle
        .open_segment()
        .map(|(segment, _)| segment)
        .unwrap_or_else(|| CONFIG_IRI.to_string())
}

/// The kernel's clock, as a log timestamp.
///
/// **No fallback.** An entry stamped from anywhere but the kernel's clock is an
/// entry whose time cannot be reconciled with the resolutions around it, and a
/// caller-supplied timestamp would be a forgery surface on a record whose whole
/// value is that it can be trusted.
fn now(inv: &Invocation<'_>) -> Result<Timestamp> {
    inv.now()
        .map(|t| Timestamp::from_millis(t.as_millis()))
        .ok_or_else(|| {
            Error::Endpoint(
                "the kernel has no clock, so an entry cannot be stamped — inject one with \
             Kernel::with_clock"
                    .to_string(),
            )
        })
}

/// An optional inline argument, trimmed: `None` when it was not stated.
///
/// ★ **A stated-but-blank argument is REFUSED, never read as unstated** (Brian,
/// 2026-10-10, ledger #1080). `directory=` with an empty variable interpolated
/// into it is a caller's mistake, and reading it as absent turns that mistake
/// into a different answer — a default, another input's value, or a
/// `MissingArgument` naming an argument list instead of the one argument that was
/// wrong. Blank means empty or whitespace only, since every value is trimmed.
/// A value that is not inline UTF-8 is refused too, by the same name, rather than
/// read as absent.
///
/// `content` does not come through here: the engine sends an EMPTY `content` for
/// a `sink` that carries no body, so for that one argument empty is how "no body"
/// arrives. [`body`] reads it.
pub(crate) fn opt<'a>(inv: &'a Invocation<'a>, name: &str) -> Result<Option<&'a str>> {
    match inv.inline_str(name) {
        Err(Error::MissingArgument(_)) => Ok(None),
        Err(e) => Err(e),
        Ok(value) if value.trim().is_empty() => Err(blank(name)),
        Ok(value) => Ok(Some(value.trim())),
    }
}

/// The refusal for a stated-but-blank argument: one wording on every endpoint.
pub(crate) fn blank(name: &str) -> Error {
    Error::InvalidArgument {
        name: name.to_string(),
        detail: format!("`{name}=` is stated but blank; give it a value or leave it out"),
    }
}

/// The `content` body, trimmed: `None` when there is none, and an EMPTY body is
/// none. Not [`opt`], on purpose: the engine fills `content` with the empty
/// string for a `sink` that carries no body (`sink urn:log:write msg=…` typed at
/// the REPL), so refusing a blank one would refuse every write that names its
/// prose with `msg=`.
fn body<'a>(inv: &'a Invocation<'a>) -> Result<Option<&'a str>> {
    match inv.inline_str("content") {
        Err(Error::MissingArgument(_)) => Ok(None),
        Err(e) => Err(e),
        Ok(value) if value.trim().is_empty() => Ok(None),
        Ok(value) => Ok(Some(value.trim())),
    }
}

/// The IRI of `log:always`, the rank below every settable level that the
/// always-land markers sit at.
const ALWAYS_LEVEL: &str = "https://ikigai-rs.dev/ns/log#always";

/// Whether RDF will take `iri` as a named node — stricter than the line
/// grammar's [`is_iri`](crate::line::is_iri).
fn rdf_iri(iri: &str) -> bool {
    oxrdf::NamedNode::new(iri).is_ok()
}

/// Expand a `log:` CURIE, pass an absolute IRI through.
fn expand(token: &str) -> Option<String> {
    let token = token.trim();
    if let Some(local) = token.strip_prefix("log:") {
        return (!local.is_empty()).then(|| format!("{LOG_NS}{local}"));
    }
    crate::line::is_iri(token).then(|| token.to_string())
}

// =====================================================================================
// urn:log:write
// =====================================================================================

fn write_impl(handle: &Arc<LogHandle>, inv: &Invocation<'_>) -> Result<Representation> {
    if inv.request.verb != Verb::Sink {
        return Err(Error::Endpoint(format!(
            "{WRITE_IRI} is a Sink; it does not answer {:?}",
            inv.request.verb
        )));
    }
    // Authority first, and before any argument is looked at: an unauthorized
    // caller should not learn from the error message whether this kernel has a
    // clock. Under a kernel this never fires — `requires` is enforced before
    // dispatch — but a detached or shimmed invocation reaches it.
    if !inv.capability.allows(CAP_WRITE) {
        return Err(handle.deny(inv, CAP_WRITE, "appending a log entry"));
    }
    let stamp = now(inv)?;

    // The convenience path: a bare string, which normalizes to log:Message.
    // Deliberate, not a concession — banning prose only drives it into one
    // field of a typed class where it is invisible, whereas its own class makes
    // the unstructured ratio per module one standing CONSTRUCT away.
    let prose = match opt(inv, "msg")? {
        Some(msg) => Some(msg),
        None => body(inv)?,
    };
    let class = match opt(inv, "class")? {
        Some(token) => {
            expand(token)
                .filter(|iri| rdf_iri(iri))
                .ok_or_else(|| Error::InvalidArgument {
                    name: "class".to_string(),
                    detail: format!("expected a log: CURIE or an absolute IRI, got {token:?}"),
                })?
        }
        None => MESSAGE_CLASS.to_string(),
    };
    // ★ The markers are the log's own. Every always-land class — a stop, a
    // rotation, a level change, a seal, a chain break, a denial, a drop — is
    // written by the writer, the handle, the tracer or `urn:log:config`, and
    // verify and the cache believe them: a forged log:ProcessStop is what makes
    // a segment read as finished, a forged log:LevelChange is what explains a
    // gap. Judged by the vocabulary, so a module's own subclass of a marker is
    // refused with it.
    let vocabulary = handle.vocabulary();
    if vocabulary.min_level(&class) == ALWAYS_LEVEL {
        return Err(Error::InvalidArgument {
            name: "class".to_string(),
            detail: format!(
                "{} is an always-land marker this log writes itself; a caller cannot append one",
                shown(&class)
            ),
        });
    }

    let config = handle.config();
    let subject = match opt(inv, "subject")? {
        // `is_iri` is the line grammar's test, and it is looser than RDF's: a
        // subject like `urn:x:{a}` writes a line that parses and a graph that
        // will not. Refused here, at the door, rather than accepted into a
        // segment whose graph face would have to degrade around it forever.
        Some(iri) if crate::line::is_iri(iri) && rdf_iri(iri) => iri.to_string(),
        Some(other) => {
            return Err(Error::InvalidArgument {
                name: "subject".to_string(),
                detail: format!("expected an absolute IRI, got {other:?}"),
            })
        }
        // An entry with no stated subject is about the process that wrote it.
        None => handle
            .open_segment()
            .map(|(_, instance)| instance)
            .unwrap_or(config.instance),
    };

    let mut entry = attributed(Entry::new(stamp, &class, subject), inv);
    if let Some(prose) = prose {
        entry = entry.with("msg", prose);
    }
    // One grammar, not two: the `fields` argument is a line's TAIL, scanned by
    // the same code that reads it back out of the file. Quoting, escaping and
    // repeated keys therefore behave identically — not "the same as", the same.
    if let Some(tail) = opt(inv, "fields")? {
        for (key, value) in parse_fields(tail).map_err(|e| Error::InvalidArgument {
            name: "fields".to_string(),
            detail: e.to_string(),
        })? {
            if RESERVED_COLUMNS.contains(&key.as_str()) {
                return Err(Error::InvalidArgument {
                    name: "fields".to_string(),
                    detail: format!(
                        "`{key}=` is written by this log itself, never by a caller (reserved: \
                         {})",
                        RESERVED_COLUMNS.join(", ")
                    ),
                });
            }
            entry = entry.with(key, value);
        }
    }

    if !handle.is_open() {
        // Not a hole: a closed log makes no claims, so there is nothing for
        // this entry to be missing FROM. Said plainly rather than silently,
        // because a host that believes it is logging and is not should find out
        // from the first write and not from an empty directory next week.
        return Ok(plain(format!(
            "closed: no segment is open, so {} was not written",
            shown(&class)
        )));
    }
    match handle.write_landed(entry).map_err(write_error)? {
        // The segment the entry LANDED in, not the one open now: a write that
        // met the rotation policy has rolled the segment over by the time it
        // returns.
        Some((segment, seq)) => Ok(plain(format!("{segment}:{seq}"))),
        None => Ok(plain(format!(
            "filtered: {} is below this segment's level ({})",
            shown(&class),
            shown(&handle.config().level)
        ))),
    }
}

fn write_error(e: WriteError) -> Error {
    Error::Endpoint(e.to_string())
}

/// `urn:log:write` — append one entry to this process's segment.
pub fn write(handle: Arc<LogHandle>) -> FnEndpoint {
    FnEndpoint::new("log-write", move |inv| write_impl(&handle, inv)).with_description(
        Description::new("log-write")
            .title("Append a log entry")
            .summary(
                "Append one entry to this process's segment: a class, a subject and key=value \
                 fields, or just a message (which normalizes to log:Message — severity is \
                 carried by SUBCLASS, log:Warning / log:Error, never by a level= column). \
                 Returns the IRI of the entry in the segment it landed in, or says so when the \
                 class was below the segment's level or no segment is open. The log's own \
                 markers (every always-land class: stops, rotations, level changes, seals, \
                 refusals) and the columns it writes itself (seq, principal, cap, denied, failed, pid, \
                 configured, next) are refused. The segment's level is fixed for its whole life, \
                 so a level change takes effect at the next segment.",
            )
            .verb(Verb::Meta)
            .action(
                ActionSpec::new(Verb::Sink)
                    .summary("append one entry")
                    .requires(CAP_WRITE)
                    .input(
                        ArgSpec::new("class")
                            .summary(
                                "the entry class, as a log: CURIE or an absolute IRI — \
                                 log:Message, log:Warning, log:Error, or a module's own \
                                 rdfs:subClassOf extension",
                            )
                            .class(RDFS_CLASS)
                            .default_value("log:Message")
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("subject")
                            .summary(
                                "what the entry is ABOUT, as an absolute IRI; defaults to this \
                                 process's instance",
                            )
                            .class(RDFS_RESOURCE)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("msg")
                            .summary(
                                "prose (log:text); falls back to piped content, so `… | \
                                 urn:log:write` logs a line",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    // Declared, not merely read: a pipeline's upstream value and a
                    // top-level `sink`'s body both arrive as `content`, and a Sink
                    // that reads it without saying so has a door its contract does
                    // not show — an agent forming a call from the manifold would
                    // never find it.
                    .input(
                        ArgSpec::new("content")
                            .summary(
                                "the piped value — the same column as msg, for `… | \
                                 urn:log:write`; msg wins when both are given",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("fields")
                            .summary(
                                "the typed columns, in a line's own tail syntax: \
                                 `dur=12 tag=a tag=b msg=\"two words\"`. Same scanner as the \
                                 file, so quoting, escaping and repeated keys behave identically. \
                                 The log's own columns (seq, principal, cap, denied, failed, pid, \
                                 configured, next) are refused",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .output(TEXT_PLAIN),
            ),
    )
}

// =====================================================================================
// urn:log:config
// =====================================================================================

#[cfg(not(target_family = "wasm"))]
fn config_impl(handle: &Arc<LogHandle>, inv: &Invocation<'_>) -> Result<Representation> {
    match inv.request.verb {
        Verb::Source => config_source(handle, inv),
        Verb::Sink => config_sink(handle, inv),
        other => Err(Error::Endpoint(format!(
            "{CONFIG_IRI} answers Source and Sink, not {other:?}"
        ))),
    }
}

#[cfg(not(target_family = "wasm"))]
fn config_source(handle: &Arc<LogHandle>, inv: &Invocation<'_>) -> Result<Representation> {
    if !inv.capability.allows(CAP_READ) {
        return Err(handle.deny(inv, CAP_READ, "reading the log config"));
    }
    let config = handle.config();
    let open = handle.open_segment();
    let face = match opt(inv, "as")? {
        None => TEXT_PLAIN,
        Some(t) if t == TURTLE => TURTLE,
        Some(t) if t.starts_with("text/plain") => TEXT_PLAIN,
        Some(other) => {
            return Err(Error::InvalidArgument {
                name: "as".to_string(),
                detail: format!("expected one of {TEXT_PLAIN}|{TURTLE}, got {other:?}"),
            })
        }
    };
    let body = if face == TURTLE {
        config.to_turtle(
            CONFIG_IRI,
            open.as_ref().map(|(s, i)| (s.as_str(), i.as_str())),
        )
    } else {
        // The four keys first, so the face round-trips as a config file, then
        // the live state as TOML comments — which a parser ignores and a person
        // reads. `destination = "file"` in a process whose host never opened a
        // writer means nothing is being logged, and that is not in the config.
        let mut body = config.to_toml();
        match &open {
            Some((segment, instance)) => {
                body.push_str(&format!(
                    "\n# open = true\n# segment = {}\n",
                    shown(segment)
                ));
                body.push_str(&format!("# instance = {}\n", shown(instance)));
            }
            None => body.push_str("\n# open = false\n"),
        }
        for layer in &config.layers {
            body.push_str(&format!("# layer = {}\n", crate::line::shown_path(layer)));
        }
        body
    };
    let repr_type = if face == TURTLE {
        ReprType::new("text/turtle").with_param("charset", "utf-8")
    } else {
        ReprType::new("text/plain").with_param("charset", "utf-8")
    };
    // Deliberately NOT cacheable. The config files have golden threads, but
    // whether a segment is open is process state that no thread tracks — and a
    // cached "open = false" outliving the writer's start would be a lie about
    // the one fact a reader came for.
    Ok(Representation::new(repr_type, body.into_bytes()))
}

#[cfg(not(target_family = "wasm"))]
fn config_sink(handle: &Arc<LogHandle>, inv: &Invocation<'_>) -> Result<Representation> {
    if !inv.capability.allows(CAP_CONFIG) {
        return Err(handle.deny(inv, CAP_CONFIG, "changing the log config"));
    }
    let stamp = now(inv)?;

    // The body first: a layer file, the same TOML `log.toml` holds — which is
    // what a pipe and a top-level `sink`'s body deliver, because the engine
    // lands both in `content` by name. It is judged as a WHOLE layer by the rule
    // a config file meets (`Patch::parse`: shape, `deny_unknown_fields`, every
    // stated value validated), even where a named argument below restates a key,
    // because a bad line hidden by an override is still a bad line.
    let mut change = match inv.inline_str("content") {
        Err(Error::MissingArgument(_)) => Patch::default(),
        Err(e) => return Err(e),
        Ok(body) => match Patch::parse(body, None) {
            Ok(layer) => layer,
            Err(e) => {
                // A level that is not even level-shaped lands its rejection here,
                // as it does through `level=`: the evidence that a change did not
                // take must not depend on which door it was attempted through.
                if let ConfigError::BadValue {
                    key: "level",
                    value,
                    expected,
                } = &e
                {
                    let _ = handle.write(
                        attributed(
                            Entry::new(stamp, LEVEL_CHANGE_REJECTED_CLASS, CONFIG_IRI),
                            inv,
                        )
                        .with("to", value.as_str())
                        .with("reason", format!("not {expected}")),
                    );
                }
                return Err(Error::InvalidArgument {
                    name: "content".to_string(),
                    detail: format!("not a log.toml layer: {e}"),
                });
            }
        },
    };

    // Then the named arguments ON TOP, key-wise — the order the config layers
    // themselves merge in, so `cat base.toml | sink urn:log:config level=debug`
    // means "this file, but at debug".
    let level = match opt(inv, "level")? {
        Some(level) => Some((level.to_string(), "level")),
        None => change.level.clone().map(|level| (level, "content")),
    };
    if let Some((level, door)) = level {
        // Two refusals, one shape: a spelling that is no level at all, and a
        // well-formed level the vocabulary does not place on the dial. The
        // second used to be accepted, persisted, and then fail at the next
        // rotation — which sealed the open segment, could not open a successor,
        // and left the log CLOSED for the rest of the process (#904 item 5). A
        // typo is caught where it is typed, through either door.
        let refusal = match level_iri(&level) {
            None => Some("not a level name, a log: CURIE, or an absolute IRI".to_string()),
            Some(iri) => {
                let vocabulary = handle.vocabulary();
                vocabulary.rank(&iri).is_none().then(|| {
                    let known = vocabulary
                        .levels()
                        .filter(|(_, rank)| *rank >= 0)
                        .map(|(iri, _)| iri.strip_prefix(LOG_NS).unwrap_or(iri))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(
                        "not a level this vocabulary defines (it knows: {})",
                        shown(&known)
                    )
                })
            }
        };
        if let Some(reason) = refusal {
            // Rejected, and the rejection lands: under any future `locked` mode
            // this entry is the evidence that a change did not take.
            let _ = handle.write(
                attributed(
                    Entry::new(stamp, LEVEL_CHANGE_REJECTED_CLASS, CONFIG_IRI),
                    inv,
                )
                .with("to", level.as_str())
                .with("reason", reason.clone()),
            );
            return Err(Error::InvalidArgument {
                name: door.to_string(),
                detail: format!("{level:?} is {reason}"),
            });
        }
        change.level = Some(level);
    }
    if let Some(destination) = opt(inv, "destination")? {
        change.destination =
            Some(
                Destination::parse(destination).ok_or_else(|| Error::InvalidArgument {
                    name: "destination".to_string(),
                    detail: format!("expected off|console|file, got {destination:?}"),
                })?,
            );
    }
    if let Some(directory) = opt(inv, "directory")? {
        change.directory = Some(directory.to_string());
    }
    if let Some(instance) = opt(inv, "instance")? {
        change.instance = Some(instance.to_string());
    }
    // The cadences. A request has no tables, so the arg is the nested key
    // flattened with an underscore — one name for one dial, spelled the way the
    // surface it is on can spell it, and the error messages keep using the
    // dotted config spelling because that is the line the operator edits.
    // Key-wise INSIDE the table, as everywhere else: `seal_every_millis=` over a
    // body that states both `[seal]` bounds replaces one of them, not the table.
    if let Some(bound) = bound(inv, "seal_every_entries")? {
        change
            .seal
            .get_or_insert_with(Default::default)
            .every_entries = Some(bound);
    }
    if let Some(bound) = bound(inv, "seal_every_millis")? {
        change
            .seal
            .get_or_insert_with(Default::default)
            .every_millis = Some(bound);
    }
    if let Some(bound) = bound(inv, "rotation_max_entries")? {
        change
            .rotation
            .get_or_insert_with(Default::default)
            .max_entries = Some(bound);
    }
    if let Some(bound) = bound(inv, "rotation_max_age_millis")? {
        change
            .rotation
            .get_or_insert_with(Default::default)
            .max_age_millis = Some(bound);
    }
    // Present-but-wrong stops, before anything is written: a cadence of zero is
    // a bound met before anything happened, and `"never"` is the spelling for
    // turning a trigger off. The body already passed this check as a layer, so
    // what can fail here is a named argument — and the refusal names THAT
    // argument (ledger #1070: it used to blame `cadence` for every key, a door
    // that does not exist). A request spells a nested key with an underscore,
    // so `seal.every_entries` was stated as `seal_every_entries=`; a key no
    // named argument stated can only have come from the body.
    change.validate().map_err(|e| {
        let name = match &e {
            ConfigError::BadValue { key, .. } => {
                let arg = key.replace('.', "_");
                // Every named argument was read above, so a blank one has
                // already been refused and this cannot be an error.
                if matches!(opt(inv, &arg), Ok(Some(_))) {
                    arg
                } else {
                    "content".to_string()
                }
            }
            _ => "content".to_string(),
        };
        Error::InvalidArgument {
            name,
            detail: e.to_string(),
        }
    })?;
    if change.is_empty() {
        return Err(Error::MissingArgument(
            "one of content|level|destination|directory|instance|seal_every_entries|\
             seal_every_millis|rotation_max_entries|rotation_max_age_millis"
                .to_string(),
        ));
    }

    // `[retention]` is judged on the merged result, before anything takes
    // effect: `archive` may come from another layer, and it may not be the log
    // directory, which only the effective config can say.
    let mut merged = handle.config();
    merged.apply(&change);
    crate::retention::check_config(&merged).map_err(|e| Error::InvalidArgument {
        name: "content".to_string(),
        detail: e.to_string(),
    })?;

    let home = handle
        .home()
        .ok_or_else(|| Error::Endpoint(crate::config::ConfigError::NoConfigHome.to_string()))?;
    let target = crate::load::target_layer(home, handle.app())
        .ok_or_else(|| Error::Endpoint(crate::config::ConfigError::NoConfigHome.to_string()))?;
    crate::load::write_layer(&target, &change).map_err(|e| Error::Endpoint(e.to_string()))?;

    let before = handle.config();
    let mut after = before.clone();
    after.apply(&change);
    handle.set_config(after.clone());

    // Every config write lands an always-land entry, not only a level change:
    // lowering the level makes a hole, but repointing the destination silences
    // the log entirely, so the rule is about config as a whole. One entry per
    // key that actually changed — a write that restates a value is not a change
    // and inventing an entry for it would dilute the ones that are.
    let mut landed = Vec::new();
    let mut changed = Vec::new();
    let mut record = |class: &str, key: &str, from: String, to: String| {
        let when = effective(key);
        changed.push((key.to_string(), when));
        let entry = attributed(Entry::new(stamp, class, CONFIG_IRI), inv)
            .with("key", key)
            .with("from", from)
            .with("to", to)
            .with("effective", when)
            .with("file", target.display().to_string());
        if handle.write(entry).is_ok() {
            landed.push(key.to_string());
        }
    };
    if after.level != before.level {
        record(
            LEVEL_CHANGE_CLASS,
            "level",
            before.level.clone(),
            after.level.clone(),
        );
    }
    if after.destination != before.destination {
        record(
            CONFIG_CHANGE_CLASS,
            "destination",
            before.destination.as_str().to_string(),
            after.destination.as_str().to_string(),
        );
    }
    if after.directory != before.directory {
        record(
            CONFIG_CHANGE_CLASS,
            "directory",
            display_dir(&before),
            display_dir(&after),
        );
    }
    if after.instance != before.instance {
        record(
            CONFIG_CHANGE_CLASS,
            "instance",
            before.instance.clone(),
            after.instance.clone(),
        );
    }
    // The cadences record under their CONFIG-file names, not their argument
    // names: the entry answers "why did this segment seal like that?", and the
    // answer points at the line an operator would go and read.
    for (key, from, to) in [
        (
            "seal.every_entries",
            before.seals.every_entries,
            after.seals.every_entries,
        ),
        (
            "seal.every_millis",
            before.seals.every_millis,
            after.seals.every_millis,
        ),
    ] {
        if from != to {
            record(
                CONFIG_CHANGE_CLASS,
                key,
                display_bound((from != u64::MAX).then_some(from)),
                display_bound((to != u64::MAX).then_some(to)),
            );
        }
    }
    for (key, from, to) in [
        (
            "rotation.max_entries",
            before.rotation.max_entries,
            after.rotation.max_entries,
        ),
        (
            "rotation.max_age_millis",
            before.rotation.max_age_millis,
            after.rotation.max_age_millis,
        ),
    ] {
        if from != to {
            record(
                CONFIG_CHANGE_CLASS,
                key,
                display_bound(from),
                display_bound(to),
            );
        }
    }
    for (key, from, to) in before.retention.changes(&after.retention) {
        record(CONFIG_CHANGE_CLASS, key, from, to);
    }
    if before.kept_notes != after.kept_notes {
        let shown = |keys: &std::collections::BTreeSet<String>| {
            if keys.is_empty() {
                "none".to_string()
            } else {
                keys.iter().cloned().collect::<Vec<_>>().join(",")
            }
        };
        record(
            CONFIG_CHANGE_CLASS,
            "notes.keep",
            shown(&before.kept_notes),
            shown(&after.kept_notes),
        );
    }

    // Said in the response, per key, because it is the part an operator gets
    // wrong: a segment has exactly one level and one cadence for its whole life,
    // so those take hold at the next segment (a rotation or a restart), while
    // where the log is written and under what name wait for the next process
    // start — a rotation stays with its writer and its instance lock.
    let mut body = format!("wrote {}\n", crate::line::shown_path(&target));
    for (key, when) in &changed {
        body.push_str(&format!(
            "{key}: effective at the {}\n",
            when.replace('-', " ")
        ));
    }
    if changed.is_empty() {
        body.push_str("nothing changed: every value stated is the value in force\n");
    }
    if !landed.is_empty() {
        body.push_str(&format!("recorded: {}\n", landed.join(", ")));
    } else if !handle.is_open() {
        body.push_str("no segment is open, so nothing was recorded in the log\n");
    }
    Ok(plain(body))
}

/// When a change to `key` takes hold, as the `effective=` value it records.
///
/// A segment's own properties — its level and its two cadences — change at the
/// next segment, whether a rotation or a restart opens it. Where the log is
/// written and who it is attributed to — `destination`, `directory`, `instance`
/// — change at the next process start: a rotation continues in its writer's
/// directory under its writer's name and instance lock, because moving the
/// segments without the lock let a second process take the same name in the
/// new directory while this one wrote there (#904 item 8).
#[cfg(not(target_family = "wasm"))]
fn effective(key: &str) -> &'static str {
    match key {
        "destination" | "directory" | "instance" => "next-process-start",
        _ => "next-segment",
    }
}

/// One cadence argument as the [`crate::Bound`] it states, or `None` when the
/// request did not state it. The shape is not judged here — [`Patch::validate`]
/// does that, so a request and a config file are refused by one rule with one
/// message.
#[cfg(not(target_family = "wasm"))]
fn bound(inv: &Invocation<'_>, name: &str) -> Result<Option<crate::config::Bound>> {
    let Some(value) = opt(inv, name)? else {
        return Ok(None);
    };
    Ok(Some(match value.trim().parse::<i64>() {
        Ok(count) => crate::config::Bound::Count(count),
        Err(_) => crate::config::Bound::Word(value.trim().to_string()),
    }))
}

/// A resolved bound as a `from=`/`to=` value: the number, or the word an
/// operator would write to mean the same thing.
#[cfg(not(target_family = "wasm"))]
fn display_bound(value: Option<u64>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "never".to_string(),
    }
}

#[cfg(not(target_family = "wasm"))]
fn display_dir(config: &LogConfig) -> String {
    config
        .directory
        .as_ref()
        .map(|d| d.display().to_string())
        .unwrap_or_else(|| "(data home)".to_string())
}

/// `urn:log:config` — the effective configuration, and the door to change it.
#[cfg(not(target_family = "wasm"))]
pub fn config(handle: Arc<LogHandle>) -> FnEndpoint {
    FnEndpoint::new("log-config", move |inv| config_impl(&handle, inv)).with_description(
        Description::new("log-config")
            .title("The log's effective configuration")
            .summary(
                "The merged log settings for this process — level, destination, directory, \
                 instance, and the seal and rotation cadences — over built-in defaults ⊕ \
                 log.toml ⊕ {app}.log.toml, plus whether a segment is open right now. Source \
                 serves the effective config (as=text/turtle for the graph face); Sink changes \
                 it — from a layer file piped in as content, the named arguments, or both, \
                 the arguments applied over the file key by key — writes the \
                 highest-precedence layer file, and lands an always-land \
                 log:LevelChange or log:ConfigChange. Every change is RECORDED NOW and takes \
                 effect at a boundary, never inside a segment: the level and the seal and \
                 rotation cadences at the NEXT SEGMENT (a rotation or a process start), \
                 destination, directory and instance at the NEXT PROCESS START. A segment has \
                 exactly one level and one cadence for its whole life, which is what lets a \
                 verifier reason per sealed segment. A level the vocabulary does not define \
                 is refused, and the refusal lands as log:LevelChangeRejected.",
            )
            .verb(Verb::Meta)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("the effective config, and whether a segment is open")
                    .requires(CAP_READ)
                    .input(
                        ArgSpec::new("as")
                            .summary("the face: TOML by default, or the skolemized graph")
                            .class(XSD_STRING)
                            .one_of([TEXT_PLAIN, TURTLE])
                            .default_value(TEXT_PLAIN),
                    )
                    .output(TEXT_PLAIN)
                    .output(TURTLE),
            )
            .action(
                ActionSpec::new(Verb::Sink)
                    .summary(
                        "change the config: writes the layer file and lands an always-land entry",
                    )
                    .requires(CAP_CONFIG)
                    .input(
                        ArgSpec::new("content")
                            .summary(
                                "a layer file — the TOML log.toml holds, where a pipe or a \
                                 sink's body lands; judged whole, as a config file is, and the \
                                 named arguments below are applied over it key by key",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("level")
                            .summary(
                                "the new level — a name (info), a log: CURIE, or an absolute IRI",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("destination")
                            .summary("where lines go")
                            .class(XSD_STRING)
                            .one_of(["off", "console", "file"])
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("directory")
                            .summary("where segment files land")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("instance")
                            .summary("the instance name this process is attributed to")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("seal_every_entries")
                            .summary(
                                "seal after this many entries — a positive integer, or \"never\" \
                                 to disable this trigger ([seal] every_entries)",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("seal_every_millis")
                            .summary(
                                "seal after this many milliseconds — a positive integer, or \
                                 \"never\" ([seal] every_millis)",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("rotation_max_entries")
                            .summary(
                                "roll over at this many entries — a positive integer, or \
                                 \"never\" ([rotation] max_entries)",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("rotation_max_age_millis")
                            .summary(
                                "roll over at this age in milliseconds — a positive integer, or \
                                 \"never\" ([rotation] max_age_millis)",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .output(TEXT_PLAIN),
            ),
    )
}

/// The module's space, over the built-in vocabulary.
///
/// **Binding starts nothing.** The handle decides whether this process logs,
/// and it is closed until a host opens it.
pub fn space(handle: Arc<LogHandle>) -> EndpointSpace {
    space_with_vocabulary(handle, Vocabulary::shared_builtin())
}

/// The module's space, over a vocabulary the host assembled.
///
/// `vocabulary` is the transreptor's term table, and it is a parameter for the
/// reason the table is data at all: a host that has loaded a module's own
/// `rdfs:subClassOf` extension transrepts that module's entry classes correctly,
/// and its graph did not come from an `include_str!`.
///
/// ## ★ The binding order is load-bearing
///
/// `urn:log:{segment}` is a TEMPLATE, and a template over `urn:log:` matches
/// every IRI in this space — `urn:log:write` included. The first grammar that
/// matches wins, so **every exact IRI is bound before it and the template is
/// bound last**. `urn:log:verify` is the case that proved it: below the template
/// the request resolves as a segment named `verify` and the failure is `no
/// segment <urn:log:verify>` rather than an unbound IRI — an error that says
/// nothing about what actually went wrong, which is why there is a test.
///
/// On wasm the config, segment and listing endpoints are absent rather than
/// present-and-failing: an action in the manifold that cannot succeed is worse
/// than one that is not offered, because an agent will select it. The
/// transreptor is pure and binds everywhere — a browser host that received a
/// segment over the wire can still turn it into a graph.
#[allow(clippy::let_and_return)] // three bindings are cfg'd out on wasm
pub fn space_with_vocabulary(handle: Arc<LogHandle>, vocabulary: Arc<Vocabulary>) -> EndpointSpace {
    let space = EndpointSpace::new()
        .bind(Exact::new(WRITE_IRI), write(handle.clone()))
        .bind(
            Exact::new(TRANSREPT_IRI),
            TransreptEndpoint::new(vocabulary.clone()),
        );
    #[cfg(not(target_family = "wasm"))]
    let space = space
        .bind(Exact::new(CONFIG_IRI), config(handle.clone()))
        .bind(
            Exact::new(SEGMENTS_IRI),
            SegmentsEndpoint::new(handle.clone()),
        )
        .bind(
            Exact::new(crate::retention::RETENTION_IRI),
            crate::retention::RetentionEndpoint::new(handle.clone()),
        )
        // ABOVE the template. Below it this is a segment named `verify`.
        .bind(
            Exact::new(VERIFY_IRI),
            VerifyEndpoint::new(handle.clone(), vocabulary.clone()),
        )
        // ABOVE the segment template too, which would read a trail's IRI as a
        // segment named `session:…`.
        .bind(
            UriTemplate::parse(SESSION_TEMPLATE).expect("SESSION_TEMPLATE is a valid template"),
            SessionTrailEndpoint::new(
                handle.clone(),
                vocabulary.clone(),
                Arc::new(ikigai_core::SystemClock),
            ),
        )
        // LAST. See the note above: this template matches every IRI in the space.
        .bind(
            UriTemplate::parse(SEGMENT_TEMPLATE).expect("SEGMENT_TEMPLATE is a valid template"),
            SegmentEndpoint::new(handle, vocabulary),
        );
    space
}
