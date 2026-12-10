//! A recorded trace as a resource: `urn:log:trace` and the names under it.
//!
//! The kernel can trace one resolution ([`Kernel::issue_traced`]) and, before
//! this module, nothing kept the result. [`TraceRecorder`] keeps it: a bounded
//! store in memory for a host that keeps no log on disk, and, for a host that
//! does, a reader of the `trace=` lines a [`crate::LogTracer::with_trace`]
//! wrote ([`TraceRecorder::with_log`]), both behind the same names.
//!
//! | Name | Verb | Floor | Answer |
//! |---|---|---|---|
//! | `urn:log:trace` | Source | none (owner rule) | the traces the caller may read, newest first |
//! | `urn:log:trace` | Sink, `target=`, `verb=` | [`CAP_TRACE_RECORD`] | resolves under the caller's capability, records, answers the id |
//! | `urn:log:trace:id:{id}` | Source | none (owner rule) | one trace: outline, PROV-O Turtle, JSON |
//! | `urn:log:trace:id:{id}:span:{n}` | Source | none (owner rule) | one span |
//! | `urn:log:trace:target:{iri}` | Source | none (owner rule) | the traces whose root resolved `iri` |
//! | `urn:log:trace:principal:{p}` | Source | [`CAP_TRACE_READ`] | the traces `p` recorded |
//! | `urn:log:trace:diff` | Source, `a=`, `b=` | none (owner rule) | the difference of two traces, from `urn:rdf:diff` |
//!
//! ## Recording is asked for, per request
//!
//! Nothing here installs a tracer. A host records one resolution by calling
//! [`TraceRecorder::record`] instead of `Kernel::issue`, or a caller asks for it
//! with the Sink on `urn:log:trace`; every other resolution costs what it cost
//! before. Measured in a release build (`tests/trace_cost.rs`, method there):
//! a three-span resolution took 3.46 µs unrecorded and 7.37 µs recorded on an
//! 11th Gen Intel Core i7-11800H, 3.91 µs more, about 1.3 µs a span.
//!
//! ```
//! use std::sync::Arc;
//! use futures::executor::block_on;
//! use ikigai_core::{Capability, EndpointSpace, Exact, FnEndpoint, Iri, Kernel, ReprType,
//!     Representation, Request, Verb};
//! use ikigai_log::{trace_space, TraceRecorder};
//!
//! // The seed is the host's: from the OS, getrandom or the browser.
//! let recorder = Arc::new(TraceRecorder::new([7; 32]));
//! let space = trace_space(recorder.clone()).bind(
//!     Exact::new("urn:example:hello"),
//!     FnEndpoint::new("hello", |_| {
//!         Ok(Representation::new(ReprType::new("text/plain"), b"hi".to_vec()))
//!     }),
//! );
//! let kernel = Arc::new(Kernel::new(Arc::new(space)));
//! recorder.attach(&kernel);
//! let hello = Request::new(Verb::Source, Iri::parse("urn:example:hello").unwrap());
//! let (id, answer) = block_on(recorder.record(&kernel, hello, &Capability::root(), None));
//! assert!(answer.is_ok());
//!
//! let outline = Request::new(
//!     Verb::Source,
//!     Iri::parse(&format!("urn:log:trace:id:{id}")).unwrap(),
//! );
//! let outline = block_on(kernel.issue(outline, &Capability::root())).unwrap();
//! let outline = String::from_utf8(outline.bytes.to_vec()).unwrap();
//! assert!(outline.contains("span 0 depth 0: urn:example:hello"), "{outline}");
//! ```
//!
//! ## What is never recorded
//!
//! Argument values, representation bytes and error messages. A [`TraceEvent`]
//! carries none of them except through an endpoint's free-text notes, so only
//! notes under the keys in [`KEPT_NOTE_KEYS`] are kept: the keys the kernel
//! defines, plus `verb` and `depends-on`. The filter is by KEY: any endpoint
//! may write a note under a kept key (`Invocation::trace_note`), so a kept
//! value is not proof the kernel wrote it. It is escaped wherever it is shown,
//! and what a span's status says is computed from the whole event before any
//! note is dropped, taking the LAST note under each kernel key (the kernel
//! appends its own after the endpoint's). Notes under any other key are counted
//! and dropped. The root span keeps the request's argument NAMES and one keyed
//! digest over names and values; a sub-request's arguments are not reported to
//! a tracer at all ([`TraceEvent`] has no field for them).
//!
//! ## Bounds refuse or say so
//!
//! * A full recorder drops whole traces, oldest first, and the set says how
//!   many it dropped (to a reader of every trace).
//! * A trace that reaches its span bound or its byte bound stops recording and
//!   says, in words, that it is incomplete and how many spans it did not keep.
//!   Spans arrive as they finish, leaf first, so the spans kept are the first
//!   to finish and the root is usually the one lost: the outline says "root not
//!   recorded" and states an orphan's depth as unknown.
//! * Worst case held in memory, at the defaults: [`DEFAULT_MAX_TRACES`] traces
//!   of at most [`DEFAULT_MAX_TRACE_BYTES`] accounted bytes each, so
//!   256 × 262,144 = 67,108,864 bytes (64 MiB). A span is accounted as
//!   [`SPAN_OVERHEAD_BYTES`] plus the length of every string it keeps. That is
//!   true because every string is bounded where it is kept: a note value or
//!   status string is cut at [`MAX_KEPT_VALUE_BYTES`] (512) bytes with `…`, and
//!   a scope is counted whole. (Before this bound, 200 sub-requests each noting
//!   a 1 MiB value held 202 MB against 261,791 accounted bytes.)
//!
//! ## Who reads
//!
//! A caller reads the traces it recorded: the owner is the principal its
//! capability carried when it recorded. A holder of [`CAP_TRACE_READ`] (or
//! root) reads any. A caller with no principal records traces only a reader of
//! every trace can read. A span is shown only to a reader that holds every
//! scope it ran under ([`RecordedSpan::readable_by`]); the rest are withheld,
//! and every answer says how many.
//!
//! ## The faces
//!
//! `urn:log:trace:id:{id}` answers `text/plain` (an outline, one span per line,
//! the accessible face), `text/turtle` (PROV-O) and `application/json`. A
//! trace kept in memory is recorded once and never rewritten, so its Turtle
//! face is a function of the trace and the reader alone and is answered
//! cacheable (the kernel's cache keys on the reader's capability). A trace read
//! back from disk is not: its lines may still be arriving.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use async_trait::async_trait;
use ikigai_core::{
    is_deny_scope, ActionSpec, ArgRef, ArgSpec, Capability, Description, Endpoint, Error,
    FailureClass, Invocation, Iri, Kernel, Representation, Request, Result, TraceEvent, Tracer,
    Verb, ALIAS_MISS_NOTE, ALIAS_NOTE, ANSWERED_NOTE, DENIED_NOTE, DEPTH_NOTE, FAILED_NOTE,
    LIMITED_NOTE, SCOPE_MISS_NOTE, SCOPE_NOTE, SEALED_NOTE, UNCACHED_NOTE,
};
use oxrdf::{Literal, NamedNode, Triple};
use oxrdfio::{RdfFormat, RdfSerializer};
use sha2::{Digest, Sha256};

use crate::line::{shown, Timestamp};
use crate::tracer::class_for;
use crate::vocabulary::{
    Vocabulary, CACHE_HIT_CLASS, CAPABILITY_DENIED_CLASS, LOG_NS, PROV_NS, RESOLUTION_CLASS,
};

/// The set of recorded traces the caller may read; its Sink records one.
pub const TRACE_IRI: &str = "urn:log:trace";
/// The prefix of one recorded trace: `urn:log:trace:id:{id}`.
pub const TRACE_ID_PREFIX: &str = "urn:log:trace:id:";
/// The template bound for one trace.
pub const TRACE_ID_TEMPLATE: &str = "urn:log:trace:id:{id}";
/// The template bound for one span of a trace, ABOVE [`TRACE_ID_TEMPLATE`].
pub const TRACE_SPAN_TEMPLATE: &str = "urn:log:trace:id:{id}:span:{n}";
/// The partition of the set by root target.
pub const TRACE_TARGET_TEMPLATE: &str = "urn:log:trace:target:{iri}";
/// The partition of the set by the principal that recorded.
pub const TRACE_PRINCIPAL_TEMPLATE: &str = "urn:log:trace:principal:{p}";
/// The difference of two traces.
pub const TRACE_DIFF_IRI: &str = "urn:log:trace:diff";
/// The capability that reads every recorded trace, not only the caller's own.
pub const CAP_TRACE_READ: &str = "urn:cap:log:trace:read";
/// The capability the Sink on `urn:log:trace` requires: recording fills a
/// shared, bounded store, and a full store drops other callers' traces.
pub const CAP_TRACE_RECORD: &str = "urn:cap:log:trace:record";
/// The trace note naming the verb a span ran (added by a later ikigai-core).
pub const VERB_NOTE: &str = "verb";
/// The trace note naming a resource a span's result depends on.
pub const DEPENDS_ON_NOTE: &str = "depends-on";
/// The trace note saying more `depends-on` names existed than were sent.
pub const DEPENDS_ON_MORE_NOTE: &str = "depends-on-more";

/// Default bound on traces kept by a [`TraceRecorder`].
pub const DEFAULT_MAX_TRACES: usize = 256;
/// Default bound on spans per trace.
pub const DEFAULT_MAX_SPANS: usize = 1024;
/// Default bound on the accounted bytes of one trace (256 KiB).
pub const DEFAULT_MAX_TRACE_BYTES: usize = 256 * 1024;
/// What one span costs in the byte accounting before its strings.
pub const SPAN_OVERHEAD_BYTES: usize = 256;
/// Bound on kept notes per span; the earlier ones past it are counted, never
/// silently lost. The kernel's own notes come last, so they are the ones kept.
pub const MAX_NOTES_PER_SPAN: usize = 16;
/// Bound on one value as it is PRINTED in the outline and the set. A longer one
/// is shown cut at a character boundary, ending with `…`, and the line says
/// so. The JSON and Turtle faces write what is kept, which
/// [`MAX_KEPT_VALUE_BYTES`] has already bounded; scopes are never cut.
pub const MAX_VALUE_BYTES: usize = 512;
/// Bound on one note value or status string as KEPT. A longer one is kept cut
/// at a character boundary, ending with `…`, so that what a span holds, and
/// therefore the byte bound, is true whatever an endpoint wrote. Scopes are
/// never cut: they are compared whole.
pub const MAX_KEPT_VALUE_BYTES: usize = MAX_VALUE_BYTES;
/// Bound on scopes PRINTED per span; every scope is kept and checked.
pub const MAX_SCOPES_SHOWN: usize = 16;
/// Bound on recordings the Sink runs at once: a target that records itself
/// through another name stops here rather than recursing without end.
pub const MAX_SINK_IN_FLIGHT: usize = 8;

const TEXT_PLAIN: &str = "text/plain";
const TURTLE: &str = "text/turtle";
const JSON: &str = "application/json";
const XSD: &str = "http://www.w3.org/2001/XMLSchema#";
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
const XSD_ANY_URI: &str = "http://www.w3.org/2001/XMLSchema#anyURI";
const RDFS_RESOURCE: &str = "http://www.w3.org/2000/01/rdf-schema#Resource";

/// The note KEYS kept on a span (see the module docs).
pub const KEPT_NOTE_KEYS: [&str; 14] = [
    DENIED_NOTE,
    DEPTH_NOTE,
    FAILED_NOTE,
    ALIAS_NOTE,
    ALIAS_MISS_NOTE,
    SCOPE_NOTE,
    SCOPE_MISS_NOTE,
    LIMITED_NOTE,
    ANSWERED_NOTE,
    SEALED_NOTE,
    UNCACHED_NOTE,
    VERB_NOTE,
    DEPENDS_ON_NOTE,
    DEPENDS_ON_MORE_NOTE,
];

/// A value as kept: whole, or cut at [`MAX_KEPT_VALUE_BYTES`] with `…`.
fn kept(value: &str) -> String {
    if value.len() <= MAX_KEPT_VALUE_BYTES {
        return value.to_string();
    }
    let mut end = MAX_KEPT_VALUE_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

/// A value as printed: whole, or cut at [`MAX_VALUE_BYTES`] with `…`; the
/// flag says whether it was cut.
fn printed(value: &str) -> (String, bool) {
    if value.len() <= MAX_VALUE_BYTES {
        return (shown(value).to_string(), false);
    }
    let mut end = MAX_VALUE_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    (format!("{}…", shown(&value[..end])), true)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// What happened in one span, decided from the whole event when it arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpanStatus {
    /// The kernel's capability floor refused it, lacking this scope.
    Denied(String),
    /// Refused for nesting past the kernel's depth budget, at this depth.
    DepthRefused(String),
    /// Not resolved, under this kernel note key.
    NotResolved(String),
    /// The endpoint ran and failed with this error kind.
    Failed(String),
    /// The representation cache served it.
    Cached,
    /// Computed and not stored, for this reason.
    Uncached(String),
    /// Computed (and stored, or the kernel gave no reason it was not).
    Computed,
}

impl SpanStatus {
    fn from_event(event: &TraceEvent) -> SpanStatus {
        // The LAST note under a key is the kernel's: it appends its own after
        // the endpoint's (core `Kernel::issue_answer`), and a denial or a depth
        // refusal never entered an endpoint at all.
        let last = |key: &str| {
            event
                .notes
                .iter()
                .rev()
                .find(|(k, _)| k == key)
                .map(|(_, v)| kept(v))
        };
        if let Some(scope) = last(DENIED_NOTE) {
            return SpanStatus::Denied(scope);
        }
        if let Some(depth) = last(DEPTH_NOTE) {
            return SpanStatus::DepthRefused(depth);
        }
        for key in [LIMITED_NOTE, ALIAS_MISS_NOTE, SCOPE_MISS_NOTE, SEALED_NOTE] {
            if last(key).is_some() {
                return SpanStatus::NotResolved(key.to_string());
            }
        }
        if let Some(kind) = last(FAILED_NOTE) {
            return SpanStatus::Failed(kind);
        }
        if event.cache_hit {
            return SpanStatus::Cached;
        }
        match last(UNCACHED_NOTE) {
            Some(reason) => SpanStatus::Uncached(reason),
            None => SpanStatus::Computed,
        }
    }

    fn held_bytes(&self) -> usize {
        match self {
            SpanStatus::Denied(s)
            | SpanStatus::DepthRefused(s)
            | SpanStatus::NotResolved(s)
            | SpanStatus::Failed(s)
            | SpanStatus::Uncached(s) => s.len(),
            SpanStatus::Cached | SpanStatus::Computed => 0,
        }
    }

    /// The status in words, every value escaped and bounded as printed.
    pub fn words(&self) -> String {
        match self {
            SpanStatus::Denied(scope) => format!("denied, lacking {}", printed(scope).0),
            SpanStatus::DepthRefused(d) => format!("refused at depth {}", printed(d).0),
            SpanStatus::NotResolved(key) => format!("not resolved ({key})"),
            SpanStatus::Failed(kind) => format!("failed ({})", printed(kind).0),
            SpanStatus::Cached => "cached".to_string(),
            SpanStatus::Uncached(reason) => format!("uncached ({})", printed(reason).0),
            SpanStatus::Computed => "computed".to_string(),
        }
    }
}

/// The root request's arguments as kept: names, and one digest.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArgumentsSeen {
    /// The argument names, sorted.
    pub names: Vec<String>,
    /// `sha256:` over the names and values, keyed by the recorder's seed: two
    /// recordings in one recorder with the same arguments carry the same
    /// digest, and the digest of a short value cannot be looked up elsewhere.
    pub digest: String,
}

/// One span of a recorded trace.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordedSpan {
    /// The span id, unique within the trace.
    pub span: u64,
    /// The span that issued this one; `None` for the root.
    pub parent: Option<u64>,
    /// The target IRI resolved, whole.
    pub target: String,
    /// When it started, in milliseconds since the epoch, if the kernel had a clock.
    pub started_ms: Option<u64>,
    /// How long it ran, in milliseconds; `None` for a span that never ran.
    pub duration_ms: Option<u64>,
    /// Whether the representation cache served it.
    pub cache_hit: bool,
    /// Every scope it ran under; `None` is full authority.
    pub capability: Option<Vec<String>>,
    /// The kept notes (see the module docs), in the order the kernel gave them.
    pub notes: Vec<(String, String)>,
    /// Notes under a kept key that were past [`MAX_NOTES_PER_SPAN`].
    pub notes_dropped: u32,
    /// Notes under a key that is not kept.
    pub notes_unkept: u32,
    /// What happened, decided from the whole event.
    pub status: SpanStatus,
    /// The log class this span is, as [`class_for`] decides it.
    pub class: String,
    /// The request's argument names and digest: the root span of a recording
    /// only, since a tracer is told nothing of a sub-request's arguments.
    pub arguments: Option<ArgumentsSeen>,
}

impl RecordedSpan {
    /// The span an event describes, keeping what the module docs say is kept.
    pub fn from_event(event: &TraceEvent) -> RecordedSpan {
        let duration_ms = match (event.started, event.ended) {
            (Some(s), Some(e)) => Some(e.as_millis().saturating_sub(s.as_millis())),
            _ => None,
        };
        let mut keep: Vec<(String, String)> = Vec::new();
        let mut unkept = 0;
        for (k, v) in &event.notes {
            if KEPT_NOTE_KEYS.contains(&k.as_str()) {
                keep.push((k.clone(), kept(v)));
            } else {
                unkept += 1;
            }
        }
        // Keep the LAST notes: the kernel's own come after the endpoint's.
        let dropped = keep.len().saturating_sub(MAX_NOTES_PER_SPAN);
        let notes = keep.split_off(dropped);
        RecordedSpan {
            span: event.span,
            parent: event.parent,
            target: event.target.clone(),
            started_ms: event.started.map(|t| t.as_millis()),
            duration_ms,
            cache_hit: event.cache_hit,
            capability: event.capability.clone(),
            notes,
            notes_dropped: dropped as u32,
            notes_unkept: unkept,
            status: SpanStatus::from_event(event),
            class: class_for(event).to_string(),
            arguments: None,
        }
    }

    /// What this span costs in the byte accounting.
    pub fn accounted_bytes(&self) -> usize {
        SPAN_OVERHEAD_BYTES
            + self.target.len()
            + self.class.len()
            + self
                .capability
                .iter()
                .flatten()
                .map(|s| s.len() + 24)
                .sum::<usize>()
            + self
                .notes
                .iter()
                .map(|(k, v)| k.len() + v.len() + 48)
                .sum::<usize>()
            // The status holds a string of its own (the last note under a
            // kernel key), kept apart from `notes`.
            + self.status.held_bytes()
            + self.arguments.as_ref().map_or(0, |a| {
                a.digest.len() + a.names.iter().map(|n| n.len() + 24).sum::<usize>()
            })
    }

    fn note(&self, key: &str) -> Option<&str> {
        self.notes
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// The verb the span ran, when a `verb` note was given.
    pub fn verb(&self) -> Option<&str> {
        self.note(VERB_NOTE)
    }

    /// Every name the span's result depends on, when `depends-on` notes were given.
    pub fn depends_on(&self) -> impl Iterator<Item = &str> {
        self.notes
            .iter()
            .filter(|(k, _)| k == DEPENDS_ON_NOTE)
            .map(|(_, v)| v.as_str())
    }

    /// What happened, in words: `cached`, `uncached (reason)`, `computed`,
    /// `denied, lacking …`, `failed (kind)`, `not resolved (…)`.
    pub fn status(&self) -> String {
        self.status.words()
    }

    /// Whether `reader` holds every scope this span ran under. A scope is held
    /// when the reader's capability grants it, or, for an EXCLUSION scope
    /// (`…:-…`, which [`Capability::allows`] never grants), when the reader
    /// carries the same exclusion: it ran under the same limit. Every scope the
    /// span ran under is checked, however many there are and however long.
    pub fn readable_by(&self, reader: &Capability) -> bool {
        if reader.is_root() {
            return true;
        }
        let held = reader.scopes();
        match &self.capability {
            // A span that ran under no scope at all, like the root's own, is for
            // the root alone, in memory and read back from the log alike.
            None => false,
            Some(scopes) if scopes.is_empty() => false,
            Some(scopes) => scopes.iter().all(|s| {
                reader.allows(s) || (is_deny_scope(s) && held.is_some_and(|h| h.contains(s)))
            }),
        }
    }
}

/// Which bound stopped a trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TraceBound {
    /// The span bound.
    Spans(usize),
    /// The byte bound.
    Bytes(usize),
}

/// Where a recorded trace was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Origin {
    /// Recorded in this process and kept in memory.
    Memory,
    /// Read back from the `trace=` lines of the log on disk.
    Log,
}

/// One recorded trace: recorded once, never rewritten.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordedTrace {
    /// The id, as it appears in `urn:log:trace:id:{id}` and `trace=`.
    pub id: String,
    /// The principal that recorded it, if its capability named one.
    pub owner: Option<String>,
    /// The spans, in the order the kernel reported them.
    pub spans: Vec<RecordedSpan>,
    /// The bound that stopped the trace, if one did.
    pub incomplete: Option<TraceBound>,
    /// How many spans arrived past the bound.
    pub spans_past_bound: u64,
    /// `ok` or the error kind the resolution answered; never its message.
    pub outcome: String,
    /// Where this trace was read from.
    pub origin: Origin,
    /// Lines carrying this trace's id that were left out on read-back: their
    /// own columns were out of order, or they named no span.
    pub lines_left_out: u64,
    /// What the read-back of the log did not read; whole for a trace held in
    /// memory.
    pub log_scan: LogScan,
}

/// What a read-back of the log on disk did not read. A trace or a set read
/// from a log that was not read whole says so in every face: a trace whose
/// lines lie past what was read is shorter, or absent, and nothing else would
/// tell.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LogScan {
    /// Segments not read because the scan had reached its total bound
    /// ([`crate::segments::MAX_VERIFY_BYTES`], 64 MiB).
    pub segments_past_scan_bound: usize,
    /// Their size in bytes.
    pub bytes_past_scan_bound: u64,
    /// Segments not read because each is over the 16 MiB segment bound.
    pub segments_too_large: usize,
    /// Their size in bytes.
    pub bytes_too_large: u64,
    /// Segments that could not be read: not readable, not UTF-8, or no header.
    pub segments_unreadable: usize,
    /// Lines carrying `trace=` that do not parse as an entry, so no trace
    /// can be named for them.
    pub lines_unreadable: usize,
    /// Segments whose last line has no newline: a line cut by a crash, left
    /// out of every trace whatever it says, since it may be cut anywhere.
    pub lines_torn: usize,
    /// Segment files cut inside their header (a crash, or a read while the
    /// file is being made): there is no trace to read from them.
    pub headers_cut: usize,
    /// The log on disk was not read for this caller: it changed since it was
    /// last read, and reading it needs a principal (whose own traces it
    /// reads), `urn:cap:log:trace:record` or `urn:cap:log:trace:read`.
    pub not_read_for_caller: bool,
    /// The total bound in force for this scan, in bytes; 0 when no scan was
    /// made (the 64 MiB constant is then the one said).
    pub scan_bound: usize,
    /// Traces on disk the set did not list: it lists the newest it may, at
    /// most the recorder's trace bound of them. Each can still be read by its
    /// id. Said by the set's faces, not by [`LogScan::words`].
    pub traces_not_listed: usize,
}

impl LogScan {
    /// Whether the log was read whole.
    pub fn is_whole(&self) -> bool {
        self.segments_past_scan_bound == 0
            && self.segments_too_large == 0
            && self.segments_unreadable == 0
            && self.lines_unreadable == 0
            && self.lines_torn == 0
            && self.headers_cut == 0
            && !self.not_read_for_caller
    }

    /// One sentence per thing not read; empty when the log was read whole.
    pub fn words(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.not_read_for_caller {
            out.push(
                "the log on disk was not read for you: reading it needs a principal, \
                 urn:cap:log:trace:record or urn:cap:log:trace:read"
                    .to_string(),
            );
        }
        if self.segments_past_scan_bound > 0 {
            out.push(format!(
                "the log was not read whole: the read-back stops at {} bytes of segments, and \
                 {} ({}) past that were not read",
                if self.scan_bound == 0 {
                    SCAN_BOUND_BYTES
                } else {
                    self.scan_bound
                },
                plural(self.segments_past_scan_bound, "segment", "segments"),
                plural(self.bytes_past_scan_bound as usize, "byte", "bytes"),
            ));
        }
        if self.segments_too_large > 0 {
            out.push(format!(
                "the log was not read whole: {} ({}) over the bound of {} bytes for one \
                 segment were not read",
                plural(self.segments_too_large, "segment", "segments"),
                plural(self.bytes_too_large as usize, "byte", "bytes"),
                SEGMENT_BOUND_BYTES,
            ));
        }
        if self.segments_unreadable > 0 {
            out.push(format!(
                "the log was not read whole: {} could not be read (unreadable, not UTF-8, \
                 or with no header)",
                plural(self.segments_unreadable, "segment", "segments"),
            ));
        }
        if self.lines_unreadable > 0 {
            out.push(format!(
                "{} carrying a trace id did not parse and {} left out of every trace",
                plural(self.lines_unreadable, "line", "lines"),
                if self.lines_unreadable == 1 {
                    "was"
                } else {
                    "were"
                },
            ));
        }
        if self.lines_torn > 0 {
            out.push(if self.lines_torn == 1 {
                "1 torn line at the end of a segment was left out".to_string()
            } else {
                format!(
                    "{} torn lines, one at the end of each of that many segments, were left out",
                    self.lines_torn
                )
            });
        }
        if self.headers_cut > 0 {
            out.push(format!(
                "{} cut inside {} header, with nothing of it to read, was left out",
                plural(self.headers_cut, "segment", "segments"),
                if self.headers_cut == 1 {
                    "its"
                } else {
                    "their"
                }
            ));
        }
        out
    }
}

/// The total bytes of segments a read-back reads (64 MiB).
const SCAN_BOUND_BYTES: usize = 64 * 1024 * 1024;
/// The bound on one segment a read-back reads (16 MiB).
const SEGMENT_BOUND_BYTES: usize = crate::segments::MAX_SEGMENT_BYTES;

/// The spans a reader may see, in tree order, with each one's depth.
pub struct View<'a> {
    /// `(depth, span)`, parent before children, siblings by span id. The depth
    /// is `None` for a span whose parent was not recorded.
    pub shown: Vec<(Option<usize>, &'a RecordedSpan)>,
    /// How many spans of the whole trace were withheld from this reader;
    /// `None` for a one-span answer, which cannot say.
    pub withheld: Option<usize>,
}

impl RecordedTrace {
    /// A trace assembled by a host (a peer's, a test's), for
    /// [`TraceRecorder::insert`].
    pub fn new(id: impl Into<String>, owner: Option<String>, spans: Vec<RecordedSpan>) -> Self {
        RecordedTrace {
            id: id.into(),
            owner,
            spans,
            incomplete: None,
            spans_past_bound: 0,
            outcome: "ok".to_string(),
            origin: Origin::Memory,
            lines_left_out: 0,
            log_scan: LogScan::default(),
        }
    }

    /// The trace's IRI.
    pub fn iri(&self) -> String {
        format!("{TRACE_ID_PREFIX}{}", self.id)
    }

    /// The root span: the one with no parent, if it was recorded.
    pub fn root(&self) -> Option<&RecordedSpan> {
        self.spans.iter().find(|s| s.parent.is_none())
    }

    /// The earliest start, in milliseconds since the epoch.
    pub fn started_ms(&self) -> Option<u64> {
        self.spans.iter().filter_map(|s| s.started_ms).min()
    }

    /// The root span's duration.
    pub fn duration_ms(&self) -> Option<u64> {
        self.root().and_then(|r| r.duration_ms)
    }

    /// Every span in tree order with its depth: linear in the span count.
    fn ordered(&self) -> Vec<(Option<usize>, &RecordedSpan)> {
        let ids: HashSet<u64> = self.spans.iter().map(|s| s.span).collect();
        let mut children: HashMap<u64, Vec<&RecordedSpan>> = HashMap::new();
        let mut tops = Vec::new();
        for s in &self.spans {
            match s.parent {
                Some(p) if ids.contains(&p) => children.entry(p).or_default().push(s),
                _ => tops.push(s),
            }
        }
        tops.sort_by_key(|s| s.span);
        for list in children.values_mut() {
            list.sort_by_key(|s| s.span);
        }
        let mut out = Vec::with_capacity(self.spans.len());
        let mut seen = HashSet::new();
        // An orphan (its parent past the bound) heads its own subtree, and its
        // depth, and its descendants', is not known.
        let mut stack: Vec<(Option<usize>, &RecordedSpan)> = tops
            .into_iter()
            .rev()
            .map(|s| (if s.parent.is_none() { Some(0) } else { None }, s))
            .collect();
        while let Some((depth, span)) = stack.pop() {
            if !seen.insert(span.span) {
                continue;
            }
            out.push((depth, span));
            if let Some(kids) = children.get(&span.span) {
                stack.extend(kids.iter().rev().map(|c| (depth.map(|d| d + 1), *c)));
            }
        }
        out
    }

    /// The spans `reader` may see, in tree order with depths computed over
    /// the whole trace, and how many were withheld.
    pub fn view(&self, reader: &Capability) -> View<'_> {
        let mut shown = Vec::new();
        let mut withheld = 0;
        for (depth, span) in self.ordered() {
            if span.readable_by(reader) {
                shown.push((depth, span));
            } else {
                withheld += 1;
            }
        }
        View {
            shown,
            withheld: Some(withheld),
        }
    }

    fn view_of(&self, reader: &Capability, only: Option<u64>) -> View<'_> {
        let mut v = self.view(reader);
        if let Some(n) = only {
            v.shown.retain(|(_, s)| s.span == n);
            v.withheld = None;
        }
        v
    }

    fn root_words(&self, reader: &Capability) -> String {
        match self.root() {
            Some(r) if r.readable_by(reader) => printed(&r.target).0,
            Some(_) => "withheld".to_string(),
            None => "not recorded".to_string(),
        }
    }

    /// Whether this trace is shorter than what was resolved: stopped at its
    /// bound, or shortened in any way [`Self::left_out_words`] says. The ONE
    /// answer the Turtle's `log:incomplete`, the JSON's `incomplete` and the
    /// set's outline give.
    pub fn is_incomplete(&self) -> bool {
        self.incomplete.is_some() || !self.left_out_words().is_empty()
    }

    /// The JSON's `incomplete`: the bound in words when the trace stopped at
    /// it, else a sentence pointing at `leftOut` when the trace is shortened
    /// another way, else nothing.
    fn incomplete_said(&self) -> Option<String> {
        self.incomplete_words().or_else(|| {
            self.is_incomplete()
                .then(|| "incomplete: this trace is shortened, and leftOut says how".to_string())
        })
    }

    fn incomplete_words(&self) -> Option<String> {
        let bound = self.incomplete?;
        let bound = match bound {
            TraceBound::Spans(n) => plural(n, "span", "spans"),
            TraceBound::Bytes(n) => plural(n, "byte", "bytes"),
        };
        let more = self.spans_past_bound as usize;
        Some(format!(
            "incomplete: the trace reached its bound of {bound} and {} not recorded",
            if more == 1 {
                "1 more span was".to_string()
            } else {
                format!("{more} more spans were")
            }
        ))
    }

    /// Spans present in the trace that no tree places: `(duplicates, in a
    /// cycle or under one)`.
    fn unplaced(&self) -> (usize, usize) {
        let ids: HashSet<u64> = self.spans.iter().map(|s| s.span).collect();
        let duplicates = self.spans.len() - ids.len();
        (duplicates, ids.len() - self.ordered().len())
    }

    /// One sentence per way this trace is shorter than what was written,
    /// besides its own bound: lines and spans left out on assembly, and what
    /// the read-back of the log did not read. Empty when nothing was.
    pub fn left_out_words(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.lines_left_out > 0 {
            out.push(format!(
                "{} of this trace left out: {} own columns were out of order or named no span",
                plural(self.lines_left_out as usize, "line", "lines"),
                if self.lines_left_out == 1 {
                    "its"
                } else {
                    "their"
                },
            ));
        }
        let (duplicates, cycle) = self.unplaced();
        if duplicates > 0 {
            out.push(format!(
                "{} left out: {} a span id already in this trace, and of two spans with one id the one \
                 placed first in tree order is kept (siblings by span id, then by the order the \
                 lines were read), which may be the later-written line",
                plural(duplicates, "span", "spans"),
                if duplicates == 1 {
                    "it repeats"
                } else {
                    "each repeats"
                },
            ));
        }
        if cycle > 0 {
            out.push(format!(
                "{} left out: {} parent links form a cycle, so {} under no root",
                plural(cycle, "span", "spans"),
                if cycle == 1 { "its" } else { "their" },
                if cycle == 1 { "it hangs" } else { "they hang" },
            ));
        }
        if self.origin == Origin::Log && self.root().is_none() {
            out.push(
                "incomplete: the root span was not read back from the log, so this trace is \
                 shortened and its outcome is unknown (it was cut at its bound, or its root \
                 line was never written or is not in the log read)"
                    .to_string(),
            );
        }
        out.extend(self.log_scan.words());
        out
    }

    fn outline_head(&self, view: &View<'_>, reader: &Capability, out: &mut String) {
        out.push_str(&format!(
            "trace {}: {} shown, root {}, outcome {}\n",
            printed(&self.id).0,
            plural(view.shown.len(), "span", "spans"),
            self.root_words(reader),
            printed(&self.outcome).0
        ));
        if let Some(withheld) = view.withheld.filter(|w| *w > 0) {
            out.push_str(&format!(
                "{} withheld: you do not hold their scopes\n",
                plural(withheld, "span", "spans")
            ));
        }
        if let Some(words) = self.incomplete_words() {
            out.push_str(&words);
            out.push('\n');
        }
        for words in self.left_out_words() {
            out.push_str(&words);
            out.push('\n');
        }
        if self.origin == Origin::Log {
            out.push_str("read back from the log on disk\n");
        }
    }

    fn outline_span(depth: Option<usize>, span: &RecordedSpan, out: &mut String) {
        let mut cut = 0usize;
        let mut p = |v: &str| {
            let (text, was_cut) = printed(v);
            cut += usize::from(was_cut);
            text
        };
        let duration = match span.duration_ms {
            Some(ms) => format!("{ms} ms"),
            None => "did not run".to_string(),
        };
        let depth_words = match (depth, span.parent) {
            (Some(d), _) => format!("depth {d}"),
            (None, Some(parent)) => {
                format!("depth unknown (its parent, span {parent}, was not recorded)")
            }
            (None, None) => "depth unknown".to_string(),
        };
        let target = p(&span.target);
        let mut line = format!(
            "{}span {} {depth_words}: {target}, {duration}, {}",
            "  ".repeat(depth.unwrap_or(0).min(32)),
            span.span,
            span.status()
        );
        if let Some(verb) = span.verb() {
            line.push_str(&format!(", verb {}", p(verb)));
        }
        for name in span.depends_on() {
            line.push_str(&format!(", depends on {}", p(name)));
        }
        if let Some(more) = span.note(DEPENDS_ON_MORE_NOTE) {
            line.push_str(&format!(", and {} more dependencies not listed", p(more)));
        }
        if let Some(args) = &span.arguments {
            if args.names.is_empty() {
                line.push_str(&format!(", no arguments (digest {})", args.digest));
            } else {
                let names: Vec<String> = args.names.iter().map(|n| p(n)).collect();
                line.push_str(&format!(
                    ", arguments {} (digest {})",
                    names.join(" "),
                    args.digest
                ));
            }
        }
        if span.notes_dropped > 0 {
            line.push_str(&format!(
                ", {} not kept: over the bound of {MAX_NOTES_PER_SPAN}",
                plural(span.notes_dropped as usize, "earlier note", "earlier notes")
            ));
        }
        if span.notes_unkept > 0 {
            line.push_str(&format!(
                ", {} not kept: not a kept key",
                plural(span.notes_unkept as usize, "note", "notes")
            ));
        }
        if cut > 0 {
            line.push_str(&format!(
                ", {} shown cut at {MAX_VALUE_BYTES} bytes",
                plural(cut, "value", "values")
            ));
        }
        out.push_str(&line);
        out.push('\n');
    }

    /// The outline: one span per line, each stating its depth in words, its
    /// target, its duration and what happened. Indentation repeats the depth
    /// for the eye; nothing is carried by it alone. Every value is escaped as
    /// an error line escapes it, so a note holding a newline or a
    /// bidirectional control cannot forge or reorder a line.
    pub fn outline(&self, reader: &Capability) -> String {
        self.outline_of(reader, None)
    }

    fn outline_of(&self, reader: &Capability, only: Option<u64>) -> String {
        let view = self.view_of(reader, only);
        let mut out = String::new();
        self.outline_head(&view, reader, &mut out);
        for (depth, span) in &view.shown {
            Self::outline_span(*depth, span, &mut out);
        }
        out
    }

    /// The PROV-O face: one `prov:Activity` per span, each also typed by its
    /// log class; `log:invoked` (a sub-property of `prov:wasInformedBy`, parent
    /// to child, as the segment graph writes it) and `prov:wasInformedBy` for
    /// the tree; `log:hasSpan` from the trace to each span. Notes become the
    /// properties the vocabulary binds their keys to, typed by its ranges; a
    /// value that is not an IRI where the range wants one is left out.
    pub fn turtle(&self, reader: &Capability) -> String {
        self.turtle_of(reader, None)
    }

    fn turtle_of(&self, reader: &Capability, only: Option<u64>) -> String {
        serialize(&self.triples(&self.view_of(reader, only), false))
    }

    /// The time-free shape of the trace a diff compares: the same triples
    /// with the trace and its spans renamed under `urn:log:trace:diff`, and
    /// the id, the times and the durations left out, since two runs always
    /// differ in those.
    pub fn shape_turtle(&self, reader: &Capability) -> String {
        serialize(&self.triples(&self.view(reader), true))
    }

    fn triples(&self, view: &View<'_>, shape: bool) -> Vec<Triple> {
        let vocab = Vocabulary::builtin();
        let log = |l: &str| NamedNode::new_unchecked(format!("{LOG_NS}{l}"));
        let prov = |l: &str| NamedNode::new_unchecked(format!("{PROV_NS}{l}"));
        let rdf_type = NamedNode::new_unchecked("http://www.w3.org/1999/02/22-rdf-syntax-ns#type");
        let int = |n: u64| Literal::new_typed_literal(n.to_string(), oxrdf::vocab::xsd::INTEGER);
        let time = |ms: u64| {
            Literal::new_typed_literal(
                Timestamp::from_millis(ms).render(),
                oxrdf::vocab::xsd::DATE_TIME,
            )
        };
        let base = if shape {
            TRACE_DIFF_IRI.to_string()
        } else {
            self.iri()
        };
        let trace = NamedNode::new_unchecked(base.clone());
        let span_iri = |n: u64| NamedNode::new_unchecked(format!("{base}:span:{n}"));
        let left_out = self.left_out_words();
        let mut out = vec![
            Triple::new(trace.clone(), rdf_type.clone(), log("Trace")),
            Triple::new(
                trace.clone(),
                log("incomplete"),
                Literal::from(self.is_incomplete()),
            ),
            Triple::new(
                trace.clone(),
                log("traceOutcome"),
                Literal::new_simple_literal(&self.outcome),
            ),
        ];
        if let Some(withheld) = view.withheld {
            out.push(Triple::new(
                trace.clone(),
                log("withheldSpans"),
                int(withheld as u64),
            ));
        }
        if let Some(words) = self.incomplete_words() {
            out.push(Triple::new(
                trace.clone(),
                log("leftOut"),
                Literal::new_simple_literal(words),
            ));
        }
        for words in &left_out {
            out.push(Triple::new(
                trace.clone(),
                log("leftOut"),
                Literal::new_simple_literal(words),
            ));
        }
        let shown_ids: HashSet<u64> = view.shown.iter().map(|(_, s)| s.span).collect();
        for (_, span) in &view.shown {
            let s = span_iri(span.span);
            out.push(Triple::new(trace.clone(), log("hasSpan"), s.clone()));
            out.push(Triple::new(s.clone(), rdf_type.clone(), prov("Activity")));
            if let Ok(class) = NamedNode::new(&span.class) {
                out.push(Triple::new(s.clone(), rdf_type.clone(), class));
            }
            if !shape {
                out.push(Triple::new(
                    s.clone(),
                    log("traceId"),
                    Literal::new_simple_literal(&self.id),
                ));
            }
            out.push(Triple::new(s.clone(), log("span"), int(span.span)));
            let ran = span.class == RESOLUTION_CLASS || span.class == CACHE_HIT_CLASS;
            if let Ok(target) = NamedNode::new(&span.target) {
                out.push(Triple::new(
                    s.clone(),
                    log(if ran { "resolved" } else { "refused" }),
                    target,
                ));
            }
            if let Some(parent) = span.parent {
                out.push(Triple::new(s.clone(), log("parentSpan"), int(parent)));
                if shown_ids.contains(&parent) {
                    let p = span_iri(parent);
                    out.push(Triple::new(p.clone(), log("invoked"), s.clone()));
                    out.push(Triple::new(p, prov("wasInformedBy"), s.clone()));
                }
            }
            if !shape {
                if let Some(ms) = span.started_ms {
                    out.push(Triple::new(s.clone(), prov("startedAtTime"), time(ms)));
                    if let Some(d) = span.duration_ms {
                        out.push(Triple::new(s.clone(), prov("endedAtTime"), time(ms + d)));
                    }
                }
                if let Some(d) = span.duration_ms {
                    out.push(Triple::new(s.clone(), log("durationMs"), int(d)));
                }
            }
            for scope in span.capability.iter().flatten() {
                if let Ok(scope) = NamedNode::new(scope) {
                    out.push(Triple::new(s.clone(), log("capability"), scope));
                }
            }
            if let Some(args) = &span.arguments {
                for name in &args.names {
                    out.push(Triple::new(
                        s.clone(),
                        log("argumentName"),
                        Literal::new_simple_literal(name),
                    ));
                }
                if !shape {
                    out.push(Triple::new(
                        s.clone(),
                        log("argumentsDigest"),
                        Literal::new_simple_literal(&args.digest),
                    ));
                }
            }
            for (key, value) in &span.notes {
                let Some(def) = vocab.key(key) else { continue };
                if key == DENIED_NOTE && span.class != CAPABILITY_DENIED_CLASS {
                    continue;
                }
                let p = NamedNode::new_unchecked(&def.property);
                match def.range.as_deref() {
                    Some(RDFS_RESOURCE) => {
                        if let Ok(o) = NamedNode::new(value) {
                            out.push(Triple::new(s.clone(), p, o));
                        }
                    }
                    Some(r) if r == format!("{XSD}integer") => {
                        if let Ok(n) = value.parse::<u64>() {
                            out.push(Triple::new(s.clone(), p, int(n)));
                        }
                    }
                    Some(r) if r == XSD_STRING => out.push(Triple::new(
                        s.clone(),
                        p,
                        Literal::new_simple_literal(value),
                    )),
                    // A range this face does not know how to type is left out
                    // rather than written as a string it is not.
                    _ => {}
                }
            }
        }
        out
    }

    /// The JSON face.
    pub fn json(&self, reader: &Capability) -> String {
        self.json_of(reader, None)
    }

    fn json_of(&self, reader: &Capability, only: Option<u64>) -> String {
        let view = self.view_of(reader, only);
        let spans: Vec<serde_json::Value> = view
            .shown
            .iter()
            .map(|(depth, span)| {
                serde_json::json!({
                    "span": span.span,
                    "parent": span.parent,
                    "depth": depth,
                    "target": span.target,
                    "startedMs": span.started_ms,
                    "durationMs": span.duration_ms,
                    "cacheHit": span.cache_hit,
                    "status": span.status(),
                    "class": span.class,
                    "capability": span.capability,
                    "notes": span.notes,
                    "notesDropped": span.notes_dropped,
                    "notesUnkept": span.notes_unkept,
                    "arguments": span.arguments.as_ref().map(|a| serde_json::json!({
                        "names": a.names,
                        "digest": a.digest,
                    })),
                })
            })
            .collect();
        let mut doc = serde_json::json!({
            "id": self.id,
            "iri": self.iri(),
            "outcome": self.outcome,
            "incomplete": self.incomplete_said(),
            "spansPastBound": self.spans_past_bound,
            "leftOut": self.left_out_words(),
            "readBackFromLog": self.origin == Origin::Log,
            "spans": spans,
        });
        if let Some(withheld) = view.withheld {
            doc["withheld"] = withheld.into();
        }
        escape_hidden(&doc.to_string())
    }
}

fn serialize(triples: &[Triple]) -> String {
    let mut ser = RdfSerializer::from_format(RdfFormat::Turtle)
        .with_prefix("log", LOG_NS)
        .and_then(|s| s.with_prefix("prov", PROV_NS))
        .and_then(|s| s.with_prefix("xsd", XSD))
        .expect("static prefixes are valid IRIs")
        .for_writer(Vec::new());
    // A triple naming an IRI that holds a hidden character is not handed to
    // the serializer, which could write that IRI as a prefixed name (no escape
    // is allowed there). It is written here instead, after the others, as a
    // whole N-Triples statement (valid Turtle): every IRI in `<…>` with each
    // hidden character escaped at the IRI's own position. Nothing is replaced
    // in the text afterwards, so no literal a caller wrote can be changed.
    let has_hidden = |n: &NamedNode| n.as_str().chars().any(crate::line::is_hidden);
    let mut own = String::new();
    for t in triples {
        let subject_hidden =
            matches!(&t.subject, oxrdf::NamedOrBlankNode::NamedNode(n) if has_hidden(n));
        let object_hidden = matches!(&t.object, oxrdf::Term::NamedNode(n) if has_hidden(n));
        if !(subject_hidden || object_hidden || has_hidden(&t.predicate)) {
            ser.serialize_triple(t)
                .expect("writing to a Vec cannot fail");
            continue;
        }
        match &t.subject {
            oxrdf::NamedOrBlankNode::NamedNode(n) => own.push_str(&iri_ref(n)),
            other => own.push_str(&other.to_string()),
        }
        own.push(' ');
        own.push_str(&iri_ref(&t.predicate));
        own.push(' ');
        match &t.object {
            oxrdf::Term::NamedNode(n) => own.push_str(&iri_ref(n)),
            // A literal or blank node in N-Triples form: oxrdf escapes the
            // quote, the backslash and line breaks of a literal.
            other => own.push_str(&escape_hidden(&other.to_string())),
        }
        own.push_str(" .\n");
    }
    let turtle = String::from_utf8(ser.finish().expect("writing to a Vec cannot fail"))
        .expect("Turtle is UTF-8");
    escape_hidden(&(turtle + &own))
}

/// An IRI in `<…>` form, each hidden character written as a `\uXXXX` escape
/// (an IRIREF takes UCHAR).
fn iri_ref(n: &NamedNode) -> String {
    format!("<{}>", escape_hidden(n.as_str()))
}

/// Write each character [`crate::line::is_hidden`] decides (it reorders or
/// hides text) as a `\uXXXX` escape, so no face carries it raw. Valid inside
/// a Turtle string literal or `<IRI>`, and inside a JSON string, which are the
/// only places such a character can then be: [`serialize`] never writes a
/// prefixed name for an IRI holding one, since a prefixed name has no escape
/// for it.
fn escape_hidden(document: &str) -> String {
    use crate::line::is_hidden;
    if !document.chars().any(is_hidden) {
        return document.to_string();
    }
    let mut out = String::with_capacity(document.len() + 16);
    for c in document.chars() {
        if is_hidden(c) {
            // Turtle's UCHAR takes `\uXXXX` for the basic plane and
            // `\UXXXXXXXX` beyond it; JSON takes `\uXXXX` only. Every hidden
            // character is in the basic plane.
            out.push_str(&format!("\\u{:04X}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// Builds the tracer a recording forwards to, given the trace id. `Send +
/// Sync` so a host serving on spawned tasks can hold the recording future.
pub type Forward = dyn Fn(&str) -> Arc<dyn Tracer> + Send + Sync;

/// The spans of one recording held under the span and byte bounds, keeping the
/// OUTER spans: events arrive as spans finish, children before their parent, so
/// the root arrives last. Each span carries its height (0 for a leaf, else one
/// more than its tallest child) and, when the bound is reached, the span with
/// the least height is the one left out: the root, which is always the tallest,
/// is never the one. What was left out is counted, never silent.
#[derive(Default)]
struct Outer {
    entries: Vec<(RecordedSpan, u32)>,
    bytes: usize,
    /// The tallest child seen so far of a parent that has not arrived yet.
    child_height: std::collections::HashMap<u64, u32>,
    past: u64,
    stopped: Option<TraceBound>,
}

impl Outer {
    fn push(&mut self, span: RecordedSpan, max_spans: usize, max_bytes: usize) {
        let height = self.child_height.remove(&span.span).map_or(0, |h| h + 1);
        if let Some(parent) = span.parent {
            let tallest = self.child_height.entry(parent).or_insert(0);
            *tallest = (*tallest).max(height);
        }
        let bytes = span.accounted_bytes();
        loop {
            let by_spans = self.entries.len() >= max_spans;
            let by_bytes = self.bytes + bytes > max_bytes;
            if !by_spans && !by_bytes {
                break;
            }
            let bound = if by_spans {
                TraceBound::Spans(max_spans)
            } else {
                TraceBound::Bytes(max_bytes)
            };
            self.stopped.get_or_insert(bound);
            // The least height; among equals the latest to arrive.
            let lowest = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(i, (_, h))| (*h, std::cmp::Reverse(*i)))
                .map(|(i, (_, h))| (i, *h));
            match lowest {
                Some((i, h)) if height > h => {
                    let (gone, _) = self.entries.remove(i);
                    self.bytes -= gone.accounted_bytes();
                    self.past += 1;
                }
                _ => {
                    self.past += 1;
                    return;
                }
            }
        }
        self.bytes += bytes;
        self.entries.push((span, height));
    }

    fn into_spans(self) -> Vec<RecordedSpan> {
        self.entries.into_iter().map(|(s, _)| s).collect()
    }
}

#[derive(Default)]
struct Collected {
    outer: Outer,
    lines: Lines,
}

/// What the Sink forwarded to the log, counted as each event was forwarded: a
/// line is counted written when the log would take its class at that moment
/// (a segment open and its level including the class).
#[derive(Default, Clone, Debug)]
pub struct Lines {
    /// Spans the run produced, every one forwarded to the log whether or not
    /// the recording kept it: the recording's bound never shortens the log.
    pub spans: usize,
    /// Spans whose line was written.
    pub written: usize,
    /// Spans not written because the log's level excluded a resolution.
    pub below_debug: usize,
    /// Cache hits not written because the log's level is below trace.
    pub below_trace: usize,
    /// Spans not written because the log was closed meanwhile.
    pub closed: usize,
}

/// The in-memory collector of one recording, forwarding each event first.
struct Collector {
    forward: Option<Arc<dyn Tracer>>,
    /// The log the forward writes to, to count what lands.
    handle: Option<Arc<crate::endpoints::LogHandle>>,
    max_spans: usize,
    max_bytes: usize,
    state: Mutex<Collected>,
}

impl Tracer for Collector {
    fn wants_dependencies(&self) -> bool {
        true
    }

    fn record(&self, event: TraceEvent) {
        // Every event is forwarded: the bound is on the recording only, and the
        // host's log stays whole.
        let class = class_for(&event);
        if let Ok(mut state) = self.state.lock() {
            state.outer.push(
                RecordedSpan::from_event(&event),
                self.max_spans,
                self.max_bytes,
            );
            if self.forward.is_some() {
                let lands = self.handle.as_ref().is_some_and(|h| h.emits(class));
                let open = self.handle.as_ref().is_some_and(|h| h.is_open());
                let lines = &mut state.lines;
                lines.spans += 1;
                match lands {
                    true => lines.written += 1,
                    false if !open => lines.closed += 1,
                    false if class == CACHE_HIT_CLASS => lines.below_trace += 1,
                    false => lines.below_debug += 1,
                }
            }
        }
        if let Some(forward) = &self.forward {
            forward.record(event);
        }
    }
}

struct Store {
    traces: VecDeque<Arc<RecordedTrace>>,
    dropped: u64,
}

/// A bounded store of recorded traces, in memory, and optionally a reader of
/// the log on disk behind the same names.
///
/// **A restart loses every trace kept in memory**, while the `trace=` lines a
/// forwarded [`crate::LogTracer::with_trace`] wrote stay on disk and are read
/// back by a recorder made [`with_log`](TraceRecorder::with_log).
///
/// Worst case held: `max_traces × max_trace_bytes` accounted bytes, with the
/// defaults 256 × 262,144 = 67,108,864 bytes (64 MiB). A host that cannot
/// hold that passes smaller bounds to [`TraceRecorder::bounded`].
pub struct TraceRecorder {
    max_traces: usize,
    max_spans: usize,
    max_trace_bytes: usize,
    seed: [u8; 32],
    next: AtomicU64,
    store: Mutex<Store>,
    kernel: Mutex<Weak<Kernel>>,
    in_flight: AtomicUsize,
    #[cfg(not(target_family = "wasm"))]
    log: Option<Arc<crate::endpoints::LogHandle>>,
    #[cfg(not(target_family = "wasm"))]
    scan_bound: usize,
    /// The index of the trace ids on disk, per segment file, and the traces
    /// assembled from it: see [`index`].
    #[cfg(not(target_family = "wasm"))]
    disk: Mutex<index::DiskIndex>,
}

impl TraceRecorder {
    /// A recorder with the default bounds. `seed` is 32 bytes the HOST takes
    /// from its own source of randomness (the OS, `getrandom`, a browser's
    /// `crypto.getRandomValues`); trace ids and argument digests are derived
    /// from it, so it must differ between recorders and restarts. Nothing here
    /// reads a clock or the environment, so this builds and runs on
    /// `wasm32-unknown-unknown` as it does natively.
    pub fn new(seed: [u8; 32]) -> TraceRecorder {
        TraceRecorder::bounded(
            seed,
            DEFAULT_MAX_TRACES,
            DEFAULT_MAX_SPANS,
            DEFAULT_MAX_TRACE_BYTES,
        )
    }

    /// A recorder keeping at most `max_traces` traces of at most `max_spans`
    /// spans and `max_trace_bytes` accounted bytes each. Each is at least one.
    pub fn bounded(
        seed: [u8; 32],
        max_traces: usize,
        max_spans: usize,
        max_trace_bytes: usize,
    ) -> TraceRecorder {
        TraceRecorder {
            max_traces: max_traces.max(1),
            max_spans: max_spans.max(1),
            max_trace_bytes: max_trace_bytes.max(1),
            seed,
            next: AtomicU64::new(0),
            store: Mutex::new(Store {
                traces: VecDeque::new(),
                dropped: 0,
            }),
            kernel: Mutex::new(Weak::new()),
            in_flight: AtomicUsize::new(0),
            #[cfg(not(target_family = "wasm"))]
            log: None,
            #[cfg(not(target_family = "wasm"))]
            scan_bound: SCAN_BOUND_BYTES,
            #[cfg(not(target_family = "wasm"))]
            disk: Mutex::new(index::DiskIndex::new(index::IdHasher::new({
                let mut h = Sha256::new();
                h.update(seed);
                h.update(b"disk-index");
                h
            }))),
        }
    }

    /// Read traces back from `handle`'s log directory too: a trace not held
    /// in memory is assembled from the lines carrying its `trace=` id.
    #[cfg(not(target_family = "wasm"))]
    pub fn with_log(mut self, handle: Arc<crate::endpoints::LogHandle>) -> TraceRecorder {
        self.log = Some(handle);
        self
    }

    /// Read at most `bytes` of segments back from the log (default and
    /// ceiling 64 MiB: a larger bound is capped there; 0 is refused). The
    /// faces say what was not read, and name the bound in force. For a host with less memory, and for
    /// tests of the bound.
    #[cfg(not(target_family = "wasm"))]
    pub fn with_scan_bound(mut self, bytes: usize) -> Result<TraceRecorder> {
        if bytes == 0 {
            return Err(Error::InvalidArgument {
                name: "scan_bound".to_string(),
                detail: "a bound of 0 bytes reads nothing; give at least 1".to_string(),
            });
        }
        self.scan_bound = bytes.min(SCAN_BOUND_BYTES);
        Ok(self)
    }

    /// The total bytes of segments a read-back of the log reads, as bounded:
    /// what [`with_scan_bound`](Self::with_scan_bound) set, never above the
    /// 64 MiB cap.
    #[cfg(not(target_family = "wasm"))]
    pub fn scan_bound(&self) -> usize {
        self.scan_bound
    }

    /// The kernel the Sink on `urn:log:trace` resolves through. A space
    /// cannot hold the kernel built over it, so the host attaches it after
    /// building: held weakly, so the two do not keep each other alive.
    pub fn attach(&self, kernel: &Arc<Kernel>) {
        if let Ok(mut k) = self.kernel.lock() {
            *k = Arc::downgrade(kernel);
        }
    }

    /// The forward a Sink recording writes its lines through: a
    /// [`crate::LogTracer`] over this recorder's log, stamped by the kernel's
    /// clock. `None` with the reason in words when the recording stays in
    /// memory only although a log is attached.
    #[cfg(not(target_family = "wasm"))]
    fn sink_forward(&self, kernel: &Kernel) -> (Option<Box<Forward>>, Option<String>) {
        let Some(handle) = &self.log else {
            return (None, None);
        };
        let Some(clock) = kernel.clock() else {
            return (
                None,
                Some(
                    "kept in memory only, not written to the log: the kernel has no clock to \
                     stamp its lines"
                        .to_string(),
                ),
            );
        };
        if !handle.is_open() {
            return (
                None,
                Some(
                    "kept in memory only, not written to the log: the log is not open".to_string(),
                ),
            );
        }
        // What lands is counted as each line is forwarded (see `Lines`), and
        // the answer says it after the run: a level below debug still writes
        // a capability denial, and a log closed midway writes some lines.
        let log = crate::LogTracer::new(handle.clone(), clock.clone());
        let forward: Box<Forward> =
            Box::new(move |id: &str| -> Arc<dyn Tracer> { Arc::new(log.with_trace(id)) });
        (Some(forward), None)
    }

    #[cfg(target_family = "wasm")]
    fn sink_forward(&self, _kernel: &Kernel) -> (Option<Box<Forward>>, Option<String>) {
        (None, None)
    }

    fn keyed(&self, label: &[u8]) -> Sha256 {
        let mut h = Sha256::new();
        h.update(self.seed);
        h.update((label.len() as u64).to_le_bytes());
        h.update(label);
        h
    }

    /// A fresh id: 128 bits in hex, from the seed and a counter, saying
    /// nothing about how many others were recorded.
    fn mint(&self) -> String {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let mut h = self.keyed(b"trace-id");
        h.update(n.to_le_bytes());
        let digest = h.finalize();
        digest[..16].iter().map(|b| format!("{b:02x}")).collect()
    }

    fn arguments(&self, request: &Request) -> ArgumentsSeen {
        let mut names: Vec<&String> = request.args.keys().collect();
        names.sort();
        let mut h = self.keyed(b"arguments");
        for name in &names {
            h.update((name.len() as u64).to_le_bytes());
            h.update(name.as_bytes());
            let (tag, bytes): (u8, Vec<u8>) = match &request.args[*name] {
                ArgRef::Inline(b) => (0, b.clone()),
                ArgRef::Reference(iri) => (1, iri.as_str().as_bytes().to_vec()),
                ArgRef::Content(id) => (2, id.to_string().into_bytes()),
            };
            h.update([tag]);
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(&bytes);
        }
        let digest = h.finalize();
        ArgumentsSeen {
            names: names.into_iter().cloned().collect(),
            digest: format!(
                "sha256:{}",
                digest
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
        }
    }

    /// Resolve `request` under `capability` with tracing on, store the trace
    /// and answer its id beside the resolution's result. `forward` is
    /// handed the trace id and then every event: pass
    /// `|id| Arc::new(log_tracer.with_trace(id))` to land the lines on disk
    /// with `trace=` as well.
    pub async fn record(
        &self,
        kernel: &Kernel,
        request: Request,
        capability: &Capability,
        forward: Option<&Forward>,
    ) -> (String, Result<Representation>) {
        let (id, result, _) = self
            .record_in(kernel, request, capability, forward, None)
            .await;
        (id, result)
    }

    async fn record_in(
        &self,
        kernel: &Kernel,
        request: Request,
        capability: &Capability,
        forward: Option<&Forward>,
        context: Option<ikigai_core::IssueContext>,
    ) -> (String, Result<Representation>, Lines) {
        let id = self.mint();
        let arguments = self.arguments(&request);
        let target = request.target.as_str().to_string();
        let collector = Arc::new(Collector {
            forward: forward.map(|f| f(&id)),
            #[cfg(not(target_family = "wasm"))]
            handle: self.log.clone(),
            #[cfg(target_family = "wasm")]
            handle: None,
            max_spans: self.max_spans,
            max_bytes: self.max_trace_bytes,
            state: Mutex::new(Collected::default()),
        });
        let result = match context {
            Some(context) => {
                kernel
                    .issue_traced_with_context(request, capability, collector.clone(), context)
                    .await
            }
            None => {
                kernel
                    .issue_traced(request, capability, collector.clone())
                    .await
            }
        };
        let collected = match collector.state.lock() {
            Ok(mut s) => std::mem::take(&mut *s),
            Err(_) => Collected::default(),
        };
        let lines = collected.lines;
        let (past, stopped) = (collected.outer.past, collected.outer.stopped);
        let mut spans = collected.outer.into_spans();
        if let Some(root) = spans
            .iter_mut()
            .find(|s| s.parent.is_none() && s.target == target)
        {
            root.arguments = Some(arguments);
        }
        let trace = RecordedTrace {
            id: id.clone(),
            owner: capability.principal().map(str::to_string),
            spans,
            incomplete: stopped,
            spans_past_bound: past,
            outcome: match &result {
                Ok(_) => "ok".to_string(),
                Err(e) => e.kind().to_string(),
            },
            origin: Origin::Memory,
            lines_left_out: 0,
            log_scan: LogScan::default(),
        };
        self.insert(trace);
        (id, result, lines)
    }

    /// Store an already-assembled trace, holding it to this recorder's span
    /// and byte bounds (spans past them are counted, and the trace marked
    /// incomplete, in words) and dropping the oldest whole traces past the
    /// trace bound.
    pub fn insert(&self, mut trace: RecordedTrace) {
        self.hold(&mut trace);
        trace.origin = Origin::Memory;
        if let Ok(mut store) = self.store.lock() {
            while store.traces.len() >= self.max_traces {
                store.traces.pop_front();
                store.dropped += 1;
            }
            store.traces.push_back(Arc::new(trace));
        }
    }

    /// Hold `trace` to the span and byte bounds the way a live recording is
    /// held: the root and the outer spans stay, the inner ones are left out
    /// and counted, and the trace is marked incomplete.
    fn hold(&self, trace: &mut RecordedTrace) {
        let mut held = Outer::default();
        for span in std::mem::take(&mut trace.spans) {
            held.push(span, self.max_spans, self.max_trace_bytes);
        }
        if let Some(bound) = held.stopped {
            trace.incomplete.get_or_insert(bound);
        }
        trace.spans_past_bound += held.past;
        trace.spans = held.into_spans();
    }

    /// How many whole traces the bound has dropped since this recorder began.
    pub fn dropped(&self) -> u64 {
        self.store.lock().map_or(0, |s| s.dropped)
    }

    /// The trace `id`, if `reader` may read it: from memory, else from the
    /// log on disk when the recorder was made [`with_log`](Self::with_log).
    pub fn get(&self, id: &str, reader: &Capability) -> Option<Arc<RecordedTrace>> {
        self.get_scanned(id, reader).0
    }

    /// [`get`](Self::get), with what the read-back of the log did not read
    /// when the trace was looked for there: an absent trace may lie past it.
    pub fn get_scanned(
        &self,
        id: &str,
        reader: &Capability,
    ) -> (Option<Arc<RecordedTrace>>, LogScan) {
        let held = self
            .store
            .lock()
            .ok()
            .and_then(|store| store.traces.iter().find(|t| t.id == id).cloned());
        if let Some(t) = held.filter(|t| may_read(t, reader)) {
            return (Some(t), LogScan::default());
        }
        #[cfg(not(target_family = "wasm"))]
        if let Some((found, scan)) = self.on_disk(reader, |disk| disk.get(id, reader, self)) {
            return (found.filter(|t| may_read(t, reader)), scan);
        }
        (None, LogScan::default())
    }

    /// The traces `reader` may read, newest first: those in memory, then
    /// those only on disk.
    pub fn list(&self, reader: &Capability) -> Vec<Arc<RecordedTrace>> {
        self.list_scanned(reader).0
    }

    /// [`list`](Self::list), with what the read-back of the log did not read:
    /// a trace wholly past it is absent from the list.
    pub fn list_scanned(&self, reader: &Capability) -> (Vec<Arc<RecordedTrace>>, LogScan) {
        self.list_of(reader, Only::Every)
    }

    /// The listing behind the set and its partitions: the traces in memory
    /// `only` wants, newest first, then the newest of those on disk.
    fn list_of(&self, reader: &Capability, only: Only<'_>) -> (Vec<Arc<RecordedTrace>>, LogScan) {
        let mut out: Vec<Arc<RecordedTrace>> = self
            .store
            .lock()
            .map(|s| s.traces.iter().rev().cloned().collect())
            .unwrap_or_default();
        let held: HashSet<String> = out.iter().map(|t| t.id.clone()).collect();
        out.retain(|t| may_read(t, reader) && only.wants(t, reader));
        #[cfg(not(target_family = "wasm"))]
        if let Some(((mut on_disk, not_listed), scan)) =
            self.on_disk(reader, |disk| disk.list(reader, only, &held, self))
        {
            on_disk.retain(|t| may_read(t, reader) && only.wants(t, reader));
            out.append(&mut on_disk);
            return (
                out,
                LogScan {
                    traces_not_listed: not_listed,
                    ..scan
                },
            );
        }
        let _ = held;
        (out, LogScan::default())
    }

    /// Run `read` over the index of the log on disk, brought up to date first.
    /// A caller with a principal (whose own traces it reads),
    /// `urn:cap:log:trace:record` or `urn:cap:log:trace:read` can cause the
    /// segment files that changed to be parsed; any other caller is served the
    /// index when it is current, and otherwise told in words that the log was
    /// not read for it. `None` when the recorder has no log.
    #[cfg(not(target_family = "wasm"))]
    fn on_disk<T: Default>(
        &self,
        reader: &Capability,
        read: impl FnOnce(&mut index::DiskIndex) -> T,
    ) -> Option<(T, LogScan)> {
        let handle = self.log.as_ref()?;
        let directory = crate::writer::resolve_directory(&handle.config())?;
        let mut disk = self.disk.lock().ok()?;
        let may_parse =
            reads_all(reader) || reader.principal().is_some() || reader.allows(CAP_TRACE_RECORD);
        if !disk.refresh(&directory, self.scan_bound, may_parse) {
            return Some((
                T::default(),
                LogScan {
                    not_read_for_caller: true,
                    ..LogScan::default()
                },
            ));
        }
        let found = read(&mut disk);
        Some((found, disk.scan().clone()))
    }

    /// How many trace ids the index of the log on disk holds, one per trace
    /// per segment file: what its memory is counted in (see the README).
    #[cfg(not(target_family = "wasm"))]
    pub fn indexed_on_disk(&self) -> usize {
        self.disk.lock().map_or(0, |d| d.entries())
    }

    /// How many index entries the listings and reads of the log on disk have
    /// merged since this recorder began: for the tests that a listing merges
    /// only the entries its caller may read.
    #[cfg(not(target_family = "wasm"))]
    #[doc(hidden)]
    pub fn merged_on_disk(&self) -> u64 {
        self.disk.lock().map_or(0, |d| d.merged_entries())
    }

    /// The set's outline over `traces`: one trace per line, newest first. The
    /// span rule holds here too: a root the reader may not see is not named,
    /// and the span count is what the reader may see plus how many were
    /// withheld. The dropped count is shown only to a reader of every trace.
    fn list_outline_of(
        &self,
        title: &str,
        traces: &[Arc<RecordedTrace>],
        scan: &LogScan,
        reader: &Capability,
    ) -> String {
        let mut out = format!(
            "{}: {} you may read, newest first\n",
            title,
            plural(traces.len(), "trace", "traces")
        );
        let dropped = self.dropped() as usize;
        if dropped > 0 && reads_all(reader) {
            out.push_str(&format!(
                "{} dropped: the recorder was full\n",
                plural(dropped, "older trace", "older traces")
            ));
        }
        for words in scan.words() {
            out.push_str(&words);
            out.push_str(", so a trace may be missing or shorter\n");
        }
        if let Some(words) = not_listed_words(scan, self.max_traces) {
            out.push_str(&words);
            out.push('\n');
        }
        for t in traces {
            let view = t.view(reader);
            let root = t.root().filter(|r| r.readable_by(reader));
            out.push_str(&format!(
                "trace {}: root {}, started {}, {}, outcome {}, {} shown, {} withheld{}{}{}\n",
                printed(&t.id).0,
                t.root_words(reader),
                root.and(t.started_ms())
                    .map_or("unknown".to_string(), |ms| {
                        Timestamp::from_millis(ms).render()
                    }),
                root.and(t.duration_ms())
                    .map_or("no duration".to_string(), |ms| format!("{ms} ms")),
                printed(&t.outcome).0,
                plural(view.shown.len(), "span", "spans"),
                view.withheld.unwrap_or(0),
                if t.is_incomplete() {
                    ", incomplete"
                } else {
                    ""
                },
                match t.left_out_words().len() - t.log_scan.words().len() {
                    0 => String::new(),
                    n => format!(
                        ", {} left out (the trace says which)",
                        plural(n, "shortening", "shortenings")
                    ),
                },
                if t.origin == Origin::Log {
                    ", read back from the log"
                } else {
                    ""
                }
            ));
        }
        out
    }

    fn list_json_of(
        &self,
        traces: &[Arc<RecordedTrace>],
        scan: &LogScan,
        reader: &Capability,
    ) -> String {
        let items: Vec<serde_json::Value> = traces
            .iter()
            .map(|t| {
                let view = t.view(reader);
                let root = t.root().filter(|r| r.readable_by(reader));
                serde_json::json!({
                    "id": t.id,
                    "iri": t.iri(),
                    "root": root.map(|r| r.target.clone()),
                    "rootState": t.root_words(reader),
                    "startedMs": root.and(t.started_ms()),
                    "durationMs": root.and(t.duration_ms()),
                    "outcome": t.outcome,
                    "spansShown": view.shown.len(),
                    "withheld": view.withheld,
                    "incomplete": t.incomplete_said(),
                    "leftOut": t.left_out_words(),
                    "readBackFromLog": t.origin == Origin::Log,
                })
            })
            .collect();
        let mut doc = serde_json::json!({
            "traces": items,
            "logNotRead": scan.words(),
            "notListed": scan.traces_not_listed,
            "notListedWords": not_listed_words(scan, self.max_traces),
        });
        if reads_all(reader) {
            doc["dropped"] = self.dropped().into();
        }
        escape_hidden(&doc.to_string())
    }

    /// The set's outline: every trace `reader` may read.
    pub fn list_outline(&self, reader: &Capability) -> String {
        let (traces, scan) = self.list_scanned(reader);
        self.list_outline_of("recorded traces", &traces, &scan, reader)
    }
}

/// The sentence for the traces on disk the set did not list, if any.
fn not_listed_words(scan: &LogScan, bound: usize) -> Option<String> {
    (scan.traces_not_listed > 0).then(|| {
        format!(
            "{} read back from the log {} not listed: the set lists the newest {} on disk; \
             each can still be read by its id",
            plural(scan.traces_not_listed, "older trace", "older traces"),
            if scan.traces_not_listed == 1 {
                "is"
            } else {
                "are"
            },
            bound,
        )
    })
}

/// Which traces a listing wants, besides those the reader may read: every one,
/// those one principal recorded, or those whose root (that the reader may see)
/// resolved one target.
#[derive(Clone, Copy, Debug)]
enum Only<'a> {
    Every,
    Owner(&'a str),
    Root(&'a str),
}

impl Only<'_> {
    fn wants(&self, t: &RecordedTrace, reader: &Capability) -> bool {
        match self {
            Only::Every => true,
            Only::Owner(p) => t.owner.as_deref() == Some(*p),
            // Only a root the reader may see is matched: otherwise probing
            // targets would name a withheld root.
            Only::Root(iri) => t
                .root()
                .is_some_and(|r| r.target == *iri && r.readable_by(reader)),
        }
    }
}

#[cfg(not(target_family = "wasm"))]
#[path = "trace_index.rs"]
mod index;

fn reads_all(reader: &Capability) -> bool {
    reader.is_root() || reader.allows(CAP_TRACE_READ)
}

fn may_read(trace: &RecordedTrace, reader: &Capability) -> bool {
    if reads_all(reader) {
        return true;
    }
    match (&trace.owner, reader.principal()) {
        (Some(owner), Some(principal)) => owner == principal,
        _ => false,
    }
}

/// Every trace in `directory`'s segments (or only `id`), assembled from the
/// lines carrying `trace=`. A line without the column is not part of any
/// trace, so a segment written by a release before 0.16.1 contributes none.
/// Each trace carries, in [`RecordedTrace::log_scan`], what the read was not
/// able to read; [`scan_directory`] answers that beside the traces.
#[cfg(not(target_family = "wasm"))]
pub fn traces_in_directory(directory: &std::path::Path, id: Option<&str>) -> Vec<RecordedTrace> {
    scan_directory(directory, id).0
}

/// [`traces_in_directory`], with what the scan did not read: segments past
/// the 64 MiB total, segments over the 16 MiB bound for one, segments that
/// could not be read, and lines that did not parse.
#[cfg(not(target_family = "wasm"))]
pub fn scan_directory(
    directory: &std::path::Path,
    id: Option<&str>,
) -> (Vec<RecordedTrace>, LogScan) {
    scan_directory_within(directory, id, SCAN_BOUND_BYTES)
}

/// Which traces an assembly builds; it parses only the lines that may belong
/// to them.
#[derive(Clone, Copy)]
enum Want<'a> {
    /// Every trace.
    Every,
    /// Only this id: only the lines holding it are parsed.
    One(&'a str),
    /// The ids whose keyed hash is one of these (see [`index`]).
    #[cfg(not(target_family = "wasm"))]
    Keys(&'a HashSet<u64>, &'a index::IdHasher),
}

impl<'a> Want<'a> {
    fn of(id: Option<&'a str>) -> Self {
        id.map_or(Want::Every, Want::One)
    }

    fn wants(&self, trace_id: &str) -> bool {
        match self {
            Want::Every => true,
            Want::One(id) => *id == trace_id,
            #[cfg(not(target_family = "wasm"))]
            Want::Keys(keys, hasher) => keys.contains(&hasher.hash_one(trace_id)),
        }
    }
}

#[cfg(not(target_family = "wasm"))]
fn scan_directory_within(
    directory: &std::path::Path,
    id: Option<&str>,
    total: usize,
) -> (Vec<RecordedTrace>, LogScan) {
    let mut texts = Vec::new();
    let mut scan = LogScan {
        scan_bound: total,
        ..LogScan::default()
    };
    let mut read = 0usize;
    let mut stopped = false;
    // ONE listing: a segment made after it is not seen at all, rather than
    // seen by a second listing and taken for one cut inside its header.
    let (files, cut) = crate::segments::segment_listing(directory);
    scan.headers_cut += cut;
    for (_, path) in files {
        // ambient: fs: the size of one of the log's own segment files, to say
        // how much of the log a read-back did not read
        #[allow(clippy::disallowed_methods)]
        let size = std::fs::metadata(&path).map_or(0, |m| m.len());
        if !stopped && size > SEGMENT_BOUND_BYTES as u64 {
            scan.segments_too_large += 1;
            scan.bytes_too_large += size;
            continue;
        }
        if stopped || read as u64 + size > total as u64 {
            stopped = true;
            scan.segments_past_scan_bound += 1;
            scan.bytes_past_scan_bound += size;
            continue;
        }
        match crate::segments::read_segment(&path) {
            Ok(text) if read + text.len() > total => {
                stopped = true;
                scan.segments_past_scan_bound += 1;
                scan.bytes_past_scan_bound += text.len() as u64;
            }
            Ok(text) => {
                read += text.len();
                texts.push(text);
            }
            Err(Error::OverBudget { .. }) => {
                scan.segments_too_large += 1;
                scan.bytes_too_large += size;
            }
            Err(_) => scan.segments_unreadable += 1,
        }
    }
    let (mut traces, assembled, in_torn) = assemble(texts.iter().map(String::as_str), Want::of(id));
    scan.segments_unreadable += assembled.segments_unreadable;
    scan.lines_unreadable += assembled.lines_unreadable;
    scan.lines_torn += assembled.lines_torn;
    scan.headers_cut += assembled.headers_cut;
    for t in &mut traces {
        t.log_scan = scan_for(&scan, &t.id, &in_torn);
    }
    (traces, scan)
}

/// The columns the tracer itself wrote on one line, located by position.
struct OwnColumns<'a> {
    principal: Option<&'a str>,
    worker: Option<&'a str>,
    span: Option<u64>,
    parent: Option<u64>,
    dur: Option<u64>,
    caps: Vec<&'a str>,
    trace: Option<&'a str>,
    notes_from: usize,
}

impl<'a> OwnColumns<'a> {
    fn of(fields: &'a [(String, String)]) -> Self {
        let mut own = OwnColumns {
            principal: None,
            worker: None,
            span: None,
            parent: None,
            dur: None,
            caps: Vec::new(),
            trace: None,
            notes_from: 0,
        };
        // Rank of the last own column taken: principal 0, worker 1, span 2,
        // parent 3, dur 4, cap 5 (repeatable).
        let mut rank: Option<u8> = None;
        let mut at = 0;
        while at < fields.len() {
            let (key, value) = (fields[at].0.as_str(), fields[at].1.as_str());
            let next = match key {
                "seq" if at == 0 => {
                    at += 1;
                    continue;
                }
                "principal" => 0,
                "worker" => 1,
                "span" => 2,
                "parent" => 3,
                "dur" => 4,
                "cap" => 5,
                _ => break,
            };
            if rank.is_some_and(|r| next < r || (next == r && next != 5)) {
                break;
            }
            rank = Some(next);
            match key {
                "principal" => own.principal = Some(value),
                "worker" => own.worker = Some(value),
                "span" => own.span = value.parse().ok(),
                "parent" => own.parent = value.parse().ok(),
                "dur" => own.dur = value.parse().ok(),
                _ => own.caps.push(value),
            }
            at += 1;
        }
        own.notes_from = at;
        // `trace=` is the tracer's last column: the last one on the line.
        own.trace = fields
            .iter()
            .rev()
            .find(|(k, _)| k == "trace")
            .map(|(_, v)| v.as_str());
        own
    }
}

/// Every trace in the segment texts given (or only `id`): see
/// [`traces_in_directory`].
pub fn traces_in_segments<'a>(
    segments: impl IntoIterator<Item = &'a str>,
    id: Option<&str>,
) -> Vec<RecordedTrace> {
    let (mut traces, scan, in_torn) = assemble(segments, Want::of(id));
    for t in &mut traces {
        t.log_scan = scan_for(&scan, &t.id, &in_torn);
    }
    traces
}

fn assemble<'a>(
    segments: impl IntoIterator<Item = &'a str>,
    want: Want<'_>,
) -> (Vec<RecordedTrace>, LogScan, HashSet<String>) {
    use crate::line::{Header, Line};
    let mut traces: Vec<RecordedTrace> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut scan = LogScan::default();
    // Lines of a trace whose own columns could not be read, by trace id.
    let mut broken: HashMap<String, u64> = HashMap::new();
    // The traces with a line in a segment whose last line was torn: only those
    // may be missing a span to the tear.
    let mut in_torn: HashSet<String> = HashSet::new();
    for text in segments {
        let Ok((header, offset)) = Header::parse(text) else {
            scan.segments_unreadable += 1;
            continue;
        };
        // A header with no blank line after it was cut inside the header (a
        // crash, or a read while the file is being made): counted.
        if !text[..offset].ends_with("\n\n") && !text[..offset].ends_with("\r\n\r\n") {
            scan.headers_cut += 1;
            continue;
        }
        // A last line with no newline was cut (a crash can cut it anywhere,
        // inside the id included): it is left out of every trace and counted.
        let mut body = &text[offset..];
        let mut torn = false;
        if !body.is_empty() && !body.ends_with('\n') {
            torn = true;
            scan.lines_torn += 1;
            body = body.rfind('\n').map_or("", |i| &body[..=i]);
        }
        for raw in body.lines() {
            if !raw.contains("trace=") {
                continue;
            }
            // A read of one id parses only the lines holding it. What it says
            // it could not read is the index's, the whole log's, so it never
            // depends on the id asked for.
            if let Want::One(id) = want {
                if !raw.contains(id) {
                    continue;
                }
            }
            let entry = match Line::parse(raw, &header.prefixes) {
                Ok(Line::Entry(entry)) => entry,
                Ok(_) => continue,
                Err(_) => {
                    scan.lines_unreadable += 1;
                    continue;
                }
            };
            // The tracer's own columns are the only ones trusted, found by
            // position: `principal? worker span parent? dur? cap*`, then the
            // endpoint's notes, then `trace=` last (the writer's `seq=` leads).
            // A note can say anything, so no id, owner, scope or timing is
            // taken from one.
            let own = OwnColumns::of(&entry.fields);
            let Some(trace_id) = own.trace else {
                continue;
            };
            if !want.wants(trace_id) {
                continue;
            }
            if torn {
                in_torn.insert(trace_id.to_string());
            }
            let Some(span) = own.span else {
                // `trace=` is there but the tracer's columns before it are
                // out of order or name no span: nothing on the line can be
                // trusted but which trace it says it belongs to.
                *broken.entry(trace_id.to_string()).or_default() += 1;
                continue;
            };
            let notes: Vec<(String, String)> = entry.fields[own.notes_from..]
                .iter()
                .filter(|(k, _)| !crate::tracer::LOG_OWN_COLUMNS.contains(&k.as_str()))
                .cloned()
                .collect();
            let caps: Vec<String> = own.caps.iter().map(|c| c.to_string()).collect();
            let started = entry.time.as_millis();
            let duration = own.dur;
            let event = TraceEvent {
                target: entry.subject.clone(),
                thread: own.worker.unwrap_or_default().to_string(),
                started: duration.map(|_| ikigai_core::Time::from_millis(started)),
                ended: duration.map(|d| ikigai_core::Time::from_millis(started + d)),
                cache_hit: entry.class == CACHE_HIT_CLASS,
                span,
                parent: own.parent,
                // A line writes no `cap=` for full authority.
                capability: if caps.is_empty() { None } else { Some(caps) },
                notes,
            };
            let mut recorded = RecordedSpan::from_event(&event);
            recorded.class = entry.class.clone();
            if duration.is_none() {
                recorded.started_ms = Some(started);
            }
            let at = *index.entry(trace_id.to_string()).or_insert_with(|| {
                traces.push(RecordedTrace {
                    id: trace_id.to_string(),
                    owner: own.principal.map(str::to_string),
                    spans: Vec::new(),
                    incomplete: None,
                    spans_past_bound: 0,
                    outcome: "unknown".to_string(),
                    origin: Origin::Log,
                    lines_left_out: 0,
                    log_scan: LogScan::default(),
                });
                traces.len() - 1
            });
            traces[at].spans.push(recorded);
        }
    }
    for (trace_id, lines) in broken {
        match index.get(&trace_id) {
            Some(&at) => traces[at].lines_left_out = lines,
            // Every line of the trace was unreadable: it is still named, with
            // no owner (so only a reader of every trace sees it) and no span.
            None => traces.push(RecordedTrace {
                id: trace_id,
                owner: None,
                spans: Vec::new(),
                incomplete: None,
                spans_past_bound: 0,
                outcome: "unknown".to_string(),
                origin: Origin::Log,
                lines_left_out: lines,
                log_scan: LogScan::default(),
            }),
        }
    }
    for t in &mut traces {
        // The log writes no outcome line: it is the root span's, when the
        // root was written.
        t.outcome = match t.root().map(|r| &r.status) {
            Some(SpanStatus::Failed(kind)) => kind.clone(),
            Some(SpanStatus::Denied(_)) => "denied".to_string(),
            Some(SpanStatus::DepthRefused(_)) => "depth-exceeded".to_string(),
            Some(SpanStatus::NotResolved(_)) => "not-resolved".to_string(),
            Some(_) => "ok".to_string(),
            None => "unknown (the root span is not in the log)".to_string(),
        };
    }
    (traces, scan, in_torn)
}

/// What a trace's own read says of the log: the whole scan, except that a torn
/// last line is said only of the traces that have a line in the torn segment.
fn scan_for(scan: &LogScan, id: &str, in_torn: &HashSet<String>) -> LogScan {
    let mut own = scan.clone();
    if !in_torn.contains(id) {
        own.lines_torn = 0;
    }
    own
}

fn media(face: &str) -> ikigai_core::ReprType {
    ikigai_core::ReprType::new(face).with_param("charset", "utf-8")
}

fn face(inv: &Invocation<'_>, allowed: &[&'static str]) -> Result<&'static str> {
    match crate::endpoints::opt(inv, "as")? {
        None => Ok(TEXT_PLAIN),
        Some(t) => {
            allowed
                .iter()
                .copied()
                .find(|a| *a == t)
                .ok_or_else(|| Error::InvalidArgument {
                    name: "as".to_string(),
                    detail: format!(
                        "expected one of {}, got \"{}\"",
                        allowed.join(", "),
                        printed(t).0
                    ),
                })
        }
    }
}

fn as_arg(faces: &[&'static str]) -> ArgSpec {
    ArgSpec::new("as")
        .summary("the face: an outline by default")
        .class(XSD_STRING)
        .one_of(faces.iter().copied())
        .default_value(TEXT_PLAIN)
}

fn id_binding() -> ArgSpec {
    ArgSpec::new("id")
        .summary("the trace id, as urn:log:trace lists it")
        .class(XSD_STRING)
        .binding()
}

fn source_only(inv: &Invocation<'_>, what: &str) -> Result<()> {
    if inv.request.verb != Verb::Source {
        return Err(Error::Unsupported {
            verb: Some(inv.request.verb),
            detail: format!("{what} is read with Source only"),
        });
    }
    Ok(())
}

fn binding<'a>(inv: &'a Invocation<'_>, name: &str) -> Result<&'a str> {
    inv.bindings
        .get(name)
        .ok_or_else(|| Error::MissingArgument(name.to_string()))
}

const OWNER_RULE: &str = "A caller reads the traces it recorded; urn:cap:log:trace:read reads \
     any. That rule is not a declared floor: the owner reads its own without the scope, so a \
     floor would refuse it. Spans whose scopes the reader does not hold are withheld, and the \
     answer says how many.";

fn verb_named(name: &str) -> Option<Verb> {
    match name {
        "source" => Some(Verb::Source),
        "sink" => Some(Verb::Sink),
        "exists" => Some(Verb::Exists),
        "delete" => Some(Verb::Delete),
        "meta" => Some(Verb::Meta),
        _ => None,
    }
}

/// One of the Sink's [`MAX_SINK_IN_FLIGHT`] slots, given back when dropped,
/// finished or canceled alike.
struct InFlight(Arc<TraceRecorder>);

impl InFlight {
    fn take(recorder: &Arc<TraceRecorder>) -> Option<InFlight> {
        if recorder.in_flight.fetch_add(1, Ordering::SeqCst) >= MAX_SINK_IN_FLIGHT {
            recorder.in_flight.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(InFlight(recorder.clone()))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// `urn:log:trace`: Source lists the traces the caller may read; Sink records one.
pub struct TraceSetEndpoint {
    recorder: Arc<TraceRecorder>,
}

impl TraceSetEndpoint {
    /// The set over `recorder`.
    pub fn new(recorder: Arc<TraceRecorder>) -> TraceSetEndpoint {
        TraceSetEndpoint { recorder }
    }

    async fn sink(&self, inv: &Invocation<'_>) -> Result<Representation> {
        // `target=`, or the IRI piped in as `content` (a pipeline's upstream
        // value, a top-level sink's body).
        // An empty or blank `content` is no content: the engine attaches one
        // to every `sink` typed with no body.
        let target = match (
            crate::endpoints::opt(inv, "target")?,
            crate::endpoints::body(inv)?,
        ) {
            (Some(_), Some(_)) => {
                return Err(Error::InvalidArgument {
                    name: "target".to_string(),
                    detail: "give target= or a piped content, not both".to_string(),
                })
            }
            (Some(t), None) | (None, Some(t)) => t,
            (None, None) => return Err(Error::MissingArgument("target".to_string())),
        };
        let iri = Iri::parse(target).map_err(|e| Error::InvalidArgument {
            name: "target".to_string(),
            detail: format!("not an IRI: {e}"),
        })?;
        // By segment: `urn:log:trace` and names under it, not `urn:log:tracery`.
        let name = iri.as_str();
        if name == TRACE_IRI || name.starts_with(&format!("{TRACE_IRI}:")) {
            return Err(Error::Refused(
                "a recording of a recorded trace is refused: target= names a trace resource"
                    .to_string(),
            ));
        }
        let verb_name = crate::endpoints::opt(inv, "verb")?.unwrap_or("source");
        let verb = verb_named(verb_name).ok_or_else(|| Error::InvalidArgument {
            name: "verb".to_string(),
            detail: format!(
                "expected source, sink, exists, delete or meta, got \"{}\"",
                printed(verb_name).0
            ),
        })?;
        let kernel = self
            .recorder
            .kernel
            .lock()
            .ok()
            .and_then(|k| k.upgrade())
            .ok_or_else(|| {
                Error::Unavailable(
                    "no kernel is attached to this recorder: the host calls TraceRecorder::attach"
                        .to_string(),
                )
            })?;
        // The slot is released by a guard, not after the await: a recording
        // whose future is dropped while pending (a deadline, a canceled
        // caller) would otherwise keep its slot until the process restarts.
        let slot = InFlight::take(&self.recorder);
        let Some(_slot) = slot else {
            return Err(Error::Refused(format!(
                "{MAX_SINK_IN_FLIGHT} recordings are already running; a target that records \
                 itself stops here"
            )));
        };
        let request = Request::new(verb, iri);
        // A recorder with a log writes the recording's lines there too, with
        // `trace=`, so the trace outlives the process. The lines are stamped
        // by the kernel's clock: the recorder reads none of its own.
        let (forward, unwritten) = self.recorder.sink_forward(&kernel);
        let forward_used = forward.is_some();
        // Under the CALLER's capability, and its run budget (deadline, retries,
        // memory): the recording is the caller's own resolution.
        let (id, result, lines) = self
            .recorder
            .record_in(
                &kernel,
                request,
                inv.capability,
                forward.as_deref(),
                Some(inv.issue_context().clone()),
            )
            .await;
        let outcome = match &result {
            Ok(_) => "ok".to_string(),
            Err(e) => e.kind().to_string(),
        };
        let unwritten = unwritten.or_else(|| {
            if forward_used {
                lines_said(&lines)
            } else {
                None
            }
        });
        Ok(Representation::new(
            media(TEXT_PLAIN),
            format!(
                "{id}\nrecorded trace {id} at {TRACE_ID_PREFIX}{id}, outcome {outcome}\n{}",
                unwritten.map_or(String::new(), |why| format!("{why}\n"))
            )
            .into_bytes(),
        ))
    }
}

/// What the Sink says of lines it did not write, true by construction: it
/// reads the counts taken as each line was forwarded. `None` when every kept
/// span's line was written.
fn lines_said(lines: &Lines) -> Option<String> {
    let left = lines.below_debug + lines.below_trace + lines.closed;
    if left == 0 {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    if lines.below_debug > 0 {
        parts.push(format!(
            "{} not written to the log: the log's level is below debug, and a resolution's line \
             is written from debug (a capability denial's at every level)",
            plural(lines.below_debug, "span was", "spans were")
        ));
    }
    if lines.below_trace > 0 {
        parts.push(format!(
            "{} not written to the log: the log's level is below trace",
            plural(lines.below_trace, "cache hit was", "cache hits were")
        ));
    }
    if lines.closed > 0 {
        parts.push(format!(
            "{} not written to the log: the log was closed while the target ran",
            plural(lines.closed, "span was", "spans were")
        ));
    }
    let head = if lines.written == 0 {
        "kept in memory only, ".to_string()
    } else {
        String::new()
    };
    let mut said = format!("{head}{}", parts.join("; "));
    if left > 0 && lines.written > 0 {
        said.push_str(&format!(
            "; {} of {} spans written",
            lines.written, lines.spans
        ));
    }
    Some(said)
}

#[async_trait]
impl Endpoint for TraceSetEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        match inv.request.verb {
            Verb::Sink => self.sink(inv).await,
            Verb::Source => {
                let (traces, scan) = self.recorder.list_scanned(inv.capability);
                Ok(match face(inv, &[TEXT_PLAIN, JSON])? {
                    JSON => Representation::new(
                        media(JSON),
                        self.recorder
                            .list_json_of(&traces, &scan, inv.capability)
                            .into_bytes(),
                    ),
                    _ => Representation::new(
                        media(TEXT_PLAIN),
                        self.recorder
                            .list_outline_of("recorded traces", &traces, &scan, inv.capability)
                            .into_bytes(),
                    ),
                })
            }
            other => Err(Error::Unsupported {
                verb: Some(other),
                detail: format!("{TRACE_IRI} answers Source and Sink"),
            }),
        }
    }

    fn name(&self) -> &str {
        "log-trace"
    }

    fn describe(&self) -> Description {
        Description::new("log-trace")
            .title("Recorded traces")
            .summary(
                "The traces the caller may read, newest first: id, root target, start, \
                 duration, outcome and how many spans are shown and withheld; only a reader \
                 of every trace sees how many older traces a full recorder dropped. Live: the \
                 set changes with every recording. Sink records one: it resolves target= \
                 with verb= under the caller's own capability, tracing on, stores the trace \
                 and answers its id.",
            )
            .action(
                ActionSpec::new(Verb::Source)
                    .summary(format!(
                        "the traces you may read, newest first. {OWNER_RULE}"
                    ))
                    .input(as_arg(&[TEXT_PLAIN, JSON]))
                    .output(TEXT_PLAIN)
                    .output(JSON)
                    .fails(FailureClass::Permanent),
            )
            .action(
                ActionSpec::new(Verb::Sink)
                    .summary(
                        "record one resolution: target= resolved with verb= under your \
                         capability; answers the trace id on the first line",
                    )
                    .requires(CAP_TRACE_RECORD)
                    .input(
                        ArgSpec::new("target")
                            .summary("the IRI to resolve, traced")
                            .class(XSD_ANY_URI)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("content")
                            .summary("the IRI to resolve, piped in instead of target=")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .group(ikigai_core::InputGroup::exactly_one(["target", "content"]))
                    .input(
                        ArgSpec::new("verb")
                            .summary("the verb to resolve it with")
                            .class(XSD_STRING)
                            .one_of(["source", "sink", "exists", "delete", "meta"])
                            .default_value("source"),
                    )
                    .output(TEXT_PLAIN)
                    .fails(FailureClass::Permanent)
                    .fails(FailureClass::Denied)
                    .fails(FailureClass::Refused)
                    .fails(FailureClass::Transient),
            )
    }
}

fn answer(
    recorder: &TraceRecorder,
    inv: &Invocation<'_>,
    span: Option<u64>,
) -> Result<Representation> {
    let id = binding(inv, "id")?;
    // Not readable and not present answer the same: a caller learns
    // nothing about traces it may not read.
    let (trace, scan) = recorder.get_scanned(id, inv.capability);
    let trace = trace.ok_or_else(|| {
        let mut words = format!("no trace \"{}\" you may read", printed(id).0);
        // What the log's read-back did not read is the whole log's, never the
        // id's (the scan counts every line that names a trace, not only the
        // id's), and every miss does the same one scan. The same bytes answer
        // an id that is not readable and one that does not exist.
        for w in scan.words() {
            words.push_str("; ");
            words.push_str(&w);
        }
        Error::NotFound(words)
    })?;
    if let Some(n) = span {
        let one = trace.spans.iter().find(|s| s.span == n);
        if !one.is_some_and(|s| s.readable_by(inv.capability)) {
            return Err(Error::NotFound(format!(
                "no span {n} you may read in trace {}",
                printed(id).0
            )));
        }
    }
    let repr = match face(inv, &[TEXT_PLAIN, TURTLE, JSON])? {
        TURTLE => {
            let r = Representation::new(
                media(TURTLE),
                trace.turtle_of(inv.capability, span).into_bytes(),
            );
            // A function of the trace and the reader; the kernel keys its
            // cache on the reader's capability. A trace read back from disk
            // may still be growing, so it is not.
            if trace.origin == Origin::Memory {
                r.cacheable()
            } else {
                r
            }
        }
        JSON => Representation::new(
            media(JSON),
            trace.json_of(inv.capability, span).into_bytes(),
        ),
        _ => Representation::new(
            media(TEXT_PLAIN),
            trace.outline_of(inv.capability, span).into_bytes(),
        ),
    };
    Ok(repr)
}

fn read_action(summary: &str) -> ActionSpec {
    ActionSpec::new(Verb::Source)
        .summary(format!("{summary}. {OWNER_RULE}"))
        .fails(FailureClass::Permanent)
}

/// `urn:log:trace:id:{id}`.
pub struct TraceByIdEndpoint {
    recorder: Arc<TraceRecorder>,
}

#[async_trait]
impl Endpoint for TraceByIdEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        source_only(inv, "a recorded trace")?;
        answer(&self.recorder, inv, None)
    }
    fn name(&self) -> &str {
        "log-trace-id"
    }
    fn describe(&self) -> Description {
        Description::new("log-trace-id")
            .title("One recorded trace")
            .summary(
                "One traced resolution, recorded once and never rewritten. The outline states \
                 one span per line with its depth, target, duration and what happened in \
                 words; the Turtle face is PROV-O, one prov:Activity per span and \
                 prov:wasInformedBy for the tree, cacheable for a trace held in memory.",
            )
            .action(
                read_action("the trace")
                    .input(id_binding())
                    .input(as_arg(&[TEXT_PLAIN, TURTLE, JSON]))
                    .output(TEXT_PLAIN)
                    .output(TURTLE)
                    .output(JSON),
            )
    }
}

/// `urn:log:trace:id:{id}:span:{n}`: one span, its depth from the whole trace.
pub struct TraceSpanEndpoint {
    recorder: Arc<TraceRecorder>,
}

#[async_trait]
impl Endpoint for TraceSpanEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        source_only(inv, "a recorded span")?;
        let n = binding(inv, "n")?;
        let n = n.parse::<u64>().map_err(|_| Error::InvalidArgument {
            name: "n".to_string(),
            detail: format!("a span id is a whole number, not \"{}\"", printed(n).0),
        })?;
        answer(&self.recorder, inv, Some(n))
    }
    fn name(&self) -> &str {
        "log-trace-span"
    }
    fn describe(&self) -> Description {
        Description::new("log-trace-span")
            .title("One span of a recorded trace")
            .summary(
                "One span, its depth stated from the whole trace. A one-span answer does not \
                 say how many other spans were withheld.",
            )
            .action(
                read_action("one span of the trace")
                    .input(id_binding())
                    .input(
                        ArgSpec::new("n")
                            .summary("the span id within the trace")
                            .class("http://www.w3.org/2001/XMLSchema#integer")
                            .binding(),
                    )
                    .input(as_arg(&[TEXT_PLAIN, TURTLE, JSON]))
                    .output(TEXT_PLAIN)
                    .output(TURTLE)
                    .output(JSON),
            )
    }
}

/// `urn:log:trace:target:{iri}` and `urn:log:trace:principal:{p}`.
pub struct TracePartitionEndpoint {
    recorder: Arc<TraceRecorder>,
    by_principal: bool,
}

#[async_trait]
impl Endpoint for TracePartitionEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        source_only(inv, "a partition of the recorded traces")?;
        let reader = inv.capability;
        let (title, only) = if self.by_principal {
            let p = binding(inv, "p")?;
            (
                format!("traces recorded by {}", printed(p).0),
                Only::Owner(p),
            )
        } else {
            let iri = binding(inv, "iri")?;
            (
                format!("traces whose root resolved {}", printed(iri).0),
                Only::Root(iri),
            )
        };
        let (traces, scan) = self.recorder.list_of(reader, only);
        Ok(match face(inv, &[TEXT_PLAIN, JSON])? {
            JSON => Representation::new(
                media(JSON),
                self.recorder
                    .list_json_of(&traces, &scan, reader)
                    .into_bytes(),
            ),
            _ => Representation::new(
                media(TEXT_PLAIN),
                self.recorder
                    .list_outline_of(&title, &traces, &scan, reader)
                    .into_bytes(),
            ),
        })
    }
    fn name(&self) -> &str {
        if self.by_principal {
            "log-trace-principal"
        } else {
            "log-trace-target"
        }
    }
    fn describe(&self) -> Description {
        let faces = [TEXT_PLAIN, JSON];
        if self.by_principal {
            Description::new("log-trace-principal")
                .title("Recorded traces, by principal")
                .summary(
                    "The traces principal p recorded, newest first. Requires \
                     urn:cap:log:trace:read: it reads another principal's record. Live.",
                )
                .action(
                    ActionSpec::new(Verb::Source)
                        .summary("the traces p recorded, newest first")
                        .requires(CAP_TRACE_READ)
                        .input(
                            ArgSpec::new("p")
                                .summary("the principal IRI")
                                .class(XSD_STRING)
                                .binding(),
                        )
                        .input(as_arg(&faces))
                        .output(TEXT_PLAIN)
                        .output(JSON)
                        .fails(FailureClass::Permanent)
                        .fails(FailureClass::Denied),
                )
        } else {
            Description::new("log-trace-target")
                .title("Recorded traces, by root target")
                .summary(
                    "The traces you may read whose root span resolved iri, newest first. A \
                     trace whose root you may not see is not matched. Live.",
                )
                .action(
                    read_action("the traces whose root resolved iri")
                        .input(
                            ArgSpec::new("iri")
                                .summary("the root target IRI")
                                .class(XSD_STRING)
                                .binding(),
                        )
                        .input(as_arg(&faces))
                        .output(TEXT_PLAIN)
                        .output(JSON),
                )
        }
    }
}

/// `urn:log:trace:diff` with `a=` and `b=`: the difference of two traces'
/// time-free shapes, computed by `urn:rdf:diff` (the host binds
/// `ikigai_rdf::space()`); nothing here compares graphs.
pub struct TraceDiffEndpoint {
    recorder: Arc<TraceRecorder>,
}

impl TraceDiffEndpoint {
    async fn side(
        &self,
        inv: &Invocation<'_>,
        ours: &str,
        theirs: &str,
        mode: &str,
    ) -> Result<String> {
        let request = Request::new(
            Verb::Source,
            Iri::parse("urn:rdf:diff").expect("a valid IRI"),
        )
        .with_arg("content", ArgRef::Inline(ours.as_bytes().to_vec()))
        .with_arg("with", ArgRef::Inline(theirs.as_bytes().to_vec()))
        .with_arg("mode", ArgRef::Inline(mode.as_bytes().to_vec()));
        let repr = inv.issue(request).await?;
        String::from_utf8(repr.bytes.to_vec())
            .map_err(|_| Error::Endpoint("urn:rdf:diff answered bytes that are not UTF-8".into()))
    }
}

#[async_trait]
impl Endpoint for TraceDiffEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        source_only(inv, TRACE_DIFF_IRI)?;
        let reader = inv.capability;
        let mut shapes = Vec::new();
        for name in ["a", "b"] {
            let id = inv.inline_str(name)?.trim();
            // The same answer, and the same words on what the log's read-back
            // did not read, as the trace's own not-found: an absent trace may
            // lie past it.
            let (trace, scan) = self.recorder.get_scanned(id, reader);
            let trace = trace.ok_or_else(|| {
                let mut detail = format!("no trace \"{}\" you may read", printed(id).0);
                for w in scan.words() {
                    detail.push_str("; ");
                    detail.push_str(&w);
                }
                Error::InvalidArgument {
                    name: name.to_string(),
                    detail,
                }
            })?;
            shapes.push(trace.shape_turtle(reader));
        }
        let (a, b) = (&shapes[0], &shapes[1]);
        match face(inv, &[TEXT_PLAIN, TURTLE])? {
            TURTLE => {
                let mode = crate::endpoints::opt(inv, "mode")?.unwrap_or("added");
                if mode != "added" && mode != "removed" {
                    return Err(Error::InvalidArgument {
                        name: "mode".to_string(),
                        detail: format!("added or removed, not \"{}\"", printed(mode).0),
                    });
                }
                let body = self.side(inv, b, a, mode).await?;
                Ok(Representation::new(media(TURTLE), body.into_bytes()))
            }
            _ => {
                let added = self.side(inv, b, a, "added").await?;
                let removed = self.side(inv, b, a, "removed").await?;
                let lines = |turtle: &str| -> Vec<String> {
                    let mut out: Vec<String> = oxrdfio::RdfParser::from_format(RdfFormat::Turtle)
                        .for_reader(turtle.as_bytes())
                        .filter_map(|q| q.ok())
                        .map(|q| {
                            format!(
                                "{} {} {}",
                                shown(&q.subject.to_string()),
                                shown(&q.predicate.to_string()),
                                shown(&q.object.to_string())
                            )
                        })
                        .collect();
                    out.sort();
                    out
                };
                let (added, removed) = (lines(&added), lines(&removed));
                let mut out = format!(
                    "difference of two traces (spans named {TRACE_DIFF_IRI}:span:{{n}}; times, \
                     durations and ids are not compared): {} only in b, {} only in a\n",
                    plural(added.len(), "statement", "statements"),
                    plural(removed.len(), "statement", "statements"),
                );
                for l in &added {
                    out.push_str(&format!("only in b: {l}\n"));
                }
                for l in &removed {
                    out.push_str(&format!("only in a: {l}\n"));
                }
                Ok(Representation::new(media(TEXT_PLAIN), out.into_bytes()))
            }
        }
    }
    fn name(&self) -> &str {
        "log-trace-diff"
    }
    fn describe(&self) -> Description {
        let id_arg = |name: &str, what: &str| {
            ArgSpec::new(name)
                .summary(format!("the id of the {what} trace"))
                .class(XSD_STRING)
        };
        Description::new("log-trace-diff")
            .title("The difference of two recorded traces")
            .summary(
                "What differs between traces a and b, ignoring ids, times and durations: \
                 composed from urn:rdf:diff, which the host binds. The outline lists both \
                 sides in words; the Turtle face answers one side (mode=added: only in b; \
                 mode=removed: only in a).",
            )
            .action(
                read_action("the difference of traces a and b")
                    .input(id_arg("a", "first"))
                    .input(id_arg("b", "second"))
                    .input(as_arg(&[TEXT_PLAIN, TURTLE]))
                    .input(
                        ArgSpec::new("mode")
                            .summary(
                                "for the Turtle face: added (only in b) or removed (only in a)",
                            )
                            .class(XSD_STRING)
                            .one_of(["added", "removed"])
                            .default_value("added"),
                    )
                    .output(TEXT_PLAIN)
                    .output(TURTLE)
                    .fails(FailureClass::Unknown),
            )
    }
}

/// The trace space. Bind it ABOVE [`crate::endpoints::space`] in a host, whose
/// `urn:log:{segment}` template matches every `urn:log:` IRI. The diff needs
/// `urn:rdf:diff` bound too (`ikigai_rdf::space()`), and the Sink needs the
/// kernel attached ([`TraceRecorder::attach`]).
pub fn trace_space(recorder: Arc<TraceRecorder>) -> ikigai_core::EndpointSpace {
    let template =
        |t: &str| ikigai_core::UriTemplate::parse(t).expect("the trace templates are valid");
    ikigai_core::EndpointSpace::new()
        .bind(
            ikigai_core::Exact::new(TRACE_IRI),
            TraceSetEndpoint::new(recorder.clone()),
        )
        .bind(
            ikigai_core::Exact::new(TRACE_DIFF_IRI),
            TraceDiffEndpoint {
                recorder: recorder.clone(),
            },
        )
        .bind(
            template(TRACE_TARGET_TEMPLATE),
            TracePartitionEndpoint {
                recorder: recorder.clone(),
                by_principal: false,
            },
        )
        .bind(
            template(TRACE_PRINCIPAL_TEMPLATE),
            TracePartitionEndpoint {
                recorder: recorder.clone(),
                by_principal: true,
            },
        )
        .bind(
            template(TRACE_SPAN_TEMPLATE),
            TraceSpanEndpoint {
                recorder: recorder.clone(),
            },
        )
        .bind(template(TRACE_ID_TEMPLATE), TraceByIdEndpoint { recorder })
}

#[cfg(test)]
mod tests {
    /// The recorder reads no ambient clock or randomness: on
    /// wasm32-unknown-unknown `SystemTime::now` traps, and this crate's lib is
    /// linted there. The seed comes from the host.
    #[test]
    fn the_recorder_reads_no_ambient_clock_or_randomness() {
        let source = include_str!("trace.rs");
        let code = source
            .split("#[cfg(test)]")
            .next()
            .expect("the module has code before its tests");
        for ambient in ["SystemTime", "Instant::now", "RandomState", "thread_rng"] {
            assert!(!code.contains(ambient), "trace.rs reads {ambient}");
        }
    }
}
