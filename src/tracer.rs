//! The kernel writes the log: [`ikigai_core::Tracer`] → entries.
//!
//! Everything before this milestone was a log nothing wrote to. [`LogTracer`] is
//! the seam that changes that: a host installs one with
//! [`Kernel::set_tracer`](ikigai_core::Kernel::set_tracer) and every resolution
//! the kernel performs lands as a `log:Resolution` — **trap-free by
//! construction**, because nobody is composing prose. The target is an IRI
//! because a `Request` holds an IRI; the duration is a duration because the
//! kernel subtracted two instants.
//!
//! ## The mapping is nearly one-to-one, which is the point
//!
//! | [`TraceEvent`] | entry |
//! |---|---|
//! | `target` | the subject column → `log:resolved` (`⊂ prov:used`) |
//! | `thread` | `worker=` → `log:worker` — **not** `log:thread`; in ikigai a thread is a GOLDEN thread |
//! | `started` | the leading timestamp → `prov:startedAtTime` |
//! | `ended − started` | `dur=` → `log:durationMs` |
//! | `cache_hit` | **the CLASS**: `log:CacheHit` vs `log:Resolution` |
//! | `span` / `parent` | `span=` / `parent=` → `log:span` / `log:parentSpan` |
//! | `capability` | `cap=` per scope; absent = full authority |
//! | `notes` | `key=value` columns, through the vocabulary's term table |
//! | `notes[DENIED_NOTE]` | **the CLASS**: `log:CapabilityDenied`, plus `denied=` |
//! | `notes[FAILED_NOTE]` | `failed=` → `log:failureKind`; `denied` is **the CLASS** `log:EndpointDenied` |
//! | `notes[DEPTH_NOTE]` | **the CLASS**: `log:DepthExceeded`, plus `depth=` → `log:depth` |
//! | `notes[LIMITED_NOTE \| ALIAS_MISS_NOTE \| SCOPE_MISS_NOTE \| SEALED_NOTE]` | **the CLASS**: `log:NotResolved` (it never ran, so it used nothing), plus the note's own column |
//! | every other core note | its own column, spelled as core spells the key: `alias=`, `scope=`, `uncached=`, … (see `vocabulary.ttl`) |
//! | an endpoint's own note, under a key neither core nor the vocabulary names | its own column, the value as a `sha256:` digest, never the text (see [`persisted_note`]) |
//! | the `capability`'s one `urn:cap:principal:<iri>` | `principal=` → `log:onBehalfOf` |
//!
//! `principal=` is the one column read OUT of another: a door that authenticated
//! a party mints `urn:cap:principal:<iri>` into the capability the request runs
//! under (core 0.1.93, ledger #1077), and the event carries that capability, so
//! the principal reaches the log with no name supplied out of band — see
//! [`principal_of`]. The scope stays in its `cap=` column as well, verbatim.
//!
//! `cache_hit` selects a CLASS and never a boolean column, because a class is
//! what the level dial can exclude: `log:CacheHit` is `rdfs:subClassOf
//! log:Resolution` at `log:minLevel log:trace`, one notch above the resolutions
//! it is otherwise identical to.
//!
//! ## ★ The refusal the log could not previously write
//!
//! The capability floor is enforced **before dispatch**, so the endpoint that
//! would record a refusal is the one being refused — T2 could not close that
//! and shipped [`LogHandle::record_denial`](crate::LogHandle::record_denial) for
//! hosts that catch `Error::Denied`. Core 0.1.62 reports the refusal to the
//! tracer instead ([`ikigai_core::DENIED_NOTE`]), so it lands here with no one
//! catching anything, and `log:CapabilityDenied` is `log:minLevel log:always`
//! because a refused authority is a security fact.
//!
//! A denial names something that never RAN: `started` and `ended` are both
//! `None`. So the entry carries **no `dur=`** — an invented zero would state
//! that a refused request took no time to run, which is a different claim from
//! not having run — and its timestamp is the clock's reading at the refusal.
//!
//! Two facts that must never share a column: `denied=` is the scope the caller
//! **lacked**, `cap=` is the authority it **held**.
//!
//! ## ★★ Installing a tracer costs a `TraceEvent` per resolution, at every level
//!
//! `Kernel::global_scope()` gates only on the atomic `set_tracer` flips. There is
//! **no per-class or per-level filter upstream of `record()`**, so the kernel
//! builds and hands over a fully populated `TraceEvent` — target and thread as
//! `String`s, the capability scopes cloned into a `Vec` — for every resolution
//! the moment a tracer is installed.
//!
//! ⇒ **The level dial filters what is WRITTEN, not what is BUILT.** At
//! `error`, where this tracer writes nothing but denials, the process still pays
//! that allocation per resolution. Anyone reasoning "the log is effectively off,
//! so it is free" is wrong, and the honest lever is `destination = "off"` (or
//! never installing the tracer), not a low level.
//!
//! What this side owes in return is to make its own half cheap, and it does:
//! [`LogHandle::emits`](crate::LogHandle::emits) is asked **before** an [`Entry`]
//! is built, against a rank resolved once at segment open. An excluded class
//! costs one lock and one integer comparison here and allocates nothing.
//!
//! Measured rather than asserted (release build, 50,000 computed resolutions,
//! min of three; `cargo test --release measure_tracer -- --ignored --nocapture`
//! re-derives it):
//!
//! | | ns/resolution |
//! |---|---|
//! | no tracer installed | 566 |
//! | a tracer that DISCARDS every event | 628 — **+11%, and this is the kernel's half** |
//! | `LogTracer` at `error`, writing nothing | 692 — +22% |
//! | `LogTracer` at `debug`, one flushed line | 2,177 — +285% |
//!
//! So "logging is off" costs a fifth of a resolution, and about half of that is
//! not this crate's to give back. If that is too much, the lever is not to
//! install a tracer — or, upstream, an opt-in reporter in the kernel that lets
//! an observer say what it wants before the event is built.
//!
//! ## ★★★ No sampling
//!
//! Rejected in the design, and the reason holds: a sampled log is holes
//! everywhere with no brackets — unexplainable by construction, because a hash
//! chain is tamper-evident and **not** omission-evident, and a sampled hole has
//! no marker bracketing it. The level dial is the honest knob: it excludes whole
//! CLASSES, and the segment header records the level, so an absent
//! `log:Resolution` in a segment that ran at `info` is explained by the record
//! itself. If the volume is still too high, the answer is an opt-in reporter
//! upstream in the kernel — not holes here.
//!
//! ## ★ Recursion would be catastrophic, and is impossible by construction
//!
//! A tracer that wrote by RESOLVING would produce a `TraceEvent` for its own
//! write, which would produce another, forever. Nothing here resolves:
//! [`Writer`](crate::Writer) appends through a [`LineSink`](crate::LineSink) —
//! `std::fs` for a file, `stderr` for a console — and the segment reader that
//! T3 built likewise uses `std::fs` rather than `urn:file:`. The write path
//! never touches a [`Kernel`](ikigai_core::Kernel).
//!
//! That is a property of today's code, not a law, so it is defended twice: a
//! test asserts that one resolution lands exactly one entry, and `record()`
//! holds a per-thread re-entrancy guard. If the write path ever does start
//! resolving, the guard turns an unbounded recursion into a **counted drop** —
//! the failure becomes a `log:Dropped reason=reentrant` line in the chain
//! instead of a dead process.
//!
//! ## ★ A tracer must not break the resolution it observes
//!
//! [`Tracer::record`] returns `()`. A write failure cannot reach the caller by
//! design — which makes it a silent-loss hazard, and silent loss is the thing
//! this crate has spent four milestones removing. So:
//!
//! * **Nothing propagates.** A failed write does not fail the resolution.
//! * **Nothing panics.** `record()` runs inside somebody else's resolution, and
//!   a panic there would take down a request that had nothing to do with
//!   logging. The body runs under [`std::panic::catch_unwind`],
//!   which also covers the seams this crate does not own: a host's
//!   [`ClosureSink`](crate::ClosureSink), or a `Mutex` poisoned by an unrelated
//!   thread.
//! * **Everything lost is counted**, and the count lands as a
//!   `log:Dropped count=N reason=…` entry — always-land, declared for exactly
//!   this. The reason is one of four fixed tokens rather than composed prose;
//!   see [`DROP_REASONS`].
//!
//! ## ★ Per-tenant: attribution, and the one lock everything goes through
//!
//! A daemon logging its own work installs one tracer with `set_tracer` and the
//! instance in the segment header is the whole attribution story. A server
//! handling several principals at once needs a second axis — **who the work was
//! done for**, distinct from **which process did it** — and the kernel already
//! provides the seam: [`Kernel::issue_traced`](ikigai_core::Kernel::issue_traced)
//! takes a tracer per call and gives it its own span-id space, threaded across
//! `fan_out`. What this module adds is the other two halves.
//!
//! **Attribution** is [`Principal`] and the `principal=` column it writes,
//! which transrepts to `log:onBehalfOf` plus a skolemized `prov:Delegation`.
//! This crate records a principal and authenticates nothing. It has two sources,
//! read in this order for every entry:
//!
//! 1. **The capability the invocation ran under** ([`principal_of`]). A door
//!    mints `urn:cap:principal:<iri>` (core's `Capability::with_principal`) and
//!    the kernel hands the event that capability, so ANY `LogTracer` attributes
//!    the request, the process's own `set_tracer` one included, and per
//!    invocation: a sub-request that shed the principal (`issue_attenuated` to
//!    scopes that do not name it) is logged as what it was, anonymous. Root
//!    names nobody, and a capability carrying two principals names nobody
//!    (core's rule, read through core rather than restated here).
//! 2. **The tracer's own** ([`on_behalf_of`](LogTracer::on_behalf_of)), for a
//!    host that names its tenant per call rather than minting it, and for
//!    whatever the capability does not name. Where both name one, the capability
//!    wins: it is what the kernel enforced for this invocation, while the tracer's
//!    is the host's label for the whole tree.
//!
//! **Write concurrency** was already safe and it is worth saying exactly why,
//! because the reason is not "the writer is careful". [`LogHandle`] holds its
//! [`Writer`](crate::Writer) behind one `Mutex` and holds that lock across the
//! whole of an append — sequence number, render, `write_line`, `flush`, chain
//! advance, and any seal the entry triggers. [`Writer`](crate::Writer) is not `Sync` and is
//! reachable no other way, so **an unserialized variant of this crate does not
//! compile**; N tracers through one handle cannot interleave a line, skip a
//! sequence number or fold the chain out of order. Rotation takes the same lock
//! for its whole duration, so no entry can land mid-rotation either — the
//! `log:ChainBroken` that nobody caused is not reachable from this direction.
//!
//! The one thing that WAS racy is now closed: [`LogHandle::write`] releases the
//! lock before rotating (it must — `rotate` takes it), so two threads could both
//! observe the same segment as due and rotate it twice, the second rolling a
//! successor one entry old. The decision is now made under the lock and behind a
//! rotation-in-progress flag. The remaining, deliberate looseness is that a
//! writer entering that window appends to the segment that is about to roll, so
//! a segment can exceed its entry bound by the number of threads that were in
//! flight. Bounded, recorded, and cheaper than holding a lock across a
//! filesystem operation.
//!
//! ## Which processes install it
//!
//! The module ships the knob; the **host** decides the policy — the same answer
//! as [`LogHandle::open`](crate::LogHandle::open), and for the same reason. A
//! space binding does not install a tracer and neither does any `Default`: a
//! one-shot `ikigai -c` must not start tracing.
//!
//! ```no_run
//! use std::sync::Arc;
//! use ikigai_core::{Kernel, SystemClock};
//! use ikigai_log::{LogHandle, LogTracer};
//!
//! # fn wire(kernel: &Kernel, handle: Arc<LogHandle>) {
//! let clock = Arc::new(SystemClock);
//! // The SAME clock the kernel was built with: an entry stamped from a second
//! // clock cannot be reconciled with the resolutions around it.
//! let tracer = Arc::new(LogTracer::new(handle, clock));
//! kernel.set_tracer(tracer);
//! # }
//! ```

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use ikigai_core::{
    Capability, Clock, SwapEvent, SwapObserver, TraceEvent, Tracer, ALIAS_MISS_NOTE, ALIAS_NOTE,
    ANSWERED_NOTE, COLLECTED_NOTE, DEFAULTED_NOTE, DENIED_NOTE, DEPENDS_ON_MORE_NOTE,
    DEPENDS_ON_NOTE, DEPTH_NOTE, FAILED_NOTE, FAILURE_CACHED_NOTE, GRANTED_FOR_NOTE, GRANTED_NOTE,
    LEAF_NOTE, LEVEL_NOTE, LIMITED_NOTE, PRINCIPAL_SCOPE_PREFIX, REVALIDATED_NOTE,
    SCOPE_CLOCK_NOTE, SCOPE_MISS_NOTE, SCOPE_NOTE, SEALED_NOTE, UNCACHED_NOTE,
    UNDECLARED_FAILURE_NOTE, VERB_NOTE,
};
use sha2::{Digest, Sha256};

use crate::endpoints::LogHandle;
use crate::line::{shown, Entry, Timestamp};
use crate::vocabulary::{
    Vocabulary, CACHE_HIT_CLASS, CAPABILITY_DENIED_CLASS, DEPTH_EXCEEDED_CLASS, DROPPED_CLASS,
    ENDPOINT_DENIED_CLASS, NOT_RESOLVED_CLASS, PRINCIPAL_KEY, RESOLUTION_CLASS, SWAP_CLASS,
};

/// The [`TraceEvent::notes`] keys that mark an event core recorded for a request
/// that never RAN and was not refused an authority: a limiter's hit
/// ([`LIMITED_NOTE`]), a rewrite onto nothing ([`ALIAS_MISS_NOTE`]), a miss inside
/// a non-empty chain ([`SCOPE_MISS_NOTE`]) and a seal breach ([`SEALED_NOTE`]).
/// Any one of them makes the entry `log:NotResolved` ([`class_for`]). Named
/// through core's own constants, so they cannot drift from core's spelling.
///
/// The rule keys on the NOTES and not on a missing `started`, because a kernel
/// built without a clock reports every event with no start, the ones that ran
/// included.
pub const NOT_RESOLVED_NOTES: [&str; 4] =
    [LIMITED_NOTE, ALIAS_MISS_NOTE, SCOPE_MISS_NOTE, SEALED_NOTE];

/// Every [`TraceEvent::notes`] key core itself writes (ikigai-core 0.5.11),
/// pinned against the constants the resolved core exports by
/// `tests/note_exposure.rs` (`core_notes_matches_the_note_constants_core_exports`). A
/// note under one of these keys, or under a key the segment's vocabulary
/// declares, is written verbatim; any other note is an endpoint's own and is
/// written as a digest. See [`persisted_note`].
pub const CORE_NOTES: [&str; 24] = [
    VERB_NOTE,
    DEPENDS_ON_NOTE,
    DEPENDS_ON_MORE_NOTE,
    DENIED_NOTE,
    DEPTH_NOTE,
    FAILED_NOTE,
    UNDECLARED_FAILURE_NOTE,
    FAILURE_CACHED_NOTE,
    ALIAS_NOTE,
    ALIAS_MISS_NOTE,
    SCOPE_NOTE,
    SCOPE_MISS_NOTE,
    LIMITED_NOTE,
    ANSWERED_NOTE,
    SEALED_NOTE,
    GRANTED_NOTE,
    GRANTED_FOR_NOTE,
    LEVEL_NOTE,
    UNCACHED_NOTE,
    LEAF_NOTE,
    REVALIDATED_NOTE,
    DEFAULTED_NOTE,
    COLLECTED_NOTE,
    SCOPE_CLOCK_NOTE,
];

/// The value [`LogTracer`] writes for the note `key = value` (ledger #4852).
///
/// An endpoint's [`trace_note`](ikigai_core::Invocation::trace_note) value is
/// free text the endpoint chooses, and it can carry request data: an argument,
/// a path, a user's input. A segment outlives the request and is read by anyone
/// who can read the log, so that text is not written. The value goes to disk
/// verbatim only when its KEY is one whose meaning is fixed elsewhere:
///
/// * one of core's own notes ([`CORE_NOTES`]), which the kernel writes; or
/// * a key the open segment's vocabulary declares with `log:keyName`. A host
///   that wants an endpoint's note on disk as text (an LLM facade's `model=`,
///   say) declares the key with [`Vocabulary::extend`] and so states that its
///   values are fit to keep. An operator does the same without code with
///   `[notes] keep = ["model"]` in `log.toml`: each kept key is declared in the
///   vocabulary the next segment opens with ([`Vocabulary::keeping_notes`]).
///
/// Any other note keeps its column, so the line still says the endpoint noted
/// something and two equal notes still compare equal, but its value is
/// `sha256:` and 64 lowercase hex digits over the text's UTF-8 bytes.
///
/// **A digest hides text, it does not keep a secret.** Anyone who can guess a
/// short value (a known path, a yes/no) can hash the guess and compare. Keep
/// secrets out of trace notes; this only stops the log from being a copy of
/// what the endpoint wrote.
///
/// Also not covered: `trace_note` lets an endpoint write under a core key (all
/// but `verb`, `depends-on` and `depends-on-more`), and such a note is written
/// as text like the kernel's own.
///
/// ```
/// use ikigai_log::{persisted_note, Vocabulary};
///
/// let vocabulary = Vocabulary::builtin();
/// // Core's note and a declared column: verbatim.
/// assert_eq!(persisted_note("uncached", "declared", vocabulary), "declared");
/// assert_eq!(persisted_note("wait", "12", vocabulary), "12");
/// // An endpoint's own note: digested.
/// let kept = persisted_note("detail", "read /home/alice/notes.txt", vocabulary);
/// assert!(kept.starts_with("sha256:") && !kept.contains("alice"));
/// assert_eq!(kept.len(), "sha256:".len() + 64);
/// ```
pub fn persisted_note<'v>(
    key: &str,
    value: &'v str,
    vocabulary: &Vocabulary,
) -> std::borrow::Cow<'v, str> {
    if CORE_NOTES.contains(&key) || vocabulary.key(key).is_some() {
        return std::borrow::Cow::Borrowed(value);
    }
    let digest = Sha256::digest(value.as_bytes());
    let mut out = String::with_capacity("sha256:".len() + 64);
    out.push_str("sha256:");
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    std::borrow::Cow::Owned(out)
}

/// The `reason=` token on each `log:Dropped` entry, one per way this tracer can
/// lose a fact. Fixed tokens, not composed prose: the entries the kernel writes
/// are trap-free precisely because nobody is writing sentences, and the marker
/// for a lost one must hold to the same rule if it is to be queried rather than
/// read.
///
/// * `write-failed` — the sink refused it (a full disk, a closed stream).
/// * `unwritable` — the event could not be rendered as a line at all. In
///   practice a note whose key is not a writable column: a `key=` must start
///   with a letter and hold only alphanumerics, `_`, `.` or `-`, and an
///   endpoint's [`trace_note`](ikigai_core::Invocation::trace_note) is free text.
/// * `reentrant` — `record()` was entered from inside `record()` on one thread.
///   Impossible while the write path uses `std::fs`; see the module docs.
/// * `panicked` — something under `record()` unwound. Caught rather than
///   propagated, because it is not this resolution's fault.
pub const DROP_REASONS: [&str; 4] = ["write-failed", "unwritable", "reentrant", "panicked"];

const DROP_WRITE_FAILED: usize = 0;
const DROP_UNWRITABLE: usize = 1;
const DROP_REENTRANT: usize = 2;
const DROP_PANICKED: usize = 3;

thread_local! {
    /// Set while this thread is inside [`LogTracer::record`]. See the module
    /// docs: the guard exists so that a write path which someday resolves
    /// degrades into a counted drop instead of an unbounded recursion.
    static RECORDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// =====================================================================================
// The principal: attribution that is not the process
// =====================================================================================

/// The longest principal IRI this crate will write: core's
/// [`MAX_PRINCIPAL_LEN`](ikigai_core::MAX_PRINCIPAL_LEN), the same constant and
/// not a second one that agrees today, so every principal a door can mint into a
/// capability is one this crate can write.
///
/// A bound rather than a truncation: a principal is caller-supplied in the
/// general case, it lands on **every** entry of a connection, and a log line is
/// the one artifact in this crate that must stay one line and stay greppable.
/// 512 bytes is far past every IRI shape the ecosystem uses (a `urn:*` name, a
/// certificate fingerprint, a DID) and far short of a line that no longer reads
/// as a line, and the refusal names the length so an operator can see what was
/// asked for.
///
/// ```
/// assert_eq!(ikigai_log::MAX_PRINCIPAL_LEN, 512);
/// assert_eq!(ikigai_log::MAX_PRINCIPAL_LEN, ikigai_core::MAX_PRINCIPAL_LEN);
/// ```
pub const MAX_PRINCIPAL_LEN: usize = ikigai_core::MAX_PRINCIPAL_LEN;

/// The subject of the probe line [`Principal::new`] renders and parses back.
/// Its own IRI, so a principal that swallowed the subject column is caught by
/// the column coming back as something else.
const PROBE_SUBJECT: &str = "urn:ikigai:log:principal-probe";

/// Why an IRI cannot be a [`Principal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrincipalError {
    /// Longer than [`MAX_PRINCIPAL_LEN`].
    TooLong {
        /// How long it was.
        length: usize,
    },
    /// It does not survive a round trip through the line grammar as a **bare**
    /// column: it is not an absolute IRI, or it holds something the scanner
    /// treats as structure, so writing it would need quoting and a quoted
    /// principal is one `grep` cannot find.
    NotAColumn {
        /// What was offered.
        offered: String,
        /// What went wrong, in one clause.
        detail: String,
    },
    /// It is not an IRI RDF will accept, so the graph face would degrade it to
    /// a literal and the delegation could not be stated at all.
    NotAnRdfIri {
        /// What was offered.
        offered: String,
    },
}

impl std::fmt::Display for PrincipalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PrincipalError::TooLong { length } => write!(
                f,
                "a principal may be at most {MAX_PRINCIPAL_LEN} bytes and this one is {length}"
            ),
            PrincipalError::NotAColumn { offered, detail } => write!(
                f,
                "{} cannot be written as a principal: {detail}",
                shown(offered)
            ),
            PrincipalError::NotAnRdfIri { offered } => {
                write!(f, "{} is not an IRI RDF will accept", shown(offered))
            }
        }
    }
}

impl std::error::Error for PrincipalError {}

/// Who a [`LogTracer`]'s entries were written **for** — the tenant, the
/// connection's identity, the agent a host is serving. Distinct from the
/// instance, which is the process that did the work; both facts are real and
/// neither replaces the other.
///
/// ## ★ This crate records a principal; it does not authenticate one
///
/// Where the IRI comes from is the **host's** question and deliberately not
/// answered here. A wire server has a certificate fingerprint, a passkey host
/// has a credential id, a peer has a peer name — inventing a fourth identity
/// model inside a logging module would put the least-informed component in
/// charge of the most consequential answer. So the host names the principal,
/// by minting it into the capability at its door (read back by
/// [`principal_of`]) or by handing it to
/// [`on_behalf_of`](LogTracer::on_behalf_of), and this crate writes down exactly
/// what it was told, which is the only claim the log can honestly make about it.
///
/// ## ★★ And it is caller-supplied data reaching a greppable format
///
/// So the constructor **parses the output rather than filtering the input**: it
/// renders a probe line carrying this value and parses that line back, and
/// accepts the principal only if every column comes back unchanged and the
/// value was written BARE. A principal that would have to be quoted (a space, a
/// tab, a newline, a `"`, a control or bidirectional formatting character) is
/// refused rather than escaped — escaping would be
/// lossless and still wrong, because `grep 'principal=urn:agent:x'` is half the
/// reason the format is what it is, and a quoted column is invisible to it.
///
/// The refusal happens **once, when a connection's tracer is built** — not per
/// entry — so a host learns immediately, by `Result`, rather than discovering a
/// silently unattributed log later.
///
/// ```
/// use ikigai_log::Principal;
///
/// assert!(Principal::new("urn:agent:calendar").is_ok());
/// assert!(Principal::new("urn:agent:two words").is_err()); // would be quoted
/// assert!(Principal::new("no-scheme").is_err()); // not an absolute IRI
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Principal(String);

impl Principal {
    /// The principal named by `iri`, or why it cannot be one.
    pub fn new(iri: impl Into<String>) -> Result<Principal, PrincipalError> {
        let iri = iri.into();
        match bare_iri_column(PRINCIPAL_KEY, &iri, MAX_PRINCIPAL_LEN) {
            Ok(()) => Ok(Principal(iri)),
            Err(ColumnRefusal::TooLong) => Err(PrincipalError::TooLong { length: iri.len() }),
            Err(ColumnRefusal::NotAColumn(detail)) => Err(PrincipalError::NotAColumn {
                offered: iri,
                detail,
            }),
            Err(ColumnRefusal::NotAnRdfIri) => Err(PrincipalError::NotAnRdfIri { offered: iri }),
        }
    }

    /// The one principal that is not an IRI: `anon`, the caller a door did not
    /// authenticate (see [`ANONYMOUS_PRINCIPAL`]). Only this crate builds it, so
    /// [`new`](Self::new) still refuses every other value that is not an IRI.
    pub(crate) fn anonymous() -> Principal {
        Principal(ANONYMOUS_PRINCIPAL.to_string())
    }

    /// The IRI, as it is written.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Principal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a door writes as the principal of a caller it did not authenticate:
/// `anon`, and nothing more. No address, no fingerprint, no session: the
/// no-tracking rule says an anonymous caller is not identified, and any
/// identifier written here would identify one.
///
/// Deliberately not an IRI. In the graph it is the literal `"anon"` on
/// `log:onBehalfOf` and no `prov:Delegation` is stated, because there is no
/// agent to delegate to, and one shared individual would merge every anonymous
/// caller into a single agent.
pub const ANONYMOUS_PRINCIPAL: &str = "anon";

/// Why a value cannot be written as a bare IRI column.
pub(crate) enum ColumnRefusal {
    /// Longer than the bound the caller gave.
    TooLong,
    /// It does not come back from a line as the bare value that went in. The
    /// clause says why.
    NotAColumn(String),
    /// RDF will not accept it as an IRI.
    NotAnRdfIri,
}

/// Whether `iri` can be written as the bare `key=` column of an entry and read
/// back as the same value and as an IRI RDF accepts: the rule a [`Principal`]
/// and a door's grant are both held to.
pub(crate) fn bare_iri_column(key: &str, iri: &str, max: usize) -> Result<(), ColumnRefusal> {
    if iri.len() > max {
        return Err(ColumnRefusal::TooLong);
    }
    let refuse = |detail: &str| Err(ColumnRefusal::NotAColumn(detail.to_string()));
    // ★ PARSE THE OUTPUT. Everything below is a statement about a rendered
    // line, not about the characters that went in: the rules for what a column
    // may hold live in `line`, and a second copy of them here would be a second
    // copy to keep in step.
    let prefixes = std::collections::BTreeMap::new();
    let probe =
        Entry::new(Timestamp::from_millis(0), RESOLUTION_CLASS, PROBE_SUBJECT).with(key, iri);
    let line = match probe.render(&prefixes) {
        Ok(line) => line,
        Err(e) => return refuse(&e.to_string()),
    };
    // Bare, not quoted. The one property `render` would happily give up: it
    // escapes rather than refuses, which is right for a message and wrong for
    // an identity that has to be found by `grep`.
    if !line.ends_with(&format!(" {key}={iri}")) {
        return refuse(&format!(
            "it would have to be quoted, and a quoted {key} is one `grep` cannot find"
        ));
    }
    let back = match Entry::parse(&line, &prefixes) {
        Ok(entry) => entry,
        Err(e) => return refuse(&e.to_string()),
    };
    if back.subject != PROBE_SUBJECT || back.class != RESOLUTION_CLASS {
        return refuse("it displaces another column");
    }
    if back.get(key) != Some(iri) || back.fields.len() != 1 {
        return refuse("it does not read back as the value that went in");
    }
    // And an IRI the graph face can state it with. `value_term` degrades an
    // unusable IRI to a literal rather than dropping it, which is the right
    // posture for a segment already on disk and the wrong one for a value this
    // crate is about to write on purpose.
    if oxrdf::NamedNode::new(iri).is_err() {
        return Err(ColumnRefusal::NotAnRdfIri);
    }
    Ok(())
}

/// The per-reason loss counters, shared by every tracer derived from one base.
///
/// ★ Shared rather than per-tracer because a per-connection tracer is
/// **short-lived** and the thing it counts is a loss: a tenant tracer that
/// counted its own drops and was then dropped with the connection would carry
/// the only record that something was lost out of the process with it. One
/// ledger per handle means the next entry that lands — from any tracer — marks
/// the loss.
#[derive(Default)]
struct Drops([AtomicU64; DROP_REASONS.len()]);

/// Writes the kernel's [`TraceEvent`]s into this process's log segment.
///
/// Install with [`Kernel::set_tracer`](ikigai_core::Kernel::set_tracer). Holds
/// the same [`LogHandle`] the `urn:log:*` endpoints do, so there is exactly one
/// segment per process however many things write to it, and the same [`Clock`]
/// the kernel holds, so a denial — which the kernel stamps with nothing, having
/// run nothing — is stamped on the same timeline as its neighbours.
///
/// ## ★ Attribution needs no second tracer when the door mints the principal
///
/// Every `LogTracer` reads the principal from the capability each event ran
/// under ([`principal_of`]), so a host whose doors mint
/// `urn:cap:principal:<iri>` (core 0.1.93) gets per-tenant attribution from the
/// one tracer it installed with `set_tracer`. The per-call form below is the
/// path for a host that names its tenant out of band instead.
///
/// ## ★ One handle, N tracers: the per-tenant shape
///
/// [`on_behalf_of`](Self::on_behalf_of) derives a tracer that attributes its
/// entries to a [`Principal`] and shares this one's handle, clock and drop
/// ledger. That is what a serving host hands to
/// [`Kernel::issue_traced`](ikigai_core::Kernel::issue_traced) per connection —
/// and `issue_traced` is the whole reason the derived tracer is worth having,
/// because a per-call tracer is the only form the kernel isolates: the global
/// slot holds exactly one collector, so N tenants through `set_tracer` is N
/// tenants' events landing in whichever was installed last.
///
/// Derivation is cheap — three `Arc` clones and a `String` — so per connection
/// is the intended granularity, not a cost to design around.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use ikigai_core::{Capability, Kernel, Request, SystemClock};
/// # use ikigai_log::{LogHandle, LogTracer, Principal};
/// # async fn serve(kernel: &Kernel, handle: Arc<LogHandle>, request: Request,
/// #                capability: &Capability, peer: &str)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let base = LogTracer::new(handle, Arc::new(SystemClock));
/// // Per connection, once — the refusal for an unwritable principal lands
/// // here rather than silently per entry.
/// let tenant = Arc::new(base.on_behalf_of(Principal::new(peer)?));
/// kernel.issue_traced(request, capability, tenant).await?;
/// # Ok(())
/// # }
/// ```
pub struct LogTracer {
    handle: Arc<LogHandle>,
    clock: Arc<dyn Clock>,
    drops: Arc<Drops>,
    /// Who this tracer's entries were written for. `None` on the process's own
    /// tracer: an entry with no `principal=` is the host's own work, which is a
    /// different fact from work done for an unknown principal and is kept
    /// distinct by writing no column rather than an empty one.
    principal: Option<Principal>,
}

impl LogTracer {
    /// A tracer writing into `handle`, stamping from `clock`, attributing to
    /// the process alone.
    ///
    /// `clock` must be the kernel's own. The kernel already stamps `started` on
    /// everything it ran; this is consulted only where the kernel had nothing to
    /// stamp with — a pre-dispatch denial, or a kernel built without a clock.
    pub fn new(handle: Arc<LogHandle>, clock: Arc<dyn Clock>) -> LogTracer {
        LogTracer {
            handle,
            clock,
            drops: Arc::new(Drops::default()),
            principal: None,
        }
    }

    /// A tracer that writes the same segment as this one and attributes every
    /// entry it records to `principal`, except where the event's capability names
    /// a principal of its own, which wins (see [`principal_of`]).
    ///
    /// Hand it to [`Kernel::issue_traced`](ikigai_core::Kernel::issue_traced),
    /// never to `set_tracer`: the global slot is single-tenant by construction
    /// and installing a second tracer there replaces the first.
    ///
    /// The handle, the clock and the drop ledger are shared. **The drop ledger
    /// especially**: it is per HANDLE rather than per tracer, so a loss counted
    /// by a connection that has since gone away is still marked by the next
    /// entry that lands, from whichever tracer lands it. A per-connection ledger
    /// would carry the only record that something was lost out of the process
    /// with the connection.
    pub fn on_behalf_of(&self, principal: Principal) -> LogTracer {
        self.derive(Some(principal))
    }

    /// A tracer attributing to `principal`, sharing this one's handle, clock
    /// and drop ledger: [`on_behalf_of`](Self::on_behalf_of) for any principal,
    /// `anon` included.
    pub(crate) fn derive(&self, principal: Option<Principal>) -> LogTracer {
        LogTracer {
            handle: Arc::clone(&self.handle),
            clock: Arc::clone(&self.clock),
            drops: Arc::clone(&self.drops),
            principal,
        }
    }

    /// Who this tracer attributes its entries to when the capability names no
    /// one, if anyone.
    pub fn principal(&self) -> Option<&Principal> {
        self.principal.as_ref()
    }

    /// The handle this tracer writes through.
    pub fn handle(&self) -> &Arc<LogHandle> {
        &self.handle
    }

    /// How many facts have been lost and not yet marked in the chain, per
    /// [`DROP_REASONS`].
    ///
    /// Non-zero only between a loss and the next entry that lands — the marker
    /// is written on the next successful pass — or permanently, if the log
    /// stopped being writable at all. A host that wants the number without
    /// waiting reads it here.
    /// Shared with every tracer derived from the same base, so the number a
    /// host reads is the process's loss and not one connection's.
    pub fn pending_drops(&self) -> [u64; DROP_REASONS.len()] {
        std::array::from_fn(|i| self.drops.0[i].load(Ordering::Relaxed))
    }

    /// Land the pending `log:Dropped` markers now, without waiting for the next
    /// entry — what a host calls before [`LogHandle::close`](crate::LogHandle::close),
    /// so an orderly shutdown does not carry an unreported loss out of the
    /// process.
    ///
    /// Returns how many markers were written.
    ///
    /// A marker carries **no `principal=`**, whichever tracer flushes it: the
    /// ledger is shared across a handle, so attributing the count to whichever
    /// tenant's entry happened to land next would be a fact this crate does not
    /// have. A drop is the process's.
    pub fn flush_drops(&self, now: Timestamp) -> usize {
        let Some((segment, _)) = self.handle.open_segment() else {
            // Nothing is open, so nothing can be marked. The counts stay,
            // because the alternative is discarding the only record that
            // something was lost.
            return 0;
        };
        let mut written = 0;
        for (index, reason) in DROP_REASONS.iter().enumerate() {
            let count = self.drops.0[index].swap(0, Ordering::Relaxed);
            if count == 0 {
                continue;
            }
            let entry = Entry::new(now, DROPPED_CLASS, segment.clone())
                .with("count", count.to_string())
                .with("reason", *reason);
            match self.handle.write(entry) {
                Ok(_) => written += 1,
                // The marker itself could not land. Put the count back rather
                // than losing the fact that something was lost — a drop with no
                // marker is the one thing this design forbids outright.
                Err(_) => {
                    self.drops.0[index].fetch_add(count, Ordering::Relaxed);
                }
            }
        }
        written
    }

    fn drop_one(&self, index: usize) {
        self.drops.0[index].fetch_add(1, Ordering::Relaxed);
    }

    fn any_pending(&self) -> bool {
        self.drops
            .0
            .iter()
            .any(|count| count.load(Ordering::Relaxed) != 0)
    }

    /// The observer to hand to
    /// [`Kernel::set_swap_observer`](ikigai_core::Kernel::set_swap_observer): it
    /// writes one `log:Swap` per swap the kernel reports, through this tracer's
    /// handle, stamped from this tracer's clock when it runs.
    ///
    /// ```text
    /// 2026-12-09T20:31:07.412Z log:Swap urn:iki:space:swappable:roots seq=12 swaps=3 swapped-at=1796848267410 declaration=b3:9f86…
    /// ```
    ///
    /// * **Order by `swaps=`, never by time.** The kernel may report concurrent
    ///   swaps out of order, and the entry's time is the log's clock at write
    ///   time. `swapped-at=` (the space's own clock, else the kernel's) is data
    ///   about the swap and is written only when the kernel had one.
    /// * **It cannot fail upward, and it does not queue.** The kernel calls the
    ///   observer outside every lock, but the observer is on the swapping
    ///   thread, and this crate has no queue: a write is one append through the
    ///   handle, as the tracer's own is. It can wait for the handle's lock and
    ///   for the sink, exactly as a resolution's entry can. What it cannot
    ///   write is **counted, not lost**: a failed write, an unwritable line or
    ///   a panic adds to this tracer's drop ledger (the same one `record`
    ///   uses, shared with every tracer derived from it), and lands as a
    ///   `log:Dropped` marker with the next entry or [`flush_drops`](Self::flush_drops).
    ///   A swap seen while no segment is open writes nothing, as for any entry.
    /// * `log:Swap` is always-land, so no level excludes it.
    pub fn swap_observer(&self) -> Arc<SwapObserver> {
        let tracer = self.derive(None);
        Arc::new(move |event: SwapEvent| tracer.record_swap(&event))
    }

    fn record_swap(&self, event: &SwapEvent) {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let now = Timestamp::from_millis(self.clock.now().as_millis());
            if self.any_pending() {
                self.flush_drops(now);
            }
            if !self.handle.emits(SWAP_CLASS) {
                return;
            }
            match self.handle.write(swap_entry(event, now)) {
                Ok(_) => {}
                Err(crate::WriteError::Render(_)) => self.drop_one(DROP_UNWRITABLE),
                Err(_) => self.drop_one(DROP_WRITE_FAILED),
            }
        }));
        if outcome.is_err() {
            self.drop_one(DROP_PANICKED);
        }
    }

    /// The body of [`Tracer::record`], minus the guards around it.
    fn record_inner(&self, event: TraceEvent) {
        let now = Timestamp::from_millis(self.clock.now().as_millis());
        // Markers first, and only when there is something to mark — an
        // unconditional call would take the state lock on every resolution for
        // an answer that is almost always "nothing".
        if self.any_pending() {
            self.flush_drops(now);
        }
        let class = class_for(&event);
        // ★ The filter, BEFORE the allocation. See the module docs: the kernel
        // has already paid for the event, and this is the one cost this side
        // controls.
        if !self.handle.emits(class) {
            return;
        }
        // An endpoint's free-text note goes to disk as a digest: see
        // `persisted_note`. The segment's own vocabulary, so a key the host
        // declared is kept as text.
        let mut event = event;
        let vocabulary = self
            .handle
            .open_vocabulary()
            .unwrap_or_else(Vocabulary::shared_builtin);
        for (key, value) in &mut event.notes {
            if let std::borrow::Cow::Owned(digest) = persisted_note(key, value, &vocabulary) {
                *value = digest;
            }
        }
        match self.handle.write(entry_for_principal(
            &event,
            class,
            now,
            self.principal.as_ref(),
        )) {
            Ok(_) => {}
            Err(crate::WriteError::Render(_)) => self.drop_one(DROP_UNWRITABLE),
            Err(_) => self.drop_one(DROP_WRITE_FAILED),
        }
    }
}

impl Tracer for LogTracer {
    fn record(&self, event: TraceEvent) {
        if RECORDING.with(|flag| flag.replace(true)) {
            // Already inside `record` on this thread: the write path resolved.
            // Count it and unwind one level rather than recursing — and do NOT
            // clear the flag, which belongs to the frame that set it.
            self.drop_one(DROP_REENTRANT);
            return;
        }
        // `AssertUnwindSafe` because the shared state a panic could leave
        // inconsistent is a `Mutex` that already poisons on its own, and a
        // poisoned handle is exactly what the next `catch_unwind` catches.
        let outcome = catch_unwind(AssertUnwindSafe(|| self.record_inner(event)));
        RECORDING.with(|flag| flag.set(false));
        if outcome.is_err() {
            self.drop_one(DROP_PANICKED);
        }
    }
}

/// The `log:Swap` entry for a swap the kernel reported, stamped `now`: the
/// space as the subject, then `swaps=`, `swapped-at=` when the kernel had a
/// clock, and `declaration=` when a declaration was bound.
pub fn swap_entry(event: &SwapEvent, now: Timestamp) -> Entry {
    let status = &event.status;
    let mut entry =
        Entry::new(now, SWAP_CLASS, status.space.as_str()).with("swaps", status.swaps.to_string());
    if let Some(at) = status.swapped_at {
        entry = entry.with("swapped-at", at.as_millis().to_string());
    }
    if let Some(digest) = &event.declaration_digest {
        entry = entry.with("declaration", digest.to_string());
    }
    entry
}

/// The principal the capability `event` ran under names, if it names one.
///
/// Core's rule, read through core rather than restated: the capability's ONE
/// well-formed `urn:cap:principal:<iri>` scope
/// ([`Capability::principal`](ikigai_core::Capability::principal)). So root
/// (`capability: None`) names nobody, a capability carrying two principals names
/// nobody, and a held wildcard (`urn:cap:principal:*`) is never an identity.
///
/// `None` as well for a principal core will carry and [`Principal::new`] will
/// not write, which no tested shape reaches (the two rules agree on every probe
/// in this crate's tests). The entry then lands unattributed, and the fact is
/// not lost: the scope is still in its `cap=` column, verbatim.
///
/// Cheap where it does not apply: the scope list is scanned for the prefix
/// before anything is built, so an event with no principal scope allocates
/// nothing here.
///
/// ```
/// use ikigai_core::{Capability, TraceEvent};
///
/// let event = |capability: &Capability| TraceEvent {
///     target: "urn:x".into(),
///     thread: "w".into(),
///     started: None,
///     ended: None,
///     cache_hit: false,
///     span: 0,
///     parent: None,
///     capability: capability.scopes().map(|s| s.iter().cloned().collect()),
///     notes: Vec::new(),
/// };
/// let alice = Capability::scoped(["urn:cap:x:read"])
///     .with_principal("urn:agent:alice")
///     .unwrap();
/// assert_eq!(
///     ikigai_log::principal_of(&event(&alice)).map(|p| p.to_string()),
///     Some("urn:agent:alice".to_string())
/// );
/// assert_eq!(ikigai_log::principal_of(&event(&Capability::root())), None);
/// let both = Capability::scoped([
///     "urn:cap:principal:urn:agent:alice",
///     "urn:cap:principal:urn:agent:bob",
/// ]);
/// assert_eq!(ikigai_log::principal_of(&event(&both)), None);
/// ```
pub fn principal_of(event: &TraceEvent) -> Option<Principal> {
    let scopes = event.capability.as_ref()?;
    if !scopes
        .iter()
        .any(|scope| scope.starts_with(PRINCIPAL_SCOPE_PREFIX))
    {
        return None;
    }
    let capability = Capability::scoped(scopes.iter().map(String::as_str));
    Principal::new(capability.principal()?).ok()
}

/// The entry class one [`TraceEvent`] is.
///
/// Order matters: a refusal is a refusal whatever else the event says. The
/// kernel sets `cache_hit` to `false` on a denial, so the two cannot collide
/// today — but reading the note first states the priority rather than relying on
/// a field of an event that never ran.
///
/// Two refusals, two classes, by the key alone (core's rule): the FLOOR's
/// ([`DENIED_NOTE`], an event that never ran) is `log:CapabilityDenied`, and an
/// endpoint's own `Error::Denied` (`failed=denied`, [`FAILED_NOTE`], an event
/// that ran) is `log:EndpointDenied`. Both land at every level. The floor's is
/// read first, the more specific fact should both ever appear. Every other
/// failure kind keeps its ordinary class and carries `failed=` as a column.
///
/// A depth refusal ([`DEPTH_NOTE`]) is `log:DepthExceeded`: like the floor's
/// refusal it names something that never ran, so it is not a resolution, but no
/// authority was refused, so it lands at `warn` rather than at every level. The
/// invocations above it that ran and failed keep `log:Resolution` with
/// `failed=depth-exceeded`.
///
/// Every other event that never ran is `log:NotResolved`, the family
/// `log:DepthExceeded` belongs to: a limiter's hit, a rewrite onto nothing, a
/// miss inside a non-empty chain and a seal breach ([`NOT_RESOLVED_NOTES`]).
/// Before ledger #1115 each was a `log:Resolution`, whose `log:resolved` is a
/// sub-property of `prov:used`, so each claimed its target was used. Same level
/// as before (`debug`), so no segment's volume moved.
///
/// ```
/// use ikigai_core::{TraceEvent, LIMITED_NOTE};
/// use ikigai_log::{class_for, NOT_RESOLVED_CLASS, RESOLUTION_CLASS};
///
/// let limited = TraceEvent {
///     target: "urn:personal:calendar".into(),
///     thread: "w".into(),
///     started: None,
///     ended: None,
///     cache_hit: false,
///     span: 0,
///     parent: None,
///     capability: None,
///     notes: vec![(LIMITED_NOTE.into(), "urn:personal:calendar".into())],
/// };
/// assert_eq!(class_for(&limited), NOT_RESOLVED_CLASS);
/// let ran = TraceEvent { notes: Vec::new(), ..limited };
/// assert_eq!(class_for(&ran), RESOLUTION_CLASS);
/// ```
pub fn class_for(event: &TraceEvent) -> &'static str {
    if event.notes.iter().any(|(key, _)| key == DENIED_NOTE) {
        CAPABILITY_DENIED_CLASS
    } else if event.notes.iter().any(|(key, _)| key == DEPTH_NOTE) {
        DEPTH_EXCEEDED_CLASS
    } else if event
        .notes
        .iter()
        .any(|(key, _)| NOT_RESOLVED_NOTES.contains(&key.as_str()))
    {
        NOT_RESOLVED_CLASS
    } else if event
        .notes
        .iter()
        .any(|(key, value)| key == FAILED_NOTE && value == "denied")
    {
        ENDPOINT_DENIED_CLASS
    } else if event.cache_hit {
        CACHE_HIT_CLASS
    } else {
        RESOLUTION_CLASS
    }
}

/// One [`TraceEvent`] as the [`Entry`] it becomes — the whole mapping, in one
/// place and callable, so what the tracer writes can be asserted without a
/// kernel in the way.
///
/// `now` is the fallback stamp, used only when the event carries no `started`
/// of its own: a pre-dispatch denial, or a kernel built without a clock.
///
/// Attributes the entry to the principal its capability names
/// ([`principal_of`]), else to the process alone; [`entry_for_principal`] adds a
/// fallback principal, the per-tenant form.
pub fn entry_for(event: &TraceEvent, class: &str, now: Timestamp) -> Entry {
    entry_for_principal(event, class, now, None)
}

/// [`entry_for`], attributing the entry to `principal` as well as to the
/// process that wrote it **when the event's capability names no principal**.
/// A capability that names one wins ([`principal_of`]): it is what the kernel
/// enforced for this invocation.
///
/// The column goes **first**, before `worker=`: an attribution is what a reader
/// scanning a mixed segment is separating lines by, and the eye wants it in the
/// same place on every line that has one. An entry with no principal writes no
/// column at all — the host's own work is not work done for an unknown
/// principal, and an empty column would conflate them.
pub fn entry_for_principal(
    event: &TraceEvent,
    class: &str,
    now: Timestamp,
    principal: Option<&Principal>,
) -> Entry {
    let started = event
        .started
        .map(|time| Timestamp::from_millis(time.as_millis()));
    let mut entry = Entry::new(started.unwrap_or(now), class, event.target.clone());
    let carried = principal_of(event);
    if let Some(principal) = carried.as_ref().or(principal) {
        entry = entry.with(PRINCIPAL_KEY, principal.as_str());
    }
    entry = entry
        .with("worker", event.thread.clone())
        .with("span", event.span.to_string());
    if let Some(parent) = event.parent {
        entry = entry.with("parent", parent.to_string());
    }
    // A duration only where both ends are real. A denial ran nothing, and
    // `dur=0` would claim it ran and finished instantly.
    if let (Some(start), Some(end)) = (event.started, event.ended) {
        entry = entry.with(
            "dur",
            end.as_millis()
                .saturating_sub(start.as_millis())
                .to_string(),
        );
    }
    // Absent = full authority. `None` and an empty scope set are different
    // facts and the kernel keeps them apart, so this does too.
    if let Some(scopes) = &event.capability {
        for scope in scopes {
            entry = entry.with("cap", scope.clone());
        }
    }
    for (key, value) in &event.notes {
        // The kernel's note key IS the log's column, so the denial mapping is
        // identity rather than a translation with two spellings to keep in step.
        entry = entry.with(key.clone(), value.clone());
    }
    entry
}
