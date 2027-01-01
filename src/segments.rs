//! The addressable space: `urn:log:transrept`, `urn:log:{segment}`, and
//! `urn:log:segments`.
//!
//! ## `urn:log:{segment}` is a PREFIX binding, and that has a consequence
//!
//! The tail names a segment and `as=` selects the face, so the grammar is a
//! [`ikigai_core::UriTemplate`] rather than an [`ikigai_core::Exact`]. A template matches **everything**
//! under `urn:log:`, `urn:log:write` included — so the exact bindings must be
//! registered FIRST and the template LAST. [`crate::endpoints::space`] does
//! that. `urn:log:verify` is the case that proves it: bound below the template
//! it resolves as a segment named `verify`, and the failure is `no segment
//! <urn:log:verify>` rather than an unbound IRI — so nothing about the error
//! says the binding order is what went wrong.
//!
//! ## The named-graph story is one sentence long
//!
//! `urn:log:{segment}` resolves to Turtle. That is all of it. `urn:sparql:*`
//! already resolves each `graph=` source through the kernel and loads it as a
//! named graph named by its URI, so a cross-segment query is available the
//! moment this endpoint answers — no N-Quads, no TriG, no union machinery. This
//! is also why **`text/turtle` is the default face** and the raw lines are the
//! opt-in one: `urn:sparql:*` issues a bare `Source` with no `as=`, and a
//! segment that answered it with log lines would not be a graph source.
//!
//! ## ★ Cacheability: two paths, and the live one is honest
//!
//! Effective expiry PROPAGATES from dependencies, so a cached read joined to a
//! live one silently stops being cached — measured at ~2000× on a hot path
//! elsewhere in this system, with every test still passing. There is no test
//! signal for it, so the rule is stated rather than discovered:
//!
//! * a segment whose last entry is `log:ProcessStop` **or `log:Rotation`**,
//!   sealed and with nothing after it, is **finished** — nothing will ever
//!   append to it — so it is `.cacheable()`,
//!   under a golden thread on its file. ★ Both markers, and the second one is
//!   the one that pays: a daemon writes one stop marker in its life and a
//!   rotation every day, so a verifier that knew only about `ProcessStop` would
//!   treat every rotated segment — the common case for analysis — as a live tail
//!   forever, at the full 4,900× below, and no test would fail;
//! * anything else is **live** and uncacheable. That includes this process's own
//!   open segment (which we know directly) and a segment whose process died
//!   without an orderly stop (which we cannot distinguish from one still
//!   running, so we do not pretend to).
//!
//! The alternative — caching the live segment behind a watcher that cuts a
//! thread on every append — is a thread cut per entry. That is thrash, not
//! freshness.
//!
//! Note what this buys, and what the wrong call would cost. Measured over a
//! 5,001-entry / 590 KB segment: a live read is **196 ms** and a cached one is
//! **40 µs** — ~4,900×. So joining a live segment into an otherwise-cached
//! analysis is a four-thousand-fold regression that no test reports, which is
//! why the rule above is stated rather than left to be discovered. A rotated
//! segment is the common case for analysis, it is immutable, and it caches; the
//! live tail is the one you were going to `grep` anyway.
//!
//! The timings above measure the historical buffered graph cache. A file-backed
//! body caches a replay recipe instead: opening a Turtle replay parses and
//! serializes again, trading that hot-cache speed for bounded retained memory.
//! Its raw face seeks directly after the initial validation/hash scan.
//!
//! ## Reading: `std::fs`, with the thread declared explicitly
//!
//! The module recipe says read through the kernel, and this is the one place
//! this crate does not — for the reason [`crate::load`] already gives for the
//! config files. A segment directory is an absolute path outside any host's
//! `urn:file:` jail, so a sub-request would mean either widening what every
//! `urn:file:` in the host can reach or the log being unreadable on hosts that
//! had not. What the kernel actually needs from the read is the golden thread,
//! and that is declared explicitly: `urn:file:{absolute path}`, so a watcher on
//! the log directory invalidates a cached segment graph without this crate
//! reaching through a jail to get it.

#[cfg(not(target_family = "wasm"))]
use std::io::Read;
#[cfg(not(target_family = "wasm"))]
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
#[cfg(not(target_family = "wasm"))]
use ikigai_core::ActionSpec;
use ikigai_core::{
    ArgSpec, Description, Endpoint, Error, Invocation, ReprType, Representation, Result, Verb,
};

use crate::endpoints::opt;
#[cfg(not(target_family = "wasm"))]
use crate::endpoints::{LogHandle, CAP_READ};
use crate::graph::{to_turtle, Options, LOG_MEDIA_TYPE, TURTLE_MEDIA_TYPE};
#[cfg(not(target_family = "wasm"))]
use crate::line::{shown, shown_path, Header, Line, Prev, Timestamp};
use crate::vocabulary::Vocabulary;

/// The transreptor: `text/x-ikigai-log` → `text/turtle`.
pub const TRANSREPT_IRI: &str = "urn:log:transrept";

#[cfg(not(target_family = "wasm"))]
/// The segments this process can see.
pub const SEGMENTS_IRI: &str = "urn:log:segments";

#[cfg(not(target_family = "wasm"))]
/// The chain walk. **Bound ABOVE [`SEGMENT_TEMPLATE`]** — below it this resolves
/// as a segment named `verify` and the failure is `no segment <urn:log:verify>`,
/// which says nothing about binding order.
pub const VERIFY_IRI: &str = "urn:log:verify";

#[cfg(not(target_family = "wasm"))]
/// The segment space. **Must be bound after every exact `urn:log:*` IRI** — see
/// the module docs.
pub const SEGMENT_TEMPLATE: &str = "urn:log:{segment}";

#[cfg(not(target_family = "wasm"))]
/// The binding a matched [`SEGMENT_TEMPLATE`] supplies.
const SEGMENT_BINDING: &str = "segment";

#[cfg(not(target_family = "wasm"))]
/// The suffix a segment file carries.
const SEGMENT_EXTENSION: &str = "log";

/// How much of a segment file the listing reads to find its `@name`. The header
/// is a handful of short lines; reading a day of `trace` to list it would make
/// the listing cost more than the query it exists to set up.
#[cfg(not(target_family = "wasm"))]
const HEADER_PROBE_BYTES: usize = 8 * 1024;

/// Maximum UTF-8 input size of one segment (16 MiB), before parsing or filtering.
/// Oversized segments are refused with `Error::OverBudget`, never truncated.
pub const MAX_SEGMENT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum total segment input a session trail reads across the directory
/// (64 MiB). `urn:log:verify` no longer uses it: it streams one segment at a
/// time, and has no total bound.
#[cfg(not(target_family = "wasm"))]
pub const MAX_VERIFY_BYTES: usize = 64 * 1024 * 1024;

fn check_segment_size(size: usize, limit: usize) -> Result<()> {
    if size > limit {
        return Err(Error::OverBudget {
            detail: format!("log input exceeds its {limit}-byte read budget"),
        });
    }
    Ok(())
}

/// Read at most the budget plus one sentinel byte, including files that grow
/// after opening. The sentinel detects overflow; no prefix is ever returned.
#[cfg(not(target_family = "wasm"))]
fn read_segment_with_budget(path: &Path, limit: usize) -> Result<String> {
    // ambient: fs: reads one of the log's own segment files, bounded by the read budget
    #[allow(clippy::disallowed_methods)]
    let file = std::fs::File::open(path)
        .map_err(|e| Error::Endpoint(format!("{}: {e}", shown_path(path))))?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::Endpoint(format!("{}: {e}", shown_path(path))))?;
    check_segment_size(bytes.len(), limit)?;
    String::from_utf8(bytes).map_err(|e| Error::Endpoint(format!("{}: {e}", shown_path(path))))
}

#[cfg(not(target_family = "wasm"))]
pub(crate) fn read_segment(path: &Path) -> Result<String> {
    read_segment_with_budget(path, MAX_SEGMENT_BYTES)
}

const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
#[cfg(not(target_family = "wasm"))]
const RDFS_RESOURCE: &str = "http://www.w3.org/2000/01/rdf-schema#Resource";
#[cfg(not(target_family = "wasm"))]
const XSD_DATE_TIME: &str = "http://www.w3.org/2001/XMLSchema#dateTime";
#[cfg(not(target_family = "wasm"))]
const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";
#[cfg(not(target_family = "wasm"))]
const TEXT_PLAIN: &str = "text/plain;charset=utf-8";

#[cfg(not(target_family = "wasm"))]
fn plain(body: impl Into<Vec<u8>>) -> Representation {
    Representation::new(
        ReprType::new("text/plain").with_param("charset", "utf-8"),
        body,
    )
}

// =====================================================================================
// urn:log:transrept — the transreptor
// =====================================================================================

/// The transreptor endpoint: piped segment bytes in, Turtle out.
///
/// Holds a vocabulary because the term table is data — a host that loaded a
/// module's `rdfs:subClassOf` extension transrepts that module's entry classes
/// correctly, and it did not come from an `include_str!`.
pub struct TransreptEndpoint {
    vocabulary: Arc<Vocabulary>,
}

impl TransreptEndpoint {
    /// A transreptor reading `vocabulary` as its term table.
    pub fn new(vocabulary: Arc<Vocabulary>) -> TransreptEndpoint {
        TransreptEndpoint { vocabulary }
    }
}

#[async_trait]
impl Endpoint for TransreptEndpoint {
    async fn invoke_body(&self, inv: &Invocation<'_>) -> Result<Representation<ikigai_core::Body>> {
        if inv.request.verb != Verb::Source {
            return self.invoke(inv).await.map(Representation::into_body);
        }
        if let Some(other) = opt(inv, "as")? {
            if other != TURTLE_MEDIA_TYPE {
                return Err(Error::InvalidArgument {
                    name: "as".into(),
                    detail: format!("this transreptor produces {TURTLE_MEDIA_TYPE}, not {other:?}"),
                });
            }
        }
        let source = inv.content_body("content").await?;
        let memory = inv
            .memory_budget()
            .map_or(ikigai_core::DEFAULT_STREAM_MEMORY, |b| b.remaining());
        let body = crate::graph_stream::body(
            source,
            self.vocabulary.clone(),
            Options::all(),
            usize::try_from(memory).unwrap_or(usize::MAX),
        )
        .await?;
        // A bounded cache admits a replay only with a known output length.
        // Measure by draining chunks, never by collecting source or output.
        let body = if matches!(body, ikigai_core::Body::Replay(_)) {
            crate::graph_stream::measured(body).await?
        } else {
            body
        };
        Ok(Representation::from_body(
            ReprType::new(TURTLE_MEDIA_TYPE).with_param("charset", "utf-8"),
            body,
        )
        .cacheable())
    }

    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if inv.request.verb != Verb::Source {
            return Err(Error::Endpoint(format!(
                "{TRANSREPT_IRI} is a Source; it does not answer {:?}",
                inv.request.verb
            )));
        }
        // `as` is honored rather than ignored: the kernel's transreption plan
        // sets it on every step, and an endpoint that accepted `as=text/html`
        // and returned Turtle would make the plan silently wrong.
        // A blank `as=` is refused like any blank argument (ledger #1080); the
        // kernel's plan always states a media type.
        match opt(inv, "as")? {
            None => {}
            Some(t) if t == TURTLE_MEDIA_TYPE => {}
            Some(other) => {
                return Err(Error::InvalidArgument {
                    name: "as".to_string(),
                    detail: format!("this transreptor produces {TURTLE_MEDIA_TYPE}, not {other:?}"),
                })
            }
        }
        let bytes = inv.inline_arg("content").map_err(|_| {
            Error::MissingArgument("content: pipe a segment in (text/x-ikigai-log)".to_string())
        })?;
        check_segment_size(bytes.len(), MAX_SEGMENT_BYTES)?;
        let text = std::str::from_utf8(bytes).map_err(|e| Error::InvalidArgument {
            name: "content".to_string(),
            detail: format!("a segment is UTF-8 text: {e}"),
        })?;
        let turtle = to_turtle(text, &self.vocabulary, &Options::all())
            .map_err(|e| Error::Endpoint(e.to_string()))?;
        // A pure function of its input, so cacheable — and the transreptor is
        // the expensive half of a segment read, which is exactly what caching
        // is for. Whether the RESULT may be cached is then decided by the
        // caller's own dependency: expiry propagates, so a live segment piped
        // through here still yields an uncacheable read at the segment.
        Ok(turtle_repr(turtle).cacheable())
    }

    fn name(&self) -> &str {
        "log-transrept"
    }

    fn describe(&self) -> Description {
        Description::new("log-transrept")
            .title("Segment → graph")
            .summary(
                "Transrept a log segment (text/x-ikigai-log — the `# ikigai-log v1` line \
                 opens every one) into PROV-O-aligned Turtle. The segment names its own \
                 graph through its `@name` header, so a piped blob is self-identifying. \
                 Every key becomes the property the vocabulary binds it to, typed by that \
                 property's rdfs:range; a key no property claims lands as log:{key} with a \
                 plain literal and a log:undeclaredKey flag. Seals are STATED, never \
                 verified. O(segment): every line is parsed on every read. Input above 16 MiB \
                 is refused with OverBudget; input is never truncated. The body path reads \
                 lines incrementally. Replays use a prefix probe; one-shot inputs defer \
                 triples until the conditional logkey prefix is known, under the run's \
                 working memory bound. Deferred joins and seals are bounded too.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .transreptor([LOG_MEDIA_TYPE], [TURTLE_MEDIA_TYPE])
            .incremental()
            .fails(ikigai_core::FailureClass::OverBudget)
            .fails(ikigai_core::FailureClass::Permanent)
            .fails(ikigai_core::FailureClass::Unknown)
            // A referenced producer's failure is preserved, including mid-stream.
            .fails(ikigai_core::FailureClass::Denied)
            .fails(ikigai_core::FailureClass::Transient)
            .fails(ikigai_core::FailureClass::RetryAfter)
            .fails(ikigai_core::FailureClass::Refused)
            .input(
                ArgSpec::new("content")
                    .summary("the segment's bytes")
                    .class(XSD_STRING),
            )
            .input(
                ArgSpec::new("as")
                    .summary("the output type")
                    .class(XSD_STRING)
                    .one_of([TURTLE_MEDIA_TYPE])
                    .default_value(TURTLE_MEDIA_TYPE),
            )
            .output(TURTLE_MEDIA_TYPE)
    }
}

fn turtle_repr(turtle: String) -> Representation {
    Representation::new(
        ReprType::new(TURTLE_MEDIA_TYPE).with_param("charset", "utf-8"),
        turtle.into_bytes(),
    )
}

// =====================================================================================
// urn:log:{segment} — one segment, as a graph or as itself
// =====================================================================================

#[cfg(not(target_family = "wasm"))]
/// One segment, resolved by its own IRI.
pub struct SegmentEndpoint {
    handle: Arc<LogHandle>,
    vocabulary: Arc<Vocabulary>,
}

#[cfg(not(target_family = "wasm"))]
impl SegmentEndpoint {
    /// A segment reader over `handle`'s configured directory.
    pub fn new(handle: Arc<LogHandle>, vocabulary: Arc<Vocabulary>) -> SegmentEndpoint {
        SegmentEndpoint { handle, vocabulary }
    }
}

#[cfg(not(target_family = "wasm"))]
#[async_trait]
impl Endpoint for SegmentEndpoint {
    async fn invoke_body(&self, inv: &Invocation<'_>) -> Result<Representation<ikigai_core::Body>> {
        // Exists and unsupported verbs retain the bytes path's behavior.
        if inv.request.verb != Verb::Source {
            return self.invoke(inv).await.map(Representation::into_body);
        }
        if !inv.capability.allows(CAP_READ) {
            return Err(Error::Denied(
                format!("reading a log segment requires `{CAP_READ}`").into(),
            ));
        }
        let options = window(inv)?;
        let requested_tail = tail_requested(inv)?;
        let face = opt(inv, "as")?.unwrap_or(TURTLE_MEDIA_TYPE);
        if face != TURTLE_MEDIA_TYPE && face != LOG_MEDIA_TYPE {
            return self.invoke(inv).await.map(Representation::into_body);
        }
        if face == LOG_MEDIA_TYPE && !options.is_all() {
            return Err(Error::InvalidArgument {
                name: "since|until|from_seq|to_seq".into(),
                detail: "a window is only offered on the text/turtle face".into(),
            });
        }
        let tail = inv
            .bindings
            .get(SEGMENT_BINDING)
            .ok_or_else(|| Error::Endpoint("no segment named".into()))?;
        let iri = inv.request.target.as_str();
        let directory = self.directory()?;
        let path = locate(&directory, tail, iri).ok_or_else(|| no_segment(iri, &directory))?;
        let memory = inv
            .memory_budget()
            .map_or(ikigai_core::DEFAULT_STREAM_MEMORY, |b| b.remaining());
        let (body, finished) = crate::segment_body::SegmentBody::prepare(
            &path,
            &self.vocabulary,
            usize::try_from(memory).unwrap_or(usize::MAX),
            || {
                self.handle
                    .open_segment()
                    .is_some_and(|(open, _)| open == iri)
            },
        )?;
        let cacheable = self.tail_cacheable(iri, face, finished, requested_tail)?;
        let body = if face == TURTLE_MEDIA_TYPE {
            crate::graph_stream::measured(
                crate::graph_stream::body(
                    body.into(),
                    self.vocabulary.clone(),
                    options,
                    usize::try_from(memory).unwrap_or(usize::MAX),
                )
                .await?,
            )
            .await?
        } else {
            body.into()
        };
        let repr =
            Representation::from_body(ReprType::new(face).with_param("charset", "utf-8"), body)
                .depends_on(format!("urn:file:{}", path.display()));
        Ok(if cacheable { repr.cacheable() } else { repr })
    }

    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if inv.request.verb == Verb::Exists {
            return self.exists(inv);
        }
        if inv.request.verb != Verb::Source {
            return Err(Error::Endpoint(format!(
                "a segment is a Source or an Exists; it does not answer {:?}",
                inv.request.verb
            )));
        }
        // The content of a segment is at least as sensitive as the log's
        // whereabouts, so it sits behind the same capability. NOTE: one cap
        // currently covers both, and a segment's entries are the more sensitive
        // half — the capability-projected read faces are T11, and this is the
        // coarse gate they will refine.
        if !inv.capability.allows(CAP_READ) {
            return Err(Error::Denied(
                format!("reading a log segment requires `{CAP_READ}`").into(),
            ));
        }
        let tail = inv
            .bindings
            .get(SEGMENT_BINDING)
            .ok_or_else(|| Error::Endpoint("no segment named".to_string()))?;
        let iri = inv.request.target.as_str().to_string();
        let options = window(inv)?;

        let directory = self.directory()?;
        let path = locate(&directory, tail, &iri).ok_or_else(|| no_segment(&iri, &directory))?;
        let text = read_segment(&path)?;

        // The golden thread is declared rather than acquired: this read did not
        // go through `urn:file:`, but what the kernel needs from it is the
        // dependency, and that is exactly this IRI.
        let thread = format!("urn:file:{}", path.display());
        let finished = self.is_finished(&iri, &text);

        let face = match opt(inv, "as")? {
            None => TURTLE_MEDIA_TYPE,
            Some(t) if t == TURTLE_MEDIA_TYPE => TURTLE_MEDIA_TYPE,
            Some(t) if t == LOG_MEDIA_TYPE => LOG_MEDIA_TYPE,
            Some(other) => {
                return Err(Error::InvalidArgument {
                    name: "as".to_string(),
                    detail: format!(
                        "expected one of {TURTLE_MEDIA_TYPE}|{LOG_MEDIA_TYPE}, got {other:?}"
                    ),
                })
            }
        };
        let cacheable = self.tail_cacheable(&iri, face, finished, tail_requested(inv)?)?;
        let repr = if face == TURTLE_MEDIA_TYPE {
            turtle_repr(
                to_turtle(&text, &self.vocabulary, &options)
                    .map_err(|e| Error::Endpoint(format!("<{}>: {e}", shown(&iri))))?,
            )
        } else {
            if !options.is_all() {
                // A window over the raw lines would hand back something that is
                // not a segment — no header, or a header over entries it does
                // not describe — and the format's whole claim is that a file is
                // self-describing. The graph face is where a window belongs.
                return Err(Error::InvalidArgument {
                    name: "since|until|from_seq|to_seq".to_string(),
                    detail: format!(
                        "a window is only offered on the {TURTLE_MEDIA_TYPE} face: a windowed \
                         segment file would no longer be a segment"
                    ),
                });
            }
            Representation::new(
                ReprType::new(LOG_MEDIA_TYPE).with_param("charset", "utf-8"),
                text.into_bytes(),
            )
        };
        let repr = repr.depends_on(thread);
        // See the module docs. A finished segment is immutable; anything else is
        // live, and a cached live tail is a lie about the one thing a reader
        // came for.
        Ok(if cacheable { repr.cacheable() } else { repr })
    }

    fn name(&self) -> &str {
        "log-segment"
    }

    fn describe(&self) -> Description {
        Description::new("log-segment")
            .title("A log segment")
            .summary(
                "One segment of this process's log, resolved at its own IRI. The DEFAULT face \
                 is text/turtle, so `urn:sparql:* graph=urn:log:{name}` loads it as a named \
                 graph named by that IRI — which is the whole of the named-graph story, and \
                 makes cross-segment analysis a matter of listing two graphs. as=\
                 text/x-ikigai-log serves the segment file itself, as a seekable file-backed \
                 replay on the body path, with exact length and content validator. The graph \
                 body replays from the file too. tail=true opts a raw live snapshot into the \
                 host's append cuts; it requires this handle's open segment and an installed \
                 append cutter. A FINISHED segment (its \
                 last entry is log:ProcessStop or log:Rotation, sealed, with nothing after it \
                 — a rotated segment is as immutable as a stopped one, and it is the common \
                 case) is cacheable under a golden thread on its file; a live one is not, and no watcher pretends \
                 otherwise. Transreption is \
                 O(segment), with a 16 MiB input limit (OverBudget, never truncated), \
                 applied before filtering — narrow it with since/until/from_seq/to_seq rather than \
                 filtering a year of entries in SPARQL.",
            )
            .verb(Verb::Source)
            .verb(Verb::Exists)
            .verb(Verb::Meta)
            .action(
                ActionSpec::new(Verb::Exists)
                    .summary("whether a segment with this IRI is here")
                    .requires(CAP_READ)
                    .input(segment_binding())
                    .output(TEXT_PLAIN),
            )
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("the segment, as a graph or as itself")
                    .fails(ikigai_core::FailureClass::OverBudget)
                    .fails(ikigai_core::FailureClass::Permanent)
                    .fails(ikigai_core::FailureClass::Denied)
                    .fails(ikigai_core::FailureClass::Unknown)
                    .requires(CAP_READ)
                    .input(segment_binding())
                    .input(
                        ArgSpec::new("as")
                            .summary("the face: the graph by default, or the segment file")
                            .class(XSD_STRING)
                            .one_of([TURTLE_MEDIA_TYPE, LOG_MEDIA_TYPE])
                            .default_value(TURTLE_MEDIA_TYPE),
                    )
                    .input(
                        ArgSpec::new("tail")
                            .summary("cache a live raw snapshot under the host's append cuts; resume with Replay::open_at(last_offset)")
                            .class("http://www.w3.org/2001/XMLSchema#boolean")
                            .one_of(["true", "false"])
                            .default_value("false"),
                    )
                    .input(
                        ArgSpec::new("since")
                            .summary(
                                "include entries at or after this instant \
                                 (YYYY-MM-DDTHH:MM:SS.mmmZ); graph face only",
                            )
                            .class(XSD_DATE_TIME)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("until")
                            .summary("include entries at or before this instant; graph face only")
                            .class(XSD_DATE_TIME)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("from_seq")
                            .summary("include entries with this sequence or higher")
                            .class(XSD_INTEGER)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("to_seq")
                            .summary("include entries with this sequence or lower")
                            .class(XSD_INTEGER)
                            .optional(),
                    )
                    .output(TURTLE_MEDIA_TYPE)
                    .output(LOG_MEDIA_TYPE),
            )
    }
}

/// The `{segment}` variable of [`SEGMENT_TEMPLATE`], as the binding input every
/// action declares. Declared on the action rather than assumed from the grammar
/// because the manifold forms a target IRI from the CONTRACT: an action whose
/// template variable is not an input cannot be driven from `urn:kernel:actions`
/// at all, however well the endpoint itself reads `inv.bindings`.
#[cfg(not(target_family = "wasm"))]
fn segment_binding() -> ArgSpec {
    ArgSpec::new(SEGMENT_BINDING)
        .summary(
            "the segment's name, the tail of its IRI: `{instance}:{stamp}`, as \
             `urn:log:segments` lists it",
        )
        .class(XSD_STRING)
        .binding()
}

#[cfg(not(target_family = "wasm"))]
impl SegmentEndpoint {
    fn tail_cacheable(&self, iri: &str, face: &str, finished: bool, tail: bool) -> Result<bool> {
        if !tail {
            return Ok(finished);
        }
        if face != LOG_MEDIA_TYPE {
            return Err(Error::InvalidArgument {
                name: "tail".into(),
                detail: "tail=true requires as=text/x-ikigai-log".into(),
            });
        }
        if finished {
            return Ok(true);
        }
        if self.handle.has_append_cutter()
            && self
                .handle
                .open_segment()
                .is_some_and(|(open, _)| open == iri)
        {
            return Ok(true);
        }
        Err(Error::Unsupported {
            verb: Some(Verb::Source),
            detail: "a live tail requires this handle's open segment and a host append cutter"
                .into(),
        })
    }

    /// `Exists`: is there a segment here, without paying to read one?
    ///
    /// Answering a chain walk's actual question. `@prev` and `next=` name
    /// segments, and following either wants "is it still here" — which under
    /// retention is a different answer from "does it verify", and O(header)
    /// rather than O(segment).
    fn exists(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if !inv.capability.allows(CAP_READ) {
            return Err(Error::Denied(
                format!("asking after a log segment requires `{CAP_READ}`").into(),
            ));
        }
        let iri = inv.request.target.as_str().to_string();
        let Some(tail) = inv.bindings.get(SEGMENT_BINDING) else {
            return Err(Error::Endpoint("no segment named".to_string()));
        };
        let directory = self.directory()?;
        let found = locate(&directory, tail, &iri);
        // Uncacheable for the reason the listing is: the directory changes under
        // rotation and retention, and nothing cuts a thread on a directory — but
        // a found segment still declares its file's thread, so a reader that
        // caches downstream of this is not caching a stale "yes".
        let repr = plain(if found.is_some() { "true" } else { "false" });
        Ok(match found {
            Some(path) => repr.depends_on(format!("urn:file:{}", path.display())),
            None => repr,
        })
    }

    fn directory(&self) -> Result<PathBuf> {
        crate::writer::resolve_directory(&self.handle.config())
            .ok_or_else(|| Error::Endpoint(crate::writer::WriteError::NoDirectory.to_string()))
    }

    /// Whether nothing will ever be appended to this segment again.
    ///
    /// Two questions, and the cheap definitive one first: this process's own
    /// open segment is live by construction, whatever its bytes currently say.
    /// Otherwise the segment's own always-land END marker decides — a segment
    /// that ends without one ended because the process died, and a dead
    /// process's segment is indistinguishable from a running one's, so it stays
    /// live and uncached rather than being guessed finished.
    ///
    /// ★ **There are TWO end markers, and forgetting the second one is the
    /// expensive mistake.** `log:ProcessStop` ends a segment because the process
    /// stopped; `log:Rotation` ends it because the segment rolled over — and the
    /// rotated segment is the COMMON case for analysis, since a long-running
    /// daemon writes one stop marker in its life and a rotation every day. Keying
    /// this on the stop marker alone leaves every rotated segment permanently
    /// uncacheable, at **196 ms live versus 40 µs cached — ~4,900× — on every
    /// read**, with no test failing either way, because expiry is not a property
    /// any assertion about the graph can see.
    fn is_finished(&self, iri: &str, text: &str) -> bool {
        if self
            .handle
            .open_segment()
            .is_some_and(|(open, _)| open == iri)
        {
            return false;
        }
        ends_finally(text, &self.vocabulary)
    }
}

#[cfg(not(target_family = "wasm"))]
/// Whether a raw read opts into the host-connected append tail.
fn tail_requested(inv: &Invocation<'_>) -> Result<bool> {
    match opt(inv, "tail")? {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(other) => Err(Error::InvalidArgument {
            name: "tail".into(),
            detail: format!("expected true|false, got {other:?}"),
        }),
    }
}

#[cfg(not(target_family = "wasm"))]
/// The window an invocation asks for.
fn window(inv: &Invocation<'_>) -> Result<Options> {
    let stamp = |name: &str| -> Result<Option<Timestamp>> {
        match opt(inv, name)? {
            None => Ok(None),
            Some(value) => Timestamp::parse(value)
                .map(Some)
                .map_err(|e| Error::InvalidArgument {
                    name: name.to_string(),
                    detail: e.to_string(),
                }),
        }
    };
    let seq = |name: &str| -> Result<Option<u64>> {
        match opt(inv, name)? {
            None => Ok(None),
            Some(value) => value
                .parse::<u64>()
                .map(Some)
                .map_err(|_| Error::InvalidArgument {
                    name: name.to_string(),
                    detail: format!("expected a sequence number, got {value:?}"),
                }),
        }
    };
    Ok(Options {
        since: stamp("since")?,
        until: stamp("until")?,
        from_seq: seq("from_seq")?,
        to_seq: seq("to_seq")?,
    })
}

#[cfg(not(target_family = "wasm"))]
/// Whether `text` ended for good: its first `log:ProcessStop` or `log:Rotation`
/// is its last entry, and a seal follows it.
///
/// Reads the classes, not the bytes: a module's own stop or rotation subclass
/// counts, because `log:ProcessStop` means "this process ended in an orderly
/// way" and `log:Rotation` means "this segment rolled over", and a subclass of
/// either means the same thing more precisely.
///
/// ★ **Both halves, not "the last entry is a marker".** The writer ends a
/// segment by writing the marker, sealing it at once, and writing nothing after
/// it — so a segment whose end marker is followed by entries, or by no seal,
/// did not end that way, whatever its last line says. A forged `log:ProcessStop`
/// appended after the real final seal is the shape this refuses: served as
/// finished it would be CACHED, which is the one thing a reader cannot later
/// take back. Verification reports the same shape as
/// [`Finding::AfterTheEnd`](crate::Finding::AfterTheEnd).
fn ends_finally(text: &str, vocabulary: &Vocabulary) -> bool {
    let Ok((header, offset)) = Header::parse(text) else {
        return false;
    };
    let mut ended = false;
    let mut sealed_after = false;
    for raw in text[offset..].lines() {
        match Line::parse(raw, &header.prefixes) {
            Ok(Line::Entry(entry)) => {
                if ended {
                    // Something follows the end: not an orderly one.
                    return false;
                }
                ended = crate::chain::is_an_end(&entry.class, vocabulary);
            }
            Ok(Line::Seal(_)) if ended => sealed_after = true,
            _ => {}
        }
    }
    ended && sealed_after
}

#[cfg(not(target_family = "wasm"))]
/// The refusal for a segment the directory does not hold, the requested IRI
/// and the directory shown escaped.
fn no_segment(iri: &str, directory: &Path) -> Error {
    Error::NotFound(format!(
        "no segment <{}> in {}",
        shown(iri),
        shown_path(directory)
    ))
}

#[cfg(not(target_family = "wasm"))]
/// The file a segment IRI names.
///
/// The fast path derives the name the writer would have used
/// (`{slug(instance)}-{stamp}.log` from a `{instance}:{stamp}` tail) and then
/// READS THAT FILE'S `@name`: the header is the authority and the filename a
/// convenience, so a candidate whose header names some other segment is not
/// this one. That matters twice over. `slug` is lossy — `bug:seg` and `bug-seg`
/// share a file name, so an IRI that names no segment at all would otherwise
/// resolve to one that exists — and a renamed or planted file would answer for
/// whatever IRI its file name suggests. The slow path reads headers, which is
/// what keeps a hand-placed or hand-renamed segment resolvable by what it says.
fn locate(directory: &Path, tail: &str, iri: &str) -> Option<PathBuf> {
    if let Some((instance, stamp)) = tail.rsplit_once(':') {
        let candidate = directory.join(format!(
            "{}-{stamp}.{SEGMENT_EXTENSION}",
            crate::writer::slug(instance)
        ));
        // ambient: fs: the fast path probes the segment file the IRI names in the log's own directory
        #[allow(clippy::disallowed_methods)]
        let is_file = candidate.is_file();
        if is_file && header_name(&candidate).as_deref() == Some(iri) {
            return Some(candidate);
        }
    }
    segment_files(directory)
        .into_iter()
        .find(|(name, _)| name == iri)
        .map(|(_, path)| path)
}

#[cfg(not(target_family = "wasm"))]
/// Every readable segment in `directory`, as `(IRI, path)`, ordered by IRI —
/// which is chronological within an instance, because the stamp sorts lexically.
fn segment_files(directory: &Path) -> Vec<(String, PathBuf)> {
    // ambient: fs: lists the log's own segment directory
    #[allow(clippy::disallowed_methods)]
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut found: Vec<(String, PathBuf)> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == SEGMENT_EXTENSION))
        .filter_map(|path| header_name(&path).map(|name| (name, path)))
        .collect();
    found.sort();
    found
}

#[cfg(not(target_family = "wasm"))]
/// How much of a segment's END [`chain_tail`] reads to find its last `#seal`.
/// A seal lands at least every 1,000 entries by default, so the last one is
/// almost always within this; a segment whose tail holds none is read whole.
const TAIL_PROBE_BYTES: u64 = 256 * 1024;

#[cfg(not(target_family = "wasm"))]
/// The TAIL of `instance`'s chain in `directory`: the segment nothing else
/// follows, with its header and the chain head it states — what a restarting
/// writer chains from.
///
/// ★ **By the chain, not by the name** (ledger #159). Each segment's `@prev`
/// names the head of the one before it, so the segments form a linked list, and
/// the tail is the one no `@prev` points at. The largest `@name` is only a proxy
/// for that: a clock stepped back across a restart, or a log written before the
/// stamp clamp, names a successor BEFORE its predecessor, and a restart that
/// chained from the largest name forked the chain (#904 item 7). Name order is
/// the fallback only where the links do not form one chain over the instance's
/// segments — a fork, a gap, a damaged file — and then the newest name is the
/// best guess left, and verify reports whatever broke the links.
///
/// Reads every candidate's header and the END of its file (where the last seal
/// is), not the whole file: this runs at every process start, over every segment
/// the instance has ever left in the directory.
pub(crate) fn chain_tail(directory: &Path, instance: &str) -> Option<(PathBuf, Header, String)> {
    // ambient: fs: lists the log's own segment directory to find this instance's chain tail at start
    #[allow(clippy::disallowed_methods)]
    let mut found: Vec<(Header, PathBuf, String)> = std::fs::read_dir(directory)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == SEGMENT_EXTENSION))
        .filter_map(|path| header_of(&path).map(|header| (header, path)))
        .filter(|(header, _)| header.instance == instance)
        .filter_map(|(header, path)| {
            let head = stated_head_of_file(&path, &header)?;
            Some((header, path, head))
        })
        .collect();
    found.sort_by(|(a, _, _), (b, _, _)| a.name.cmp(&b.name));
    let links: Vec<(Prev, String)> = found
        .iter()
        .map(|(header, _, head)| (header.prev.clone(), head.clone()))
        .collect();
    let tail = match link_order(&links) {
        Some(order) => *order.last()?,
        None => found.len().checked_sub(1)?,
    };
    let (header, path, head) = found.swap_remove(tail);
    Some((path, header, head))
}

#[cfg(not(target_family = "wasm"))]
/// The chain head a segment FILE states — its last `#seal`, or h₀ over its
/// header when it has none — reading the end of the file first.
pub(crate) fn stated_head_of_file(path: &Path, header: &Header) -> Option<String> {
    use std::io::{Seek, SeekFrom};
    // ambient: fs: reads the end of one of the log's own segment files for its last seal
    #[allow(clippy::disallowed_methods)]
    let mut file = std::fs::File::open(path).ok()?;
    let mut end = file.metadata().ok()?.len();
    // Keep at most the old whole-file budget for one line, but scan any
    // number of probe-sized blocks. Fragments are joined only at a newline.
    const MAX_SEAL_LINE: usize = 16 * 1024 * 1024;
    let mut fragments: Vec<Vec<u8>> = Vec::new();
    let mut fragment_len = 0usize;
    let mut oversized = false;
    loop {
        let start = end.saturating_sub(TAIL_PROBE_BYTES);
        file.seek(SeekFrom::Start(start)).ok()?;
        let mut chunk = vec![0; (end - start) as usize];
        file.read_exact(&mut chunk).ok()?;
        let mut right = chunk.len();
        while let Some(left) = chunk[..right].iter().rposition(|&b| b == b'\n') {
            let part = &chunk[left + 1..right];
            if oversized || part.len() + fragment_len > MAX_SEAL_LINE {
                // Do not mistake an unparseable, oversized seal for an older one.
                file.seek(SeekFrom::Start(start + left as u64 + 1)).ok()?;
                let mut prefix = [0; 6];
                file.read_exact(&mut prefix).ok()?;
                if &prefix == b"#seal " {
                    return None;
                }
            } else {
                let mut line = Vec::with_capacity(part.len() + fragment_len);
                line.extend_from_slice(part);
                for fragment in fragments.iter().rev() {
                    line.extend_from_slice(fragment);
                }
                if let Ok(text) = std::str::from_utf8(&line) {
                    if let Ok(Line::Seal(seal)) =
                        Line::parse(text.trim_end_matches('\r'), &header.prefixes)
                    {
                        return Some(seal.hash);
                    }
                }
            }
            fragments.clear();
            fragment_len = 0;
            oversized = false;
            right = left;
        }
        let part = &chunk[..right];
        if !oversized && part.len() + fragment_len <= MAX_SEAL_LINE {
            fragment_len += part.len();
            fragments.push(part.to_vec());
        } else {
            fragments.clear();
            fragment_len = 0;
            oversized = true;
        }
        if start == 0 {
            if oversized {
                file.seek(SeekFrom::Start(0)).ok()?;
                let mut prefix = [0; 6];
                file.read_exact(&mut prefix).ok()?;
                if &prefix == b"#seal " {
                    return None;
                }
            } else {
                let mut line = Vec::with_capacity(fragment_len);
                for fragment in fragments.iter().rev() {
                    line.extend_from_slice(fragment);
                }
                if let Ok(text) = std::str::from_utf8(&line) {
                    if let Ok(Line::Seal(seal)) =
                        Line::parse(text.trim_end_matches('\r'), &header.prefixes)
                    {
                        return Some(seal.hash);
                    }
                }
            }
            return Some(crate::chain::Chain::open(header).head().to_string());
        }
        end = start;
    }
}

#[cfg(not(target_family = "wasm"))]
/// A segment's `@name`, read from the head of the file.
fn header_name(path: &Path) -> Option<String> {
    header_of(path).map(|header| header.name)
}

#[cfg(not(target_family = "wasm"))]
/// A segment's header, read from the head of the file.
fn header_of(path: &Path) -> Option<Header> {
    read_header(path).ok()
}

#[cfg(not(target_family = "wasm"))]
/// [`header_of`], saying why when there is none — what verify reports for a file
/// it cannot read rather than skipping it.
pub(crate) fn read_header(path: &Path) -> std::result::Result<Header, String> {
    // ambient: fs: reads the header of one of the log's own segment files
    #[allow(clippy::disallowed_methods)]
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buffer = vec![0u8; HEADER_PROBE_BYTES];
    let read = file.read(&mut buffer).map_err(|e| e.to_string())?;
    buffer.truncate(read);
    // The header is ASCII; lossy conversion cannot corrupt it, and a truncated
    // multi-byte entry beyond it is irrelevant to `Header::parse`.
    let text = String::from_utf8_lossy(&buffer);
    // A file shorter than the probe has no trailing blank line to end the header
    // on, so give the parser one rather than reporting a missing directive.
    let mut owned = text.into_owned();
    owned.push_str("\n\n");
    Header::parse(&owned)
        .map(|(header, _)| header)
        .map_err(|e| e.to_string())
}

// =====================================================================================
// urn:log:verify — the chain, walked
// =====================================================================================

#[cfg(not(target_family = "wasm"))]
/// The verifier: walk the chain and say what it found.
pub struct VerifyEndpoint {
    handle: Arc<LogHandle>,
    vocabulary: Arc<Vocabulary>,
}

#[cfg(not(target_family = "wasm"))]
impl VerifyEndpoint {
    /// A verifier over `handle`'s configured directory.
    pub fn new(handle: Arc<LogHandle>, vocabulary: Arc<Vocabulary>) -> VerifyEndpoint {
        VerifyEndpoint { handle, vocabulary }
    }
}

#[cfg(not(target_family = "wasm"))]
#[async_trait]
impl Endpoint for VerifyEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if inv.request.verb != Verb::Source {
            return Err(Error::Endpoint(format!(
                "{VERIFY_IRI} is a Source; it does not answer {:?}",
                inv.request.verb
            )));
        }
        if !inv.capability.allows(CAP_READ) {
            return Err(Error::Denied(
                format!("verifying the log requires `{CAP_READ}`").into(),
            ));
        }

        // A piped segment is verified in ISOLATION: everything except the
        // rotation link, because a blob arriving over a wire has no predecessor
        // to be checked against. Reported by the absence of a PrevMismatch
        // rather than by asserting a link that was never examined.
        if let Ok(bytes) = inv.inline_arg("content") {
            check_segment_size(bytes.len(), MAX_SEGMENT_BYTES)?;
            let text = std::str::from_utf8(bytes).map_err(|e| Error::InvalidArgument {
                name: "content".to_string(),
                detail: format!("a segment is UTF-8 text: {e}"),
            })?;
            let report = crate::chain::verify_segment(text, &self.vocabulary, None);
            return Ok(plain(
                crate::chain::ChainReport {
                    segments: vec![report],
                    ..crate::chain::ChainReport::default()
                }
                .render(),
            ));
        }

        let directory = crate::writer::resolve_directory(&self.handle.config())
            .ok_or_else(|| Error::Endpoint(crate::writer::WriteError::NoDirectory.to_string()))?;
        let wanted_segment = opt(inv, "segment")?.map(str::to_string);
        let wanted_instance = opt(inv, "instance")?.map(str::to_string);
        let expected = expected_head(inv)?;
        if !expected.is_empty() && (wanted_segment.is_some() || wanted_instance.is_none()) {
            // A head belongs to ONE chain, walked whole. Checked against a
            // lone segment, or against whichever chain happened to hold it,
            // a missing head would say nothing about the chain it came from.
            return Err(Error::InvalidArgument {
                name: if wanted_segment.is_some() {
                    "segment"
                } else {
                    "instance"
                }
                .to_string(),
                detail: "an expected head is one chain's: name that chain's `instance`, and \
                         no `segment`, so the whole chain is walked to it"
                    .to_string(),
            });
        }

        let mut body = String::new();
        let mut chains = 0usize;
        let (walks, damaged) = match &wanted_segment {
            Some(want) => one_segment_in(
                &directory,
                want,
                wanted_instance.as_deref(),
                &self.vocabulary,
            )?,
            None => chains_in(&directory, wanted_instance.as_deref(), &self.vocabulary)?,
        };
        if !expected.is_empty() && walks.is_empty() {
            // No segment of this instance at all is the furthest a chain can
            // fall short of its head, and it is reported as that, not as
            // "no segments to verify".
            let mut walk = crate::chain::ChainReport::default();
            walk.check_expected(&expected);
            chains += 1;
            body.push_str(&walk.render());
        }
        let open_segment = self.handle.open_segment().map(|(name, _)| name);
        for mut walk in walks {
            for segment in &mut walk.segments {
                if open_segment.as_deref() == Some(segment.name.as_str()) {
                    for finding in &mut segment.findings {
                        if matches!(
                            finding,
                            crate::chain::Finding::UnmarkedEnd { .. }
                                | crate::chain::Finding::CrashedEnd { .. }
                        ) {
                            *finding = crate::chain::Finding::OpenEnd;
                        }
                    }
                }
            }
            chains += 1;
            if !expected.is_empty() {
                walk.check_expected(&expected);
            }
            body.push_str(&walk.render());
            // What the old end's absence means, in sentences; the verdict above
            // is not touched. A walk of one named segment has no old end.
            if wanted_segment.is_none() {
                for note in crate::retention::verify_notes(&directory, &walk) {
                    body.push_str(&note);
                    body.push('\n');
                }
            }
        }
        // Every walk, whatever it was filtered to: a file with no readable
        // header belongs to no chain anyone can name, so no filter can say it
        // is someone else's — and leaving it out is the verifier vouching for
        // what it could not read.
        if !damaged.is_empty() {
            body.push_str(
                &crate::chain::ChainReport {
                    segments: damaged.into_iter().map(DamagedFile::report).collect(),
                    ..crate::chain::ChainReport::default()
                }
                .render(),
            );
        } else if chains == 0 {
            // Named rather than answered with an empty report: "nothing to
            // verify" and "verified nothing, all fine" are opposite facts and a
            // blank body would read as the second.
            return Err(Error::NotFound(format!(
                "no segments to verify in {}",
                shown_path(&directory)
            )));
        }
        // NOT cacheable, for the reason the listing is not: the directory changes
        // under rotation, the open segment changes under every write, and nothing
        // cuts a thread on either. A cached verdict is the one kind of stale
        // answer this endpoint must never give.
        Ok(plain(body))
    }

    fn name(&self) -> &str {
        "log-verify"
    }

    fn describe(&self) -> Description {
        Description::new("log-verify")
            .title("Verify the log")
            .summary(
                "Walk the hash chain line by line (16 MiB per line and header, no directory \
                 or segment size limit; an overlong line or header damages its segment) and report \
                 what it finds, one `segment <iri> OK|BROKEN` \
                 line per segment with its findings indented beneath — greppable like \
                 everything else here. Checks FOUR things, not one: that each entry hashes \
                 into the seal that covers it (so tampering localizes to `between seal K and \
                 K+1`); that each segment's @prev names its predecessor's final seal, WHICH \
                 IS WHAT MAKES ROTATION SOMETHING OTHER THAN A SEAM — a forged replacement \
                 segment fails exactly here and nowhere else; that seal coverage and entry \
                 sequences are contiguous, since emission advances the counter only for \
                 entries actually written, so a jump means lines were REMOVED and not \
                 filtered, and that each seal's range is the run its hash covers; that \
                 nothing follows an orderly end (log:ProcessStop or log:Rotation is sealed at \
                 once, so anything after it was appended); and that every gap is BRACKETED — two adjacent segments at \
                 different levels need a SEALED log:LevelChange recording that change, because a chain is tamper-evident \
                 and NOT omission-evident, and a lowered level is sanctioned omission the \
                 chain would otherwise bless as intact. What it does NOT establish: seal \
                 SIGNATURES are stated, not checked (that is `urn:sign:verify` with the \
                 public key — this crate resolves no key), and the level is checked as \
                 RECORDED, not as authentic (a level MAC needs a key the application cannot \
                 hold). An unmarked end or an unsealed tail is reported as `noted`, not \
                 `BROKEN`: a crashed process is not a tamperer, and a verifier that cried \
                 wolf on every daemon restart would be a verifier nobody read. A segment file \
                 whose header will not parse is reported BROKEN in every walk. A segment file \
                 that could not be read at all (permission, a failed read) is reported \
                 UNCHECKED, never BROKEN: nothing in it was compared, so nothing says it was \
                 altered. A failed link is `unchecked` only when such a file, named for the same \
                 instance and stamped inside the gap, could be the missing segment; otherwise it \
                 stays BROKEN. Uncacheable.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("verify the chain")
                    .requires(CAP_READ)
                    .input(
                        ArgSpec::new("segment")
                            .summary(
                                "verify this one segment, with its link to its predecessor in \
                                 its chain; omit for every chain in the directory",
                            )
                            .class(RDFS_RESOURCE)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("instance")
                            .summary("verify this instance's chain — one chain per instance")
                            .class(RDFS_RESOURCE)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("head")
                            .summary(
                                "the seal hash (sha256:…) this instance's chain must reach, \
                                 from a checkpoint published elsewhere; a chain that ends \
                                 before it is BROKEN. Needs `instance`",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("entries")
                            .summary(
                                "the fewest entries this instance's chain must hold; one that \
                                 holds fewer is BROKEN. Needs `instance`",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("content")
                            .summary(
                                "a segment's bytes, verified in ISOLATION: everything except \
                                 the @prev link, which needs a predecessor this has none of",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .output(TEXT_PLAIN),
            )
    }
}

#[cfg(not(target_family = "wasm"))]
/// The `head` and `entries` a verify request states the chain must reach.
fn expected_head(inv: &Invocation<'_>) -> Result<crate::chain::ExpectedHead> {
    let mut expected = crate::chain::ExpectedHead::default();
    if let Some(head) = opt(inv, "head")? {
        expected.head = Some(head.to_string());
    }
    if let Some(entries) = opt(inv, "entries")? {
        expected.entries = Some(entries.parse::<u64>().map_err(|_| Error::InvalidArgument {
            name: "entries".to_string(),
            detail: format!(
                "a count of entries is a whole number, not {}",
                shown(entries)
            ),
        })?);
    }
    Ok(expected)
}

#[cfg(not(target_family = "wasm"))]
/// Every walk a verification produced — and every segment file that could not
/// be read as one.
///
/// ★ **A file that cannot be read is RETURNED, not skipped.** Its header names
/// the instance, so a damaged header leaves it in no chain — and a walk that
/// dropped it would report "0 broken" over a directory holding a damaged
/// segment, which is the verifier vouching for exactly what it could not check.
type DirectoryWalks = (Vec<crate::chain::ChainReport>, Vec<DamagedFile>);

#[cfg(not(target_family = "wasm"))]
struct DamagedFile {
    path: PathBuf,
    why: String,
    oversized_header: bool,
    /// The file could not be read at all, as opposed to read and found wrong:
    /// could-not-check, never a mismatch (ledger #4924).
    unread: bool,
}

#[cfg(not(target_family = "wasm"))]
impl DamagedFile {
    fn new(path: &Path, why: String, oversized_header: bool) -> Self {
        Self {
            path: path.to_path_buf(),
            why,
            oversized_header,
            unread: false,
        }
    }

    /// A file the operating system would not let us read: opening or reading
    /// it failed.
    fn unread(path: &Path, why: String) -> Self {
        Self {
            unread: true,
            ..Self::new(path, why, false)
        }
    }

    /// Where this file could sit in a chain, when it could not be read and
    /// could be a segment: a regular file whose name has a segment's shape. A
    /// directory or a socket cannot be the missing segment, so it has no place.
    fn place(&self) -> Option<UnreadSegment> {
        if !self.unread {
            return None;
        }
        // ambient: fs: asks whether an unreadable entry in the log's own directory is a regular file
        #[allow(clippy::disallowed_methods)]
        let regular = std::fs::metadata(&self.path).is_ok_and(|m| m.is_file());
        if !regular {
            return None;
        }
        let stem = self.path.file_stem()?.to_str()?;
        let (slug, stamp) = split_file_stem(stem)?;
        Some(UnreadSegment {
            path: self.path.display().to_string(),
            slug: slug.to_string(),
            stamp,
        })
    }

    /// What reading `path` failed with: a read that failed ([`Error::Unavailable`],
    /// from [`read_failed`]) is could-not-check, anything else is damage.
    fn from_error(path: &Path, error: Error) -> Self {
        match error {
            Error::Unavailable(why) => Self::unread(path, why),
            error => Self::new(
                path,
                error.to_string(),
                matches!(error, Error::OverBudget { .. }),
            ),
        }
    }

    /// Its line in the report.
    fn report(self) -> crate::chain::SegmentReport {
        let name = self.path.display().to_string();
        if self.unread {
            crate::chain::could_not_read(name, self.why)
        } else {
            crate::chain::unreadable(name, self.why)
        }
    }
}

#[cfg(not(target_family = "wasm"))]
/// The error for an I/O failure reading `path`: [`Error::Unavailable`], so a
/// walk can tell a file it could not read from one it read and found wrong.
fn read_failed(path: &Path, e: &std::io::Error) -> Error {
    Error::Unavailable(format!("{}: {e}", shown_path(path)))
}

#[cfg(not(target_family = "wasm"))]
/// A regular file that could not be read, named like a segment: the instance
/// slug and the stamp its file name carries (ledger #4924). Only such a file
/// could be the segment a failed link is missing.
struct UnreadSegment {
    path: String,
    slug: String,
    stamp: SegmentStamp,
}

#[cfg(not(target_family = "wasm"))]
/// A segment's creation stamp, `2023-11-14T22-13-20Z`, and the collision
/// attempt the writer suffixed (`-1`, `-2`, …; 0 when none), ordered as the
/// writer made them.
type SegmentStamp = (String, u64);

#[cfg(not(target_family = "wasm"))]
/// Parse a stamp, `YYYY-MM-DDTHH-MM-SSZ` with an optional `-N`.
fn parse_stamp(text: &str) -> Option<SegmentStamp> {
    let (base, attempt) = match text.rsplit_once('-') {
        Some((base, n)) if base.ends_with('Z') && n.bytes().all(|b| b.is_ascii_digit()) => {
            (base, n.parse().ok()?)
        }
        _ => (text, 0),
    };
    let b = base.as_bytes();
    let shaped = b.len() == 20
        && b[19] == b'Z'
        && b[10] == b'T'
        && [4, 7, 13, 16].iter().all(|&i| b[i] == b'-')
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit());
    shaped.then(|| (base.to_string(), attempt))
}

#[cfg(not(target_family = "wasm"))]
/// A segment file stem, `{slug}-{stamp}`, split into its slug and stamp.
fn split_file_stem(stem: &str) -> Option<(&str, SegmentStamp)> {
    // The stamp is the last 20 characters, or those and a `-N` suffix.
    let mut cut = None;
    for (i, _) in stem.match_indices('-') {
        if parse_stamp(&stem[i + 1..]).is_some() {
            cut = Some(i);
            break;
        }
    }
    let cut = cut?;
    Some((&stem[..cut], parse_stamp(&stem[cut + 1..])?))
}

#[cfg(not(target_family = "wasm"))]
/// The stamp a segment IRI ends with: `urn:log:{name}:{stamp}`.
fn stamp_of_segment(iri: &str) -> Option<SegmentStamp> {
    parse_stamp(iri.rsplit_once(':')?.1)
}

#[cfg(not(target_family = "wasm"))]
fn unread_files(damaged: &[DamagedFile]) -> Vec<UnreadSegment> {
    damaged.iter().filter_map(DamagedFile::place).collect()
}

#[cfg(not(target_family = "wasm"))]
/// The unreadable files that could sit in the gap a failed link leaves: named
/// for `instance`, and stamped after `after` and, when there is one, before
/// `before` (ledger #4924). Anything else cannot be the missing segment, so it
/// leaves the link `BROKEN`.
fn could_fill(
    unread: &[UnreadSegment],
    instance: &str,
    after: &str,
    before: Option<&str>,
) -> Arc<[String]> {
    let slug = crate::writer::slug(
        instance
            .strip_prefix(crate::config::INSTANCE_NS)
            .unwrap_or(instance),
    );
    let Some(after) = stamp_of_segment(after) else {
        return Arc::from([]);
    };
    let before = match before.map(stamp_of_segment) {
        Some(None) => return Arc::from([]),
        Some(Some(stamp)) => Some(stamp),
        None => None,
    };
    unread
        .iter()
        .filter(|file| {
            file.slug == slug
                && file.stamp > after
                && before.as_ref().is_none_or(|before| &file.stamp < before)
        })
        .map(|file| file.path.clone())
        .collect()
}

#[cfg(not(target_family = "wasm"))]
fn oversized_headers(damaged: &[DamagedFile]) -> Arc<[String]> {
    damaged
        .iter()
        .filter(|damage| damage.oversized_header)
        .map(|damage| damage.path.display().to_string())
        .collect()
}

#[cfg(not(target_family = "wasm"))]
/// Only failed link checks are ambiguous. A header that could not be read within
/// the bound might belong at the gap, but cannot make a failed check pass.
///
/// A file that could not be read at all might belong at the gap too, and then
/// the link was never compared with it: could-not-check, not a mismatch (ledger
/// #4924). Only a regular file named for the same instance and stamped inside
/// the gap qualifies ([`could_fill`]): an unreadable file anywhere else cannot
/// be the missing segment, so a deletion stays `BROKEN` beside it. An oversized
/// header is damage that was read, so it still decides.
fn qualify_link_findings(
    report: &mut crate::chain::SegmentReport,
    headers: &Arc<[String]>,
    unread: &[UnreadSegment],
) {
    use crate::chain::Finding;
    if headers.is_empty() && unread.is_empty() {
        return;
    }
    let (name, instance) = (report.name.clone(), report.instance.clone());
    for finding in &mut report.findings {
        let (link, after, before) = match finding {
            Finding::PrevMismatch { predecessor, .. }
            | Finding::UnexpectedGenesis { predecessor } => (
                format!("@prev does not match the head of <{predecessor}>"),
                predecessor.clone(),
                Some(name.as_str()),
            ),
            Finding::MissingSuccessor { after, successor } => (
                format!("the named successor <{successor}> is missing from its expected position"),
                after.clone(),
                None,
            ),
            _ => continue,
        };
        if !headers.is_empty() {
            *finding = Finding::LinkUnverifiable {
                link,
                oversized_headers: Arc::clone(headers),
            };
            continue;
        }
        let fillers = could_fill(unread, &instance, &after, before);
        if !fillers.is_empty() {
            *finding = Finding::LinkUnchecked {
                link,
                unread: fillers,
            };
        }
    }
}

#[cfg(not(target_family = "wasm"))]
/// One segment file, read and verified ALONE: what ordering and linking need,
/// and its report. Never its bytes.
struct Walked {
    prev: Prev,
    /// The head its last `#seal` line states, used only to put it in order.
    stated_head: Option<String>,
    report: crate::chain::SegmentReport,
    incomplete: bool,
}

#[cfg(not(target_family = "wasm"))]
/// Every segment file in `directory` with a `.log` suffix, in path order.
fn segment_paths(directory: &Path) -> Vec<PathBuf> {
    // ambient: fs: lists the log's own segment directory for verify
    #[allow(clippy::disallowed_methods)]
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == SEGMENT_EXTENSION))
        .collect();
    found.sort();
    found
}

#[cfg(not(target_family = "wasm"))]
/// Read a single bounded line, including its terminator. No file-size bound.
#[cfg(not(target_family = "wasm"))]
fn verify_line(reader: &mut impl std::io::BufRead, path: &Path) -> Result<Option<String>> {
    verify_line_bounded(reader, path, MAX_SEGMENT_BYTES)
}

#[cfg(not(target_family = "wasm"))]
fn verify_line_bounded(
    reader: &mut impl std::io::BufRead,
    path: &Path,
    limit: usize,
) -> Result<Option<String>> {
    let mut bytes = Vec::new();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf().map_err(|e| read_failed(path, &e))?;
        if available.is_empty() {
            break;
        }
        let n = available
            .iter()
            .position(|&b| b == b'\n')
            .map_or(available.len(), |i| i + 1);
        let ended = available[n - 1] == b'\n';
        if !oversized && bytes.len().saturating_add(n) <= limit {
            bytes.reserve_exact(n);
            bytes.extend_from_slice(&available[..n]);
            debug_assert!(bytes.len() <= limit);
        } else {
            oversized = true;
            bytes.clear();
        }
        reader.consume(n);
        if ended {
            break;
        }
    }
    if oversized {
        return Err(Error::OverBudget {
            detail: format!(
                "{}: log line exceeds its {}-byte read budget",
                shown_path(path),
                limit
            ),
        });
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut line = String::from_utf8(bytes)
        .map_err(|e| Error::Endpoint(format!("{}: {e}", shown_path(path))))?;
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    Ok(Some(line))
}

#[cfg(not(target_family = "wasm"))]
fn verify_header(reader: &mut impl std::io::BufRead, path: &Path) -> Result<(Header, usize)> {
    let mut text = String::new();
    let mut header_lines = 0;
    loop {
        let line = match verify_line(reader, path) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(Error::OverBudget { detail }) => {
                return Err(Error::OverBudget {
                    detail: format!(
                        "line {}: {detail}; the chain across this segment is unverifiable",
                        header_lines + 1
                    ),
                })
            }
            Err(e) => return Err(e),
        };
        header_lines += 1;
        if text.len().saturating_add(line.len() + 1) > MAX_SEGMENT_BYTES {
            return Err(Error::OverBudget {
                detail: format!(
                    "line {header_lines}: {}: log header exceeds its {}-byte read budget; the chain across this segment is unverifiable",
                    shown_path(path),
                    MAX_SEGMENT_BYTES
                ),
            });
        }
        let blank = line.trim().is_empty();
        text.push_str(&line);
        text.push('\n');
        if blank {
            break;
        }
    }
    let header = Header::parse(&text)
        .map_err(|e| Error::Endpoint(e.to_string()))?
        .0;
    Ok((header, header_lines))
}

#[cfg(not(target_family = "wasm"))]
/// Verify one file without retaining its entries. Header and line allocations are bounded.
fn walk_file(
    path: &Path,
    wanted_instance: Option<&str>,
    vocab: &Vocabulary,
) -> std::result::Result<Option<Walked>, DamagedFile> {
    // ambient: fs: opens a segment for the directory verification walk
    #[allow(clippy::disallowed_methods)]
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) => {
            return Err(DamagedFile::unread(
                path,
                format!("{}: {e}", shown_path(path)),
            ))
        }
    };
    let mut reader = std::io::BufReader::new(file);
    let (header, header_lines) = match verify_header(&mut reader, path) {
        Ok(header) => header,
        Err(e) => return Err(DamagedFile::from_error(path, e)),
    };
    if wanted_instance.is_some_and(|want| want != header.instance) {
        return Ok(None);
    }
    let prev = header.prev.clone();
    let mut finished = false;
    let mut overlong = None;
    let mut line_number = header_lines;
    let mut stated_head = Some(crate::chain::Chain::open(&header).head().to_string());
    let prefixes = header.prefixes.clone();
    let lines = std::iter::from_fn(|| {
        if finished {
            return None;
        }
        match verify_line(&mut reader, path) {
            Ok(Some(line)) => {
                line_number += 1;
                if line.starts_with("#seal ") {
                    stated_head = match Line::parse(&line, &prefixes) {
                        Ok(Line::Seal(seal)) => Some(seal.hash),
                        _ => None,
                    };
                }
                Some(Ok(line))
            }
            Ok(None) => {
                finished = true;
                None
            }
            Err(Error::OverBudget { detail }) => {
                line_number += 1;
                overlong = Some((line_number, detail));
                finished = true;
                None
            }
            Err(e) => {
                finished = true;
                Some(Err(e))
            }
        }
    });
    let mut report = match crate::chain::verify_lines(header, lines, header_lines, vocab, None) {
        Ok(report) => report,
        Err(e) => return Err(DamagedFile::from_error(path, e)),
    };
    let incomplete = overlong.is_some();
    if let Some((line, detail)) = overlong {
        report.findings.push(crate::chain::Finding::Malformed {
            line,
            detail: format!("{detail}; the chain across this segment is unverifiable"),
        });
        // Continue framing without retaining long lines to find a stated head for ordering only.
        stated_head = None;
        loop {
            match verify_line(&mut reader, path) {
                Ok(Some(line)) => {
                    if line.starts_with("#seal ") {
                        stated_head = match Line::parse(&line, &prefixes) {
                            Ok(Line::Seal(seal)) => Some(seal.hash),
                            _ => None,
                        };
                    }
                }
                Err(Error::OverBudget { .. }) => stated_head = None,
                Ok(None) => break,
                Err(e) => return Err(DamagedFile::from_error(path, e)),
            }
        }
    }
    Ok(Some(Walked {
        incomplete,
        stated_head,
        prev,
        report,
    }))
}

#[cfg(not(target_family = "wasm"))]
/// Every chain in `directory` (or only `wanted_instance`'s), verified.
///
/// **One chain per INSTANCE**, because the instance is the attribution key: a
/// machine's log directory holds as many chains as it has instances, and a
/// disambiguated name is a chain of its own — which is right, since it is a
/// different process that never claimed to continue anyone.
///
/// ★ **It STREAMS.** Each file is read line by line, verified in
/// isolation and its bytes dropped before the next is read; what crosses a
/// rotation is the previous segment's REPORT — its name, head, level, recorded
/// level changes and named successor — so the links are checked after the
/// fact, in chain order, exactly as a walk over the bytes would check them.
/// Memory is bounded line and header buffers plus the reports being built, and the directory's
/// total size does not matter: a host that never prunes can still verify.
fn chains_in(
    directory: &Path,
    wanted_instance: Option<&str>,
    vocab: &Vocabulary,
) -> Result<DirectoryWalks> {
    let mut by_instance: std::collections::BTreeMap<String, Vec<Walked>> =
        std::collections::BTreeMap::new();
    let mut damaged = Vec::new();
    for path in segment_paths(directory) {
        match walk_file(&path, wanted_instance, vocab) {
            Ok(Some(walked)) => by_instance
                .entry(walked.report.instance.clone())
                .or_default()
                .push(walked),
            Ok(None) => {}
            Err(damage) => damaged.push(damage),
        }
    }
    let oversized = oversized_headers(&damaged);
    let unread = unread_files(&damaged);
    let walks = by_instance
        .into_values()
        .map(|chain| {
            let mut walk = crate::chain::ChainWalk::default();
            let mut previous_incomplete = false;
            for walked in in_chain_order(chain) {
                walk.push_with_link(walked.report, !previous_incomplete && !walked.incomplete);
                previous_incomplete = walked.incomplete;
            }
            let mut report = walk.finish(if previous_incomplete {
                crate::chain::WalkExtent::Window
            } else {
                crate::chain::WalkExtent::WholeChain
            });
            for segment in &mut report.segments {
                qualify_link_findings(segment, &oversized, &unread);
            }
            report
        })
        .collect();
    Ok((walks, damaged))
}

#[cfg(not(target_family = "wasm"))]
/// The one segment `want` names, verified with its link — reading THAT segment,
/// its predecessor in the chain, and only the header and last seal of the rest.
///
/// The predecessor is read in full because the link check needs more than its
/// head: a level change between the two is bracketed by a sealed
/// `log:LevelChange` in EITHER segment. Whatever follows is known by name, which
/// is all the rotation's `next=` is checked against.
fn one_segment_in(
    directory: &Path,
    want: &str,
    wanted_instance: Option<&str>,
    vocab: &Vocabulary,
) -> Result<DirectoryWalks> {
    let mut damaged = Vec::new();
    let mut headers: Vec<(Header, PathBuf)> = Vec::new();
    for path in segment_paths(directory) {
        // Read through the header terminator. A fixed-size probe can parse
        // successfully before reaching an oversized later header line.
        // ambient: fs: reads a segment header for targeted verification
        #[allow(clippy::disallowed_methods)]
        let file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(e) => {
                damaged.push(DamagedFile::unread(
                    &path,
                    format!("{}: {e}", shown_path(&path)),
                ));
                continue;
            }
        };
        match verify_header(&mut std::io::BufReader::new(file), &path) {
            Ok((header, _)) => headers.push((header, path)),
            Err(e) => damaged.push(DamagedFile::from_error(&path, e)),
        }
    }
    let Some(instance) = headers
        .iter()
        .find(|(header, _)| {
            header.name == want && wanted_instance.is_none_or(|i| i == header.instance)
        })
        .map(|(header, _)| header.instance.clone())
    else {
        return Ok((Vec::new(), damaged));
    };
    let mut chain: Vec<(Header, PathBuf)> = headers
        .into_iter()
        .filter(|(header, _)| header.instance == instance)
        .collect();
    chain.sort_by(|(a, _), (b, _)| a.name.cmp(&b.name));
    let links: Option<Vec<(Prev, String)>> = chain
        .iter()
        .map(|(header, path)| Some((header.prev.clone(), stated_head_of_file(path, header)?)))
        .collect();
    let order: Vec<usize> = links
        .as_deref()
        .and_then(link_order)
        .unwrap_or_else(|| (0..chain.len()).collect());
    let at = order
        .iter()
        .position(|&index| chain[index].0.name == want)
        .expect("the wanted segment is in its own instance's chain");

    let previous = match at.checked_sub(1) {
        Some(before) => {
            let path = &chain[order[before]].1;
            match walk_file(path, None, vocab) {
                Ok(walked) => walked,
                Err(damage) => {
                    // Unreadable: in no chain, as a walk would have it — so the
                    // wanted segment has no predecessor to be linked to here.
                    damaged.push(damage);
                    None
                }
            }
        }
        None => None,
    };
    let path = &chain[order[at]].1;
    let walked = match walk_file(path, None, vocab) {
        Ok(Some(walked)) => walked,
        Ok(None) => return Ok((Vec::new(), damaged)),
        Err(damage) => {
            damaged.push(damage);
            return Ok((Vec::new(), damaged));
        }
    };
    let mut report = walked.report;
    if let Some(mut previous) = previous
        .filter(|previous| !previous.incomplete && !walked.incomplete)
        .map(|previous| previous.report)
    {
        crate::chain::check_link(&mut report, (&previous.name, &previous.head));
        crate::chain::link_adjacent(&mut previous, &mut report);
    }
    if order.get(at + 1).is_some_and(
        |&index| matches!(&chain[index].0.prev, Prev::Seal(hash) if hash == &report.head),
    ) {
        crate::chain::mark_crashed_end(&mut report);
    }
    let next = order.get(at + 1).map(|&index| chain[index].0.name.as_str());
    if !walked.incomplete {
        crate::chain::missing_successor(&mut report, next);
    }
    qualify_link_findings(
        &mut report,
        &oversized_headers(&damaged),
        &unread_files(&damaged),
    );
    Ok((
        vec![crate::chain::ChainReport {
            segments: vec![report],
            ..crate::chain::ChainReport::default()
        }],
        damaged,
    ))
}

#[cfg(not(target_family = "wasm"))]
/// One instance's segments, oldest first — by **the chain**, falling back to IRI
/// order when the links do not form one over exactly this set.
///
/// ★ IRI order is a PROXY for chain order, and it is one that can be wrong. The
/// stamp a segment is named for is the instant the entry that triggered the
/// rotation was stamped, and under concurrent writers an entry's time is not
/// monotonic — a thread that read the clock early can land its entry late. The
/// writer now clamps a successor's stamp so it never sorts before its
/// predecessor's, but a log written before that clamp existed is on disk
/// forever, and verifying one in the wrong order reports a `PrevMismatch` on
/// every segment of a chain that is perfectly intact. That is the worst possible
/// failure for this subsystem: the alarm that cries wolf is the alarm nobody
/// reads.
///
/// So the order comes from the thing that is actually authoritative: `@prev`
/// names the predecessor's final seal, and a segment's final seal is stated in
/// its last `#seal` line. Nothing here VERIFIES those hashes — recomputing is
/// [`crate::chain::verify_segment`]'s job — so a tamperer gains nothing: a link
/// they break stops forming a chain, the fallback to IRI order applies, and the
/// mismatch is reported exactly as before.
fn in_chain_order(mut chain: Vec<Walked>) -> Vec<Walked> {
    // The segment IRI ends in a fixed-width UTC stamp, so IRI order is
    // chronological within an instance — the same property that makes
    // `grep '^2026-08-23T09:'` a query. It is the fallback, and the order the
    // links are resolved against.
    chain.sort_by(|a, b| a.report.name.cmp(&b.report.name));
    let links: Option<Vec<(Prev, String)>> = chain
        .iter()
        .map(|walked| Some((walked.prev.clone(), walked.stated_head.clone()?)))
        .collect();
    let Some(order) = links.as_deref().and_then(link_order) else {
        return chain;
    };
    let mut slots: Vec<Option<Walked>> = chain.into_iter().map(Some).collect();
    order
        .into_iter()
        .map(|index| slots[index].take().expect("each index exactly once"))
        .collect()
}

#[cfg(not(target_family = "wasm"))]
/// The indices of `links` — each segment's `(@prev, stated head)` — in chain
/// order, or `None` when they do not form a single chain over exactly this set:
/// a fork, a cycle, a missing middle, two segments ending at one head, or no
/// unique start.
pub(crate) fn link_order(links: &[(Prev, String)]) -> Option<Vec<usize>> {
    use std::collections::HashMap;

    let mut ends_at: HashMap<&str, usize> = HashMap::new();
    for (index, (_, head)) in links.iter().enumerate() {
        if ends_at.insert(head.as_str(), index).is_some() {
            return None;
        }
    }
    let mut follows: HashMap<&str, usize> = HashMap::new();
    for (index, (prev, _)) in links.iter().enumerate() {
        if let Prev::Seal(hash) = prev {
            if follows.insert(hash.as_str(), index).is_some() {
                return None;
            }
        }
    }
    // The start is the one segment nothing in this set precedes: genesis, or a
    // `@prev` naming a seal that is not here (the chain continues off the end of
    // what was listed, which is ordinary — retention removes the oldest).
    let mut starts = (0..links.len()).filter(|&index| match &links[index].0 {
        Prev::Genesis => true,
        Prev::Seal(hash) => !ends_at.contains_key(hash.as_str()),
    });
    let start = starts.next()?;
    if starts.next().is_some() {
        return None;
    }
    let mut order = Vec::with_capacity(links.len());
    let mut seen = vec![false; links.len()];
    let mut current = start;
    loop {
        if seen[current] {
            return None;
        }
        seen[current] = true;
        order.push(current);
        match follows.get(links[current].1.as_str()) {
            Some(&next) => current = next,
            None => break,
        }
    }
    (order.len() == links.len()).then_some(order)
}

// =====================================================================================
// urn:log:segments — what there is to query
// =====================================================================================

#[cfg(not(target_family = "wasm"))]
/// The segments in this process's log directory.
pub struct SegmentsEndpoint {
    handle: Arc<LogHandle>,
}

#[cfg(not(target_family = "wasm"))]
impl SegmentsEndpoint {
    /// A listing over `handle`'s configured directory.
    pub fn new(handle: Arc<LogHandle>) -> SegmentsEndpoint {
        SegmentsEndpoint { handle }
    }
}

#[cfg(not(target_family = "wasm"))]
#[async_trait]
impl Endpoint for SegmentsEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if inv.request.verb != Verb::Source {
            return Err(Error::Endpoint(format!(
                "{SEGMENTS_IRI} is a Source; it does not answer {:?}",
                inv.request.verb
            )));
        }
        if !inv.capability.allows(CAP_READ) {
            return Err(Error::Denied(
                format!("listing log segments requires `{CAP_READ}`").into(),
            ));
        }
        let directory = crate::writer::resolve_directory(&self.handle.config())
            .ok_or_else(|| Error::Endpoint(crate::writer::WriteError::NoDirectory.to_string()))?;
        let mut body: String = segment_files(&directory)
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
            .join("\n");
        if !body.is_empty() {
            // Newline-separated is the map (`..`) convention, and a trailing
            // newline is what makes `urn:log:segments | ..` iterate cleanly.
            body.push('\n');
        }
        // NOT cacheable. The directory's contents change when a segment is
        // rotated in or retired, and nothing cuts a thread on a directory —
        // a cached listing that had gone stale would send a chain walk looking
        // for a segment that is no longer there, or miss the newest one.
        Ok(plain(body))
    }

    fn name(&self) -> &str {
        "log-segments"
    }

    fn describe(&self) -> Description {
        Description::new("log-segments")
            .title("The segments there are")
            .summary(
                "Every segment IRI in this process's log directory, newline-separated and \
                 ordered — which is chronological within an instance, since the stamp sorts \
                 lexically. Read from each file's own `@name` header, so a renamed file is \
                 still found by what it says it is. Feed them to `urn:sparql:* graph=` to \
                 query across segments. Uncacheable: the directory changes under rotation \
                 and no thread is cut on a directory.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("the segment IRIs")
                    .requires(CAP_READ)
                    .output(TEXT_PLAIN),
            )
    }
}

// =====================================================================================
// urn:log:trail:session:{session} — one session's trail, across every segment
// =====================================================================================

#[cfg(not(target_family = "wasm"))]
/// One session's trail: `urn:log:trail:session:` then the session's IRI, verbatim
/// (`urn:log:trail:session:urn:claude:session:4f1c`). **Bound above
/// [`SEGMENT_TEMPLATE`]**, which would otherwise read it as a segment.
pub const SESSION_TEMPLATE: &str = "urn:log:trail:session:{session}";

#[cfg(not(target_family = "wasm"))]
/// What `urn:log:trail:session:` is followed by in a trail's IRI and a session
/// capability.
pub const SESSION_PREFIX: &str = "urn:log:trail:session:";

#[cfg(not(target_family = "wasm"))]
/// The capability family a trail is read under: `urn:cap:log:read:session:`
/// then the session's IRI, one scope per session. NOT implied by
/// [`CAP_READ`], which reads every segment whole: a host can grant one
/// session's trail to that session's owner without granting the log.
pub const CAP_READ_SESSION_PREFIX: &str = "urn:cap:log:read:session:";

#[cfg(not(target_family = "wasm"))]
/// The binding a matched [`SESSION_TEMPLATE`] supplies.
const SESSION_BINDING: &str = "session";

#[cfg(not(target_family = "wasm"))]
/// The scope that reads `session`'s trail.
///
/// ```
/// assert_eq!(
///     ikigai_log::session_capability("urn:claude:session:4f1c"),
///     "urn:cap:log:read:session:urn:claude:session:4f1c",
/// );
/// ```
pub fn session_capability(session: &str) -> String {
    format!("{CAP_READ_SESSION_PREFIX}{session}")
}

#[cfg(not(target_family = "wasm"))]
/// One session's trail, as the PROV-aligned graph of every entry whose
/// `session=` column names it, in every segment in the log directory.
pub struct SessionTrailEndpoint {
    handle: Arc<LogHandle>,
    vocabulary: Arc<Vocabulary>,
    clock: Arc<dyn ikigai_core::Clock>,
}

#[cfg(not(target_family = "wasm"))]
impl SessionTrailEndpoint {
    /// A trail reader over `handle`'s directory. `clock` is what the host's
    /// retention limit ([`LogHandle::set_session_retention_ms`]) is measured
    /// back from.
    pub fn new(
        handle: Arc<LogHandle>,
        vocabulary: Arc<Vocabulary>,
        clock: Arc<dyn ikigai_core::Clock>,
    ) -> SessionTrailEndpoint {
        SessionTrailEndpoint {
            handle,
            vocabulary,
            clock,
        }
    }

    /// The trail of `session` as triples: each segment that holds one of its
    /// entries contributes its header and those entries, and nothing else.
    fn trail(&self, session: &str) -> Result<Vec<oxrdf::Triple>> {
        let directory = crate::writer::resolve_directory(&self.handle.config())
            .ok_or_else(|| Error::Endpoint(crate::writer::WriteError::NoDirectory.to_string()))?;
        let since = self
            .handle
            .session_retention_ms()
            .map(|ms| Timestamp::from_millis(self.clock.now().as_millis().saturating_sub(ms)));
        let mut triples = Vec::new();
        let mut read = 0usize;
        for (name, path) in segment_files(&directory) {
            let text = read_segment(&path)?;
            read += text.len();
            check_segment_size(read, MAX_VERIFY_BYTES)?;
            let Ok((header, offset)) = Header::parse(&text) else {
                // A damaged segment is verify's to report; a trail reads what
                // it can rather than failing every session for one bad file.
                continue;
            };
            let mut kept = text[..offset].to_string();
            if !kept.ends_with('\n') {
                kept.push('\n');
            }
            let mut any = false;
            for raw in text[offset..].lines() {
                // Cheap first: a session column is written bare, so a line that
                // carries it holds the IRI verbatim. The parse below decides.
                if !raw.contains(session) {
                    continue;
                }
                let Ok(Line::Entry(entry)) = Line::parse(raw, &header.prefixes) else {
                    continue;
                };
                if !entry
                    .all(crate::vocabulary::SESSION_KEY)
                    .any(|s| s == session)
                {
                    continue;
                }
                if since.is_some_and(|since| entry.time < since) {
                    continue;
                }
                kept.push_str(raw);
                kept.push('\n');
                any = true;
            }
            if any {
                triples.extend(
                    crate::graph::to_triples(&kept, &self.vocabulary, &Options::all())
                        .map_err(|e| Error::Endpoint(format!("<{}>: {e}", shown(&name))))?,
                );
            }
        }
        Ok(triples)
    }
}

#[cfg(not(target_family = "wasm"))]
#[async_trait]
impl Endpoint for SessionTrailEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if inv.request.verb != Verb::Source {
            return Err(Error::Endpoint(format!(
                "a session's trail is a Source; it does not answer {:?}",
                inv.request.verb
            )));
        }
        let session = inv
            .bindings
            .get(SESSION_BINDING)
            .ok_or_else(|| Error::Endpoint("no session named".to_string()))?;
        let scope = session_capability(session);
        if !inv.capability.allows(&scope) {
            return Err(Error::Denied(
                format!("reading this session's trail requires `{}`", shown(&scope)).into(),
            ));
        }
        match opt(inv, "as")? {
            None => {}
            Some(t) if t == TURTLE_MEDIA_TYPE => {}
            Some(other) => {
                return Err(Error::InvalidArgument {
                    name: "as".to_string(),
                    detail: format!("expected {TURTLE_MEDIA_TYPE}, got {other:?}"),
                })
            }
        }
        let triples = self.trail(session)?;
        let turtle = crate::graph::serialize(&triples).map_err(|e| {
            Error::Endpoint(format!("<{}>: {e}", shown(inv.request.target.as_str())))
        })?;
        // NOT cacheable: the trail grows with every entry the session writes,
        // across segments, and the retention window moves with the clock.
        Ok(turtle_repr(turtle))
    }

    fn name(&self) -> &str {
        "log-trail"
    }

    fn describe(&self) -> Description {
        Description::new("log-trail")
            .title("One session's trail")
            .summary(
                "Every entry whose `session=` column names this session, in every segment in \
                 this process's log directory, as text/turtle: each segment that holds one \
                 contributes its header and those entries, under the entries' own \
                 urn:log:{segment}:{seq} IRIs, so the trail joins to the segments it came from. \
                 The IRI is `urn:log:trail:session:` then the session's IRI verbatim. Read under \
                 `urn:cap:log:read:session:` then the same IRI, one scope per session, which \
                 `urn:cap:log:read` does not imply. A host may limit how far back it reads \
                 (LogHandle::set_session_retention_ms); the limit removes nothing from a \
                 segment. Seals are left out, so a trail states and does not verify: \
                 urn:log:verify verifies. Uncacheable: it grows with the session.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("the session's trail, as a graph")
                    .fails(ikigai_core::FailureClass::OverBudget)
                    .fails(ikigai_core::FailureClass::Denied)
                    .fails(ikigai_core::FailureClass::Unknown)
                    .requires(format!("{CAP_READ_SESSION_PREFIX}*"))
                    .input(
                        ArgSpec::new(SESSION_BINDING)
                            .summary("the session's IRI, as its lines' `session=` column writes it")
                            .class(RDFS_RESOURCE)
                            .binding(),
                    )
                    .input(
                        ArgSpec::new("as")
                            .summary("the output type")
                            .class(XSD_STRING)
                            .one_of([TURTLE_MEDIA_TYPE])
                            .default_value(TURTLE_MEDIA_TYPE),
                    )
                    .output(TURTLE_MEDIA_TYPE),
            )
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod budget_tests {
    use super::*;

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "ikigai-log-read-budget-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn bounded_read_accepts_exact_bytes_and_refuses_one_more() {
        let dir = Scratch::new();
        let path = dir.0.join("input.log");
        // A byte budget, including multibyte UTF-8; never return a truncated codepoint.
        std::fs::write(&path, "éé").unwrap();
        assert_eq!(read_segment_with_budget(&path, 4).unwrap(), "éé");
        assert!(matches!(
            read_segment_with_budget(&path, 3),
            Err(Error::OverBudget { .. })
        ));
        assert!(matches!(
            read_segment_with_budget(&path, 0),
            Err(Error::OverBudget { .. })
        ));
        std::fs::write(&path, "").unwrap();
        assert_eq!(read_segment_with_budget(&path, 0).unwrap(), "");
    }

    fn segment(dir: &Path, i: usize) -> usize {
        let text = Header {
            version: 1,
            prefixes: Default::default(),
            name: format!("urn:log:test:{i}"),
            instance: format!("urn:instance:{i}"),
            level: "https://ikigai-rs.dev/ns/log#info".into(),
            started: Timestamp::from_millis(0),
            prev: Prev::Genesis,
        }
        .render()
        .unwrap();
        std::fs::write(dir.join(format!("{i}.log")), &text).unwrap();
        text.len()
    }

    #[test]
    fn large_middle_segment_verifies() {
        use std::io::Write;
        let dir = Scratch::new();
        let mut prev = Prev::Genesis;
        for i in 0..3 {
            let header = Header {
                version: 1,
                prefixes: Default::default(),
                name: format!("urn:log:test:{i}"),
                instance: "urn:instance:test".into(),
                level: "https://ikigai-rs.dev/ns/log#info".into(),
                started: Timestamp::from_millis(0),
                prev,
            };
            let mut file = std::fs::File::create(dir.0.join(format!("{i}.log"))).unwrap();
            write!(file, "{}", header.render().unwrap()).unwrap();
            let mut chain = crate::chain::Chain::open(&header);
            let count = if i == 1 { 17000 } else { 1 };
            for n in 1..=count {
                let line = format!("1970-01-01T00:00:00.000Z <https://ikigai-rs.dev/ns/log#Message> urn:test seq={n} msg=\"{}\"", "x".repeat(1000));
                chain.advance(&line);
                writeln!(file, "{line}").unwrap();
            }
            writeln!(file, "#seal 1-{count} {}", chain.head()).unwrap();
            prev = Prev::Seal(chain.head().to_string());
        }
        assert!(std::fs::metadata(dir.0.join("1.log")).unwrap().len() > MAX_SEGMENT_BYTES as u64);
        let (walks, damaged) = chains_in(&dir.0, None, Vocabulary::builtin()).unwrap();
        assert!(damaged.is_empty());
        assert_eq!(walks.len(), 1);
        assert!(walks[0].ok(), "{}", walks[0].render());
        use std::io::{Seek, SeekFrom};
        let path = dir.0.join("1.log");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.seek(SeekFrom::Start(300)).unwrap();
        file.write_all(b"y").unwrap();
        drop(file);
        let (walks, _) = chains_in(&dir.0, None, Vocabulary::builtin()).unwrap();
        let report = walks[0].render();
        assert!(!walks[0].ok(), "{report}");
        assert!(
            report.contains("urn:log:test:1")
                && report.contains("BROKEN")
                && report.contains("1-17000"),
            "{report}"
        );
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(file, "{}", "x".repeat(MAX_SEGMENT_BYTES)).unwrap();
        drop(file);
        let (walks, damaged) = chains_in(&dir.0, None, Vocabulary::builtin()).unwrap();
        assert_eq!(walks[0].segments.len(), 3);
        assert!(damaged.is_empty());
    }

    #[test]
    fn oversized_line_damages_only_its_segment() {
        use std::io::Write;
        let dir = Scratch::new();
        let mut prev = Prev::Genesis;
        for i in 0..3 {
            let header = Header {
                version: 1,
                prefixes: Default::default(),
                name: format!("urn:log:test:{i}"),
                instance: "urn:instance:test".into(),
                level: "https://ikigai-rs.dev/ns/log#info".into(),
                started: Timestamp::from_millis(0),
                prev,
            };
            let mut file = std::fs::File::create(dir.0.join(format!("{i}.log"))).unwrap();
            write!(file, "{}", header.render().unwrap()).unwrap();
            let chain = crate::chain::Chain::open(&header);
            if i == 1 {
                for _ in 0..=MAX_SEGMENT_BYTES / 8192 {
                    file.write_all(&[b'x'; 8192]).unwrap();
                }
                writeln!(file).unwrap();
            }
            prev = Prev::Seal(chain.head().to_string());
        }
        let (walks, damaged) = chains_in(&dir.0, None, Vocabulary::builtin()).unwrap();
        assert!(damaged.is_empty());
        let reports = &walks[0].segments;
        assert_eq!(reports.len(), 3);
        assert!(reports[0].ok());
        assert!(!reports[1].ok());
        assert!(reports[2].ok());
        let text = walks[0].render();
        assert!(
            text.contains("1.log")
                && text.contains("line ")
                && text.contains("exceeds")
                && text.contains("unverifiable"),
            "{text}"
        );
        assert!(!text.contains("tamper"), "{text}");
    }

    fn chain_with_deleted_middle(dir: &Path) {
        let mut prev = Prev::Genesis;
        for i in 0..3 {
            let header = Header {
                version: 1,
                prefixes: Default::default(),
                name: format!("urn:log:test:{i}"),
                instance: "urn:instance:test".into(),
                level: "https://ikigai-rs.dev/ns/log#info".into(),
                started: Timestamp::from_millis(0),
                prev,
            };
            let mut chain = crate::chain::Chain::open(&header);
            let mut text = header.render().unwrap();
            if i == 0 {
                let rotation = "1970-01-01T00:00:00.000Z <https://ikigai-rs.dev/ns/log#Rotation> urn:test seq=1 next=urn:log:test:1";
                chain.advance(rotation);
                text.push_str(&format!("{rotation}\n#seal 1-1 {}\n", chain.head()));
            }
            prev = Prev::Seal(chain.head().to_string());
            if i != 1 {
                std::fs::write(dir.join(format!("{i}.log")), text).unwrap();
            }
        }
    }

    fn reports_across_gap(dir: &Path) -> [crate::chain::ChainReport; 3] {
        let vocab = Vocabulary::builtin();
        [
            chains_in(dir, None, vocab).unwrap().0.remove(0),
            one_segment_in(dir, "urn:log:test:0", None, vocab)
                .unwrap()
                .0
                .remove(0),
            one_segment_in(dir, "urn:log:test:2", None, vocab)
                .unwrap()
                .0
                .remove(0),
        ]
    }

    #[test]
    fn junk_file_does_not_hide_a_deleted_segment() {
        let dir = Scratch::new();
        chain_with_deleted_middle(&dir.0);
        std::fs::write(dir.0.join("junk.log"), "not a header\n").unwrap();
        for walk in reports_across_gap(&dir.0) {
            for report in &walk.segments {
                assert!(!report.ok(), "{}", walk.render());
                assert!(
                    report.findings.iter().any(|finding| match finding {
                        crate::chain::Finding::PrevMismatch { predecessor, .. } =>
                            report.name == "urn:log:test:2" && predecessor == "urn:log:test:0",
                        crate::chain::Finding::MissingSuccessor { successor, .. } =>
                            report.name == "urn:log:test:0" && successor == "urn:log:test:1",
                        _ => false,
                    }),
                    "{}",
                    walk.render()
                );
            }
        }
    }

    #[test]
    fn oversized_header_leaves_a_link_mismatch_unverifiable() {
        use std::io::Write;
        let dir = Scratch::new();
        chain_with_deleted_middle(&dir.0);
        // A probe that stops inside this comment can still parse the directives.
        let text = std::fs::read_to_string(dir.0.join("0.log")).unwrap();
        let (header, _) = text.split_once("\n\n").unwrap();
        let mut file = std::fs::File::create(dir.0.join("1\u{202e}.log")).unwrap();
        write!(file, "{header}\n# ").unwrap();
        for _ in 0..=MAX_SEGMENT_BYTES / 8192 {
            file.write_all(&[b'x'; 8192]).unwrap();
        }
        writeln!(file).unwrap();
        drop(file);
        for walk in reports_across_gap(&dir.0) {
            for report in &walk.segments {
                let findings = report.render_findings();
                assert!(!report.ok(), "{}", walk.render());
                assert!(
                    report.findings.iter().any(|finding| matches!(
                        finding,
                        crate::chain::Finding::LinkUnverifiable { .. }
                    )),
                    "{findings}"
                );
                assert!(
                    findings.contains(r"1\u{202e}.log") && !findings.contains('\u{202e}'),
                    "{findings}"
                );
                assert!(
                    !findings.contains("truncated") && !findings.contains("does not follow"),
                    "{findings}"
                );
            }
        }
    }

    #[test]
    fn oversized_header_is_a_damaged_segment() {
        use std::io::Write;
        let dir = Scratch::new();
        segment(&dir.0, 0);
        let mut file = std::fs::File::create(dir.0.join("bad.log")).unwrap();
        for _ in 0..=MAX_SEGMENT_BYTES / 8192 {
            file.write_all(&[b'x'; 8192]).unwrap();
        }
        writeln!(file).unwrap();
        drop(file);
        let (walks, damaged) = chains_in(&dir.0, None, Vocabulary::builtin()).unwrap();
        assert!(walks[0].ok());
        assert_eq!(damaged.len(), 1);
        assert!(damaged[0].why.contains("line 1") && damaged[0].why.contains("unverifiable"));
    }

    #[test]
    fn oversized_line_is_discarded_with_bounded_buffer() {
        use std::io::BufReader;
        let input = [vec![b'x'; 100_000], b"\nnext\n".to_vec()].concat();
        let mut reader = BufReader::with_capacity(13, input.as_slice());
        // The framer asserts after every copy that retained bytes never exceed this bound.
        assert!(matches!(
            verify_line_bounded(&mut reader, Path::new("test.log"), 32),
            Err(Error::OverBudget { .. })
        ));
        assert_eq!(
            verify_line_bounded(&mut reader, Path::new("test.log"), 32)
                .unwrap()
                .as_deref(),
            Some("next")
        );
    }

    #[test]
    fn the_directory_walk_has_no_total_or_segment_budget() {
        // The directory and each segment may exceed the former file budget.
        let dir = Scratch::new();
        let vocab = Vocabulary::builtin();
        segment(&dir.0, 0);
        segment(&dir.0, 1);
        let (walks, damaged) = chains_in(&dir.0, None, vocab).unwrap();
        assert_eq!(walks.len(), 2);
        assert!(damaged.is_empty());
        let (walks, _) = chains_in(&dir.0, Some("urn:instance:1"), vocab).unwrap();
        assert_eq!(walks.len(), 1);

        // Many individually bounded lines no longer refuse the whole directory.
        use std::io::Write;
        let path = dir.0.join("2.log");
        segment(&dir.0, 2);
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        for _ in 0..17000 {
            writeln!(file, "# {}", "x".repeat(1000)).unwrap();
        }
        drop(file);
        let (walks, damaged) = chains_in(&dir.0, None, vocab).unwrap();
        assert_eq!(walks.len(), 3);
        assert!(damaged.is_empty());
        assert!(walks.iter().all(|walk| walk.ok()));
    }

    #[test]
    fn a_segment_file_stem_splits_into_slug_and_stamp() {
        assert_eq!(
            split_file_stem("bug-cnc-2023-11-14T22-13-20Z"),
            Some(("bug-cnc", ("2023-11-14T22-13-20Z".to_string(), 0)))
        );
        assert_eq!(
            split_file_stem("serve-64213-2023-11-14T22-13-20Z-12"),
            Some(("serve-64213", ("2023-11-14T22-13-20Z".to_string(), 12)))
        );
        assert_eq!(split_file_stem("zz-other"), None);
        assert_eq!(split_file_stem("2023-11-14T22-13-20Z"), None);
        assert_eq!(
            stamp_of_segment("urn:log:bug:cnc:2023-11-14T22-13-20Z-2"),
            Some(("2023-11-14T22-13-20Z".to_string(), 2))
        );
        // The writer's tenth collision sorts after its second.
        assert!(parse_stamp("2023-11-14T22-13-20Z-10") > parse_stamp("2023-11-14T22-13-20Z-2"));
    }
}
