//! Door spans over OTLP: the `otlp` feature, native only (ledger #5117, door
//! tracing step 3).
//!
//! The span is a reader of the door line. [`span_for`] renders one
//! `log:Access` [`Entry`] as an OpenTelemetry server span, and
//! [`DoorSpans::record`] hands it to `opentelemetry_sdk`'s
//! `BatchSpanProcessor`, which sends batches to the collector with
//! `opentelemetry-otlp`'s `http/protobuf` exporter on its own thread. The
//! queue, the batching, the samplers, the encoding and the retry are those
//! crates'. The ikigai code is the rendering, the resource fold's hook, and a
//! counting exporter wrapper.
//!
//! ## Off unless configured
//!
//! A host that does not turn the feature on gets no new dependency. A host that
//! turns it on and leaves [`TraceConfig::endpoint`] unset gets `None` from
//! [`DoorSpans::start`]: no processor, no thread, no queue.
//!
//! ## A span only from the caller's columns
//!
//! A span is rendered only when the line carries `trace-id=`, and its ids are
//! exactly the line's `trace-id=`, `trace-span=` and `trace-parent=`, never
//! truncated or widened. Core's internal `span=` and `parent=` integers are
//! never read. The door writes those three columns only for an authenticated
//! caller that sent a valid W3C context, so an anonymous request never becomes
//! a span.
//!
//! ## What leaves the host
//!
//! Each span sends these, and nothing else from the line:
//!
//! | Span field | From the line |
//! |---|---|
//! | trace id, span id, parent span id | `trace-id=`, `trace-span=`, `trace-parent=` |
//! | start and end time | the line's time, and that time plus `dur=` |
//! | name `{door} {verb}` | `door=`, `verb=` |
//! | status (`ERROR` for an outcome the server caused) | `outcome=` |
//! | `rpc.system.name` = `ikigai` | a constant |
//! | `rpc.method` | `verb=` |
//! | `ikigai.door`, and `network.protocol.name` = `http` on the `http` or `web` door | `door=` |
//! | `ikigai.resource` | the subject, folded by the host's [`Fold`] |
//! | `ikigai.outcome`, and `error.type` when not `ok` | `outcome=` |
//! | `ikigai.wait_ms` | `wait=`, only when the line has it |
//! | `ikigai.eval_ms` | `eval=`, only when the line has it; never derived |
//! | `ikigai.budget_ms` | `budget=`, only when the line has it |
//! | `ikigai.response.bytes`, and `http.response.body.size` on the `http` or `web` door | `bytes=` |
//! | `enduser.id` | `principal=`, **only** when [`TraceConfig::principal`] is `true` |
//!
//! The resource is `service.name` and `service.version` from
//! [`TraceConfig`], nothing detected. Never sent: the query (`q=`), `needs=`,
//! `grant=`, `session=`, `credential=`, the full subject, core's `span=` and
//! `parent=`, the caller's `tracestate` (the line has none), any address, and,
//! by default, the caller's name.
//!
//! ## No `OTEL_*` variable is read
//!
//! One setting has one spelling: every batch and exporter setting is set in
//! code from [`TraceConfig`] or a fixed value, and the HTTP client the exporter
//! sends through passes only `content-type` and `content-encoding`, so an
//! `OTEL_EXPORTER_OTLP_HEADERS` the exporter picked up never leaves the host.
//!
//! ## Spans go to the configured address only
//!
//! A redirect is not followed: it is a failed export, and its spans count as failed. The
//! usual proxy variables (`HTTP_PROXY`, `ALL_PROXY` and the others) are not read.
//!
//! ## A stopped collector never slows a request
//!
//! [`DoorSpans::record`] is a non-blocking `try_send` into the processor's
//! bounded queue of [`TraceConfig::queue`] spans. When the queue is full the
//! new span is dropped. [`DoorSpans::counts`] says how many spans were handed
//! over, sent and failed; the processor's own drop count is private in
//! `opentelemetry_sdk` 0.33.1, so queue drops are what was handed over and
//! never reached the exporter ([`ExportCounts::unaccounted`]).

use std::borrow::Cow;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use opentelemetry::trace::{
    SpanContext, SpanId, SpanKind, Status, TraceContextExt, TraceFlags, TraceId, TraceState,
};
use opentelemetry::{Context, InstrumentationScope, KeyValue};
use opentelemetry_otlp::{Compression, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{
    BatchConfigBuilder, BatchSpanProcessor, Sampler, SamplingDecision, ShouldSample, SpanData,
    SpanEvents, SpanExporter, SpanLinks, SpanProcessor,
};
use opentelemetry_sdk::Resource;
use opentelemetry_semantic_conventions::attribute as semconv;

use crate::access::{
    BUDGET_KEY, EVAL_KEY, TRACE_ID_KEY, TRACE_PARENT_KEY, TRACE_SPAN_KEY, WAIT_KEY,
};
use crate::line::Entry;
use crate::tracer::ANONYMOUS_PRINCIPAL;
use crate::vocabulary::{ACCESS_CLASS, PRINCIPAL_KEY};

/// The instrumentation scope every door span is reported under.
pub const SCOPE_NAME: &str = "ikigai-log";

/// The `rpc.system.name` every door span carries.
pub const RPC_SYSTEM: &str = "ikigai";

/// The outcome tokens the caller caused: a span with one of these, or `ok`,
/// keeps status `UNSET`, as a 4xx does on an OpenTelemetry server span. Any
/// other outcome, including one core adds later, is `ERROR`, so nothing is
/// hidden by default.
pub const CALLER_OUTCOMES: [&str; 11] = [
    "denied",
    "refused",
    "not-found",
    "unresolved",
    "gone",
    "invalid-argument",
    "missing-argument",
    "conflict",
    "unsupported",
    "over-budget",
    "retry-after",
];

/// The batch size, scheduled delay and export timeout, set in code to the
/// SDK's documented defaults so no `OTEL_BSP_*` variable changes them.
const MAX_EXPORT_BATCH: usize = 512;
const SCHEDULED_DELAY: Duration = Duration::from_secs(5);
const DEFAULT_EXPORT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_QUEUE: usize = 2048;

/// The only request headers the exporter's client sends.
const SENT_HEADERS: [&str; 2] = ["content-type", "content-encoding"];

/// How the host folds a door line's subject into `ikigai.resource`, so the
/// attribute's cardinality stays bounded. The full subject stays on the line.
pub type Fold = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// The fold used when a host names none. A `urn:` keeps its first segment, an address with
/// `://` keeps its host and port, and any other scheme keeps only its own name, because what
/// follows the colon there can be the content itself (`mailto:`, `data:`). A user name or
/// password in an address is dropped.
///
/// ```
/// assert_eq!(ikigai_log::otlp::fold_to_first_segment("urn:iki:ledger:default:item:4820"), "urn:iki:{rest}");
/// assert_eq!(ikigai_log::otlp::fold_to_first_segment("https://example.org/a/b"), "https://example.org/{rest}");
/// assert_eq!(ikigai_log::otlp::fold_to_first_segment("mailto:pat@example.org"), "mailto:{rest}");
/// ```
pub fn fold_to_first_segment(subject: &str) -> String {
    if let Some((scheme, rest)) = subject.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let authority = authority.rsplit('@').next().unwrap_or("");
        return format!("{scheme}://{authority}/{{rest}}");
    }
    let mut parts = subject.splitn(3, ':');
    match (parts.next(), parts.next()) {
        (Some(scheme), Some(first)) if scheme.eq_ignore_ascii_case("urn") => {
            format!("{scheme}:{first}:{{rest}}")
        }
        (Some(scheme), Some(_)) => format!("{scheme}:{{rest}}"),
        _ => "{rest}".to_string(),
    }
}

/// The wire protocol to the collector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Protocol {
    /// OTLP over HTTP with protobuf bodies, the collector's port 4318.
    #[default]
    HttpProtobuf,
    /// OTLP over gRPC. Named so a host can pass it through; this release
    /// refuses it at [`DoorSpans::start`].
    Grpc,
}

/// What a host configures, read from its own keys (gonk's `gonk.trace.*`).
/// `log.toml` has no trace keys.
#[derive(Clone)]
pub struct TraceConfig {
    /// The collector's OTLP/HTTP traces URL, for example
    /// `http://127.0.0.1:4318/v1/traces`, exactly as sent to. `None`, the
    /// default, exports nothing and starts nothing.
    pub endpoint: Option<String>,
    /// The wire protocol. Only [`Protocol::HttpProtobuf`] is built.
    pub protocol: Protocol,
    /// The share, 0.0 to 1.0, of new roots sampled by `TraceIdRatioBased`.
    /// Every span this release renders has the caller's parent, so the parent's
    /// sampled flag decides; this is passed to the `ParentBased` sampler for a
    /// root. Default 0.0.
    pub roots: f64,
    /// Spans held for export before new ones are dropped. Default 2048.
    pub queue: usize,
    /// Send the authenticated caller's principal as `enduser.id`. Default
    /// `false`: the collector is outside the log's owner-only read capability.
    pub principal: bool,
    /// `service.name`. Default `ikigai`.
    pub service_name: String,
    /// `service.version`, when the host names one.
    pub service_version: Option<String>,
    /// How the subject is folded into `ikigai.resource`. Default
    /// [`fold_to_first_segment`].
    pub fold: Fold,
    /// The longest one export may take, including the exporter's retries.
    /// Default 30 seconds, the SDK's documented default.
    pub export_timeout: Duration,
}

impl Default for TraceConfig {
    fn default() -> Self {
        TraceConfig {
            endpoint: None,
            protocol: Protocol::HttpProtobuf,
            roots: 0.0,
            queue: DEFAULT_QUEUE,
            principal: false,
            service_name: "ikigai".to_string(),
            service_version: None,
            fold: Arc::new(fold_to_first_segment),
            export_timeout: DEFAULT_EXPORT_TIMEOUT,
        }
    }
}

impl fmt::Debug for TraceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TraceConfig")
            .field("endpoint", &self.endpoint)
            .field("protocol", &self.protocol)
            .field("roots", &self.roots)
            .field("queue", &self.queue)
            .field("principal", &self.principal)
            .field("service_name", &self.service_name)
            .field("service_version", &self.service_version)
            .field("export_timeout", &self.export_timeout)
            .finish_non_exhaustive()
    }
}

/// Why span export could not start. The log itself is not affected.
#[derive(Debug)]
pub enum TraceError {
    /// The protocol is not built in this release.
    Protocol(Protocol),
    /// `roots` is not a number from 0.0 to 1.0.
    Roots(f64),
    /// `queue` is zero.
    Queue,
    /// The endpoint is empty or not an `http:` URL.
    Endpoint(String),
    /// The exporter or its HTTP client could not be built.
    Build(String),
}

impl fmt::Display for TraceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TraceError::Protocol(p) => write!(
                f,
                "span export over {p:?} is not built in this release; use http/protobuf"
            ),
            TraceError::Roots(r) => write!(
                f,
                "the share of new roots must be a number from 0.0 to 1.0, and it is {r}"
            ),
            TraceError::Queue => write!(f, "the span queue must hold at least one span"),
            TraceError::Endpoint(e) => write!(
                f,
                "{} cannot be a collector endpoint: it must be an http:// URL",
                crate::line::shown(e)
            ),
            TraceError::Build(e) => write!(
                f,
                "the span exporter could not be built: {}",
                crate::line::shown(e)
            ),
        }
    }
}

impl std::error::Error for TraceError {}

/// What to render besides the line itself.
#[derive(Clone)]
pub struct RenderOptions {
    /// Send `enduser.id` for an authenticated caller.
    pub principal: bool,
    /// How the subject is folded into `ikigai.resource`.
    pub fold: Fold,
}

impl Default for RenderOptions {
    fn default() -> Self {
        RenderOptions {
            principal: false,
            fold: Arc::new(fold_to_first_segment),
        }
    }
}

fn hex_bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The caller's ids on a door line: trace id, the door span's id and its
/// parent, each the exact width W3C gives it, lowercase, and not all zero.
fn ids(entry: &Entry) -> Option<(TraceId, SpanId, SpanId)> {
    let trace = hex_bytes::<16>(entry.get(TRACE_ID_KEY)?)?;
    let span = hex_bytes::<8>(entry.get(TRACE_SPAN_KEY)?)?;
    let parent = hex_bytes::<8>(entry.get(TRACE_PARENT_KEY)?)?;
    if trace == [0; 16] || span == [0; 8] || parent == [0; 8] {
        return None;
    }
    Some((
        TraceId::from_bytes(trace),
        SpanId::from_bytes(span),
        SpanId::from_bytes(parent),
    ))
}

fn is_http_door(door: &str) -> bool {
    door == "http" || door == "web"
}

fn number(entry: &Entry, key: &str) -> Option<i64> {
    entry.get(key)?.parse::<i64>().ok()
}

fn scope() -> InstrumentationScope {
    InstrumentationScope::builder(SCOPE_NAME)
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_schema_url(opentelemetry_semantic_conventions::SCHEMA_URL)
        .build()
}

/// The server span a door line describes, or `None` when the line is not a
/// `log:Access` entry with a valid `trace-id=`, `trace-span=` and
/// `trace-parent=`.
///
/// Every attribute is the rendering of one of the line's own columns (the
/// module's table); `rpc.system.name` is the one constant. `eval=` is sent
/// only when the line has it.
pub fn span_for(entry: &Entry, options: &RenderOptions) -> Option<SpanData> {
    if entry.class != ACCESS_CLASS {
        return None;
    }
    let (trace_id, span_id, parent_id) = ids(entry)?;
    let door = entry.get("door")?;
    let verb = entry.get("verb")?;
    let outcome = entry.get("outcome")?;

    let start = UNIX_EPOCH + Duration::from_millis(entry.time.as_millis());
    let duration = entry
        .get("dur")
        .and_then(|d| d.parse::<u64>().ok())
        .unwrap_or(0);
    let end = start + Duration::from_millis(duration);

    let mut attributes = vec![
        KeyValue::new(semconv::RPC_SYSTEM_NAME, RPC_SYSTEM),
        KeyValue::new(semconv::RPC_METHOD, verb.to_string()),
        KeyValue::new("ikigai.door", door.to_string()),
    ];
    if is_http_door(door) {
        attributes.push(KeyValue::new(semconv::NETWORK_PROTOCOL_NAME, "http"));
    }
    attributes.push(KeyValue::new(
        "ikigai.resource",
        (options.fold)(&entry.subject),
    ));
    attributes.push(KeyValue::new("ikigai.outcome", outcome.to_string()));
    if outcome != "ok" {
        attributes.push(KeyValue::new(semconv::ERROR_TYPE, outcome.to_string()));
    }
    for (key, attribute) in [
        (WAIT_KEY, "ikigai.wait_ms"),
        (EVAL_KEY, "ikigai.eval_ms"),
        (BUDGET_KEY, "ikigai.budget_ms"),
    ] {
        if let Some(ms) = number(entry, key) {
            attributes.push(KeyValue::new(attribute, ms));
        }
    }
    if let Some(bytes) = number(entry, "bytes") {
        attributes.push(KeyValue::new("ikigai.response.bytes", bytes));
        if is_http_door(door) {
            attributes.push(KeyValue::new(semconv::HTTP_RESPONSE_BODY_SIZE, bytes));
        }
    }
    if options.principal {
        if let Some(principal) = entry.get(PRINCIPAL_KEY) {
            if principal != ANONYMOUS_PRINCIPAL {
                attributes.push(KeyValue::new(semconv::ENDUSER_ID, principal.to_string()));
            }
        }
    }

    let status = if outcome == "ok" || CALLER_OUTCOMES.contains(&outcome) {
        Status::Unset
    } else {
        Status::error(outcome.to_string())
    };

    Some(SpanData {
        span_context: SpanContext::new(
            trace_id,
            span_id,
            TraceFlags::SAMPLED,
            false,
            TraceState::default(),
        ),
        parent_span_id: parent_id,
        parent_span_is_remote: true,
        span_kind: SpanKind::Server,
        name: Cow::Owned(format!("{door} {verb}")),
        start_time: start,
        end_time: end,
        attributes,
        dropped_attributes_count: 0,
        events: SpanEvents::default(),
        links: SpanLinks::default(),
        status,
        instrumentation_scope: scope(),
    })
}

/// How many spans reached each edge of the exporter, since it started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExportCounts {
    /// Spans sampled and handed to the processor's queue.
    pub handed: u64,
    /// Spans in batches the collector accepted.
    pub sent: u64,
    /// Spans in batches that failed after the exporter's retries.
    pub failed: u64,
}

impl ExportCounts {
    /// Spans handed over that have not reached the exporter: those dropped
    /// because the queue was full, plus at most [`TraceConfig::queue`] still
    /// queued. After [`DoorSpans::shutdown`] it is the queue drops alone.
    pub fn unaccounted(&self) -> u64 {
        self.handed
            .saturating_sub(self.sent.saturating_add(self.failed))
    }
}

#[derive(Debug, Default)]
struct Counters {
    handed: AtomicU64,
    sent: AtomicU64,
    failed: AtomicU64,
}

/// The exporter wrapper that counts what each batch did.
#[derive(Debug)]
struct Counting<E> {
    inner: E,
    counters: Arc<Counters>,
}

impl<E: SpanExporter> SpanExporter for Counting<E> {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        let spans = batch.len() as u64;
        let result = self.inner.export(batch).await;
        let counter = if result.is_ok() {
            &self.counters.sent
        } else {
            &self.counters.failed
        };
        counter.fetch_add(spans, Ordering::Relaxed);
        result
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

/// The HTTP client the exporter sends through: reqwest's blocking client,
/// passing only [`SENT_HEADERS`].
#[derive(Debug)]
struct OnlyOurHeaders(reqwest::blocking::Client);

#[async_trait::async_trait]
impl opentelemetry_http::HttpClient for OnlyOurHeaders {
    async fn send_bytes(
        &self,
        mut request: http::Request<bytes::Bytes>,
    ) -> Result<http::Response<bytes::Bytes>, opentelemetry_http::HttpError> {
        let headers = request.headers_mut();
        let names: Vec<http::HeaderName> = headers.keys().cloned().collect();
        for name in names {
            if !SENT_HEADERS.contains(&name.as_str()) {
                headers.remove(&name);
            }
        }
        self.0.send_bytes(request).await
    }
}

/// Door spans on their way to the operator's collector.
pub struct DoorSpans {
    processor: BatchSpanProcessor,
    sampler: Sampler,
    counters: Arc<Counters>,
    options: RenderOptions,
}

impl fmt::Debug for DoorSpans {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoorSpans")
            .field("counts", &self.counts())
            .finish_non_exhaustive()
    }
}

impl DoorSpans {
    /// Start exporting, or `Ok(None)` when [`TraceConfig::endpoint`] is unset:
    /// then nothing is built, no thread is started and no queue is held.
    pub fn start(config: TraceConfig) -> Result<Option<DoorSpans>, TraceError> {
        let Some(endpoint) = config.endpoint.clone() else {
            return Ok(None);
        };
        if config.protocol != Protocol::HttpProtobuf {
            return Err(TraceError::Protocol(config.protocol));
        }
        if !(0.0..=1.0).contains(&config.roots) {
            return Err(TraceError::Roots(config.roots));
        }
        if config.queue == 0 {
            return Err(TraceError::Queue);
        }
        if endpoint.len() <= "http://".len() || !endpoint.starts_with("http://") {
            return Err(TraceError::Endpoint(endpoint));
        }

        let timeout = config.export_timeout;
        // reqwest's blocking client starts a runtime of its own, which panics
        // inside a host's async runtime, so it is built on a thread of its own.
        let client = std::thread::spawn(move || {
            // The operator named one address. A redirect or a proxy from the environment
            // (`HTTP_PROXY` and its kin) would send the spans to another.
            reqwest::blocking::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(timeout)
                .build()
        })
        .join()
        .map_err(|_| TraceError::Build("building the HTTP client panicked".to_string()))?
        .map_err(|e| TraceError::Build(e.to_string()))?;

        // ambient: net: the exporter's HTTP connections to the collector endpoint the operator configured (gonk.trace.endpoint); span export only, never the log
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
            .with_endpoint(endpoint)
            .with_timeout(timeout)
            .with_compression(Compression::Gzip)
            .with_http_client(OnlyOurHeaders(client))
            .build()
            .map_err(|e| TraceError::Build(e.to_string()))?;

        let counters = Arc::new(Counters::default());
        let exporter = Counting {
            inner: exporter,
            counters: counters.clone(),
        };
        // Every field this processor reads is set, so no OTEL_BSP_* variable the
        // default builder read changes one. The thread-based processor does not
        // read the export timeout or the concurrent-export limit (the exporter's
        // own `timeout` bounds a send, and it exports one batch at a time).
        let batch = BatchConfigBuilder::default()
            .with_max_queue_size(config.queue)
            .with_max_export_batch_size(MAX_EXPORT_BATCH.min(config.queue))
            .with_scheduled_delay(SCHEDULED_DELAY)
            .build();
        let mut processor = BatchSpanProcessor::new(exporter, batch);

        let mut resource = vec![KeyValue::new(
            semconv::SERVICE_NAME,
            config.service_name.clone(),
        )];
        if let Some(version) = &config.service_version {
            resource.push(KeyValue::new(semconv::SERVICE_VERSION, version.clone()));
        }
        // builder_empty: the default builder reads OTEL_RESOURCE_ATTRIBUTES and
        // OTEL_SERVICE_NAME.
        processor.set_resource(
            &Resource::builder_empty()
                .with_attributes(resource)
                .with_schema_url(
                    Vec::<KeyValue>::new(),
                    opentelemetry_semantic_conventions::SCHEMA_URL,
                )
                .build(),
        );

        Ok(Some(DoorSpans {
            processor,
            sampler: Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(config.roots))),
            counters,
            options: RenderOptions {
                principal: config.principal,
                fold: config.fold,
            },
        }))
    }

    /// Hand one door line's span to the queue, if it has one and it is
    /// sampled. `sampled` is bit 0 of the flags the caller sent
    /// ([`W3cContext::sampled`](crate::W3cContext::sampled)), which the line
    /// does not carry. Never blocks: a full queue drops the new span.
    ///
    /// Returns whether a span was handed over.
    pub fn record(&self, entry: &Entry, sampled: bool) -> bool {
        let Some((trace_id, _, parent_id)) = ids(entry) else {
            return false;
        };
        if entry.class != ACCESS_CLASS {
            return false;
        }
        let flags = if sampled {
            TraceFlags::SAMPLED
        } else {
            TraceFlags::default()
        };
        let parent = Context::new().with_remote_span_context(SpanContext::new(
            trace_id,
            parent_id,
            flags,
            true,
            TraceState::default(),
        ));
        let name = format!(
            "{} {}",
            entry.get("door").unwrap_or(""),
            entry.get("verb").unwrap_or("")
        );
        let decision = self
            .sampler
            .should_sample(Some(&parent), trace_id, &name, &SpanKind::Server, &[], &[])
            .decision;
        if decision != SamplingDecision::RecordAndSample {
            return false;
        }
        let Some(span) = span_for(entry, &self.options) else {
            return false;
        };
        self.counters.handed.fetch_add(1, Ordering::Relaxed);
        self.processor.on_end(span);
        true
    }

    /// What has reached each edge so far.
    pub fn counts(&self) -> ExportCounts {
        ExportCounts {
            handed: self.counters.handed.load(Ordering::Relaxed),
            sent: self.counters.sent.load(Ordering::Relaxed),
            failed: self.counters.failed.load(Ordering::Relaxed),
        }
    }

    /// Export what is queued now, waiting for it. Never call it on a request's
    /// path.
    pub fn flush(&self) -> Result<(), TraceError> {
        self.processor
            .force_flush()
            .map_err(|e| TraceError::Build(e.to_string()))
    }

    /// Export what is queued, waiting at most `timeout`, and stop the
    /// processor's thread. Returns the final counts.
    pub fn shutdown(self, timeout: Duration) -> ExportCounts {
        let _ = self.processor.shutdown_with_timeout(timeout);
        self.counts()
    }
}
