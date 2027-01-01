# Time series from the log

Design spike, 2026-12-16. Adopt a small, pinned TSS export profile for scheduled
heartbeats. Try door timings on sealed segments before committing to live timing
exports. Keep the log as the evidence. A gap says **no heartbeat was recorded
for an expected tick**. It cannot tell us whether the host, writer or clock failed.

## Decisions for the maintainer

1. Approve an opt-in host timer every 30 seconds with five seconds of grace?
   That costs 2,880 entries per active day per instance, even at the quietest level.
2. Accept separate sources for simultaneous timings? This keeps exact start times
   and individual measurements. If consumers require one table, offer a separate
   per-minute count and duration distribution and leave raw requests in PROV-O.
3. Start with immutable snapshots and require an explicit publication decision
   before exposing any source over HTTP? Even a heartbeat reveals operating hours.
4. Pin the November draft and defer a general message parser? CSV can support
   incremental following without extending the RDF parser.

## 1. Which facts become readings?

At [the baseline](https://github.com/ikigai-rs/ikigai-log/tree/a20aad9563ecf4368219a2dfe65bddf52ec7b64b),
[the writer](../../src/writer.rs) emits process boundaries.
[The vocabulary](../../src/vocabulary.ttl) explains their use for liveness but
defines no periodic heartbeat. [The graph builder](../../src/graph.rs) walks
entries and names them by segment and sequence. The [README](../../README.md)
reports no index. A start and a stop alone cannot distinguish an idle hour from
an hour when the writer stalled. An index would make those same two facts faster
to find.

| Record | Reading to project | Evidence retained in the event graph |
|---|---|---|
| Proposed always-level `log:Heartbeat` | One pulse per successful tick | Instance, actual write time and sequence |
| [Door access](../../src/access.rs) | Recorded `dur` and optional `wait` per door at request start | Request, outcome, principal and authorization |
| [Kernel resolution](../../src/tracer.rs) or tool call | Elapsed milliseconds when measured, separate series by instrument | Span, parent, failure, tool and session |
| Harness firing | Count in a closed interval if coverage is known, or run duration if measured | Trigger, inputs, effects and outcome of each firing |
| Start, stop, rotation, level change, denial, swap, seal or retention | None by default | Boundary, decision or integrity evidence |

A door and its nested resolutions can measure overlapping work. Never add them.
An absent wait is unknown, a reported zero is a reading, and summed concurrent
waits may exceed elapsed time. Warn and error levels filter out access entries. Silence
in an event-driven field carries no expectation of traffic.

### Two concrete sources

Proposed local IRIs below. The compact examples are separate immutable CSV
exports. Use `https://w3id.org/tss#` for TSS, `http://www.w3.org/2001/XMLSchema#`
for XSD and `http://qudt.org/vocab/unit/` for QUDT units. Both sources have
exactly one class, `tss:CSVSource`, and `tss:immutable true`. The following
table specifies the metadata by substitution, with S equal to 41 or 42.

| Predicate or column | Heartbeat | Door timing |
|---|---|---|
| Source IRI | `urn:log:series:publisher:demo:id:41` | `urn:log:series:publisher:demo:id:42` |
| `tss:dataFile` relative to metadata | `41.csv` | `42.csv` |
| `tss:hasField` column names | time, pulse | time, dur, wait |
| `tss:timeField` and `tss:key` column | time | time |
| `tss:sensor` | `urn:log:sensor:instance:alpha:kind:timer` | `urn:log:sensor:instance:alpha:kind:access` |
| `tss:featureOfInterest` | `urn:ikigai:instance:alpha` | `urn:log:door:instance:alpha:name:web` |
| `tss:observedProperty` in value column order | `urn:log:property:name:pulse` | `urn:log:property:name:duration`, `urn:log:property:name:wait` |
| `tss:unit` on each value field | `unit:NUM` (count) | `unit:MilliSEC` |
| Example CSV row | `2026-12-16T00:00:30.120Z,1` | `2026-12-16T00:00:30.120Z,12,0` |

Each field IRI is `urn:log:field:publisher:demo:source:S:name:C` for column C.
Use these IRIs as objects of the source's field predicates. Set
`tss:columnName` to C. Time alone is a `tss:ContextField` with
`tss:datatype xsd:dateTime`, always UTC with milliseconds. Each other column
is a `tss:ValueField` with `tss:datatype xsd:integer`, the observation metadata
above and its own template below. Require at least one reading per row.
Use a UTF-8 header and comma separators. An empty cell omits a point.

## 2. Representations, dependencies and snapshots

Read the authorized entries directly in sequence order. Project only the chosen
measurements. Keep a restricted mapping from (source, time) to the original entry
IRI for audit. A compact source and its expanded graph are two representations
of one snapshot. A pure transreptor takes resolved metadata and frozen row bytes.
It never fetches arbitrary `tss:dataFile` links with ambient authority.

Apply TSS §8. Keep metadata except `tss:points`, filter to the half-open time
window, validate lexical forms and emit one `tss:hasPoint` link per present
reading. For example, with prefixes as above, the duration expands to

```turtle
<urn:log:series:publisher:demo:id:42> tss:hasPoint
    <urn:log:point:publisher:demo:source:42:field:dur:time:2026-12-16T00%3A00%3A30.120Z> .
<urn:log:point:publisher:demo:source:42:field:dur:time:2026-12-16T00%3A00%3A30.120Z>
    tss:field <urn:log:field:publisher:demo:source:42:name:dur> ;
    tss:time "2026-12-16T00:00:30.120Z"^^xsd:dateTime ;
    tss:value "12"^^xsd:integer .
```

Field links carry the sensor, feature, property and unit through to SOSA and
SAREF via the draft's property chains. Plain SPARQL can traverse the links.
No inference is required for gap detection.

Regrouping by source, instant and field recovers every in-window reading and
its missing siblings in this profile. Expansion loses physical ordering,
serialization and potentially non-describing context or empty rows in general
TSS. Projection already discarded event details. Neither operation reconstructs
signed bytes. Preserve the originals.

A snapshot identifies an immutable prefix. Record source ID, profile and projector
versions, metadata digest, ordered input segment identities with complete entry
boundaries and prefix digests, and output length and digest through the last
complete row. Freeze external bytes with their metadata. Advance the published snapshot atomically
after validation and durable append. A partial row advances nothing. A complete
row creates a new snapshot even with an earlier timestamp. Ending changes
metadata and also creates a new snapshot. The kernel keys its cache on the
request and caller capability fingerprint. Expansion records the canonical target
of the resolved source atom as a dependency; gap results also depend on the
schedule, coverage and explicit horizon. The live source is uncacheable: declare
its canonical target in `urn:kernel:uncached`, and recompute it after every append.
Frozen snapshots can be cached and retained subject to input retention. A future
writer could instead cut a declared golden thread, but append alone is not a
kernel Sink. Reuse prefix work only on verified extension.

## 3. Identity and simultaneous requests

TSS §§3.2.2 and 4.3 impose two separate constraints. The sole row key is
the instant, including equivalent offsets. Sequence in a point IRI cannot fix
two rows at that instant. The spec §3.2.2 notes that each station should have its own source. For each segment and door, assign the nth request at
an instant in entry sequence order to the nth source within that cohort,
starting at one. Keep its duration and wait together. For starts A, A, B,
A the assignments are 1, 2, 1, 3. Persist counts until seal or rebuild from
the same prefix. A changed input generation gets fresh sources. Never round,
invent submilliseconds or overwrite a sibling. Excessive fan-out is a reason
to defer raw export. Duplicate heartbeat slots are a coverage error.

For JSON and CSV, set the duration field's `tss:aboutUrl` to this RFC 6570
template, with the publisher, source and field fixed before expansion.

```text
urn:log:point:publisher:demo:source:42:field:dur:time:{time}
```

Reserve a unique lowercase alphanumeric publisher key per authority in the
catalog. Allocate positive decimal source IDs transactionally without reuse
across instances, runs, rotations, cohorts or profile changes. Reject an unknown
or conflicting allocation on import. Field names come from a fixed lowercase
list. Simple expansion percent-encodes colons in the canonical UTC string.
Reject missing times and noncanonical inputs before minting. Thus splitting on
literal colons recovers the same publisher, ID, field and time for any two equal
names. Those identify exactly one cell. At the example instant, 41/pulse,
42/dur and 42/wait differ, and a second concurrent request gets a different
source ID. Replaying a snapshot intentionally reproduces its names. This guarantee
depends on the registry surviving restore. Fail closed if allocation history
is lost. For embedded RDF write these IRIs directly and omit `tss:aboutUrl`.
Require named metadata nodes too, and reject anonymous imports in this profile.

## 4. Heartbeat and absence

A long-running host opts in after opening its writer. Schedule the first tick
30 seconds after start, then every 30 seconds on a monotonic timer. Use the
ordinary serialized writer, actual UTC time and effective instance. Give
`log:Heartbeat` the same always threshold as process start. Skip missed ticks
without backfilling. Report write failures independently. Continue the schedule
across linked rotations, stop at orderly shutdown and start a new schedule
on restart. Record the expected interval independently of received rows so a
silent run can still be queried.

For first due time D, tick i accepts [D + 30i seconds, D + 30i seconds + 5 seconds].
Close a tick only after its grace expires and coverage reaches that deadline.
Use the earlier of the supplied observation horizon and the proven coverage
limit. Exclude planned downtime and open ticks. Label a stale export, clock
step, broken chain, lost schedule or retained-away span **unknown**. A missing
tail on a live feed is provisional until coverage catches up. A watchdog may
alert separately on staleness. Do not infer service availability from a pulse.

[The pure scan](../../tests/tss_absence.rs) takes validated pulse times relative
to D across one contiguous covered interval. Sort unordered snapshots first.
For each occupied slot, emit the half-open range from the next expected slot
to this one if nonempty, then advance past it. Flush to the closed slot count
even on empty input. A late pulse does not fill its tick; count the tick as missing. Reject repeated on-time ticks, reversed or out-of-window input.
Check clock continuity before sorting. This takes linear time and constant
working space plus the returned ranges. No point graph is built.

On 2026-12-16, rustc 1.100.1 on Linux x86-64, the median batch mean
was **4,009 ns per day scan** over 21 batches of 1,000. The synthetic day has
2,880 slots, 0–1,000 ms deterministic jitter and 2,866 readings. It returned
[0,1), [720,730), [1440,1441) and [2878,2880), all 14 missing ticks.
This measures warm in-memory integer scanning and result allocation only.
It excludes parsing, sorting, verification, storage and network time. CI checks
the answer and invalid inputs without a timing threshold. Reproduce locally with

```sh
mkdir -p target
rustc --edition 2021 -O --test tests/tss_absence.rs -o target/absence
target/absence --nocapture
```

## 5. Can an independent reader follow?

Today a segment resolves to a graph, with no TSS publication contract. Given a
future authorized HTTPS metadata URL, a TSS consumer could follow one source
with ordinary HTTP and a CSV reader plus RDF metadata support. It needs no
ikigai client. Discovering a successor needs a separate collection or catalog.

* A growing source fixes its fields, class, window and data location. Default
  to conditional full GETs, honoring `max-age`, `ETag` with `If-None-Match`
  or `Last-Modified` with `If-Modified-Since`. Poll external metadata and data
  independently. On 304 keep state. On 200 deduplicate by source and instant,
  checking for conflicting values. A high timestamp alone loses late arrivals.
* Only set `tss:rangeRequests true` when the same representation remains a byte
  prefix through growth. Start with a full identity GET. Save offset N through
  the last complete unit and the parsing state. Request `Range: bytes=N-` with
  `Accept-Encoding: identity`. Omit `If-Range` because an append changes the
  validator. Require 206 starting at N and the same encoding and format.
  Commit effects and cursor together or replay idempotently. Never commit an
  unterminated tail. CSV needs a record terminator outside quotes and retained
  header information. RDF needs a delimiter and retained directive state.
* For 416 with length N wait. On shrink, wrong range, unexpected encoding,
  prefix mismatch or parse failure restart from zero and reconcile. Use a 200
  full body directly when suitable. Stop on 404 or 410 and mark lost coverage.
  Write final rows before adding `tss:immutable true`, drain once more and stop.
  Never repurpose the URL for the next rotation.
* The [feed cursor](https://github.com/ikigai-rs/ikigai-events/blob/b3b8ee4f7ce2a8d2925d55823ba1e7472fdde83f/crates/ikigai-events/src/feed.rs)
  holds optional epoch and last applied position in a gapless logical order.
  A consumer resumes with `after=` and can wait. A byte offset depends on
  serialization. A feed position can survive re-encoding within an epoch.
  A filtered entry may yield zero rows and a row several points. Keep separate
  cursors, with a catalog mapping snapshots to input positions. Reconcile on epoch
  change. There is no direct feed-to-byte conversion.

[Chain verification](../../src/chain.rs) checks sequence, seals and predecessor
links across segments. A trusted external head helps detect truncation or a
recomputed chain. A bare digest cannot authenticate a publisher, prove ticks
were emitted or prove projection correctness. HTTP validators help cache
representations and give no such audit proof. Keep seals and `@prev` out of
CSV and message bodies. Bind the snapshot digest to verified input heads in a
separate manifest and allow an authorized auditor to recompute the projection.
Treat unsealed data as provisional. On rotation finish the prior source and
open a new one. On correction publish a new identity. On retention withdraw
affected exports and caches under the same policy as their inputs.

## 6. Formats and reader boundary

| Class | First use | Cost or restriction |
|---|---|---|
| `tss:CSVSource` | Day files and first live pilot | RFC 4180 reader with quoting, bounded records and frozen header |
| `tss:EmbeddedJSONSource` | Small snapshots | One `rdf:JSON` array of objects with lexical strings and absent keys for missing cells. Rewriting the literal rules out Range. |
| `tss:EmbeddedRDFSource` | Named points in immutable Turtle | Reuse oxrdfio. Growing RDF requires message framing even without Range. |
| `tss:ParquetSource` | Defer | Columnar dependencies and footer rewrites, no Range following |
| `tss:ArrowSource` | Defer | Only IPC streaming can opt into Range. Schema and dictionaries must survive resume. |

Keep CSV and JSON parsing behind optional adapters and measure native and wasm
dependency costs. No new runtime dependency in this spike.

### Parser check

On 2026-12-16 a temporary integration probe used the [manifest](../../Cargo.toml)
resolution of oxrdfio 0.2.8 and oxttl 0.2.6 (Oxigraph 0.5.14 in the test graph).
Collect the entire iterator from
`RdfParser::from_format(RdfFormat::Turtle).for_slice(input.as_bytes())` into
`Result<Vec<_>, _>` with this input.

```text
VERSION "1.2-messages"
<urn:s> <urn:p> 1 .
MESSAGE
<urn:s> <urn:p> 2 .
MESSAGE
```

Line 3 failed with “MESSAGE is not a valid subject or graph name”. Removing
both delimiters yielded two triples with or without the version line.
Removing only the version still failed at the first delimiter. Acceptance of
the label alone gives no message support on this path.

Place the reusable restricted Turtle message framing reader in ikigai-linkeddata, its natural shared home; place the TSS profile validation and transreptor in ikigai-log. The adapter is separate from the log line parser and HTTP transport.
Accept only the announced version, absolute IRIs, short quoted literals with
explicit supported datatypes, one complete triple per line and standalone
`MESSAGE` or `@message .` lines. Require our producer to use this subset.
Validate the lexical subset before recognizing boundaries. Reject multiline
strings, comments, relative names, prefix/base changes, blank nodes, collections
and other syntax outside it. Bound bytes per line and message. Feed complete
triple blocks to oxrdfio, validating one description, then one time per row
message, then an optional final immutable message. Retain description and
version across reads. Never finalize a growing tail on EOF alone.

General input requires a Turtle-aware tokenizer recognizing directives only
at statement boundaries, carrying updated base and prefix bindings and resetting
blank node scope per message. Splitting arbitrary Turtle on the word or line
`MESSAGE` corrupts literals. Prefer native parser support before accepting
that wider language. The profile here rejects unsupported input explicitly.

## 7. Pin and change policy

The [rename](https://github.com/KNowledgeOnWebScale/rdf-tss/commit/ea5eb59ceb60a1a043d240c3eec280daf6697bdb),
[mutability change](https://github.com/KNowledgeOnWebScale/rdf-tss/commit/d5bb0d7ce41a92241f36fd9a8c589ffa17112454)
and [value and context change](https://github.com/KNowledgeOnWebScale/rdf-tss/commit/b9f98136ffee6afb017b56c53d411d68544371ef)
make namespace matching alone unsafe. Pin the
[2026-11-30 source and vocabulary](https://github.com/KNowledgeOnWebScale/rdf-tss/tree/82fcaf73473c0eaf257680cd3586ee5611e7f834)
by commit and digest; copy nothing from them. The pin is the repository
`https://github.com/KNowledgeOnWebScale/rdf-tss`, the full commit
`82fcaf73473c0eaf257680cd3586ee5611e7f834`, and the SHA-256 of each file at it:
`tss.ttl` `df200090c259a426d61dc07eaa2fe6d85ad09a8211b0d9165d33a57e3057f5d9`
(licensed CC BY 4.0) and `spec.bs`
`696aa0947f4c2c5b6b480fe78b1e9f2ab860ba6a16be2e08b4922e05b35439f6` (it states no
license). Earlier drafts of this note called them CC0; they are not. The code
keeps the same pin in one place (`ikigai_log::tss::pin`) and keeps only the IRIs
of the terms it uses. Version the local profile in the catalog and snapshot. Never fetch a living
draft during a build. On change, diff terms and rules, replay positive and
negative fixtures, review compatibility and bump the profile before writing
new sources. Keep old readers for retained snapshots. Reject unknown versions
without guessing or silently converting earlier properties.

Draft feedback for later review only — include a worked example of simultaneous
readings from the same instrument and explain how consumers discover the other
sources when time is the sole key.

## Resource map

These are proposed bindings. Each operation can be mounted separately. The distinct
`series` type avoids colliding with the logical log source in the
[segment catalog](log-segment-catalog.md) and [query index](log-query-index.md).
Reading and gap windows reuse the catalog's `source`, `from`, and `to` range
keys, with the series IRI as the source key and half-open UTC bounds.

| Kind | Resource | Contract |
|---|---|---|
| Sets | `urn:log:series` | Authorized series and their ordered source partitions |
| Atoms | Source and field IRIs above, `urn:log:snapshot:sha256:{digest}` | Frozen descriptor, field definition and manifest at a snapshot |
| Atoms | `urn:log:schedule:instance:alpha:run:7`, `urn:log:cursor:consumer:demo:source:41` | Expected ticks and consumer-owned checkpoint |
| Compositions | `urn:log:projection:series:{id}:from:{t}:to:{t}`, `urn:log:expansion:snapshot:{digest}`, `urn:log:gap:series:{id}:from:{t}:to:{t}` | Entries to rows, snapshot to graph, covered field plus schedule and horizon to gaps |
| Views | `urn:log:reading:series:{id}:from:{t}:to:{t}`, `urn:log:gap:series:{id}:from:{t}:to:{t}` | Select a snapshot and field for CSV or Turtle readings, or textual UTC intervals with coverage status |

## Bounded build items

1. Bind a schedule to one host writer. Test quiet levels, missed ticks, rotation,
   restart and shutdown using a fake clock.
2. Bind a sealed-segment projector for pulses and one door. Test simultaneous
   starts, absent wait, denied access, replay and registry recovery.
3. Bind a snapshot transreptor to the pinned fixtures. Require the same named
   readings from CSV, JSON and RDF, including empty cells and offset collisions.
4. Bind absence over one covered field and explicit horizon. Extend the day
   probe with cross-segment gaps, retention and clock discontinuities.
5. Bind an opt-in CSV follower to a test server. Exercise partial records, 200,
   206, 304, 416, shrink, epoch reset and final drain before any live deployment.

## Deferrals

| Work | Trigger to reconsider | Check by |
|---|---|---|
| Live door export and aggregation | Observed same-millisecond fan-out exceeds a chosen source allocation budget on an authorized workload | 2027-01-31 |
| Growing RDF and general framing | A consumer needs RDF streaming or oxttl adds boundary events | 2027-02-28 |
| Parquet and Arrow | A measured CSV bottleneck or a required columnar interchange partner | 2027-03-31 |
| Persistent index and harness rollups | A measured end-to-end day scan exceeds a defined host latency target or a harness defines coverage; obtain that measurement before applying the latency trigger | 2027-03-31 |
| Public service and successor discovery | An independent consumer and approved disclosure policy exist | 2027-02-28 |
| Draft refresh | The upstream `tss.ttl` digest differs from the pinned copy or a normative rule changes | 2027-01-31 |

## Sources

Sources in this note were read on 2026-12-16. Local paths refer to the
baseline above, except the new measurement test.

* [RDF Time Series Sources](https://w3id.org/tss/specification), living document
  dated 2026-11-30, §§3–6 and 8–11. The pinned source and history are in §7 above.
* [RDF Messages](https://w3c-cg.github.io/rsp/spec/messages) and its
  [Turtle serialization draft](https://w3c-cg.github.io/rsp/spec/serializations/turtle),
  especially delimiter grammar and repeated directives.
* QUDT [number](https://qudt.org/vocab/unit/NUM) and
  [millisecond](https://qudt.org/vocab/unit/MilliSEC).
* [URI template simple expansion](https://www.rfc-editor.org/rfc/rfc6570#section-3.2.2)
  and [HTTP range requests](https://www.rfc-editor.org/rfc/rfc9110#section-14).
