# Changelog

Earlier releases are described in their commit messages and pull requests; this file starts
with the first release that changes a public name.

## Unreleased

### Added

- An opt-in host heartbeat (ledger #5051; item 1 of `docs/design/time-series-sources.md`):
  `heartbeat = true` in `log.toml` turns on one `log:Heartbeat tick=<i>` every 30 seconds with
  5 seconds of grace, off by default. `Heartbeat` is the schedule, driven by a monotonic clock
  the host passes in; missed ticks are skipped, never backfilled; the pulse is always-land,
  continues across rotation, and stops at shutdown. `HeartbeatThread` runs it natively.
  Vocabulary: `log:Heartbeat`, `log:tick`, `log:heartbeat`. New: `LogConfig::heartbeat`,
  `Patch::heartbeat`, `Beat`, `Pulse`, `HEARTBEAT_CLASS`, `HEARTBEAT_PERIOD_MILLIS`,
  `HEARTBEAT_GRACE_MILLIS`, `TICK_KEY`.
- The schedule is recorded: `Heartbeat::begin` and `HeartbeatThread::spawn` write one
  always-land `log:HeartbeatSchedule` line with `period-ms=30000 grace-ms=5000`, the instance as
  its subject and the run's `pid=`, so an hour with the heartbeat on and no pulse reads apart
  from an hour with it off. Vocabulary: `log:HeartbeatSchedule`, `log:heartbeatPeriodMillis`,
  `log:heartbeatGraceMillis`. New: `Heartbeat::begin`, `Heartbeat::announce`,
  `HeartbeatThread::spawn_with`, `HeartbeatError`, `HEARTBEAT_SCHEDULE_CLASS`, `PERIOD_KEY`,
  `GRACE_KEY`. **The published vocabulary at `/ns/log` needs its deploy at release** for these
  terms and `log:Heartbeat`, `log:tick`, `log:heartbeat`.
- `heartbeat` written through `urn:log:config` is kept in the layer file and recorded as a
  `log:ConfigChange` with `effective=next-process-start`: the schedule reads it when the host
  starts it.

### Changed

- `HeartbeatThread::spawn` answers `Result<Option<_>, HeartbeatError>`: `None` means only "not
  opted in", and a thread that could not start, or a schedule line that could not be written, is
  an error. (Unreleased API; no release had the old shape.)

### Downgrading

- An older ikigai-log refuses a `log.toml` holding `heartbeat`. Hosts sharing one `log.toml`
  should keep it in `{app}.log.toml` until all of them are upgraded.

## 0.16.1

### Added

- Door tracing, step 2 (ledger #5116): the door line can say where a request sits in an
  operator's OpenTelemetry trace, and how its time was budgeted and spent. `Access::trace(W3cContext,
  span)` writes `trace-id=` (32 hex digits), `trace-span=` and `trace-parent=` (16 each) at the end of
  the line, lowercase, never truncated or widened, and only for an authenticated caller with a
  valid context; an anonymous caller's context is never written. `Access::eval_ms` writes `eval=`
  and `Access::budget_ms` writes `budget=`. Vocabulary: `log:w3cTraceId`, `log:w3cSpanId`,
  `log:w3cParentId`, `log:evalMs`, `log:budgetMs`. New: `W3cContext` (the shape of
  `ikigai-wire`'s parsed context; this crate parses nothing), `TRACE_ID_KEY`, `TRACE_SPAN_KEY`,
  `TRACE_PARENT_KEY`, `EVAL_KEY`, `BUDGET_KEY`. The published `/ns/log` needs a deploy at release.
- The caller's columns are `trace-id=`, `trace-span=` and `trace-parent=`, not the `trace=`,
  `span=` and `parent=` the design note names. `trace=` is left for a trace ikigai itself records.
  `span=` and `parent=` already mean core's internal `u64` spans
  (`log:span`, `log:parentSpan`, `xsd:integer`) to this and every earlier release, so a W3C id
  there would become an ill-typed `log:span` in every reader instead of an undeclared column.
- **Upgrade:** additive. An older reader parses the new columns as ordinary `key=value` columns,
  verifies the segment unchanged, and transrepts them under `logkey:` with `log:undeclaredKey`.
  No stored data is migrated.

### Changed

- Retention recovery (ledger #4816) finds a segment's last stated seal by scanning backward,
  even when a long unsealed tail puts it more than 16 MiB from the end. Failures to seal a
  tombstone or append a record now name the segment, failed step and progress.
  If two instances share a retention record file name, retention and recovery stop before
  writing a record or moving a segment. An unreadable record also stops the pass. The log
  keeps writing in both cases. Retention skips unreadable headers, which verify still reports.
  Parse errors show up to 80 characters of escaped input and mark longer excerpts as cut.
- **Upgrade:** segment and record names and formats are unchanged. No migration is needed.
  If retention reports a shared record, inspect any mixed entries and choose instance names
  that produce distinct file names before retrying retention. Existing records stay intact.
- `urn:log:verify` separates could-not-check from tampering (ledger #4924). A segment file that
  could not be read (permission, a failed read, gone between listing and opening) was reported
  `segment <path> BROKEN unreadable`, and the links through it as `BROKEN` mismatches; it is now
  `segment <path> UNCHECKED could not be read` with an `unchecked` finding, and the total adds
  `, N could not be checked`. A failed link is `unchecked` only when an unreadable regular file
  could be the segment missing from it: named for the same instance and stamped inside the gap
  (or after the head, for a missing successor). A directory, another instance's file or one
  stamped elsewhere leaves the link `BROKEN`, so a removed segment still raises the alarm. A digest mismatch, and a file
  that was read and is not a segment, stay `BROKEN`. An unreadable retention record is one
  `unchecked retention:` sentence instead of calling the segments it would account for a loss.
  New: `Finding::CouldNotRead`, `Finding::LinkUnchecked`, `Finding::is_unchecked`,
  `Finding::verdict`, `SegmentReport::is_broken`, `SegmentReport::is_unchecked` and
  `ChainReport::unchecked`. `SegmentReport::ok` is false for an unchecked segment, and
  `ChainReport::broken` counts only broken ones. A rotation writes `log:ChainBroken` only for a
  broken predecessor.
- **Upgrade:** `urn:log:verify` now verifies segments larger than 16 MiB line by line; directories older releases refused can now return a chain verdict. Persisted data is unchanged. An overlong line or header damages its segment and leaves the chain across it unverifiable.

## 0.16.0 (breaking, see Upgrading)

### Added

- A `log:Swap` entry for each swap the kernel reports (ledger #4841): `LogTracer::swap_observer`
  returns the observer to pass to `Kernel::set_swap_observer`, and `swap_entry` builds the
  entry. The line is `… log:Swap <space> swaps=N swapped-at=ms declaration=b3:…`; order a
  space's swaps by `swaps=`, never by time. Always-land. A swap that cannot be written is
  counted in `log:Dropped`. Vocabulary: `log:Swap`, `log:swappedSpace`, `log:swapCount`
  (`swaps=`), `log:swappedAtMs` (`swapped-at=`), `log:declarationDigest` (`declaration=`). The
  published `/ns/log` needs a deploy at release.
- Requires `ikigai-core` 0.5.11 (was 0.5.7). The crate and `owl:versionInfo` are 0.16.0.
- Retention for closed segments (ledger #4812): a `[retention]` table in `log.toml`
  (`max_segments`, `max_age_millis`, `max_bytes`, `archive`), `RetentionPolicy`,
  `LogConfig::with_retention` and `LogHandle::retention_error`. A retired segment is moved to
  `archive`, after a `log:Tombstone` entry and a line in a per-instance `{instance}.retired`
  record file. `urn:log:verify` reads the record and says in a sentence whether it accounts for
  the start of the chain; the verdict is unchanged. New Source `urn:log:retention`.
- A segment is retired only once the open segment opened in a later second, so a retired
  segment's name is never taken again; a log whose clock is held back retires nothing until the
  clock moves on, and the preview says so. Recovery and verify match a recorded segment by its
  name and its final seal. A segment is summarized by streaming, so one over the 16 MiB read
  budget is retired too. An `archive` with a `..` component is refused naming
  `retention.archive`. A record line that cannot be read is skipped and verify counts it.
- A default config retires nothing. A directory pruned by hand before this release verifies
  `OK`, with a sentence saying so.
- `retention::check_config`, `RETENTION_FAILED` (the `reason=retention-failed` token),
  `RetiredSegment`, `record_path`, `RECORD_EXTENSION`, `RETENTION_IRI`, `TOMBSTONE_CLASS`,
  `RetentionPatch`, and the `retention` fields of `LogConfig` and `Patch`. `urn:log:config`
  takes `[retention]` like `[seal]` and `[rotation]`, and its graph face states the policy.
- Vocabulary: the tombstone's columns are bound (`log:finalSeal` `seal=`, `log:entryCount`
  `entries=`, `log:firstEntryTime` `first=`, `log:lastEntryTime` `last=`,
  `log:retentionBound` `bound=`, `log:movedTo` `moved-to=`), and `log:Retention`,
  `log:RetentionPolicy`, `log:retentionPolicy`, `log:maxSegments`, `log:maxAgeMillis`,
  `log:maxBytes`, `log:archiveDirectory`, `log:wouldRetire` and `log:retired` are new. The
  published `/ns/log` needs a deploy at release.

### Changed

- `log:verb` has domain `log:Entry`, not `log:Access`: ikigai-core 0.5.11 writes a `verb=`
  column on the kernel's own entries, and the narrower domain would have typed each of them a
  door request. No line changes shape.

### Upgrading

- `LogConfig` and `Patch` gained a public field each and are not `#[non_exhaustive]`, so code
  that builds either with a full struct literal (no `..Default::default()`) stops compiling;
  add `retention: Default::default()`.
- **Upgrade:** raise `ikigai-core` to 0.5.11 and, to record swaps, call
  `kernel.set_swap_observer(tracer.swap_observer())` once. The `log:Swap` line is additive: no
  existing line changes shape. A reader on 0.15.1 meeting a `log:Swap` line verifies the
  segment and lifts the line as a generic entry typed `log:Swap`, with its columns as
  undeclared keys; it neither skips nor refuses it.

### Downgrading

- ⚠ An older release refuses a `log.toml` that has `[retention]` (the error names the table).
  Remove the table before downgrading.

## 0.15.1

### Added

- Optional `wait=` on door lines, `log:waitMs` in the vocabulary, and `WaitTally`
  to sum store evaluation queueing notes for a traced request (ledger #4727).
  A reported zero is distinct from no report; concurrent waits can exceed `dur=`.

## 0.15.0

### Added

- `urn:log:verify` checks an instance's chain against an expected head (ledger #4510), hence
  0.15.0. Link verification alone passes any valid prefix: a chain cut back to an earlier
  seal has every link intact, and its missing tail reads as a crash. With `instance=` and
  `head=` (a seal hash published elsewhere) or `entries=` (a stated length), a chain that
  ends before it is `BROKEN`, said in a sentence:
  `no seal in this chain states its expected head sha256:…: the chain ends before it, or was
  rewritten before it`. In the library, `verify_chain_to`, `ExpectedHead` and
  `ChainReport::check_expected`, with two new findings, `Finding::ExpectedHeadMissing` and
  `Finding::ShortOfExpectedLength`.

### Changed

- Moved to ikigai-core 0.5.7 (ledger #4631), with the core 0.5 cascade.

- `ChainReport` gains `expected` and `findings`, and `SegmentReport` gains `seal_hashes` (every
  seal's hash, so a published head is found anywhere in a chain that grew past it). Code that
  builds either with a struct literal adds the fields, or `..ChainReport::default()`; hence
  0.15.0. A report without an expected head renders exactly as before.

- On ikigai-core 0.4.0 (scope opacity, structured denials; the core 0.4.0 cascade,
  ledger #3930), with ikigai-sign 0.6.0, and in tests ikigai-sparql 0.6.0 and
  ikigai-conformance 0.15.0. Refusals are now `Error::Denied(Denial)` carrying the
  same messages as before. A consumer on core 0.3 cannot mix these types, hence 0.13.0.

### Fixed

- `verify` hashes an entry line exactly as it appears once its line ending (`\n` or
  `\r\n`) is taken off (ledger #4359), hence 0.14.3. It used to trim every trailing
  carriage return before hashing, so a sealed line with `\r\r` added to its end was
  reported intact. The writer never writes a raw `\r`, so such a line was edited
  after the seal and is now reported as a seal mismatch. CRLF line endings still
  verify.

- Live segment replays pin file identity and the byte length observed when
  preparing the body (ledger #4141), hence 0.14.2. A host can use the streaming
  body API for its open segment even when it writes an access line before
  streaming the response.

- `urn:log:verify` streams the directory instead of reading it all under a 64 MiB
  total budget (ledger #4099), hence 0.14.1. A host that never prunes had a log over
  64 MiB answer `over budget` to every verify, `segment=` included, for good. Each
  segment is now read under its own 16 MiB bound, verified alone and dropped; the
  links across rotations are checked from the previous segment's report. Memory is
  one segment plus the report, and the directory's total has no bound (no time
  budget either). `segment=` now reads the segment it names and its predecessor,
  plus every other segment's header and last seal, and reports that one segment
  with its link checked, where it used to report the whole chain it belonged to.
  Report wording is unchanged. `MAX_VERIFY_BYTES` now bounds only the session trail.
- A flush failure after a complete entry or seal write no longer makes the writer
  reuse its sequence number or repeat the seal. A later explicit seal retries an
  outstanding flush without appending another checkpoint (ledger #3436). I/O
  errors can occur after bytes were accepted; callers must not blindly retry an entry.
- Entry and header rendering refuse timestamps beyond year 9999 with
  `RenderError::Timestamp`, before writing a line or reserving a segment file.
  Accepted timestamps keep the v1 parser's fixed-width format (ledger #3436).

### Added

- A tool-call line and a session column (ledger #3962), additive, hence 0.14.0.
  `ToolCallLog` writes one `log:ToolCall` per tool call: the tool as its subject
  (`urn:log:tool:name:{name}`), `session=`, `outcome=ok|refused|failed`, `dur=`, and the
  arguments' digest `args=sha256:…` (and `result=` when the host hands the result
  over). Argument and result text (`args-text=`, `result-text=`) are written only
  under the writer's opt-in, `ToolCallLog::with_text`. New public names: `Session`,
  `ToolCall`, `ToolOutcome`, `ToolCallError`, `ToolCallLog`, `TOOL_NS`,
  `MAX_SESSION_LEN`, `MAX_TOOL_TEXT`, `TOOL_CALL_CLASS`, `SESSION_KEY`,
  `SESSION_PROPERTY`, and `Access::session`.
- `urn:log:trail:session:{session}` (`SessionTrailEndpoint`, bound by `space()` above the
  segment template): one session's trail as Turtle across every segment, read under
  `urn:cap:log:read:session:{session}` (`session_capability`,
  `CAP_READ_SESSION_PREFIX`), which `urn:cap:log:read` does not imply. A host limits
  how far back it reads with `LogHandle::set_session_retention_ms`.
- Vocabulary: `log:Session`, `log:session`, `log:ToolCall`, `log:calledTool`,
  `log:argumentsDigest`, `log:resultDigest`, `log:argumentsText`, `log:resultText`,
  `log:cutColumn`. `/ns/log` is deployed by hand and needs a redeploy.

### Changed in the vocabulary

- `log:outcome`'s `rdfs:domain` is `log:Entry`, not `log:Access`: a tool call
  writes the column too, and the narrower domain would type it a door request.

- `Access::needs`, an optional `needs=` column on a door line naming the
  capabilities a refused request lacked, as capability IRIs, space-separated
  (ledger #3829). Written only beside `outcome=denied` (`DENIED_OUTCOME`), and
  encoded and cut at `MAX_FIELD` as `q=` is.
- Vocabulary: `log:neededCapability`, keyed `needs`. `/ns/log` needs a redeploy.
- `AccessLog`, the one door line every host shares (ledger #3390): a `log:Access`
  entry per request with `door=`, `verb=`, `outcome=`, `bytes=`, `dur=`,
  `principal=`, `credential=`, `grant=` and `q=`, written through the log's writer.
  `AccessLog::tracer_for` gives the per-call tracer for `Kernel::issue_traced`, so
  the kernel's entries for a request carry its caller. No cookie, `Authorization`
  header, session or wire token, form body or `content` argument is written, and an
  anonymous caller is `principal=anon` and nothing more. Long fields are cut at
  `MAX_FIELD` and end with `…`.
- Vocabulary: `log:Access`, `log:requested`, `log:door`, `log:verb`, `log:outcome`,
  `log:byteCount`, `log:credentialKind`, `log:grant`, `log:servedQuery`, and the
  `log:CredentialKind` individuals `log:passkey`, `log:clientCertificate`,
  `log:socketOwner` and `log:anonymous`. The version is not bumped here: the release
  that ships these terms needs a crate publish and an `/ns/log` redeploy, both Brian's.

## 0.10.1

### Changed

- Conformance checks signature terms against ikigai-sign's published vocabulary,
  replacing the namespace waiver and local term list (ledger #2370).
- Graph emission uses ikigai-sign's public constants. A byte-for-byte fixture
  preserves the existing signed, unsigned, and legacy seal output.
- The vocabulary version is 0.10.1; no terms changed. This change does not publish
  the crate; publication remains Brian's.

## 0.10.0

### Changed

- Public API types now use ikigai-core 0.3.0 and its scoped content store
  (ledger #2965). Runtime and test dependencies share that core release.
- The content-ID transreption fixture holds content for its deliverer and checks
  that another principal cannot read it.
- The vocabulary version is 0.10.0; Brian must redeploy `/ns/log`.

## 0.9.3

### Fixed

- Rotation no longer writes a false `log:ChainBroken` entry for the segment it
  just sealed (ledger #2951). Rotation verifies a bounded window whose final
  successor is expected outside the walk. Whole-chain verification still reports
  a missing newest segment, and rotation still checks the segments and the link
  between them for tampering.

## 0.9.2

### Fixed

- Escape control characters in log lines so every entry stays one printable line
  (ledger #2732). A value holding a control character (C0, DEL or C1) or a line or
  paragraph separator is now quoted, with the character written as `\u{hex}`;
  before, such a value could be written bare, and a quoted one kept every control
  character but newline, carriage return and tab. The parser reads `\u{hex}` back,
  so the value, the hash chain and the transreptor's graph all agree. A subject,
  class, header IRI or prefix holding one is refused with `RenderError` instead of
  written, as whitespace already was; the tracer counts such an entry as
  unwritable.
- Segments written before this release, raw characters included, still parse,
  verify and transrept unchanged. A reader older than 0.9.2 reads a new escape as
  the text after its backslash, so read new segments with 0.9.2 or later. The
  format version stays v1: the grammar gained one escape, and no line an earlier
  writer produced reads differently.
- Error messages show the offending text escaped, so they stay one printable line
  (ledger #2911). `ParseError`, `RenderError`, `GraphError::Iri` and `PrincipalError`,
  and a verify finding naming a stray directive, write each character a line never
  carries raw as the line writes it (`\n`, `\r`, `\t` or `\u{hex}`), and the
  bidirectional format characters (U+202A to U+202E, U+2066 to U+2069) as `\u{hex}`;
  everything else, a backslash included, is shown as it is. Before, each quoted its
  input raw.
- Log lines escape bidirectional formatting characters so every entry reads in its
  written order (ledger #2917). A value holding one of U+202A to U+202E, U+2066 to
  U+2069, U+200E, U+200F or U+061C is quoted, with the character written as
  `\u{hex}`, exactly as a control character is; a subject, class, header IRI or
  prefix holding one is refused with `RenderError`. `Principal::new` refuses an IRI
  holding one, since it would have to be quoted. A segment written before this
  change, raw characters included, still parses, verifies and transrepts. Error
  text escapes the same set, the marks U+200E, U+200F and U+061C now included.
- Report and error text show names escaped the same way (ledger #2913). The verify
  report's segment line (name, level, `prev=`, `signed=`, `head=`) and every
  `Finding` that names what it read (`Malformed`, `SealMismatch`, `PrevMismatch`,
  `UnexpectedGenesis`, `MissingSuccessor`, `UnbracketedLevelChange`,
  `UnmarkedEnd`); `WriteError` (`UnknownLevel`, `InstanceInUse`, and the path in
  `SegmentExists` and `Io`); `ConfigError`'s paths and messages; `VocabError`; the
  streaming transreptor's stray-directive error; and the endpoints' text that
  repeats a requested segment IRI, a class, a level or a path. A segment written
  before 0.9.2 can carry such a character in its header or a class, and a request
  IRI can carry a bidirectional format character. The entry IRI `urn:log:write`
  answers is unchanged: it is an IRI, not a sentence.

## 0.9.1

### Added

- File-backed segment body reads. The raw face is seekable and carries an exact
  length and content validator; the graph face replays the shared Turtle emitter
  from the file and also carries a measured length and validator. Finished bodies
  cache without retaining their text. A changed file ends a reader with `Conflict`.
- An incremental `urn:log:transrept` body path resolving inline, reference and
  content-id inputs through core 0.2.1. It parses one line at a time, shares the
  existing graph emitter and serializer, and refuses input or working state above
  its bounds with `OverBudget`. Replays use a prefix probe; one-shot inputs buffer
  triples until the `logkey:` prefix decision is known, under the same working
  bound. Span joins, principals and deferred seals are bounded too.
- Native `LogHandle::set_append_cutter` and raw `tail=true` reads: connect the hook
  to `Kernel::cut`, listen to the file thread, and resume each fresh replay with
  `open_at(last_offset)`. This opt-in tail caches live snapshots only while the
  handle owns the open segment and a host cut hook is installed. Rotation, close
  and hook removal invalidate the old tail. External writers need a host watcher.

The bytes entry points retain their existing behavior and 16 MiB input bound;
verification remains a bounded collecting operation. This is an additive patch.

## 0.9.0

### Changed

- Move to `ikigai-core` 0.2.0, the streams release (ledger #2261). Core types
  appear in the public API, so consumers must upgrade together; the old 0.1
  requirement excluded 0.2.0 under Cargo's 0.x rules.
- Update `ikigai-sign` to 0.4.0 and the development dependency `ikigai-sparql`
  to 0.3.0 so the entire dependency graph shares core 0.2.0.
- Update `ikigai-conformance` to 0.11.0, running DATATYPES and FAILURES by
  default. Require every check to run in both live and finished segment walks.

## 0.8.0

A **breaking** change under 0.x, so a minor bump: anything that matches on an endpoint id, a
catalog label or an MCP tool name derived from one must move with it.

### Renamed

Every endpoint id now follows the naming convention `ikigai-core` states: a short `kebab-case`
noun, the bound IRI's own segment plus the module's prefix. The IRIs already conformed and do
not change, so nothing that resolves `urn:log:*` is affected. An id is not an IRI, so there is
no alias: the old ids are gone, not deprecated.

| old id | new id | IRI (unchanged) |
| --- | --- | --- |
| `logWrite` | `log-write` | `urn:log:write` |
| `logConfig` | `log-config` | `urn:log:config` |
| `logSegments` | `log-segments` | `urn:log:segments` |
| `logSegment` | `log-segment` | `urn:log:{segment}` |
| `logTransrept` | `log-transrept` | `urn:log:transrept` |
| `logVerify` | `log-verify` | `urn:log:verify` |

The conformance test no longer skips `NAMES`: every check runs.
