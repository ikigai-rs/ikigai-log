# Accessibility

What `ikigai-log` emits that people read, the rules that output follows, how it is tested, and
how to report a barrier. It is not a conformance claim. Adapted from the
[ACCESSIBILITY.md template](https://github.com/mgifford/ACCESSIBILITY.md) (MIT).

| Field | Value |
|---|---|
| Target | WCAG 2.2 Level AA, for any page that presents this output; this repository writes text only (no HTML, SVG or color) |
| Status | Evaluation in progress. No conformance claim. |
| Owner | the maintainers of this repository |
| Report a barrier | [a GitHub issue](https://github.com/ikigai-rs/ikigai-log/issues/new?labels=accessibility) with the `accessibility` label; anything security-sensitive through [private vulnerability reporting](https://github.com/ikigai-rs/ikigai-log/security/advisories/new) |
| Last reviewed | 2027-01-01 |

## What it emits that people read

This is a library a host uses to write and read its log. People read its files with `grep`,
`tail` and a pager as often as through the kernel.

- **Log segments** (`src/line.rs`, `src/writer.rs`): a header of `@` directives, then one entry
  per line, `<timestamp> <class> <subject> key=value…`, for example
  `2026-08-23T09:14:22.031Z log:Message urn:agent:calendar seq=2 msg="sync started"`, and
  `#seal` lines carrying hashes and, when signed, a signature.
- **Door lines** (`src/access.rs`): one `log:Access` entry per request a host's door served,
  `… log:Access <subject> door=… verb=… outcome=… bytes=… dur=… wait=… eval=… budget=… principal=… credential=… grant=… q=… needs=… trace-id=… trace-span=… trace-parent=…`.
  `eval=` and `budget=` are integers in milliseconds. The three trace columns, written only for an
  authenticated caller that sent a valid W3C trace context, are lowercase hex ids of fixed width
  (32, 16 and 16 digits), long opaque strings like the tool-call digests, and are spelled with a
  `trace` prefix so they read apart from core's `span=` and `parent=` integers.
  Its subject and free-text columns are percent-encoded to ASCII, so they hold no control or
  bidirectional formatting character at all, and a column cut at `MAX_FIELD` ends with `…`.
- **Tool-call lines** (`src/tool_call.rs`): one `log:ToolCall` entry per tool call,
  `… log:ToolCall urn:log:tool:name:<name> session=… outcome=ok|refused|failed dur=… args=sha256:…`.
  The tool's name is percent-encoded to ASCII; the outcome is a word. The digests are
  long opaque strings (see Known limitations). Opted-in `args-text=` and `result-text=`
  are quoted and escaped like every free-text value, and a cut is named in words in a
  `cut=` column as well as ended with `…`.
- **Swap lines** (`src/tracer.rs`): one `log:Swap` entry per swap the kernel reports,
  `… log:Swap <space IRI> swaps=… swapped-at=… declaration=…`, for example
  `2026-12-09T20:31:07.412Z log:Swap urn:iki:space:dynamic:roots seq=2 swaps=1 swapped-at=1796848267410 declaration=b3:8b5f…`.
  The subject is the space's name, which core restricts to lowercase letters, digits,
  hyphens and colons; the other columns are integers and a `b3:` and hex digest. No free text, so
  nothing is escaped or cut, and the count says the order, which a reader does not have to
  infer from the time. Tested in `tests/swap.rs`: the line is one parsed entry with those
  keys, and the segment verifies.
- **Heartbeat lines** (`src/heartbeat.rs`), only when a host opts in with `heartbeat = true`:
  one `… log:Heartbeat <instance IRI> seq=… tick=…` entry per on-time tick, for example
  `2027-01-01T16:30:00.000Z log:Heartbeat urn:ikigai:instance:serve seq=7 tick=3`. No free text:
  the subject is the instance and `tick=` is an integer counting from 0 at each process start. A
  missed tick reads as a gap in the count, but sleep leaves no gap: the schedule's monotonic clock
  stops while the machine sleeps, so the pulse after waking carries the next tick. A reader must
  compare the written times as well: consecutive ticks more than 35 seconds apart mean the
  schedule was not running between them. When the schedule starts it writes one
  `… log:HeartbeatSchedule <instance IRI> seq=… period-ms=30000 grace-ms=5000 pid=…` line, so an
  hour with the heartbeat on and no pulse reads differently from an hour with it off.
- **The verify report** from `urn:log:verify` (`ChainReport::render` in `src/chain.rs`,
  `text/plain`): one `segment <iri> OK|BROKEN|UNCHECKED entries=… seals=… level=… prev=… signed=… head=…`
  line per segment, each finding indented under it and prefixed `BROKEN`, `unchecked` or
  `noted`, and a last line `verified N segment(s), M broken`, which adds `, K could not be
  checked` when some could not be. A segment file that could not be read at all is one
  `segment <path> UNCHECKED could not be read` line with an `unchecked could not be read, …`
  finding quoting the operating system's reason; it is never called `BROKEN`, because nothing in
  it was compared (ledger #4924). A failed link reads `unchecked the chain link could not be
  checked: …` only when an unreadable regular file named for the same instance and stamped
  inside the gap could be the missing segment; otherwise it stays `BROKEN`. Asked to check an expected head (`head=` or
  `entries=`), it adds one `expected OK|BROKEN head=… entries=…` line before the total with
  its findings indented under it, and the total gains `, expected head not reached` when it
  was not. Each finding is a sentence (`Finding`'s `Display`):
  `sequence jumps from 4 to 7: entries were removed (filtering consumes no sequence number)`.
- **Retention sentences** (`src/retention.rs`): after a chain's report `urn:log:verify` may add
  lines beginning `noted retention:`, each one sentence, for example `noted retention: 3 segments
  of urn:ikigai:instance:x were moved out by retention, and the first remaining segment's @prev
  equals the last recorded seal sha256:…`, or, when the record is there but could not be read,
  one line beginning `unchecked retention:` that says what could not be checked and quotes the
  operating system's reason. `urn:log:retention` answers the policy, a preview and
  the record as text or Turtle. A retention failure is one `log:Error` entry with
  `reason=retention-failed` and a message, one sentence that says what this run did and did
  not do, for example `segment … could not be moved to …: …; this run retired nothing before
  it, and no newer segment is retired until it moves, because retiring past it would leave a
  hole in the chain`. Verify says a damaged record in one sentence (`noted retention: the
  retention record for … is damaged: 1 line could not be read and was skipped, …`), and the
  preview says in one line when a held-back clock defers retention (`deferred: …`).
- **Shared record errors** (`LogHandle::retention_error`) name both instances, say that
  the pass retired nothing and ask for a different instance name. An unreadable record stops
  the pass with the path and reason. Logging continues. Verify reports unreadable headers.
- **Parse errors** show up to 80 characters of escaped input. Longer excerpts end with
  `… (cut)` so the omission is stated in words. An escape is always shown in full.
- **Other text answers**: `urn:log:write` answers the new entry's IRI, or says in words why
  nothing was written (`closed: no segment is open, …`, `filtered: … is below this segment's
  level …`); `urn:log:segments` lists
  segment IRIs, one per line; `urn:log:config` answers the effective configuration as TOML; a
  segment or the transreptor answers Turtle.
- **Errors**: the `Display` of `ParseError` (`bad timestamp: …`, `unbound prefix in CURIE: …`),
  `RenderError`, `WriteError`, `ConfigError`, `VocabError`, `AccessError` and
  `ToolCallError`, and the endpoints' refusals.

Not this repository's: how a host or a terminal shows any of this, and the display of core's
error kinds.

## The rules that output follows

Verified by reading the source:

- **One entry is one printable line that reads in its written order.** A newline, carriage
  return or tab inside a value is written as an escape (`\n`, `\r`, `\t`), and every other
  control character (C0, DEL, C1), the line and paragraph separators, and the bidirectional
  formatting characters (U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F, U+061C) as
  `\u{hex}`, so a reader or a screen reader moving line by line meets whole entries, no value
  reaches the screen as a control sequence, and no value reorders the rest of its line. A
  subject, class, principal or session holding one is refused rather than written.
- **An error is one printable line.** An error or report line that repeats its input (`ParseError`,
  `RenderError`, `GraphError`, `PrincipalError`, `AccessError`, `WriteError`, `ConfigError`,
  `VocabError`, every verify finding and the verify report's segment line, and an endpoint's text
  naming a requested segment, a class, a level or a path) shows those same characters escaped the
  same way, the bidirectional formatting characters included, so quoted text cannot reorder the
  sentence around it on screen.
- Timestamps are fixed-width ISO 8601 in UTC with milliseconds and a `Z`.
- The verify report says its outcome in words: `OK`, `BROKEN` or `UNCHECKED` per segment,
  `BROKEN`, `unchecked` or `noted` per finding, and a total; a file that could not be read, or
  a link only such a file could complete, is said to be unchecked in words, apart from what was found altered; an unsigned segment says `signed=none` rather than leaving it out.
  A finding names the sequence numbers or segments involved and says what they mean.
- No color, no terminal control sequences and no markup are written into a segment, its own
  or a logged value's.

## How it is tested

Every named check has a result: Pass, Fail or Blocked, with evidence. Pass means only
that the stated check passed, not that this output or a host presenting it is accessible.
Fail means a check found a barrier; Blocked means the check has not been completed.

All Pass rows below were run with `cargo test` on 2026-11-12 against main commit
[`528d8d7`](https://github.com/ikigai-rs/ikigai-log/commit/528d8d75a7764b5549153ea086d5569083ed2909),
using Cargo 1.99.1 and rustc 1.99.1 on macOS. The command runs the unit, integration and
documentation tests, including every test named below. CI repeats these format tests through
[the Rust workflow](.github/workflows/ci.yml); it does not run the manual or assistive
technology checks. These are format-correctness tests, not an accessibility evaluation.
They do not establish usability, pronunciation, reading order in a host, or WCAG conformance.

| Check | Result | Evidence |
|---|---|---|
| One entry stays on one printable line | Pass | `src/tests.rs`: `one_entry_is_one_line_whatever_the_payload` and `prose_with_a_newline_survives_escaped_on_one_line`, run by `cargo test` with the tools and date above. Checks escaped payloads, not how a terminal presents them. |
| Fixed-width UTC timestamps | Pass | `src/tests.rs`: `timestamps_are_fixed_width_utc_and_round_trip`, run by `cargo test` with the tools and date above. Checks timestamp text and round trips, not local-time comprehension. |
| Verify outcomes expressed in words | Pass | `src/tests.rs`: `verify_binds_above_the_template_and_reports_through_the_kernel` checks `OK`, `BROKEN` and `verified 1 segment(s), 0 broken`; `a_crashed_tail_is_noted_and_not_called_broken` checks nonbreaking crash findings. Run by `cargo test` with the tools and date above; no screen reader announcement check. |
| Control and bidirectional formatting characters in log output | Pass | `tests/control_characters.rs`, run by `cargo test` with the tools and date above. Checks escaping, rejection in IRI columns and principals, parser/verifier/transreptor round trips and older-segment compatibility; no terminal or assistive technology session. |
| Tool-call line: no argument text by default, one line, escaped session errors | Pass | `tests/tool_call.rs`, run by `cargo test` on 2026-11-21 with Cargo 1.99.0 and rustc 1.99.0 on Linux, against the branch that added it (ledger #3962); CI repeats it. Checks bytes, columns, round trips and escaped `ToolCallError` text, not whether people understand the columns. |
| Door-line encoding, columns and truncation marker | Pass | `tests/access.rs`, run by `cargo test` with the tools and date above. Checks Turtle round trips, anonymous caller fields, the `…` cut marker and escaped `AccessError` text; does not test whether people understand the columns. |
| Quoted input in errors, findings and endpoint answers | Pass | `tests/error_text.rs`, run by `cargo test` with the tools and date above. Checks control/bidirectional character escaping and unchanged printable text, including streaming errors and report segment names; does not evaluate error comprehension. |
| Timestamp bounds and payload round trips | Pass | `tests/audit_3436.rs`: `out_of_format_timestamps_are_refused_before_writing` and `timestamp_endpoints_and_payloads_survive_lines_and_turtle`, run by `cargo test` with the tools and date above. Checks printable rejection beyond year 9999 and supported timestamp/payload round trips; no assistive technology check. |
| Damaged-file report | Pass | `tests/audit_904.rs`: `r8_a_damaged_segment_in_the_directory_is_reported`, run by `cargo test` with the tools and date above. Checks a `segment … BROKEN` line for a damaged file, not its presentation by a host. |
| Could-not-check apart from tampering in the verify report | Pass | `tests/could_not_check.rs`, run by `cargo test` on 2026-12-11 with Cargo 1.100.1 and rustc 1.100.1 on Linux, against the ledger #4924 branch; CI repeats it. Checks that a digest mismatch says `BROKEN … the entries hash to`, that an unreadable segment, a failed read and the links through them say `UNCHECKED`/`unchecked` in words with the reason and never `BROKEN`, that the total says `could not be checked`, that an unreadable retention record is one `unchecked retention:` sentence, and that a deleted segment beside an unreadable directory, another instance's unreadable file or one stamped outside the gap still says `BROKEN`. The permission cases run on Unix as a non-root user only. Checks wording, not comprehension; no assistive technology. |
| Retention sentences and `urn:log:retention` text | Pass | `tests/retention.rs`, run by `cargo test` on 2026-12-08 with Cargo 1.100.1 and rustc 1.100.1 on Linux, against the ledger #4812 branch; CI repeats it: checks the sentences' words for each case, that the verdict stays OK, and that the text answer is plain lines with no markup. Checks wording, not comprehension; no assistive technology. |
| Retention errors and continued logging | Pass | `cargo test --all-targets` on 2027-01-01 with Cargo and rustc 1.100.1 on macOS. The three `failure_names_the_segment_and_progress` tests pin the failure sentences. The `folded_instance` and `unreadable_record_stops_retention_but_writing_continues` tests check the names, next action or read failure and continued writing. |
| Bounded parse errors | Pass | The same run includes `tests/error_text.rs` (`parse_errors_cut_long_quotes_without_splitting_an_escape`) and `tests/retention.rs` (`damaged_header_error_is_short`). They check the cut marker, complete escapes and the length of the verify finding for 4,096 zero bytes. |
| Heartbeat line: one line, integer columns, off by default | Pass | `tests/heartbeat.rs`, run by `cargo test` on 2027-01-01 with Cargo and rustc 1.100.1 on macOS, against the ledger #5051 branch; CI repeats it. Checks the `tick=` column, the UTC stamp and instance subject, that nothing is written unless opted in, the `log:HeartbeatSchedule` line's columns, that a wall-clock jump keeps consecutive ticks while the times show the gap, the config-write answer's wording, the refusal text when the thread cannot start, and the Turtle round trip with no undeclared key. Checks bytes, not comprehension; no assistive technology. |
| Automated accessibility checker | Blocked | No automated accessibility checker has been run on this output. No host page or browser checker is configured in this library repository; format tests do not substitute for one. |
| Browser presentation, zoom, reflow and contrast | Blocked | No browser has been used to evaluate this output. This library emits text; a host presentation and browser session were not available for this review. |
| Manual keyboard navigation | Blocked | No person has performed a keyboard pass on a host presenting this output; no interactive host session was available for this review. |
| Screen reader | Blocked | No screen reader has been used on this output; no screen reader session was available for this review. |
| Screen magnifier | Blocked | No screen magnifier has been used on this output; no magnifier session was available for this review. |
| Speech input | Blocked | No speech-input software has been used on this output; no speech-input session was available for this review. |
| Switch access | Blocked | No switch-access software has been used on this output; no switch-access session was available for this review. |
| Braille display | Blocked | No braille display has been used on this output; no braille display was available for this review. |

## Known limitations

Recorded from source review on 2026-10-31 and 2026-11-02, not assistive technology
testing. The user impacts below remain unevaluated:

- **Long opaque strings.** `#seal` lines, `@prev`, a tool-call line's `args=` and `result=`, and the report's `prev=` and `head=` carry
  full SHA-256 digests, and a seal mismatch finding states two; a screen reader may read them
  as a long sequence of characters, depending on its settings.
- **Findings are grouped by indentation.** A finding belongs to the segment line above it only
  because it is indented two spaces, whose announcement depends on the screen reader and its
  settings; its own `BROKEN`, `unchecked` or `noted` word survives.
- **Terse columns.** A line is CURIEs and `key=value` pairs (`dur=12` carries no unit on the
  line); what a key means is in `src/vocabulary.ttl`, not in the file a person is reading.
- **A parenthesized plural** ends the verify report (`verified 1 segment(s), 0 broken`), whose
  punctuation may add speech verbosity depending on screen reader settings.
- Times are always UTC; a reader converts to local time themselves.
- Every message is English only.

## Contributing

Read this file before changing any output listed above: the line grammar, the verify report, a
finding's sentence or an error. Keep one entry to one line, keep outcomes as words, and keep
meaning in words. In the pull request's Accessibility section, give each check a row in a
`Check | Result | Evidence` table: Pass, Fail or Blocked, with the test or command, tool and
version used, or why it could not run. Keep unrun checks as Blocked, including assistive
technology nobody used. A historical run that CI does not repeat is Blocked with its date,
not Pass. Say what each check covers and does not.

## Reporting a barrier

[Open an issue](https://github.com/ikigai-rs/ikigai-log/issues/new?labels=accessibility) with
the `accessibility` label (the link sets it when GitHub lets you add labels; otherwise a
maintainer adds it): what you were doing, what happened, and the host, terminal and any
assistive technology you used, if you are comfortable sharing them. Anything security-sensitive
goes through [private vulnerability reporting](https://github.com/ikigai-rs/ikigai-log/security/advisories/new).
**We acknowledge a report within 7 days**, and promise nothing further.

## Change history

| Date | Change |
|---|---|
| 2026-10-31 | First version. |
| 2026-11-02 | Control characters in values are escaped; the rule and its test are listed. |
| 2026-11-02 | Errors show quoted input escaped, bidirectional format characters included. |
| 2026-11-02 | The verify report, every finding and every error show the names they repeat escaped. |
| 2026-11-02 | Log lines escape bidirectional formatting characters; the limitation row is removed. |
| 2026-11-12 | Record current format-test results and blocked accessibility checks with evidence and scope. |
| 2026-11-21 | The tool-call line, its error text and its test row are listed. |
| 2026-12-11 | The verify report says `UNCHECKED`/`unchecked` for what could not be read, apart from `BROKEN`; its test row is listed. |
| 2026-12-11 | A link reads `unchecked` only when an unreadable file could fill its gap; a deletion beside any other unreadable path still reads `BROKEN`. |
| 2027-01-01 | Describe retention failures, continued logging and the cut marker in parse errors. |
| 2027-01-01 | Heartbeat lines (ledger #5051) are listed with their test row. |
| 2027-01-01 | Heartbeat: the schedule line is listed, and sleep is said to leave no gap in the tick count, so a reader compares the times too (ledger #5051, round 2). |
