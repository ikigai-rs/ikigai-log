# Design: a `wait=` column on the door line, slot queueing apart from `dur`

Ledger #4721. Status: **design for decision; nothing built here but a probe.** From a
collaborator's report on layer entry `urn:layer:talk-chris:entry:01m8y8pe42000000000004f`
(seq 143), as restated in the item. Read against ikigai-store `main` at `38a05c8` and
ikigai-gonk `main` at `f7ee457`. Neither repository is changed by this note.

## The problem, reproduced

A door writes one `log:Access` line per request, and its `dur=` is the whole request
(`src/access.rs`). When the store's evaluation slots are full, a read waits for one first.
ikigai-store `src/budget.rs`, `on_its_own_thread`, starts its clock at line 1512, reserves a
slot at 1517 (`Evaluations::reserve`, which blocks on a condition variable until a slot the
caller may use comes free or its budget runs out) and only then starts the evaluation. The
wait counts against the caller's budget (line 1525), and nothing returned says how long it
was: `EvaluationBudget::run` and the store's doors answer the evaluation's value and nothing
else. gonk's door times the whole of `inner.invoke(inv)` (`src/access.rs`, `Timed`, lines
580 and 595), so its `dur=` includes every wait.

`tests/probe_4721_access_wait.rs`, `a_slot_wait_is_inside_the_callers_time_and_unreported`,
shows it with the real `ikigai_store::budget::EvaluationBudget` (0.7.1): one slot, a first
read holding it for 400 ms, and a second read timed the way a door times a request. The
second call took about 400 ms, its own work under a microsecond, and its result has no field
for the difference:

```
dur=400.800808ms worked=169ns unreported wait≈400.800639ms
```

So the claim holds: an overloaded store and a slow query write the same `dur=`.

## 1. Where the wait is measured

**In ikigai-store, around admission, and nowhere else.** The store is the only party that
knows a read waited for a slot rather than ran, and it already holds the instant it started
(`started` in `on_its_own_thread`). Admission returns how long the evaluation waited before
its work began:

- **A read:** from `started` to the moment `Evaluations::reserve` takes a slot. `reserve`
  says whether it blocked at all (its first look found what the caller may use full). A read
  that got a slot on its first look waited **0**, even though the checks took microseconds.
  A read that blocked waited the elapsed time **rounded up** to the next millisecond, so a
  read that queued is never reported as `0`.
- **A read refused for want of a slot** (`no_slot`, `Error::Unavailable`) waited its whole
  budget, and says so. That line, `outcome=unavailable wait=5000`, is exactly the overload
  signature an operator is looking for. A refusal *at once* because the cap is full of
  overdue work (`at_the_cap`) waited 0.
- **An update:** from `started` until it holds the store's write lock (`WriteLock::lock_for`,
  the point the `writing` flag is set), measured on the writer thread and carried back with
  the job's result. An update waits in the writer's queue, not for a read slot, but for an
  operator the question is the same: was this time spent queued behind other work, or
  working? Both are reported under one column. An update refused while still queued
  (`Error::Timeout`) waited its whole budget.

`wait` is **not** time spent in the kernel, the network or a door. It is the store's
queueing, and only that.

**One request, several reads: the sum.** A ledger page makes several store reads, and the
request's `wait=` is the sum of their waits. Why a sum rather than the longest wait or the
wall-clock union of the waits:

- **For sequential reads it is exactly the queued part of `dur`.** Reads issued one after
  another queue one after another, so `dur − wait` is the time the request spent not
  queueing. gonk's hub is not a scheduled kernel (gonk `src/budget.rs` says so where it
  relies on it), so every gonk request is this case.
- **It needs no shared clock.** Each read measures its own wait on its own monotonic clock,
  and the sum needs nothing else. A union of intervals would need every read's start and end
  on one timeline, which a read on a mounted remote kernel does not share.
- **The longest wait hides the many-reads case.** Ten reads that each waited 40 ms are an
  overloaded store, and the longest wait (40) says much less than the sum (400).

The cost of a sum: when reads run concurrently (`fan_out` on a scheduled kernel), their waits
overlap in wall time and `wait` can exceed `dur`. Then it measures how much queueing the
request met, not how much of `dur` it explains. That is documented on the term, and the line
never claims `wait ≤ dur`.

A cached answer took no slot, so it adds nothing, which is right: nothing waited.

## 2. How it reaches the door

**Decision: a trace note, read by the per-request tracer.** The store's endpoints already
hold the `Invocation` of every evaluation they run (every call to the crate-private
`DurableStore::evaluate` is made with `inv.capability` in hand), and core already gives an
endpoint a per-request channel to whoever is observing the request:
`Invocation::trace_note(key, value)`. A note reaches the tracer the door handed
`Kernel::issue_traced`, from any depth, and costs nothing when the request is not traced
(it returns before recording). So the store notes `wait=<ms>` on every evaluation that went
through admission, and the door sums the notes its tracer receives. No kernel concept is
added.

`tests/probe_4721_access_wait.rs` checks the mechanics with the real kernel:

- `a_trace_note_reaches_the_per_request_tracer_from_every_sub_request`: a page making two
  reads, each noting a wait (7 and 5), issued with `issue_traced`. The door's tracer
  receives both notes, two levels below the door, and sums them to 12.
- `a_wait_note_lands_on_the_resolution_line_undeclared_today`: with `AccessLog::tracer_for`
  as the tracer, each read's own `log:Resolution` line carries its `wait=` column with no
  change to `LogTracer` (a note's key is its column). The vocabulary has no term for `wait`
  yet, so today the transreptor flags it as `log:undeclaredKey`. Point 3 adds the term.

That second point is a benefit of this path that the alternatives lack: a host that writes
resolution lines sees **which** read waited, and the door line gives the total.

**The alternatives, and why not:**

| Option | Why not |
|---|---|
| A field on the answer's metadata | A cached answer would replay a wait that never happened again. And a store read's answer goes to the page that issued it, not to the door, so every endpoint between would have to forward it by hand. |
| A per-request accumulator in the run (`IssueContext`, inherited by every sub-request like the retry pool and the byte pool) | It works for every door, traced or not, but it is a new kernel concept and a fourth repository: an ikigai-core release that every host would take with the next core cascade. Keep it in reserve in case a second consumer needs a per-run accumulator. |
| A process-wide or per-caller counter in the store | It cannot say which request waited. |

**How the two doors adopt it.**

- **A door that issues traced** (the shape `AccessLog::tracer_for` documents): it hands the
  kernel a tracer that sums `wait` notes and forwards each event to its log tracer, then
  writes the total. ikigai-log ships that tracer (point 3).
- **gonk does not trace** (gonk `src/access.rs`, module docs: none of the three transport
  crates offers a seam to issue a request through `issue_traced`). And it has two kernels
  on every request: each door kernel forwards to the hub through `Forward` (gonk
  `src/doors.rs`, line 271, `self.hub.issue(…)`), and the store is bound in the hub. So in
  gonk:
  1. `Forward` issues the hub with `issue_traced` and a summing tracer that writes nothing
     (`issue_body_with` with `BodyIssue::traced` for `invoke_body`), and adds the sum to
     the request's tally.
  2. The tally reaches `Timed`, which writes the line, through a `tokio::task_local!`
     scope that `Timed` opens around `inner.invoke(inv)`. This is how gonk already carries
     an anonymous run's budget from a door to the store (gonk `src/budget.rs`, `RUN_BUDGET`
     and `within_run`), and it is sound for the reason given there: the kernel issues a
     sub-request on the task that issued it, and the hub is not scheduled. Both kernels'
     sub-requests are in that task, so one request's reads add to one tally, an HTTP
     page's several hub forwards included.

  Tracing the hub forward makes the kernel build a `TraceEvent` per hub resolution inside a
  door request. This crate measured the kernel's half at about 60 ns a resolution
  (`src/tracer.rs`, 566 ns untraced, 628 ns with a tracer that discards every event). gonk's
  build item re-measures it with `examples/access-cost.rs` on the cheapest read (a cached
  `urn:iki:ledger:items` over the socket door, 4.6 µs today) before it lands.

## 3. The field

| | |
|---|---|
| Column | `wait=`, written right after `dur=`, so the two read together. |
| Unit | Whole milliseconds, the same as `dur=`. |
| Property | `log:waitMs`, `log:keyName "wait"`, `rdfs:domain log:Entry`, `rdfs:range xsd:integer`, the same shape as `log:durationMs`. |
| On `log:Access` | The sum over the request's evaluations, written whenever the door measured and **at least one evaluation reported**. |
| On `log:Resolution` | The store's own note for that one evaluation. It needs no `LogTracer` change. |

**Absent versus `wait=0`.** The store notes on every evaluation that went through admission,
`wait=0` included, so the tally knows whether anything reported:

- `wait=0`: the request made at least one store evaluation, and none of them queued.
  The store was not the bottleneck.
- `wait=` absent: there is no measurement. The request made no evaluation (a cache hit, a
  page that read nothing from the store), the door does not measure, or the store is older
  than the release that notes. An absent column states nothing, as an absent `dur=` already
  does on a denial (`src/tracer.rs`).

If the door wrote `wait=0` whenever it measured, a host on an older store would claim
"nothing waited" for every request. That is why `0` comes only from a report.

**PROV-O.** None. PROV-O has no term for a duration or a queue, so `log:waitMs` is a plain
data property of the entry, as `log:durationMs` is. The line's timestamp stays the door's
arrival (`prov:startedAtTime` of the request), because waiting is part of the request's
activity and not a separate one. Modeling each wait as its own `prov:Activity` would need a
skolemized node per evaluation, and the `log:Resolution` lines already are those activities
when a host writes them. The transreptor needs no code change: the key table is data.

**The library surface in ikigai-log**, all additive:

- `pub const WAIT_KEY: &str = "wait"`: the column and the note key, one spelling, as core's
  `*_NOTE` constants are their columns.
- `Access::wait_ms(u64)`: the builder, beside `duration_ms`.
- `WaitTally`: a `Tracer` that sums the `wait` notes it is handed, and whether any arrived.
  `WaitTally::new()` sums only (gonk's hub forward). `WaitTally::around(inner)` also forwards
  every event to `inner`, so a door that logs resolutions wraps `AccessLog::tracer_for`'s
  tracer in it. `waited_ms() -> Option<u64>` is `None` when nothing reported, which maps
  straight onto absent versus `0`. A value that does not parse as a whole number is not
  added, never guessed.

**Accessibility.** The new column is a whole number in a fixed key, the same shape as `dur=`,
next to it on the line, so a screen reader moving through the line and `grep` both meet it
in one place (`grep -E ' wait=[0-9]{4,}'` finds requests that queued a second or more). No
new text, error or sentence is added. The build item adds `wait=` to ACCESSIBILITY.md's
description of the door line.

## 4. Release order

Every change is additive, so each is a PATCH release on its 0.x line:

1. **ikigai-log 0.15.1**: the `log:waitMs` term, `WAIT_KEY`, `Access::wait_ms` and
   `WaitTally`, with `owl:versionInfo "0.15.1"` and the `/ns/log` redeploy after release.
   It goes **first**, so that when a host traces, the store's note never lands as an
   undeclared column. It depends on nothing new.
2. **ikigai-store 0.7.2**: measure the wait and note it. It needs no ikigai-log dependency:
   its own `pub const WAIT_NOTE: &str = "wait"` is pinned equal to `ikigai_log::WAIT_KEY`
   by a test in ikigai-log (which already has ikigai-store as a dev-dependency for the
   probe). Off the trace path it changes nothing, so it can follow at any time.
3. **ikigai-gonk**: last, because it consumes both. ⚠ **gonk is not on the core 0.5 line
   yet** (gonk `main`: ikigai-core 0.4.3, ikigai-log 0.13.0, ikigai-store 0.6.4), and both
   releases above are on core 0.5. So gonk's item waits for gonk's move to ikigai-core 0.5,
   or the hub asks for backports (ikigai-log 0.13.x and ikigai-store 0.6.x patch releases
   on core 0.4). Recommended: wait for the move, not backport. Two lines of the same change
   would double the work for one consumer.

An `EvaluationBudget` consumer (intray's `rd match=`) runs evaluations with no `Invocation` in
hand, so the store's item leaves it alone. If one wants its waits on the door line, an
additive `EvaluationBudget::run_noted(&Invocation, …)` is its own follow-up.

## 5. The items to file

Drafted for the hub to file, one per repository, in release order.

### ikigai-log: the `wait=` column and `log:waitMs` (ledger #4721 build, 1 of 3)

Repositories: `ikigai-rs/ikigai-log`. Design: `docs/design/access-wait.md` (ledger #4721).

Add to the door line a `wait=` column: the milliseconds a request's store evaluations
spent queued before they ran, summed, apart from `dur=`.

- Vocabulary: `log:waitMs`, `log:keyName "wait"`, domain `log:Entry`, range `xsd:integer`,
  with a comment saying it sums each evaluation's queueing, can exceed `durationMs` when
  evaluations ran concurrently, and is absent when nothing reported. Mention it in
  `log:Access`'s comment. Bump `owl:versionInfo` to 0.15.1, and redeploy `/ns/log` after
  release.
- `pub const WAIT_KEY: &str = "wait"`; `Access::wait_ms(u64)`, written right after `dur=`.
- `WaitTally` (`new`, `around(inner)`, `waited_ms() -> Option<u64>`), a `Tracer` summing
  `WAIT_KEY` notes. `None` means no note arrived. A value that does not parse as a whole
  number is not added.
- Tests: the column round-trips and transrepts to `log:waitMs` as an integer. `wait=0` is
  written when a tally reported zeros, and the column is absent when nothing reported. A
  tally sums notes from sub-requests at any depth through `issue_traced`, and `around`
  still writes every resolution line. Pin `ikigai_store::budget::WAIT_NOTE == WAIT_KEY`
  once ikigai-store 0.7.2 is out (until then, the probe's literal `"wait"`).
- Docs: the `access.rs` module docs, README's door-line section, ACCESSIBILITY.md's door-line
  description, CHANGELOG. Release 0.15.1.

Done when 0.15.1 is published, `/ns/log` serves 0.15.1, and `cargo test` covers the above.

### ikigai-store: measure and note an evaluation's wait (ledger #4721 build, 2 of 3)

Repositories: `ikigai-rs/ikigai-store`. Design: ikigai-log `docs/design/access-wait.md`
(ledger #4721). After ikigai-log 0.15.1.

Report how long each evaluation waited before its work began, as the trace note
`wait=<ms>` on the invocation that asked for it.

- `budget.rs`: `Evaluations::reserve` reports whether it blocked. `on_its_own_thread` (and
  `run`) hand back the wait with the result, the result being `Ok` or `Err`. For a read, the
  wait runs from `started` to the slot, **0** if it got one on its first look, otherwise
  rounded **up** to whole milliseconds. A read refused for want of a slot (`no_slot`) waited
  its budget, and one refused at once at the cap waited 0. For an update, the wait runs until
  `WriteLock::lock_for`, measured on the writer thread and carried back with the job, and an
  update refused while queued (`Error::Timeout`) waited its budget.
- `DurableStore::evaluate` takes the `Invocation` instead of its capability (crate-private)
  and calls `inv.trace_note(WAIT_NOTE, ms)` for every evaluation that went through
  admission. `pub const WAIT_NOTE: &str = "wait"`.
- No change off the trace path. `EvaluationBudget::run` is unchanged.
- Tests: with one slot held, a second read's note is about the hold time and its work is not
  counted. A read that did not queue notes `wait=0`. A `no_slot` refusal notes its budget. An
  update queued behind another notes its queue time. An untraced request records nothing.
  Through `Kernel::issue_traced`, the notes of a two-read request reach one tracer.
- Docs: the `budget` module docs, CHANGELOG. Release 0.7.2.

Done when 0.7.2 is published with those tests green.

### ikigai-gonk: `wait=` on gonk's door lines (ledger #4721 build, 3 of 3)

Repositories: `ikigai-rs/ikigai-gonk`. Design: ikigai-log `docs/design/access-wait.md`
(ledger #4721). After ikigai-log 0.15.1 and ikigai-store 0.7.2, **and after gonk is on
ikigai-core 0.5** (it is on 0.4.3 today). If that move is not coming, ask the hub for
backports first.

Write `wait=` on every door line whose request made a store evaluation.

- `access.rs`: a `tokio::task_local!` tally (as `budget.rs` carries `RUN_BUDGET`). `Timed`
  opens a fresh tally around `inner.invoke` / `inner.invoke_body` at depth 0 and passes
  `waited_ms()` to `Access::wait_ms` when it is `Some`.
- `doors.rs`: `Forward` issues the hub with `issue_traced` (and `issue_body_with` with
  `BodyIssue::traced` for bodies), with an `ikigai_log::WaitTally::new()`, and adds its
  total to the task's tally when one is open.
- Measure first: `examples/access-cost.rs`, log on and off, on the cheapest socket read and
  a 50-item ledger page. Record the numbers in the PR. If the cached socket read costs
  more than a microsecond more, say so and ask before landing.
- Tests: an HTTP page that makes two hub reads while the store's one caller slot is held
  writes one door line whose `wait` covers the hold and whose `dur` is at least it. A cached
  read writes no `wait=`. A read that did not queue writes `wait=0`. The socket and QUIC
  doors write it too.
- Docs: the table in `access.rs`'s module docs (`wait`: milliseconds the request's store
  evaluations queued, summed). Release as a PATCH.

Done when gonk's door lines carry `wait=` on a store-bound request, with the measurement in
the PR.
