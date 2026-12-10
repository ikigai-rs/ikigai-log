# ikigai-log

The line grammar and RDF vocabulary of the ikigai log — the system's time axis.

A log entry is one line:

```
2026-08-23T09:14:22.031Z log:Resolution urn:calendar:today worker=ikigai-sched-2 span=7 dur=12
```

`<ISO-8601 Z> <class CURIE> <subject IRI> key=value…`, greppable three ways (by
class, by subject, by time prefix), and transrepted mechanically into a
PROV-O-aligned graph: each line becomes a skolemized `urn:log:{segment}:{seq}`
typed by its class, with `prov:startedAtTime` and one predicate per key.

A segment is self-describing without being opaque:

```
# ikigai-log v1
@prefix log:  <https://ikigai-rs.dev/ns/log#> .
@prefix prov: <http://www.w3.org/ns/prov#> .
@name     urn:log:bug:daemon:2026-08-23T09-00-00Z
@instance urn:ikigai:instance:bug:daemon
@level    log:info
@started  2026-08-23T09:00:00.000Z
@prev     sha256:6f1a…

2026-08-23T09:00:00.000Z log:ProcessStart urn:ikigai:instance:bug:daemon seq=1 pid=64213
2026-08-23T09:14:22.031Z log:Message urn:agent:calendar seq=2 msg="sync started"
#seal 1-2 sha256:4c1e… Ed25519:MEUCIQD…
```

`@prev` names the **previous segment's final seal**, so the chain crosses the
rotation boundary; `genesis` is written explicitly for the first segment of a
chain, never left absent, so a missing `@prev` is unambiguously an error rather
than an ambiguous "maybe first".

## The mapping is data

A positional mapping (`key` → `log:{key}`, value → string literal) cannot work:
`urn:calendar:today` has to become an IRI and `parent=3` has to become a graph
edge, or no entry joins to any other entry and the analysis story — CONSTRUCT
over the log, findings emitted as triples the way SHACL emits violations — dies
at the first line. So a term table is needed, and it lives in
[`src/vocabulary.ttl`](src/vocabulary.ttl):

* `log:keyName` binds a line's bare `key=` column to a property, and that
  property's `rdfs:range` decides what the value becomes;
* `log:subjectPredicate` refines the subject column per class;
* `log:minLevel` per class and `log:rank` per level make the verbosity dial one
  integer comparison over the graph.

A module introduces its own entry types with `rdfs:subClassOf` plus its own
bindings, loads them with `Vocabulary::extend`, and nothing here changes.

## What is PROV and what is ours

Straight PROV where PROV says exactly what we mean: `prov:Activity` for an entry,
`prov:Bundle` for a segment (PROV's own word for a named set of provenance
descriptions, which is what a segment's named graph is), `prov:SoftwareAgent` for
the writing process, `prov:startedAtTime`, `prov:wasAssociatedWith`,
`prov:wasDerivedFrom`. A `log:` sub-property where ours is narrower —
`log:resolved ⊂ prov:used`, `log:invoked ⊂ prov:wasInformedBy` — so a PROV reader
still gets the fact and we still get the precision. An extension where PROV has
nothing: `log:capability` above all, the authority an entry ran under, which is a
large part of why this log is worth more than a trace.

The vocabulary is self-contained under `https://ikigai-rs.dev/ns/log#` (the `sig:`
precedent), so nothing here waits on a deploy of core's `/ns`. The file is published
on its own at <https://ikigai-rs.dev/ns/log>: its `owl:versionInfo` is the crate
version (test-pinned), and it is redeployed by hand after each release that changes it.

## Born structured — there is no parse step

This is the claim worth leading with, because it is where log platforms spend
their money. An ikigai entry is written as columns and read as columns: no regex
layer, no grok pattern, no ingest pipeline reconstructing the fields a program
already had and threw away. `key=value` in the file IS the term table's key, and
the table is [`src/vocabulary.ttl`](src/vocabulary.ttl), so the same line is
`grep`-able as text and CONSTRUCT-able as a graph with nothing in between.

```
$ ikigai 'urn:log:write?class=log:Resolution&subject=urn:calendar:today&fields=span=7 dur=12'
urn:log:bug:serve:2026-08-23T09-00-00Z:41
```

The `fields` argument is a line's own **tail syntax**, scanned by the same code
that reads it back out of the file — one grammar, not two, so quoting, escaping
and repeated keys behave identically in both directions. Prose goes in `msg=`, or
arrives as the piped `content` (`… | urn:log:write`) — both declared, so the door a
pipeline uses is one the manifold shows.

The door is narrower than the grammar, on purpose. **A caller cannot speak for
anyone**, so `urn:log:write` refuses, with `InvalidArgument`:

* the columns the log writes itself — `seq` (the writer's numbering), `principal`
  (the host's: minted into the capability at its door, or named through
  `Principal::new` and a per-tenant tracer), `cap`, `denied` and `failed` (the
  kernel's: the authority a resolution held, the scope a refusal lacked, the kind
  of error an invocation that ran returned), and `pid`, `configured` and `next` (the writer's markers'). The list
  is `RESERVED_COLUMNS`. A tenant that could write `principal=` could attribute
  its entries to another tenant, with a `prov:Delegation` in the graph to prove
  it. The entry IS attributed, from the capability the write ran under: a door that
  minted `urn:cap:principal:<iri>` gets `principal=` on what its caller wrote, by
  the same rule the tracer reads (`principal_of`). So is every other entry an
  endpoint here writes on a caller's behalf: `urn:log:config`'s
  `log:LevelChange`, `log:ConfigChange` and `log:LevelChangeRejected`, and an
  endpoint's own `log:CapabilityDenied` (only a detached or shimmed call reaches
  that gate; under a kernel the floor refuses first and the tracer attributes it);
* every **always-land class** — `log:ProcessStart`/`Stop`, `log:Rotation`,
  `log:LevelChange`/`ConfigChange`, `log:Swap`, `log:Seal`, `log:ChainBroken`,
  `log:Dropped`, `log:CapabilityDenied` (and its `log:EndpointDenied`), and a
  module's subclass of any of them.
  Those are the markers verify and the cache believe: a forged stop is what makes
  a segment read as finished, a forged level change is what explains a gap;
* a class or subject RDF would not accept (`urn:x:{a}`), which the line grammar
  would. A segment that holds one anyway still transrepts: the entry degrades to
  a literal, flagged `log:unreadableIri`, instead of taking the whole segment's
  graph down.

The IRI a write returns names the segment the entry **landed** in, even when the
write rolled the segment over before it returned.

**A blank argument is a mistake, not an omission.** On every endpoint here, a
named argument stated with nothing in it (`directory=`, `since=   `) is refused
with `InvalidArgument` naming it, never read as if it had not been stated. An
empty shell variable interpolated into `directory=` would otherwise become a
default, another input's value, or a `MissingArgument` that names a list instead
of the one argument that was wrong. The exception is `content`: the engine sends
an empty `content` for a `sink` that carries no body, so for that argument empty
is how "no body" arrives.

## Queryable across segments — and the segment IS the named graph

This is the release where "CONSTRUCT over the log" stops being a property of the
format and becomes a thing you can do.

A segment resolves to Turtle **at its own IRI**:

```
$ ikigai 'urn:log:segments'
urn:log:bug:daemon:2025-08-22T00-00-00Z
urn:log:bug:daemon:2025-08-23T00-00-00Z

$ ikigai 'urn:log:bug:daemon:2025-08-22T00-00-00Z'
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix sig: <https://ikigai-rs.dev/ns/sign#> .
@prefix log: <https://ikigai-rs.dev/ns/log#> .
@prefix prov: <http://www.w3.org/ns/prov#> .
<urn:log:bug:daemon:2025-08-22T00-00-00Z> a log:Segment ;
    log:level log:info ;
    prov:startedAtTime "2025-08-22T00:00:00.000Z"^^xsd:dateTime ;
    prov:wasAttributedTo <urn:ikigai:instance:bug:daemon> ;
    log:prevSeal "genesis" .
<urn:ikigai:instance:bug:daemon> a log:Instance , prov:SoftwareAgent .
<urn:log:bug:daemon:2025-08-22T00-00-00Z:1> a log:ProcessStart ;
    log:segment <urn:log:bug:daemon:2025-08-22T00-00-00Z> ;
    prov:startedAtTime "2025-08-22T00:00:00.000Z"^^xsd:dateTime ;
    prov:wasAssociatedWith <urn:ikigai:instance:bug:daemon> ;
    log:subject <urn:ikigai:instance:bug:daemon> ;
    log:sequence 1 ;
    log:processId 74210 .
```

**That is the whole named-graph story.** `urn:sparql:*` already resolves each
`graph=` source through the kernel and loads it as a named graph *named by the
URI it dereferenced* — so a segment that resolves to Turtle at its own IRI is a
named graph, with no N-Quads, no TriG and no union machinery anywhere. Listing
two of them is cross-segment analysis:

```
$ ikigai 'urn:sparql:select?as=text/csv&graph=urn:log:bug:daemon:2025-08-22T00-00-00Z,urn:log:bug:daemon:2025-08-23T00-00-00Z' <<'SPARQL'
PREFIX log:  <https://ikigai-rs.dev/ns/log#>
PREFIX prov: <http://www.w3.org/ns/prov#>
SELECT ?when ?resource ?cap ?segment WHERE {
  GRAPH ?segment {
    ?e a log:CapabilityDenied ;
       prov:startedAtTime ?when ;
       log:subject ?resource ;
       log:capability ?cap .
  }
} ORDER BY ?when
SPARQL

when,resource,cap,segment
2025-08-22T01:00:00Z,urn:calendar:today,urn:cap:personal:calendar,urn:log:bug:daemon:2025-08-22T00-00-00Z
2025-08-23T01:00:00Z,urn:calendar:today,urn:cap:personal:calendar,urn:log:bug:daemon:2025-08-23T00-00-00Z
```

"Which capability was refused, for what resource, over which days" is a question
a text log cannot answer without a parser, a schema and a pipeline. Here there is
no parse step: the events were **born structured**, `?segment` came from the IRI
the query resolved, and `?when` is a real `xsd:dateTime` because `prov:started
AtTime` says so. Golden threads come with it — `urn:sparql:*` records each
graph's thread, so a cached analysis dies when a segment it read changes. That is
the design's "alerting = golden threads" line, working through machinery that
already shipped.

### The mapping, in six rules

* the header becomes a `log:Segment` with its level, start and `log:prevSeal`;
* each entry becomes `{segment}:{seq}`, typed by its class — **skolemized, never
  a blank node**, because a blank node in a log is a fact you cannot cite;
* the subject column emits **twice**: `log:subject` always, plus the class's
  declared `log:subjectPredicate` where there is one. Two triples, both true, no
  reasoner required;
* each key becomes the property `log:keyName` binds it to, typed by that
  property's `rdfs:range` — an XSD datatype makes a typed literal, any other
  range makes an **IRI**, which is what lets `cap=urn:cap:fs:read` join to
  anything;
* a key no property claims lands as `logkey:{key}` (`LOG_KEY_NS`,
  `https://ikigai-rs.dev/ns/log/key#`) with a plain literal **and** a
  `log:undeclaredKey` flag — lossless, never guessed, and measurable. The
  fallback has a namespace of its own so that a column named like a declared
  property (`resolved=`, `segment=`) is never read as that property and typed
  into its family. Before 0.5 it was `log:{key}`. A segment is text and is
  transrepted on every read, so an old segment re-read here gets the new IRI;
  only Turtle already exported or loaded into a store keeps the old one, and the
  flag, unchanged, is how a query over both copes: `?e log:undeclaredKey ?k`
  names each one, and its value sits on `logkey:{k}` or, in an old graph,
  `log:{k}`;
* `log:invoked` (parent → child) is materialized from `parent=`/`span=` where
  both lines sit in one segment **and one process run** — spans restart with the
  process, so the join is scoped between `log:ProcessStart` markers. Where it
  does not resolve the literal stays and no edge is invented.
* **no `rdfs:domain` types an entry into a family it is not in.** A domain is an
  inference, not a constraint: `span=` declared on `log:Resolution` made a
  reasoner conclude every refusal carrying it was a resolution. Columns that ride
  on more than one family declare `log:Entry`, or no domain at all, and a test
  runs the RDFS domain and range inference over what the tracer, the writer and
  `urn:log:config` actually write and refuses any type it would add that is false.

`log:segment` lands on every entry too. Not as the mechanism — as insurance:
`urn:rdf:union` is triple-only and loses graph names, so this is what keeps a
triple self-identifying if it is ever flattened, and it lets a query written
against a union keep working on a single segment.

A `#seal` line becomes a `log:Seal` node carrying `sig:contentHash`,
`sig:algorithm` and `sig:value` — `ikigai-sign`'s own terms, and the digest in
the same **tagged** `sha256:<hex>` form that crate writes, because sharing a
predicate while writing two spellings of one value means the two never join in a
query. The **transreptor** verifies nothing: reading must not depend on trusting,
so a graph of a tampered segment is still a faithful graph *of* a tampered
segment. Verification is `urn:log:verify`, below, and it is a separate act.

### What it costs, measured

Transreption is **O(segment)** — every line is parsed on every read. Over a
5,001-entry / 590 KB segment (debug build; read the ratios):

| read | cost |
|---|---|
| whole segment, live | 196 ms |
| `since=` the last 1% | 1.4 ms |
| `from_seq=` the last 1% | 33 ms |
| finished segment, from cache | 40 µs |

Two things follow, and both are honest rather than flattering. **A finished
segment caches and a live one does not**: a segment whose last entry is
`log:ProcessStop` *or `log:Rotation`*, sealed, with nothing after it, will never
be appended to, so it is cacheable under a golden thread on its file (a marker
followed by more entries, or by no seal, is not how the writer ends a segment,
and caching it would be the one mistake a reader cannot take back); anything else — this process's open
segment, or one whose process died — stays live, because caching a live tail
would be a lie about the one fact a reader came for, and a watcher cutting a
thread per appended entry is thrash rather than freshness.

Both markers matter, and the second one is the one that pays. A daemon writes one
`log:ProcessStop` in its life and a `log:Rotation` every day, so **the rotated
segment is the common case for analysis** — and a reader that recognized only the
stop marker would treat every one of them as a live tail forever. Measured over a
585 KB / 5,002-entry rotated segment: **133 ms** to transrept, which is what an
uncached read pays *every time*, against **29 µs** served from cache. ~4,600×,
and nothing but an explicit assertion notices, because expiry is not something a
test about the graph can see.

**And `since=`/`until=` are 20× cheaper than
`from_seq=`/`to_seq=`**, because the timestamp column is fixed-width UTC and
therefore sorts lexically — the same property that makes `grep '^2026-08-23T09:'`
a query — so a line outside a time window is skipped before it is tokenized at
all. Narrow by time where you can.

The hot window is queryable. A year is not: cold segments are files, hydrated on
demand, and this README will not pretend otherwise.


## Tamper-evident across rotations — four layers, or none

A partial chain is worse than none, because it *looks* verifiable. So all four
layers landed together.

**1. A per-entry hash chain, in memory.** `h₀ = sha256(the canonical header)`,
then `hᵢ = sha256(hᵢ₋₁ ‖ "\n" ‖ the line)`, with `hᵢ₋₁` entering as the tagged
ASCII string it is written as. **Nothing per line lands on disk** — a hash column
on every entry is exactly the noise that would wreck `grep`, which is a
first-order requirement of this format. The chain is recomputed on read.

**2. Signed checkpoints, every N entries *or* T milliseconds** (1,000 / 60 s by
default). A `#seal first-last <hash> [<alg>:<base64>]` line reads as a comment to
anything that does not know the format and greps as `^#seal` to anything that
does. Tampering then localizes to *between seal K and seal K+1* — and that
localization is the product, not the detection. The time bound is not optional:
N alone leaves a merely quiet log unsealed for days, and the unsealed tail is
what an attacker rewrites for free.

Signing is a **seam**, not a key: `SealSigner` is handed the tagged chain hash
and returns a signature, so a host wires it to `urn:sign:sign` over
`key=urn:file:…` today and `key=urn:secret:…` or a Secure Enclave slot tomorrow
with no change here. This crate holds no key material. **An unsigned seal still
localizes tampering**, so a log written without a key chains and seals anyway.

**3. ★ The chain spans rotations.** `@prev` carries the predecessor's final seal.
This is the layer that is easy to skip and expensive to skip: if each file chains
from scratch, rotation is a **seam at which a whole segment can be deleted and a
replacement forged**, and every other check still passes. Segment ordering falls
out of it for free — the chain is a linked list, not a sorted directory. It spans
process restarts too: a writer opening on a file destination finds the **tail of
its own instance's chain** — the segment no other segment's `@prev` names — and
chains from its head. By the links, not by the newest name: a clock stepped back
across a restart (NTP, a VM restore) used to name the new segment before its
predecessor, the next restart chained from the wrong one, and an untouched log
verified `BROKEN`. Name order is the fallback only where the links do not form one
chain, and a restart now clamps its stamp the way a rotation does, so a successor
never sorts before the segment it follows.

**4. Rotation is verify + seal + validate, one operation.** The open segment gets
a `log:Rotation` entry naming its successor and a final seal; the successor opens
chained to that seal; and the pair is verified. Where it does not verify, a
`log:ChainBroken` **entry** lands in the successor — not an exception, because an
exception would be caught by whatever was rotating and the fact would leave no
trace. Rotation is never fatal: a rotation that refused to complete because a
predecessor was tampered with would stop the log, which is exactly what a
tamperer wants. The same goes for a rotation that cannot open its successor:
everything that can make the successor fail (a level the vocabulary does not
define, a name RDF refuses, a directory that will not take a file) is checked
**before** the open segment is sealed, and a failure leaves it writing. The write
that triggered it still returns `Ok`, because the entry landed; the failure lands
once as `log:Error reason=rotation-failed` and is readable from
`LogHandle::rotation_error`. The residue is an I/O failure writing the first lines
of the file just created for the successor, which still closes the log, loudly.

```
$ ikigai 'urn:log:verify'
segment urn:log:bug:daemon:2026-08-22T00-00-00Z BROKEN entries=4012 seals=5 level=log:info prev=genesis signed=Ed25519 head=sha256:9ab7…
  BROKEN seal 3001-4012 states sha256:9ab7… but the entries hash to sha256:1d40… — the alteration is between sequence 3001 and 4012
segment urn:log:bug:daemon:2026-08-23T00-00-00Z OK entries=118 seals=1 level=log:info prev=sha256:9ab7… signed=Ed25519 head=sha256:22ce…
verified 2 segment(s), 1 broken
```

### Verify checks more than hashes

A hash chain is tamper-evident and **not omission-evident**: it proves nothing
was *altered* and cannot prove nothing was *left out*. Lowering the level is
legitimate, sanctioned omission — an attacker who can do it opens a hole the
chain then blesses as perfectly intact. So verification also checks that **every
gap is bracketed by an always-land marker**:

* two adjacent segments at different levels require a **sealed**
  `log:LevelChange` in one of them that records **that** change — its `from=` and
  `to=` must lead from one segment's level to the other's, in one step or
  several. A bracket about some other change explains nothing, and one in an
  unsealed tail is committed to no checkpoint, so anyone could have appended it;
* entry sequence numbers must be dense, because emission advances the counter
  only for entries actually written — a level-filtered entry consumes no sequence
  number, so **a jump means lines were removed, not filtered**;
* seal coverage must be contiguous from 1, so a deleted checkpoint is visible —
  and each seal's `first-last` must be the run of entries its hash actually
  covers. The range is in no hash and the signature covers only the hash, but
  every entry line states its own `seq=` and every line is chained, so the range
  is checked against the entries and never believed on its own: widening it is
  how an unsealed tail used to be made to look sealed;
* **nothing follows an orderly end.** The writer ends a segment by writing
  `log:ProcessStop` or `log:Rotation` and sealing it at once, so an entry past
  that marker, or a marker no seal covers, was appended afterwards, and it is
  `BROKEN` — whatever class the appended line claims to be;
* a rotation marker's `next=` must name the segment that follows. `@prev` catches
  a segment removed from the *middle* — the one after it still points at what
  should have been there — but nothing points forward at the **last** segment, so
  truncating a chain at its head would otherwise be free, and the head is the
  recent past.

### Segment read budgets

Segment Source reads (both raw log and Turtle), piped transreption, and piped
verification accept at most **16 MiB (16,777,216 bytes)** of segment input.
`urn:log:verify` over a directory **streams**: it reads one segment at a time, each
under that 16 MiB bound, verifies it, and drops its bytes before reading the next.
What crosses a rotation is the previous segment's report (name, head, level,
recorded level changes, named successor), so memory is one segment plus the report
being built, and the directory's total size is not bounded: a host that never
prunes can always verify. There is no time budget on the walk either; it is linear
in the bytes the host itself wrote. `segment=` reads the segment it names and its
predecessor in full, and only the header and last seal of every other segment, and
reports that one segment. These limits apply before parsing and window filtering.
Exceeding a limit returns `OverBudget`; no truncated segment or partial
verification verdict is returned. Exactly the limit is accepted. This is not a cap
on parsed output size.

Rotation's best-effort verification uses the same per-segment bound for each of
its two inputs. An unreadable or over-budget input is recorded as `log:ChainBroken`
in the successor, while rotation completes. These budgets do not change writer
rotation settings or limit the pure parsing/verification functions over strings
already held by their caller.


### File-backed bodies and a live tail

`Kernel::issue_body` reads a raw segment (`as=text/x-ikigai-log`) as a seekable
`Body::Replay`, with its exact byte length and a core `ContentId` validator.
A live replay holds the file identity and streams only the prefix whose length
was observed at preparation. Appends made before or during streaming belong to
the next snapshot. Replacement, removal, or truncation below the pinned length
fails with `Conflict`. A finished segment pins the full file version and also
fails on append. Raw reads validate UTF-8 and hash the pinned bytes before
returning, so a ranged read transfers only its requested suffix after that scan.

Hosts that buffer their open segment to avoid a conflict after writing an
access line can use `issue_body` for that segment and stream the returned replay
after logging access.

The default Turtle face also replays from the file, using the same triple emitter
and Oxigraph serializer as the bytes API. Its length and validator are measured
without collecting its output; it supports sequential replay. Finished segment
bodies cache without keeping the source text or Turtle in memory. The cache
holds the replay recipe: opening a cached Turtle body parses and serializes again.
The historical buffered-graph hot-cache measurements in this README do not apply
to collecting that replay. This trades graph recomputation for bounded memory;
raw range readers only read their requested suffix after the initial scan. Live
segment reads remain uncacheable by default.

The transreptor's body path accepts inline, reference and content-id arguments
through `Invocation::content_body` and declares `incremental`, so a kernel plan
passes streamed input directly to it. Line framing uses standard UTF-8 validation
and the existing log parsers. Input and output can both exceed the working memory
budget when records and deferred joins fit. Span joins, principals and seals have
bounded retained state; exceeding that state or a record's working bound ends
the stream with `OverBudget`, never a clean partial answer.

To preserve the **exact existing Turtle bytes**, including the conditional
`logkey:` prefix, a replay gets a prefix probe before emission. A one-shot input
instead defers triples until the first `logkey:` property or EOF. That deferred
prefix buffer is bounded too: a one-shot segment containing only declared keys
can exhaust it even though the same input fits as a replay. Supply a file-backed
replay, or spill through the host's facility before transreption, for large inputs
of that shape. No path collects the source text. Collecting a body remains subject
to core's separate run byte budget.

A host can opt into append cuts for its **own** open segment:

```rust,ignore
let weak = Arc::downgrade(&kernel);
handle.set_append_cutter(Some(Arc::new(move |thread| {
    if let Some(kernel) = weak.upgrade() {
        kernel.cut(thread);
    }
})));
```

Read that segment with `as=text/x-ikigai-log tail=true`. This raw snapshot is
cacheable under its `urn:file:{absolute path}` thread. Register a kernel cut
listener with that thread and the same read authority; after a cut, fetch a new
body and consume `replay.open_at(last_offset)`. Advance the offset only after a
successful range read. A rotation's final bytes name the successor with `next=`;
follow that segment with offset zero. Close and rotation cut the old tail, and
removing or replacing the hook cuts its former threads. Callbacks run outside the
log lock; filtered writes produce no cut. A live `tail=true` read without a hook,
or for another process's open segment, is refused. Files changed by other
processes still require a host file watcher. The ordinary live read policy is
unchanged, and `urn:log:verify` continues to collect under its existing bounds.


### What `urn:log:verify` proves, and what it cannot

Said plainly, because a verifier that implies more than it checks is worse than
none. Against an **unkeyed** reader of the files, an `OK` means:

* every entry line under a seal hashes to that seal's stated chain head, and the
  seal's range is the run of entries that hash covers;
* sequence numbers are dense and seal coverage is contiguous, so no line or seal
  was removed from the middle of a sealed run;
* each segment's `@prev` names the stated head of the segment before it, so a
  segment was not replaced or removed from the middle of a chain, and a
  rotation's `next=` names the segment after it, so a chain was not cut at a
  rotated head;
* nothing follows an orderly end, and every change of level between adjacent
  segments is recorded by a sealed bracket naming that change;
* every segment file in the directory was read — one it could not read is
  reported, not skipped;
* when the request names an `instance` and an expected head (`head=`, a seal hash
  published somewhere the operator does not solely control, or `entries=`, a
  stated length), the chain reaches it: some seal states that hash, and the
  segments hold at least that many entries. Without one, **link verification
  alone passes any valid prefix** of the chain, because a tail cut back to a seal
  reads as a crash (ledger #4510). The report then ends with an `expected OK|BROKEN`
  line and, when the head was not reached, `…, expected head not reached`.

What it does **not** establish:

* **The chain is unkeyed SHA-256.** Anyone who can write the files and knows the
  format can recompute every hash from an edit to the head and write matching
  seals — including `@prev` of every later segment. Tamper-evidence against that
  writer comes only from **signatures**, and seal signatures are **stated, not
  checked** here: `signed=` lists the algorithms the seals name, and checking one
  is `urn:sign:verify` with the public key, which this crate never resolves. An
  external anchor of the head (a signed or published seal) is the other answer:
  verify checks a chain against one it is given (`head=`), and nothing here
  makes or publishes one yet. See `docs/design/chain-head-anchoring.md`.
* **The level is verified as *recorded*, not as *authentic*.** A `log:LevelChange`
  brackets the gap and the chain proves that entry was not altered afterwards,
  but nothing stops whoever holds the writer from lowering the level and honestly
  recording that they did. A level MAC (`locked` mode) needs a key the
  application itself cannot hold, and that key does not exist yet.
* **A crashed tail cannot be told from an appended one.** Entries past the final
  seal of a segment that never ended are `noted`, because that is what a crash
  leaves — so the newest segment, or any segment whose process died, can be
  extended, or rewritten back to its last seal, without a `BROKEN`. The seal
  cadence (1,000 entries or 60 s by default) bounds how much. A cut back past a
  head published elsewhere is `BROKEN` when verify is given that head.
* **Deleting the oldest segments looks like retention.** The first segment
  listed is not checked against a predecessor that is not there, so removing
  history from the old end is invisible to the walk. (There is no retention or
  `log:Tombstone` yet to make it distinguishable.)
* **Comment lines are not chained.** A `#` line that is not a seal carries
  nothing into the graph and nothing into the hash, so one can be added or
  removed freely. A repeated header directive is not refused either; the header
  enters the chain as its parsed, canonical form, so a second `@level` that
  changes what the header SAYS breaks every seal, and one that restates it is
  noise.
* **A partial line is possible on a full disk.** Each entry is one `writeln` and
  one flush, not an atomic append, so ENOSPC mid-line can leave a fragment that
  the next line continues; verify then reports the damaged line.
* **`urn:log:transrept` has no capability gate.** It is a pure function of the
  bytes a caller already holds, and that is deliberate.

An unmarked end or an unsealed tail is reported as `noted`, not `BROKEN`. A
crashed process is not a tamperer, a file alone cannot tell the two apart, and a
verifier that cried wolf on every daemon restart would be a verifier nobody read.
The exception is the tail of a segment that **ended**: an orderly end is sealed
at once, so a tail after one is not what a crash leaves. (The one honest path to
it is a final seal that failed to write — a full disk at the last line — and that
is reported `BROKEN` too, because the forged ending looks exactly the same and is
the one a tamperer reaches for.)

A segment file whose header will not parse is reported as
`segment <path> BROKEN unreadable` in every walk. It belongs to no chain anyone
can name, and leaving it out would be the verifier vouching for what it could not
read.
`segment=` reads every other file's header only, so it reports a file with no
readable header but not one whose damage starts after its header; a walk over the
whole directory reports both.

## Files are the owner's

Segment and lock files are created **0600**: a segment carries principals,
capability scopes and whatever prose a caller wrote, and none of it is any other
local user's to read. They are created that way rather than chmod-ed afterwards,
so no window exists in which one is world-readable. Files an older version
created keep their mode, and the directory is the operator's — a host that wants
it closed says so.

## Attributed per process, not per machine

A segment belongs to one **process**, named by `@instance`, and that name is the
attribution key: two `ikigai serve` processes on one host are two logs, and "what
happened on this machine" is a union — which is already the model, so nothing has
to be invented to ask it.

Servers that were never given a name are the ordinary case, so a name is
self-assigned (`serve-64213`) rather than demanded, and a name that a live
process already holds is **disambiguated rather than refused** — a logging
subsystem that stopped the second server on the box would be the thing that went
wrong instead of the thing you consult about it. Contention is detected with an
advisory lock the OS releases when the process dies, so no crash strands a name;
and the disambiguation is recorded (`configured=` on `log:ProcessStart`), because
a header that quietly disagrees with the config is a question nobody can answer
later.

## The kernel writes it

`LogTracer` is an `ikigai_core::Tracer`. A host installs one with
`Kernel::set_tracer` and every resolution the kernel performs lands as an entry —
**trap-free by construction, because nobody is composing prose**:

```
2026-08-31T09:14:22.031Z log:Resolution urn:calendar:today seq=41 worker=ikigai-sched-2 span=7 parent=3 dur=12 cap=urn:cap:fs:read
2026-08-31T09:14:22.104Z log:CapabilityDenied urn:secret:api-key seq=42 denied=urn:cap:secret:read cap=urn:cap:fs:read
```

The mapping is nearly one-to-one, and two pieces of it are load-bearing:

* **A cache hit is a CLASS, not a column.** `log:CacheHit` is
  `rdfs:subClassOf log:Resolution` at `log:minLevel log:trace`, because a class is
  what the dial can exclude and a boolean could not be.
* **A refusal is a fact the kernel is the only place to see.** The capability
  floor is enforced *before dispatch*, so the endpoint that would record a denial
  is the one being denied. Core 0.1.62 reports the refusal to the tracer instead
  (`DENIED_NOTE`), and `log:CapabilityDenied` is always-land. `denied=` is the
  scope the caller **lacked**; `cap=` is the authority it **held** — two facts,
  two columns.
* **An endpoint's own refusal lands too.** A module's parameterized ACL (an fs
  path rule, a net host rule) is the real gate for those modules, and it refuses
  from INSIDE the endpoint. Core 0.1.92 reports every invocation that ran and
  failed as `failed=<kind>` (`FAILED_NOTE`, the error's kind and nothing from its
  message); `failed=denied` is the class `log:EndpointDenied`,
  `rdfs:subClassOf log:CapabilityDenied` and always-land, and every other kind
  stays a `log:Resolution` with a `failed=` column (`log:failureKind`). A query
  without a reasoner names both denial classes. One refusal under a composite
  that propagates it with `?` lands once per refusing level.
* **A depth refusal is its own class, at `warn`.** A sub-request nested past
  `Kernel::with_max_depth` never ran (`DEPTH_NOTE`), so it is `log:DepthExceeded`
  with `depth=` and its subject read as `log:refused`, not a resolution. It is not
  always-land, because no authority was refused; it lands at the default level,
  because a runaway tree is always a defect and produces exactly one.
* **A request that never ran is not a resolution.** A limiter's hit (`limited=`),
  a rewrite onto nothing (`alias-unresolved=`), a miss inside a non-empty chain
  (`scope-unresolved=`) and a seal breach (`sealed=`) are events core records with
  no start and no end. They are one family, `log:NotResolved`, with the note's own
  column saying which kind; `log:DepthExceeded` is a member, with its own class and
  level. Not `log:Resolution`, whose `log:resolved` is a sub-property of
  `prov:used`: until 0.6 these were filed as resolutions and so claimed their
  target was used. Same level as before (`debug`), and a segment written by an
  older version keeps its lines and still verifies, because the chain is over the
  bytes. A refused authority (`log:CapabilityDenied`) also never ran and is not in
  this family: it is always-land, and its subclass `log:EndpointDenied` did run.
* **Every other note core reports has a term**, spelled as core spells the key:
  `alias=` / `alias-unresolved=`, `scope=` / `scope-unresolved=` / `scope-clock=`,
  `limited=`, `answered-by=`, `sealed=`, `level=` (the scope levels an endpoint ran
  in, `log:levelPath`, not the dial) and `uncached=` (why a read was not cached).
  Names are IRIs, so `answered-by=` joins; `depth=` and `scope-clock=` are
  integers. None of them lands as `log:undeclaredKey`, which `uncached=` on every
  uncacheable resolution had turned into noise.

```
2026-10-10T18:02:11.400Z log:EndpointDenied urn:file:/etc/shadow seq=43 principal=urn:agent:alice worker=ikigai-sched-1 span=4 dur=0 failed=denied
```

Two costs, stated rather than left to be discovered:

**Installing a tracer means a `TraceEvent` is BUILT for every resolution.** The
kernel gates only on `set_tracer` — there is no per-class filter upstream — so the
level dial filters what is *written*, not what is *built*. Measured over 50,000
computed resolutions (release, min of three):

| | ns/resolution |
|---|---|
| no tracer installed | 566 |
| a tracer that discards every event | 628 (+11%) |
| `LogTracer` at `error`, writing nothing | 692 (+22%) |
| `LogTracer` at `debug`, one flushed line | 2,177 (+285%) |

Half of the `error` cost is the kernel's, not this crate's. "The log is
effectively off, so it is free" is wrong; the honest lever is not installing a
tracer.

### One process, several principals

**The principal comes from the capability.** A door that authenticated a party
mints it into the capability the request runs under (core 0.1.93):

```rust
let session = ceiling.with_principal("urn:agent:alice")?; // at the door
kernel.issue(request, &session).await?;                    // any LogTracer attributes it
```

The kernel hands every `TraceEvent` the capability its invocation ran under, and
`principal_of` reads that capability's one `urn:cap:principal:<iri>` scope back,
by core's own rule (`Capability::principal`): **root names nobody, a capability
carrying two principals names nobody, and a held wildcard is never an identity.**
So the one tracer a host installed with `set_tracer` attributes each request, with
no name supplied out of band. It is per INVOCATION, not per tree: a sub-request an
endpoint issues with `issue_attenuated` to scopes that do not name the principal
(core's escape from the per-principal cache partition) ran anonymous and is
logged anonymous. The scope stays in its `cap=` column too, verbatim.

**A host that names its tenant out of band** derives a per-call tracer instead:
`LogTracer::on_behalf_of` attributes every entry whose capability names no
principal to a `Principal` and shares the base's handle, clock and drop ledger.
Hand it to `Kernel::issue_traced` — the per-call form, which the kernel isolates
and which threads its own span-id space across `fan_out` — never to `set_tracer`.
Where the capability names a principal too, **the capability wins**: it is what
the kernel enforced for that invocation, and the tracer's name is the host's label
for the whole tree.

```rust
let base = LogTracer::new(handle, clock);
let tenant = Arc::new(base.on_behalf_of(Principal::new(peer)?));
kernel.issue_traced(request, capability, tenant).await?;
```

```
2026-09-13T09:14:22.031Z log:Resolution urn:calendar:today seq=41 principal=urn:agent:alice worker=ikigai-sched-2 span=7 dur=12
```

Three things are load-bearing about that column:

* **It is a second axis, not a replacement.** `prov:wasAssociatedWith` still names
  the instance on every entry — *which process did it* — and `log:onBehalfOf`
  names *who it was done for*. The graph face states the second in standard terms
  as well, as a skolemized `prov:Delegation` at `{entry}:delegation`; it has to be
  the QUALIFIED form, because `prov:actedOnBehalfOf` is agent-to-agent and cannot
  name the activity, so one instance serving three tenants would otherwise read as
  three blanket delegations with no way back to the entries.
* **This crate records a principal; it does not authenticate one.** Where the IRI
  comes from is the host's question — a certificate fingerprint, a passkey
  credential, a peer name. A logging module inventing a fourth identity model
  would put the least-informed component in charge of the most consequential
  answer.
* **A principal is caller-supplied data reaching a greppable format**, so
  `Principal::new` **parses the output rather than filtering the input**: it
  renders a probe line, parses it back, and accepts the value only if every column
  survives and the value was written *bare*. One that would have to be quoted is
  refused, not escaped — escaping is lossless and still wrong, because
  `grep 'principal=urn:agent:alice'` is half of why the format is what it is. The
  refusal happens once, when a connection's tracer is built. Its bound,
  `MAX_PRINCIPAL_LEN` (512 bytes), IS core's constant, and the tests probe core's
  minting rule against this one, so a principal a door can mint is one the log
  can write.

**N tracers, one segment, one hash chain.** `LogHandle` holds its writer behind
one lock and holds it across the whole of an append — sequence number, render,
write, flush, chain advance, seal — and `Writer` is not `Sync`, so the
unserialized variant does not compile. Rotation takes the same lock for its whole
duration, so nothing lands mid-rotation. Two things that were *not* sound have
been fixed:

* **A successor may not be stamped before its predecessor started.** Rotation is
  triggered from inside a write and stamped from that entry's time, and under
  concurrent writers an entry's time is not monotonic — a thread reads the clock,
  then waits for the lock. Measured with eight tracers: segments stamped tens of
  seconds out of order and `urn:log:verify` reporting five broken links on a chain
  that was perfectly intact. The stamp is now clamped.
* **The verify walk follows the chain, not the file names.** IRI order is a proxy
  for chain order and a log written before that clamp is on disk forever, so
  `urn:log:verify` now orders each instance's segments by `@prev` and falls back
  to IRI order when the links do not form one. Nothing there verifies a hash —
  that happens next — so a broken link still reports exactly as before.

**`Tracer::record` returns `()`**, so a write failure is invisible upward by
design. Nothing propagates, nothing panics, and everything lost is counted and
lands as an always-land `log:Dropped count=N reason=…` — a drop that leaves no
marker is the one thing the design forbids outright, since a chain is
tamper-evident and not omission-evident. Only real losses count: `Err` from a
write means the entry did not land, so a rotation that fails after its entry
landed, or a periodic seal that fails after its line was written (the seal is
retried at the next write, and an orderly close reports it), is not a drop.
**There is no sampling**, for the same reason: sampling is holes everywhere with
no brackets.

### One door line: who did what

A host's doors write one `log:Access` entry per request through `AccessLog`, and
no host keeps a private access log. It is gonk's door line, generalized, with every
column declared in `vocabulary.ttl`, so a segment transrepts with no host-specific
parsing:

```
2026-11-10T22:41:06.120Z log:Access urn:cms:page:home seq=7 door=web verb=GET outcome=ok bytes=5120 dur=12 wait=3 principal=urn:agent:alice credential=https://ikigai-rs.dev/ns/log#passkey grant=urn:grant:cms:read q=lang=en
```

| column | property | holds |
|---|---|---|
| the subject | `log:requested` | what the request asked for |
| `door=` | `log:door` | which door served it (`web`, `wire`, `cli`) |
| `verb=` | `log:verb` | the verb it was made with |
| `outcome=` | `log:outcome` | `ok`, or one error-kind token |
| `bytes=` | `log:byteCount` | bytes sent back |
| `dur=` | `log:durationMs` | milliseconds |
| `wait=` | `log:waitMs` | reported store evaluation queue times in milliseconds, summed |
| `principal=` | `log:onBehalfOf` | the authenticated principal, or `anon` |
| `credential=` | `log:credentialKind` | `log:passkey`, `log:clientCertificate`, `log:socketOwner` or `log:anonymous`, as an IRI |
| `grant=` | `log:grant` | the grant that authorized the call, as an IRI |
| `q=` | `log:servedQuery` | the served arguments, percent-encoded `name=value` pairs joined by `&` |
| `needs=` | `log:neededCapability` | only beside `outcome=denied`, and only when the door knows: the capability IRIs the request lacked, percent-encoded and space-separated |

```rust
let doors = AccessLog::new(handle, clock);
let caller = Caller::authenticated(Principal::new(peer)?, Credential::ClientCertificate);
let answer = kernel.issue_traced(request, capability, doors.tracer_for(&caller)).await?;
doors.record(&Access::new(started, subject, "wire", "SOURCE", "ok", caller)
    .bytes(answer.bytes.len() as u64)
    .duration_ms(elapsed))?;
```

Wrap the per-request tracer in `WaitTally::around` and pass `waited_ms()` to
`Access::wait_ms` when it returns `Some`. `wait=0` means an evaluation reported
zero; an absent column means nothing reported. Concurrent evaluations can make
the sum exceed `dur=`. `WaitTally::new()` collects without writing resolutions.

A refusal can name the scope that was missing, so a caller that used an old
spelling of a scope can be told apart from any other refusal:

```
2026-11-19T09:02:11.004Z log:Access urn:exec:git:log seq=8 door=wire verb=SOURCE outcome=denied principal=urn:agent:alice credential=https://ikigai-rs.dev/ns/log#clientCertificate needs=urn:cap:exec:read:git
```

```rust
doors.record(&Access::new(started, subject, "wire", "SOURCE", "denied", caller)
    .needs("urn:cap:exec:read:git"))?;
```

`needs=` is written only when the outcome is `denied` (`DENIED_OUTCOME`); on
any other line it is left out. Capability IRIs are already public, so it
discloses nothing new.

* **Attribution is per request.** `tracer_for` is the per-call tracer for
  `Kernel::issue_traced`, so the kernel's entries for the request carry the same
  principal as its door line. A principal on the global `set_tracer` tracer would
  credit every tenant's work to the process.
* **What is never written.** An `Access` has no field for a cookie, an
  `Authorization` header, a session or wire token or a form body, and an argument
  named for one (`content`, `body`, `cookie`, `authorization`, or any name holding
  `session`, `token`, `password` or `secret`) is left out of `q=`. An anonymous
  caller is `Caller::Anonymous`, which carries no data: its line says
  `principal=anon` and nothing more, with no address and no fingerprint. In the
  graph that is the literal `"anon"` and no `prov:Delegation`, because there is
  no agent to name.
* **Long fields are cut and marked.** The subject and each free-text column (`q=` and `needs=` included) are
  percent-encoded to ASCII, then cut at `MAX_FIELD` (256 bytes) and ended with
  `…`. Percent-encoding never writes `…`, so the marker is never part of a value.
* `log:Access` sits at `info`: it lands at the default level and an operator
  can turn it off by setting the dial to `warn` or `error`.

### One tool-call line: an agent's trail

A host that observes an agent's tool calls (a Claude hook, a worker loop) writes
one `log:ToolCall` per call through `ToolCallLog`, into the same hash-chained
segment as everything else:

```
2026-11-21T23:04:17.512Z log:ToolCall urn:log:tool:name:Bash seq=9 session=urn:claude:session:4f1c outcome=ok dur=184 args=sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

| column | property | holds |
|---|---|---|
| the subject | `log:calledTool` | `urn:log:tool:name:` and the tool's name, percent-encoded |
| `session=` | `log:session` | the session's IRI, bare; any line may carry it |
| `outcome=` | `log:outcome` | `ok`, `refused` or `failed` |
| `dur=` | `log:durationMs` | milliseconds |
| `args=` | `log:argumentsDigest` | `sha256:` and the hex digest of the arguments |
| `result=` | `log:resultDigest` | the digest of the result, when the host handed it over |
| `args-text=` | `log:argumentsText` | the arguments' text, **only** when the writer opted in |
| `result-text=` | `log:resultText` | the result's text, under the same opt-in |
| `cut=` | `log:cutColumn` | which text columns were cut at `MAX_TOOL_TEXT` (4096 bytes) |

```rust
let calls = ToolCallLog::new(handle);              // digests only
let session = Session::new("urn:claude:session:4f1c")?;
calls.record(&ToolCall::new(started, session, "Bash", arguments_json, ToolOutcome::Ok)
    .duration_ms(elapsed))?;
```

* **By default a line holds no argument or result text.** `ToolCallLog::new`
  writes digests; `ToolCallLog::with_text()` is the writer's one opt-in, for every
  call it records, and no single call can turn it on. A digest tells equal
  arguments from different ones; it does not hide short or guessable ones
  (`sha256` of `ls` is one guess away), so it keeps the text off the line, not
  out of reach.
* **`session=` is a column any line may carry.** `Access::session` puts a door
  line into the same trail. The session IRI is a name the host minted, never a
  token that would resume the session.
* **One session's trail is a resource.** `urn:log:trail:session:{session}`, with the
  session's IRI verbatim (`urn:log:trail:session:urn:claude:session:4f1c`), answers the
  PROV-aligned graph of every entry carrying that `session=`, in every segment in
  the directory, under the entries' own `urn:log:{segment}:{seq}` IRIs. It reads
  under `urn:cap:log:read:session:{session}`, one scope per session, which
  `urn:cap:log:read` does not imply. `LogHandle::set_session_retention_ms` limits
  how far back it reads; the limit removes nothing from a segment. Seals are left
  out of a trail: it states, and `urn:log:verify` verifies.
* `log:ToolCall` sits at `info`, like `log:Access`.

### One swap line: which arrangement was in force

ikigai-core 0.5.11 has a swappable space (`Swappable`; `DynamicSpace` is built on it)
and reports each swap to one observer, `Kernel::set_swap_observer`. A host wires the log
to it once, and every swap lands as one `log:Swap`:

```rust
kernel.set_swap_observer(tracer.swap_observer()); // tracer: a LogTracer over the handle
```

```
2026-12-09T20:31:07.412Z log:Swap urn:iki:space:dynamic:roots seq=2 swaps=1 swapped-at=1796848267410 declaration=b3:8b5f42020940118a0c2f83c54d17c9ccc3dfd56ddd29339c92412b2d4fe9a0ae
```

| column | property | holds |
|---|---|---|
| the subject | `log:swappedSpace` | the space's name, `urn:iki:space:swappable:{name}` or `urn:iki:space:dynamic:{name}` |
| `swaps=` | `log:swapCount` | how many swaps the space has had, this one included; the first is 1 |
| `swapped-at=` | `log:swappedAtMs` | milliseconds since the epoch, from the space's clock, else the kernel's; absent with neither |
| `declaration=` | `log:declarationDigest` | `b3:` and the hex digest of the declaration a `DynamicSpace` bound; absent on a swap built in Rust |

* **Order by `swaps=`, never by time.** The line's own time is the log's clock when it
  is written, and the kernel may report concurrent swaps out of order; a gap in a
  space's counts is a swap the log never received.
* **A refused swap writes nothing**, because the kernel does not report it.
* **The observer does not queue.** It writes through the handle on the swapping thread,
  as the tracer does for a resolution, so it can wait for the handle's lock and the
  sink. A swap it cannot write (a failed write, an unwritable line, a panic) is added
  to the tracer's drop ledger and lands as a `log:Dropped` marker; nothing is lost
  silently. With no segment open, nothing is written, as for any entry.
* `log:Swap` is always-land, like `log:ConfigChange`: no level excludes it.

## A recorded trace is a resource

`Kernel::issue_traced` traces one resolution. `TraceRecorder` keeps it, recorded once and never
rewritten, under names a caller can resolve. Bind `trace_space(recorder)` above
`endpoints::space`, bind `ikigai_rdf::space()` for the diff, and call `recorder.attach(&kernel)`
for the Sink.

| Name | Verb | Floor | Answer |
|---|---|---|---|
| `urn:log:trace` | Source | none (owner rule) | the traces you may read, newest first: id, root target, start, duration, outcome, spans shown and withheld |
| `urn:log:trace` | Sink, `target=` (or piped `content`), `verb=` | `urn:cap:log:trace:record` | resolves the target under the caller's own capability with tracing on, stores the trace, answers its id |
| `urn:log:trace:id:{id}` | Source | none (owner rule) | one trace: `text/plain` outline, `text/turtle` PROV-O (cacheable), `application/json` |
| `urn:log:trace:id:{id}:span:{n}` | Source | none (owner rule) | one span, its depth from the whole trace |
| `urn:log:trace:target:{iri}` | Source | none (owner rule) | the traces whose root resolved `iri` |
| `urn:log:trace:principal:{p}` | Source | `urn:cap:log:trace:read` | the traces `p` recorded |
| `urn:log:trace:diff` | Source, `a=`, `b=` | none (owner rule) | what differs between two traces, ids, times and durations aside, computed by `urn:rdf:diff` |

* **Who reads.** A caller reads the traces it recorded; `urn:cap:log:trace:read` reads any.
  That owner rule is not a declared floor, since the owner needs no scope to read its own. A
  span is shown only to a reader that holds every scope it ran under (an exclusion scope
  counts when the reader carries the same one), and every answer says how many were withheld.
* **Never recorded:** argument values, representation bytes, error messages. The root span
  keeps the argument names and one digest keyed by the recorder's seed. Notes are kept by key
  (`KEPT_NOTE_KEYS`), and a span's status is decided from its whole event, before any note is
  dropped.
* **Bounds say so.** A full recorder drops whole oldest traces, and the set says how many. A
  trace past its span or byte bound says, in words, that it is incomplete and how many spans
  it left out. The bound is held to the OUTER spans: the root and the outer spans stay and the
  innermost are left out and counted ("outer" is the greatest subtree height: a span with
  deeper work under it is kept before a leaf), on a live recording and on read-back alike. The bound is
  on the recording only: the host's log keeps every line. Worst case in memory at the
  defaults: 256 traces × 262,144 accounted bytes = 67,108,864 bytes. The count is true because
  every string a span keeps is bounded where it is kept: a note value or status string is cut at
  `MAX_VALUE_BYTES` (512) with `…`, and a scope is counted whole. A span's scopes are shown up
  to `MAX_SCOPES_SHOWN` (16); the rest are counted, and every scope is still checked. A span
  that ran under no scope at all is for the root alone, in memory and read back. A span with
  no clock reading says "did not run" rather than a duration.
* **Reading the log on disk.** The read-back keeps an index of the trace ids per segment file,
  and parses a segment file again only when it is new or has changed (its size or time): a line
  appended to the live segment reparses that segment alone, and a rotation or retention only
  the files it made or removed. Only a caller that could own a trace on disk or read every
  trace (a principal, `urn:cap:log:trace:record`, `urn:cap:log:trace:read`, or root) can cause
  a segment file to be parsed, so an owner reads their own trace back with no other read first.
  Any other caller is served the index when it is current and is otherwise told "the log on
  disk was not read for you", so a caller with no principal and no scopes cannot make the host
  read the log. A torn last line is said only of the traces that have a line in the torn
  segment.
* **What the read-back keeps.** Per segment file, one entry per trace id with a line in it: a
  64-bit hash of the id keyed by the recorder's seed, the earliest start, the owner, the root's
  target and where it first appears. An entry is 32 bytes with its key, in a vector sorted by
  key and sized to fit (no hash map's empty buckets); each segment's principals are held once,
  and its root targets once, end to end in one string with 4 bytes of offset each. The index
  never holds an assembled trace, and is bounded by the 64 MiB scan bound: an indexed line adds
  at most 60 bytes beside the bytes of a new target and a new principal, and the shortest line
  the read-back indexes is about 47 bytes beside those, so the index is under 1.3 times the
  bytes it read: **under 82 MiB at the 64 MiB scan bound**, beside the recorder's own 64 MiB
  worst case. Measured live (a counting allocator, not the resident set), at the scan bound:
  11.6 MiB for 381,182 traces with 50 root targets (32 bytes a trace), 20.9 MiB for 372,927
  traces each with its own root target (58 bytes a trace), and 47.4 MiB for 1,155,472 traces
  in the shortest lines it indexes, each with its own target (43 bytes a trace, the worst
  case). While the index is built the heap peaks higher, by one segment's text (at most
  16 MiB) and the maps that segment is gathered in: +33.9 MiB, +47.3 MiB and +105.4 MiB for
  those three logs. Beside the index, at most the recorder's trace bound of assembled traces
  are kept (256 by default, each held to the recorder's byte bound), so the worst case kept
  there is the same 64 MiB as the recorder's own; an assembled trace is dropped when a segment
  file holding it changes.
* **On disk.** `LogTracer::with_trace(id)` as the recording's forward tracer writes `trace=<id>`
  on every line, and `TraceRecorder::with_log(handle)` reads a trace back from those lines
  behind the same names after a restart. A recording made through the Sink on a recorder made
  `with_log` writes its `trace=` lines there itself, stamped by the kernel's clock, **when the
  log is open and its level includes them**: a resolution is written from level `debug`, a cache
  hit from level `trace`, and a capability denial at every level, past the span bound too (a
  recording hides no denial the host's log would hold). On a kernel with no clock or a log that
  is not open it stays in memory only. Otherwise the Sink counts each line as it forwards it and
  says only what is true: how many spans were not written and why (level below `debug`, cache
  hits below `trace`, the log closed while the target ran), how many of the spans were
  written. On wasm32 there is no log file to write to: the Sink counts nothing
  and says nothing about lines. A span past the recorder's span or byte bound is written all the same: the bound is on the recording only. The log does not record that a cache hit was left out: a trace
  read back from a log at level `debug` shows its other spans, with nothing said of the missing
  hit. A trace read back whose root line is not in the log says so in every face.
* **What a read-back costs.** The first read parses every segment file once to build the
  index, and counts the unparsable lines among those; after that only a new or changed file
  is parsed. A found read then parses only the lines holding its id, in only the segment files
  that hold it. A miss (an id that does not exist, or one the caller may not read) parses
  nothing more and answers the same bytes either way, with the whole log's unparsable count.
  The set and its partitions merge the segments' sorted entries as a stream, keeping only the
  recorder's trace bound of the newest, assemble at most that many and say how many more there
  are ("N older traces read back from the log are not listed", JSON `notListed`); each can
  still be read by its id. A caller with no principal who cannot read every trace is answered
  an empty listing from disk at once, with nothing merged; an owner's listing merges only the
  entries of their own traces. Measured with `cargo test --release --test trace_index_cost --
  --ignored --nocapture` on an 11th Gen Intel Core i7-11800H, over 4 segments (67.1 MB)
  holding 372,927 one-span traces, each with its own root target: the index built in 0.98 s;
  the first list 0.25 s; a second list by root 54 ms, its heap peaking 0.1 MiB above the
  index; a list by a principal 0.21 s (assembling their newest 256); a list by a caller with
  no principal and no scope 0.1 ms, nothing allocated; a found read of the oldest trace 13 ms;
  a miss 0.1 ms; a list after one line was appended to the last segment 0.50 s (that segment
  reparsed). A `.log` file in the
  directory that does not begin with the log's format line is not a segment and is ignored; an
  empty one is a segment being made and is not counted.
* **A shortened read-back says so.** The read-back reads at most 64 MiB of segments
  (`with_scan_bound` lowers it) and no segment over 16 MiB. Whatever it did not read is stated
  in every face (outline, JSON `leftOut` and `logNotRead`, Turtle `log:leftOut`, the set and a
  not-found answer): how many segments and bytes, and why. So is what assembly left out: a line
  whose own columns are out of order or name no span, a repeated span id, and spans whose
  parent links form a cycle, each counted with its reason. `log:incomplete` is true for any of
  these, as for a trace past its own bound.
* **`verb=` on the Sink performs the request.** `verb=sink` and `verb=delete` run the write or
  the delete with no content and no arguments, under the caller's capability; recording is
  not a dry run. **`note-<key>`:** a note an endpoint writes under one of the log's own column
  names (`trace`, `span`, `parent`, `dur`, `cap`, `worker`, `principal`, `seq`) is written as
  `note-<key>`, so it cannot pass for the column. **Two spans with one id:** the one placed
  first in tree order is kept, and the outline says so.
* **Cost, measured.** `cargo test --release --test trace_cost -- --ignored --nocapture` on an
  11th Gen Intel Core i7-11800H: a three-span resolution took 3.46 µs unrecorded and 7.37 µs
  recorded, 3.91 µs more (about 1.3 µs a span). Nothing is installed ambiently: a resolution
  that is not recorded pays nothing.
* **Upgrade.** `trace=` is a new column on new lines. A segment written by any older release
  reads and verifies as before (`tests/upgrade.rs`, one fixture per release under
  `tests/fixtures/older/`). Releases 0.16.0, 0.15.1, 0.12.0 and 0.9.2, each run over a 0.16.1
  segment, verify it and keep `trace=` as an undeclared key (`logkey:trace`,
  `log:undeclaredKey "trace"`), keeping the rest of the line (`older-readers-of-0.16.1.txt`;
  `generator.rs` beside it says how each was built).

## One dial, and a floor it cannot reach

The verbosity level is a **vocabulary fact**: `log:rank` orders the ladder,
`log:minLevel` sets a threshold per class, and the emit test is one integer
comparison over the graph. Turn the dial down and resolutions stop being written;
turn it to `error` and prose stops too.

What does **not** stop is the always-land set — `log:rank -1`, below every
settable level. Process start and stop, every config change, seals, rotations,
chain breaks, retention tombstones, dropped entries, capability denials, key
changes. That set exists because a hash chain is tamper-evident and **not**
omission-evident: it proves nothing was altered and cannot prove nothing was left
out, so every legitimate source of absence has to leave a marker the chain then
covers. An attacker who can lower the level would otherwise open a gap the chain
blesses as perfectly intact.

## Writing is capability-gated

`urn:log:write` requires `urn:cap:log:write`, `urn:log:config` requires
`urn:cap:log:read` to read and `urn:cap:log:config` to change. Gating a *write*
looks over-careful until the threat is named: a forged entry. A record anyone may
append to is not evidence, and this log is meant to be evidence.

The configuration is itself a resource — `urn:log:config`, served as TOML or as a
graph, layered `log.toml ⊕ {app}.log.toml` under the ikigai config home, with no
environment variables anywhere (that channel is banned here: an environment
variable is a setting no config file records and no read reports). Every change
lands an always-land `log:LevelChange` or `log:ConfigChange` — a destination
change more urgently than a level change, since lowering the level makes a hole
while repointing the destination silences the log entirely. Both faces, and the
layer file a change writes, go through real writers — the `toml` crate's string
encoding and the RDF serializer — so a directory holding any character a path may
hold still reads back: Rust's `{:?}` looks like a TOML string and is not one, and
it once wrote a `log.toml` the log could not read.

A change arrives through either of two doors, or both. The named arguments
(`level=`, `destination=`, `seal_every_entries=` and the rest) state one key each;
`content` takes a whole layer file, the same TOML `log.toml` holds, which is where
a pipe and a `sink`'s body land:

```
cat ops.log.toml | sink urn:log:config               # the file, as a write
cat ops.log.toml | sink urn:log:config level=debug   # the file, but at debug
```

The body is judged whole, by the rule a config file meets: a key the schema does
not define, or a value that is present and wrong, refuses the write as
`content` even where a named argument restates that key. The named arguments are
then applied over it key by key, inside `[seal]` and `[rotation]` too, in the
order the layers themselves merge.

A change is **recorded now and takes effect at a boundary, never inside a
segment**. A segment has exactly one level for its whole life, which is what lets
a verifier reason per sealed segment — "this ran at `info`, so absent resolutions
are explained" — instead of tracking transitions inside sealed content. Which
boundary depends on the key, and the response and the entry's `effective=` both
say it:

| key | takes effect at |
|---|---|
| `level`, `[seal]`, `[rotation]`, `[retention]` | the next segment — a rotation or a process start |
| `destination`, `directory`, `instance` | the next process start |

A rotation stays where its writer is: same directory, same instance name, same
instance lock. Letting a `directory` change move the next rotated segment left the
lock behind, so a second process could take the same name in the new directory
while this one wrote there.

A level a vocabulary does not define (`level=infoo`) is refused where it is typed,
and the refusal lands as `log:LevelChangeRejected`. It used to be accepted, and the
next rotation sealed the open segment, failed to open a successor, and left the log
closed for the rest of the process.

**Every entry a change lands is attributed**: `log:LevelChange`,
`log:ConfigChange` and `log:LevelChangeRejected` carry `principal=` when the
capability the write ran under names one, by the rule `urn:log:write` and the
tracer use, so "who lowered the level?" is a grep. A write with no principal in its
capability gets no column. The writer's own bracket below is not a caller's write
and names nobody.

**The writer brackets the level it opens at.** A segment that opens at a level its
predecessor did not run at — whether an operator asked through `urn:log:config`,
edited `level =` in `log.toml` between runs, or a host called `set_config` — lands
`log:LevelChange key=level from=… to=… effective=this-segment` right after its
`log:ProcessStart` and seals it at once, so `urn:log:verify` finds the change
recorded where it took effect. It records the change; it does not authenticate it.

The seal and rotation cadences are operator dials on the same terms:

```toml
[seal]                     # when a #seal line is written
every_entries = 1000
every_millis  = 60000

[rotation]                 # when a segment rolls over
max_entries    = 100000
max_age_millis = "never"   # roll over on age alone
```

They nest because `every_entries` names nothing on its own — it is a bound *of a
cadence* — while the four scalars above them (`level`, `destination`,
`directory`, `instance`) have no such pair to belong to. A bound is a positive
integer or the word `"never"`: zero is a bound met before anything happened, so
it is refused rather than read as "off". And a cadence change, like a level
change, takes effect at the **next** segment — a cadence that shifted inside
sealed content would make "was this segment sealed on schedule?" unanswerable.

**A number worth knowing before you leave the defaults alone.** A segment of
exactly the default `max_entries` (100,000) is 13.1 MB at ~138 B per resolution
entry, and transrepts to 49.3 MB of Turtle in ~600 ms. Since 100,000 / 24 h =
**1.16**, any process sustaining more than about **one resolution per second**
rotates on the entry bound rather than the day bound — which inverts what the day
bound is for ("yesterday's log should be one IRI"). The defaults are still the
right *shape*: the day bound is the read-side unit and the entry bound is the
guard against a burst producing a file nothing wants to transrept. But a host that
installs a tracer should expect to set them, and now it can.

## Retention

`[rotation]` only splits segments. `[retention]` bounds the directory: a closed segment that
meets a bound is **moved** to an archive directory, never deleted. Emptying or shipping the
archive is yours.

```toml
[retention]
max_segments   = "never"    # closed segments to keep, per instance
max_age_millis = "never"    # retire a closed segment whose last entry is older
max_bytes      = "never"    # total bytes of closed segments, per instance
archive        = "/var/log/ikigai/archive"
```

Any or all of the three bounds, whichever is met first. The default is every bound `"never"`:
nothing is ever retired. A bound is a positive integer or `"never"` (zero is refused), and a
live bound with no `archive` is a config error naming `retention.archive`, and so is an
`archive` that resolves to the log directory itself or has a `..` component. A change takes effect at the next
rotation or start, whether it came from a file or through `urn:log:config` (which merges the
table key-wise, refuses it naming the key before anything takes effect, and records each
changed key as a `log:ConfigChange`).

Only whole, closed segments are retired, oldest first, from one instance's chain. A segment
is closed once a later segment of the same chain names it in `@prev`, so a segment a crash
left without `log:ProcessStop` is retired like any other, with the seal its successor states.
Never the open segment, and never the segment the open one chains from (which counts toward
`max_segments` and `max_bytes`). When one segment meets several bounds, the one recorded is
the first of `count`, `age`, `size`. Its age is judged from when its successor opened, so
deciding reads only segment headers and sizes; a segment's content is read only when it is
retired, line by line, so a segment of any size can be. With every bound `"never"`, a
rotation lists no directory and reads no segment.

A segment's file name and IRI carry the second it opened in, so a segment is retired only once
the open segment opened in a later second; then no later segment can take its name again. A
log whose clock is held back retires nothing until the clock moves on, and the preview of
`urn:log:retention` says so in a sentence; it is not an error.

It runs at a rotation and at process start, and there is no timer. For each segment, in this
order, so a crash is finished by the next start: a `log:Tombstone` entry in the open segment
(sealed at once); one line in the per-instance record file `{instance}.retired`, beside the
segments, synced; then the move. Retention is never fatal: a failure lands once as `log:Error`
with `reason=retention-failed`, is readable from `LogHandle::retention_error`, and the log
keeps writing.

The next start finishes what a crash left, from the tombstones in the open segment and the one
it chains from, and from the record (a rotation does so only after a failure). A segment is
matched by its name and its final seal, never by its name alone, and the open segment and the
one it chains from are never moved this way. An unfinished
move goes to the `archive` configured now; when that is not where the record says, one more
record line says where it went, and the last line for a segment wins. It stops at the oldest
segment that cannot move, because retiring past it would leave a hole. An archive file of the
same name is never overwritten: the same bytes finish the move, other bytes are refused.

`urn:log:verify` reads the record and says, in a sentence and with its verdict unchanged,
whether the record accounts for the start of the chain, whether older segments were removed
by hand or lost, whether more was removed than was recorded, and whether a move did not
finish, judging each segment by its name and its final seal. A record line it cannot read (not
UTF-8, or not a tombstone line) is skipped, and verify says how many it skipped. The record
grows by one line per retired segment and is never compacted. `urn:log:retention` (Source only, `text/plain` or `as=text/turtle`) shows the policy,
a preview of what it would retire now, and the record. Nothing triggers retention.

`verify entries=N` counts only the segments still walked, so it stops fitting after
retention; state the `head=` instead.

### Downgrading

⚠ An older ikigai-log refuses a `log.toml` that has `[retention]`, because the top-level table
denies unknown fields (the error names the table). Remove `[retention]` before downgrading. A
downgraded release ignores the record file and the archive. After a re-upgrade the record still
matches unless you pruned by hand in between, which verify reports.

## Two invariants worth knowing before you extend it

**One entry is one line.** It carries `grep`, the hash chain (which folds in each
line exactly as written), and any rotation that reasons about a prefix of a file.
Newlines inside values are escaped, never written, and so is every other control
character (C0, DEL, C1), the line and paragraph separators, and the bidirectional
formatting characters (U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F, U+061C):
a value holding one is quoted and the character written as `\u{hex}`, which the
parser reads back, so each entry stays one printable line that reads in its written
order. An IRI column has no quoting, so a subject or class holding one is refused
rather than written.

**A hash chain is tamper-evident, not omission-evident.** It proves nothing was
altered; it cannot prove nothing was left out. So every legitimate source of
absence leaves a marker in the chain — level and config changes, seals, chain
breaks, rotations, retention tombstones, dropped entries, process start/stop,
capability denials, key changes — which is what `log:always` (rank −1) declares.
The same argument is why there is no sampling: sampling is holes everywhere with
nothing to bracket them.

## Conformance

The module **passes
[`ikigai-conformance`](https://github.com/ikigai-rs/ikigai-conformance)** with
no opt-outs: `tests/conformance.rs` builds the space over a scratch log directory
holding one segment and walks it twice — once with the segment **live** (the
handle open, the tail still being appended to) and once **finished** (closed,
ending in `log:ProcessStop` and a final `#seal`) — so both cache paths are
exercised: a live segment is served uncacheable, a finished one is cached under
its file's golden thread, and both name `urn:file:<path>` as the thread a watcher
must cut. `urn:log:transrept` is declared `pure` and `cacheable` (Turtle from
bytes, no file, no clock); `urn:log:config`, `urn:log:segments`,
`urn:log:verify` and `urn:log:trail:session:{session}` are live by design and say so in their descriptions.

**The space has no name of its own, on purpose.** Both constructors,
`endpoints::space(handle)` and `endpoints::space_with_vocabulary(handle,
vocabulary)`, are built over the `LogHandle` a host passes in, so two hosts hold
different logs behind the same doors and a fixed name would be a false cache
claim. The HOST names the space it builds; the test declares both constructors
host-named, and conformance's `SPACE-NAME` check holds each to claiming no name.

Two namespaces are registered as the module's own beside the well-known ones:
`log:` (`https://ikigai-rs.dev/ns/log#`), defined in
[`src/vocabulary.ttl`](src/vocabulary.ttl) — and since registering a namespace
waives the vocabulary check for everything under it, the test parses both Turtle
faces and requires every `log:` term they emit to be a subject of that file — and
`sig:` (`https://ikigai-rs.dev/ns/sign#`), `ikigai-sign`'s, defined in that
crate's README and held to the three terms a seal carries.

No check is skipped. The seven ids (`log-write`, `log-config`, `log-segments`,
`log-verify`, `log-trail`, `log-segment`, `log-transrept`) are kebab-case nouns, so **NAMES**
runs like the rest; they were camelCase (`logWrite` and so on) until 0.8.0 (see
[CHANGELOG.md](CHANGELOG.md)). What the suite cannot see is pinned by hand in the same
file: declared outputs against served media types in both directions with `as`
omitted, the finished segment's Source cached and its Exists live (the suite's
`cacheable` is per endpoint, and holds both), and that the walk's one write is the
pipeline probe's — a refused write under no grants lands nowhere.

## Status

**Built**: the line grammar, the vocabulary, the writer (one segment per process,
level-filtered, flushed per entry, wasm-clean through a sink seam), the layered
`log.toml`, the `urn:log:write` / `urn:log:config` endpoints with their
capabilities declared and enforced, **the transreptor** — `urn:log:transrept`
over piped bytes, `urn:log:{segment}` over a segment on disk (Turtle by default,
the file itself on request, windowed by `since` / `until` / `from_seq` /
`to_seq`, and answering `Exists` in O(header) so a chain walk can follow a
`@prev` without reading what it points at), `urn:log:segments` to list what
there is to query, **`LogTracer` — the kernel writing its own resolutions,
cache hits and capability denials, per process or per principal** — the
operator-settable seal and rotation cadences, and **all four tamper-evidence layers**: the in-memory hash chain, seals on a count-or-time
cadence with a signer seam, `@prev` carrying the chain across rotations and
restarts, and rotation as verify + seal + validate with `log:ChainBroken` as an
entry. `urn:log:verify` walks it, and checks brackets as well as hashes.

**Not built, and the pitch must not outrun it**:

* **Seal signatures are not checked here, and the level is not authenticated.**
  Verification proves entries were not altered by anyone who did not recompute
  the unkeyed chain, and that gaps are *recorded*; it does not prove a signature
  is good (that is `urn:sign:verify` with a key this crate never holds) and it
  does not prove a level change was involuntary (that needs a MAC over a key the
  application cannot hold — the helper-app work). The full list is under "What
  `urn:log:verify` proves, and what it cannot" above.
* **A segment is only greppable at the granularity it is queryable.**
  Transreption is O(segment); there is no index, and `urn:log:segments` is a
  directory listing rather than a catalog.
* No retention on disk and no `log:Tombstone` (a session trail's retention limit
  is a limit on what it reads), no central collection, no SHACL on write —
  "validate" in a rotation is the structural walk, not shapes, and this README
  will not let that word carry more than it does.
* **A principal is recorded, never authenticated, and never correlated.** The
  host names it (at its door, in the capability, or per call); nothing here checks
  that the name is the one that authenticated,
  and there is no index from a principal to its entries — finding one tenant's
  work is still `grep`, or a transreption of the whole segment.

**Logging is off until a host opens a writer**, and binding the endpoints does
not open one. The module cannot tell whether it is inside a daemon or a one-shot
`ikigai -c`, and a one-shot that opened a segment would put a process that did
nothing into the journal beside the servers. The knob lives here; the policy
lives in the host.

## Accessibility

People read this crate's output with `grep`, `tail` and a pager as often as through the kernel:
the log lines, the verify report and the errors. [ACCESSIBILITY.md](ACCESSIBILITY.md) says what
that text is, the rules it follows, what is not tested, and how to report a barrier.

## License

Dual-licensed, at your option:

* MIT — [LICENSE-MIT](LICENSE-MIT)
* Apache License 2.0 — [LICENSE-APACHE](LICENSE-APACHE)

Unless you state otherwise, any contribution you intentionally submit for
inclusion in this crate is dual-licensed on those terms, with no additional
conditions.
