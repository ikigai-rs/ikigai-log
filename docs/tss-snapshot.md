# Time series snapshots

`ikigai_log::tss::transrept` reads one immutable snapshot of one time series source and answers
its named readings and one Turtle graph. It is a pure function: it takes resolved metadata
(`tss::Metadata`) and frozen row bytes. It does not read the log, make a projection, allocate
source ids, follow a growing file or fetch anything. The design is
[the time series note](design/time-series-sources.md), sections 2, 3, 6 and 7.

## The pinned draft

The terms are those of the RDF Time Series Sources draft, pinned in `tss::pin`:

| Item | Value |
|---|---|
| Repository | `https://github.com/KNowledgeOnWebScale/rdf-tss` |
| Commit | `82fcaf73473c0eaf257680cd3586ee5611e7f834` |
| `tss.ttl` SHA-256 | `df200090c259a426d61dc07eaa2fe6d85ad09a8211b0d9165d33a57e3057f5d9` (CC BY 4.0) |
| `spec.bs` SHA-256 | `696aa0947f4c2c5b6b480fe78b1e9f2ab860ba6a16be2e08b4922e05b35439f6` (no license stated) |

Nothing is copied from either file. The code keeps only the IRIs of the terms it uses:
`tss:CSVSource`, `tss:EmbeddedJSONSource`, `tss:EmbeddedRDFSource`, `tss:Point`,
`tss:hasPoint`, `tss:field`, `tss:time` and `tss:value`. The fixtures in `tests/fixtures/tss`
were written for this repository. No build and no test fetches the draft.

## Forms

| Form | Row bytes | Needs |
|---|---|---|
| `Form::Csv` (`tss:CSVSource`) | The data file: a UTF-8 header line naming the columns, comma separated, RFC 4180 quoting | the `tss` feature |
| `Form::Json` (`tss:EmbeddedJSONSource`) | The JSON text of `tss:points`: one array of flat objects, one per row, each value a JSON string | the `tss` feature |
| `Form::Rdf` (`tss:EmbeddedRDFSource`) | Turtle holding the `tss:hasPoint` links and the points, every node named | the `tss` feature |

An empty CSV cell, a missing JSON key, JSON `null` and the JSON string `""` are an empty value:
that field has no point in that row. A row with a value for only one field gives one point.

A CSV header names every field of the source, and a JSON row names a key once.

The `tss` feature is off by default and adds three crates: `csv`, BurntSushi's RFC 4180 reader
(MIT OR Unlicense; 1.4.0, its latest release when this was written), `serde_json`, and
`ikigai-rdf` without its default features, for the bounds it shares on RDF input. A host that
does not turn the feature on gets none of them. Without it, every snapshot is refused with a
sentence naming the feature.

## Names and times

A reading's point is named by its value field's point template (`tss:aboutUrl` in CSV and JSON
metadata), whose one variable is the time column. The variable is the row's instant in the
canonical UTC spelling `YYYY-MM-DDThh:mm:ss.fffZ`, expanded as RFC 6570 simple expansion does,
so its colons become `%3A`:

```text
urn:log:point:publisher:demo:source:42:field:dur:time:2026-12-16T00%3A00%3A30.120Z
```

A time may be written with `Z` or any offset from `-14:00` to `+14:00`, whole hours or not;
`2026-12-16T05:30:31.5+05:30` is the instant `2026-12-16T00:00:31.500Z`. Exactly three fraction
digits are kept (milliseconds). Fewer are padded with zeros. More are accepted only when the
extra digits are zeros; otherwise the time is refused, because nothing is ever rounded.

`tss:time` on a point keeps the row's time as written, with the time field's datatype: the
pinned draft says the point's time is the row's time, and where the note's example shows the
canonical spelling there, the draft wins. The canonical spelling is in the name.

Embedded RDF points are not minted: they must already carry the name the template makes, or
the snapshot is refused with the name to use.

## The graph

The graph is `tss:hasPoint` links from the source, then one block per point with `tss:field`,
`tss:time` and `tss:value`. Every node is an IRI; there is no blank node, because none of
these forms requires one. Readings are ordered by instant, then by the metadata's value field
order, so the same snapshot always gives the same bytes. The metadata itself is not repeated in
the graph; it is the caller's, already resolved.

## The snapshot name

A snapshot is named `urn:log:snapshot:sha256:{digest}`, where `{digest}` is the lowercase hex
SHA-256 of these bytes (`tss::digest_input`), each line ending in one line feed:

```text
ikigai-log tss snapshot
profile {profile version}
class {class IRI}
source {source IRI}
time {time field IRI} {time column} {time datatype IRI}
value {field IRI} {column} {datatype IRI} {point template}      (one line per value field, in order)
rows {number of row bytes, decimal}
{the row bytes, exactly as given}
```

IRIs hold no spaces and column names are `[a-z][a-z0-9_]*`, so the header is unambiguous, and
the length line fixes where the rows begin and end. Any change to the metadata or to one byte of
the rows is another name, and the same metadata and rows always give the same name, readings
and graph: a snapshot never changes under its name.

Pinned vector (`snapshot_name_pinned_vector` in `tests/tss_snapshot.rs`): the CSV metadata of
source 42 in `tests/tss_snapshot.rs` with the rows
`time,dur,wait\n2026-12-16T00:00:30.120Z,12,0\n` (44 bytes) is

```text
urn:log:snapshot:sha256:639e02c538ea24c3d010aac3ade577911bc3ed776fc64ea42119b333a62636f3
```

## Limits

| Constant | Value | What it bounds |
|---|---|---|
| `MAX_BYTES` | 1,048,576 | Row bytes in one snapshot |
| `MAX_ROW_BYTES` | 4,096 | One CSV record with its line end, one JSON row object, or one line of Turtle |
| `MAX_ROWS` | 10,000 | Rows (distinct instants) |
| `MAX_FIELDS` | 16 | Fields of a source, the time field included; also CSV header columns |
| `MAX_JSON_DEPTH` | 2 | JSON nesting, checked by a scan before the parse |
| `MAX_RDF_HELD_BYTES` | 67,108,864 | What embedded RDF holds once parsed, every name counted in full |
| `ikigai_rdf::MAX_TURTLE_NESTING` | 64 | Statements nested in each other in embedded RDF, checked by a scan before the parse |

## Refusals

Each refusal is one sentence that names the row, the key or the limit, and says how to proceed:
a second row at one instant in one source, in any spelling; a missing or malformed time; a value
outside its field's datatype; an unknown profile version; an unnamed (blank) source, field or
point; a CSV row with more cells (or fewer) than the header; rows that do not end at a complete
row; a key or column no field describes, a key written twice, and a field the CSV header does
not name; two fields with one point template; and each limit above.

A refusal that quotes input shows at most 80 characters of each quote, then `… (cut)`, and
escapes every control, line or paragraph separator and bidirectional formatting character as the
log line does (`\n`, `\u{202e}`), so a refusal is one printable line that reads in its written
order.
