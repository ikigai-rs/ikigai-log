//! The time series snapshot transreptor (ledger #5050): one immutable snapshot of one source,
//! written as CSV, as embedded JSON or as embedded RDF, read into the same named readings and
//! written as one Turtle graph of `tss:hasPoint` links and points.
//!
//! It is a pure function of resolved metadata ([`Metadata`]) and frozen row bytes. It reads no
//! log, makes no projection, allocates no source id, follows no growing file and fetches
//! nothing. The design is `docs/design/time-series-sources.md`, sections 2, 3, 6 and 7; the
//! names, the digest and the limits are in `docs/tss-snapshot.md`.
//!
//! The terms are those of the RDF Time Series Sources draft pinned in [`pin`]. Nothing is
//! copied from the draft: only the IRIs of the terms used here are constants below.
//!
//! Reading rows needs the `tss` feature, which is off by default. Embedded RDF goes through the
//! bounds every RDF door here shares (`ikigai_rdf`): nesting before the parse, and what the
//! parsed statements hold.

#[cfg(feature = "tss")]
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fmt;

use sha2::{Digest, Sha256};

/// The one place the draft is pinned: its repository, the full commit, and the SHA-256 of each
/// file read at that commit. No build and no test fetches either file.
pub mod pin {
    /// The draft's repository.
    pub const REPOSITORY: &str = "https://github.com/KNowledgeOnWebScale/rdf-tss";
    /// The full commit of the 2026-11-30 draft.
    pub const COMMIT: &str = "82fcaf73473c0eaf257680cd3586ee5611e7f834";
    /// SHA-256 of `tss.ttl` at [`COMMIT`] (CC BY 4.0).
    pub const TSS_TTL_SHA256: &str =
        "df200090c259a426d61dc07eaa2fe6d85ad09a8211b0d9165d33a57e3057f5d9";
    /// SHA-256 of `spec.bs` at [`COMMIT`] (no license stated).
    pub const SPEC_BS_SHA256: &str =
        "696aa0947f4c2c5b6b480fe78b1e9f2ab860ba6a16be2e08b4922e05b35439f6";
}

/// The draft's namespace.
pub const TSS: &str = "https://w3id.org/tss#";
/// `tss:CSVSource`.
pub const TSS_CSV_SOURCE: &str = "https://w3id.org/tss#CSVSource";
/// `tss:EmbeddedJSONSource`.
pub const TSS_EMBEDDED_JSON_SOURCE: &str = "https://w3id.org/tss#EmbeddedJSONSource";
/// `tss:EmbeddedRDFSource`.
pub const TSS_EMBEDDED_RDF_SOURCE: &str = "https://w3id.org/tss#EmbeddedRDFSource";
/// `tss:Point`.
pub const TSS_POINT: &str = "https://w3id.org/tss#Point";
/// `tss:hasPoint`: source to point.
pub const TSS_HAS_POINT: &str = "https://w3id.org/tss#hasPoint";
/// `tss:field`: point to its value field.
pub const TSS_FIELD: &str = "https://w3id.org/tss#field";
/// `tss:time`: the time of the point's row.
pub const TSS_TIME: &str = "https://w3id.org/tss#time";
/// `tss:value`: the reading, a literal of the field's datatype.
pub const TSS_VALUE: &str = "https://w3id.org/tss#value";

#[cfg(feature = "tss")]
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
/// `xsd:dateTime`.
pub const XSD_DATE_TIME: &str = "http://www.w3.org/2001/XMLSchema#dateTime";
/// `xsd:dateTimeStamp`.
pub const XSD_DATE_TIME_STAMP: &str = "http://www.w3.org/2001/XMLSchema#dateTimeStamp";
/// `xsd:integer`.
pub const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";
/// `xsd:decimal`.
pub const XSD_DECIMAL: &str = "http://www.w3.org/2001/XMLSchema#decimal";
/// `xsd:double`.
pub const XSD_DOUBLE: &str = "http://www.w3.org/2001/XMLSchema#double";

/// The only version of this profile this build reads.
pub const PROFILE_VERSION: &str = "1";

/// Most bytes of rows in one snapshot.
pub const MAX_BYTES: usize = 1 << 20;
/// Most bytes in one row: a CSV record with its terminator, one JSON row object, or one line
/// of embedded Turtle.
pub const MAX_ROW_BYTES: usize = 4096;
/// Most rows (distinct instants) in one snapshot.
pub const MAX_ROWS: usize = 10_000;
/// Most fields of one source, the time field included.
pub const MAX_FIELDS: usize = 16;
/// Deepest JSON nesting: an array of flat objects is depth 2. Checked before the parse.
pub const MAX_JSON_DEPTH: usize = 2;
/// Most bytes the statements of embedded RDF may hold once parsed, every name counted in full:
/// a prefix lets a short text name long IRIs, so the bytes of the rows do not bound this.
pub const MAX_RDF_HELD_BYTES: usize = 64 << 20;
/// Fraction digits of a second kept in a point's name: milliseconds, never rounded.
pub const FRACTION_DIGITS: usize = 3;

/// How the rows of a source are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// `tss:CSVSource`: the rows are the bytes of the data file.
    Csv,
    /// `tss:EmbeddedJSONSource`: the rows are the JSON text of `tss:points`.
    Json,
    /// `tss:EmbeddedRDFSource`: the rows are Turtle holding the points.
    Rdf,
}

impl Form {
    /// The class IRI of a source written this way.
    pub fn class(self) -> &'static str {
        match self {
            Form::Csv => TSS_CSV_SOURCE,
            Form::Json => TSS_EMBEDDED_JSON_SOURCE,
            Form::Rdf => TSS_EMBEDDED_RDF_SOURCE,
        }
    }
}

/// One field of a source, resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The field's IRI.
    pub iri: String,
    /// `tss:columnName`: a lowercase name, `[a-z][a-z0-9_]*`.
    pub column: String,
    /// `tss:datatype`.
    pub datatype: String,
    /// For a value field, the RFC 6570 template that names its points (`tss:aboutUrl` in CSV
    /// and JSON metadata; embedded RDF metadata does not state it, but its points must carry
    /// the names it makes). Its one variable is the time field's column name. Empty for the
    /// time field.
    pub point_template: String,
}

/// The resolved metadata of one source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    /// This profile's version; only [`PROFILE_VERSION`] is read.
    pub profile: String,
    /// The class of the source.
    pub form: Form,
    /// The source's IRI.
    pub source: String,
    /// `tss:timeField`, which is also the key.
    pub time: Field,
    /// The value fields, in column order.
    pub values: Vec<Field>,
}

/// Why a snapshot was refused: one sentence naming the row or the key, the limit or the reason,
/// and how to proceed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal(String);

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refusal {}

impl Refusal {
    /// Every character a log line never carries raw (control characters, the line and
    /// paragraph separators, the bidirectional formatting characters) is escaped as the line
    /// writes it, so a refusal is one printable line whatever the input held.
    fn new(sentence: String) -> Refusal {
        Refusal(crate::line::shown(&sentence).to_string())
    }
}

/// Input quoted in a refusal: at most 80 characters, then `… (cut)`, so the omission is said
/// in words. Escaping happens on the whole sentence, one character at a time.
fn cut(text: impl fmt::Display) -> String {
    let text = text.to_string();
    match text.char_indices().nth(80) {
        Some((at, _)) => format!("{}… (cut)", &text[..at]),
        None => text,
    }
}

fn refuse<T>(sentence: String) -> Result<T, Refusal> {
    Err(Refusal::new(sentence))
}

/// One named reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    /// The point's IRI.
    pub point: String,
    /// The value field's IRI.
    pub field: String,
    /// The row's time as written, the lexical form of `tss:time`.
    pub time: String,
    /// The same instant in the canonical UTC spelling used in the point's name.
    pub instant: String,
    /// The reading as written, the lexical form of `tss:value`.
    pub value: String,
    /// The field's datatype.
    pub datatype: String,
}

/// An immutable snapshot: its name, its readings in a fixed order, and their Turtle. Nothing
/// here can be changed after [`transrept`] makes it; other bytes are another name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    name: String,
    readings: Vec<Reading>,
    turtle: String,
}

impl Snapshot {
    /// `urn:log:snapshot:sha256:{digest}`.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// The readings, ordered by instant and then by value field order.
    pub fn readings(&self) -> &[Reading] {
        &self.readings
    }
    /// The graph: `tss:hasPoint` links, then the points, with no blank node.
    pub fn turtle(&self) -> &str {
        &self.turtle
    }
}

/// The bytes a snapshot's digest covers (see `docs/tss-snapshot.md`): a header of one line per
/// item of metadata, then the row bytes exactly as given.
pub fn digest_input(meta: &Metadata, rows: &[u8]) -> Vec<u8> {
    let mut out = String::new();
    out.push_str("ikigai-log tss snapshot\n");
    out.push_str(&format!("profile {}\n", meta.profile));
    out.push_str(&format!("class {}\n", meta.form.class()));
    out.push_str(&format!("source {}\n", meta.source));
    out.push_str(&format!(
        "time {} {} {}\n",
        meta.time.iri, meta.time.column, meta.time.datatype
    ));
    for f in &meta.values {
        out.push_str(&format!(
            "value {} {} {} {}\n",
            f.iri, f.column, f.datatype, f.point_template
        ));
    }
    out.push_str(&format!("rows {}\n", rows.len()));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(rows);
    bytes
}

/// The snapshot name of valid metadata and rows: `urn:log:snapshot:sha256:` and the lowercase
/// hex SHA-256 of [`digest_input`].
pub fn snapshot_name(meta: &Metadata, rows: &[u8]) -> Result<String, Refusal> {
    check_metadata(meta)?;
    let digest = Sha256::digest(digest_input(meta, rows));
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("urn:log:snapshot:sha256:{hex}"))
}

/// The transreptor: resolved metadata and frozen row bytes to an immutable snapshot of named
/// readings, or one refusal.
pub fn transrept(meta: &Metadata, rows: &[u8]) -> Result<Snapshot, Refusal> {
    if rows.len() > MAX_BYTES {
        return refuse(format!(
            "The rows are {} bytes, over the limit of {MAX_BYTES} bytes (MAX_BYTES); split the series into more snapshots.",
            rows.len()
        ));
    }
    let name = snapshot_name(meta, rows)?;
    let raw = match meta.form {
        Form::Csv => read_csv(meta, rows)?,
        Form::Json => read_json(meta, rows)?,
        Form::Rdf => return read_rdf(meta, rows, name),
    };
    let readings = name_rows(meta, raw)?;
    Ok(finish(meta, name, readings))
}

/// One row as read, before its time is checked: where it is, its time, and one optional cell
/// per value field.
struct RawRow {
    label: String,
    time: Option<String>,
    cells: Vec<Option<String>>,
}

fn name_rows(meta: &Metadata, rows: Vec<RawRow>) -> Result<Vec<Reading>, Refusal> {
    let mut seen: HashMap<String, String> = HashMap::new();
    let mut readings = Vec::new();
    for row in rows {
        let Some(time) = row.time else {
            return refuse(format!(
                "{} has no time in column \"{}\"; every row needs one, so write its time or remove the row.",
                row.label, meta.time.column
            ));
        };
        let instant = canonical_utc(&time).map_err(|why| {
            let time = cut(&time);
            Refusal::new(format!(
                "{} has a malformed time \"{time}\" in column \"{}\": {why}.",
                row.label, meta.time.column
            ))
        })?;
        if let Some(first) = seen.insert(instant.clone(), row.label.clone()) {
            return refuse(format!(
                "{} is a second row at instant {instant}, already used by {first}; one source holds one row per instant, so move one of them to a separate source.",
                row.label
            ));
        }
        if seen.len() > MAX_ROWS {
            return refuse(format!(
                "{} is past the limit of {MAX_ROWS} rows (MAX_ROWS); split the series into more snapshots.",
                row.label
            ));
        }
        for (field, cell) in meta.values.iter().zip(row.cells) {
            let Some(value) = cell else { continue };
            check_value(&value, &field.datatype).map_err(|why| {
                let value = cut(&value);
                Refusal::new(format!(
                    "{} has \"{value}\" in column \"{}\", which is not {why}; write it in that form or leave the cell empty.",
                    row.label, field.column
                ))
            })?;
            readings.push(Reading {
                point: expand(&field.point_template, &meta.time.column, &instant),
                field: field.iri.clone(),
                time: time.clone(),
                instant: instant.clone(),
                value,
                datatype: field.datatype.clone(),
            });
        }
    }
    Ok(readings)
}

fn finish(meta: &Metadata, name: String, mut readings: Vec<Reading>) -> Snapshot {
    let order: HashMap<&str, usize> = meta
        .values
        .iter()
        .enumerate()
        .map(|(i, f)| (f.iri.as_str(), i))
        .collect();
    readings.sort_by(|a, b| {
        (a.instant.as_str(), order[a.field.as_str()])
            .cmp(&(b.instant.as_str(), order[b.field.as_str()]))
    });
    let mut t = String::new();
    t.push_str(&format!("@prefix tss: <{TSS}> .\n\n"));
    for r in &readings {
        t.push_str(&format!("<{}> tss:hasPoint <{}> .\n", meta.source, r.point));
    }
    for r in &readings {
        t.push_str(&format!(
            "\n<{}>\n    tss:field <{}> ;\n    tss:time \"{}\"^^<{}> ;\n    tss:value \"{}\"^^<{}> .\n",
            r.point, r.field, r.time, meta.time.datatype, r.value, r.datatype
        ));
    }
    Snapshot {
        name,
        readings,
        turtle: t,
    }
}

// ---------------------------------------------------------------------------------------------
// Metadata

fn check_iri(what: &str, iri: &str) -> Result<(), Refusal> {
    if iri.is_empty() || iri.starts_with("_:") {
        let shown = if iri.is_empty() { "(empty)" } else { iri };
        let shown = cut(shown);
        return refuse(format!(
            "The {what} is an unnamed (blank) node {shown}; name it with an absolute IRI, because this profile mints point names from named nodes."
        ));
    }
    if oxrdf::NamedNode::new(iri).is_err() || iri.contains(char::is_whitespace) {
        let iri = cut(iri);
        return refuse(format!(
            "The {what} \"{iri}\" is not an absolute IRI; name it with one."
        ));
    }
    Ok(())
}

fn check_column(column: &str) -> Result<(), Refusal> {
    let mut chars = column.chars();
    let ok = chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(())
    } else {
        let column = cut(column);
        refuse(format!(
            "The column name \"{column}\" is not a lowercase name ([a-z][a-z0-9_]*); rename the column."
        ))
    }
}

const VALUE_DATATYPES: [&str; 3] = [XSD_INTEGER, XSD_DECIMAL, XSD_DOUBLE];

fn check_metadata(meta: &Metadata) -> Result<(), Refusal> {
    if meta.profile != PROFILE_VERSION {
        return refuse(format!(
            "Profile version \"{}\" is unknown; this build reads only version \"{PROFILE_VERSION}\", so export the source again under that version or use a reader that knows the other.",
            cut(&meta.profile)
        ));
    }
    check_iri("source node", &meta.source)?;
    check_iri("time field node", &meta.time.iri)?;
    check_column(&meta.time.column)?;
    if meta.time.datatype != XSD_DATE_TIME && meta.time.datatype != XSD_DATE_TIME_STAMP {
        return refuse(format!(
            "The time field \"{}\" has datatype <{}>; a time field must be xsd:dateTime or xsd:dateTimeStamp.",
            meta.time.column, meta.time.datatype
        ));
    }
    if meta.values.is_empty() {
        return refuse(
            "The source has no value field; describe at least one, because a source without one has no readings."
                .to_owned(),
        );
    }
    if meta.values.len() + 1 > MAX_FIELDS {
        return refuse(format!(
            "The source has {} fields, over the limit of {MAX_FIELDS} (MAX_FIELDS); split it into more sources.",
            meta.values.len() + 1
        ));
    }
    let mut columns = vec![meta.time.column.as_str()];
    let mut iris = vec![meta.time.iri.as_str()];
    for (i, f) in meta.values.iter().enumerate() {
        check_iri("value field node", &f.iri)?;
        check_column(&f.column)?;
        if columns.contains(&f.column.as_str()) {
            return refuse(format!(
                "The column name \"{}\" is used by two fields; give each field its own.",
                f.column
            ));
        }
        if iris.contains(&f.iri.as_str()) {
            return refuse(format!(
                "The field <{}> is described twice; give each field its own IRI.",
                f.iri
            ));
        }
        columns.push(&f.column);
        iris.push(&f.iri);
        if !VALUE_DATATYPES.contains(&f.datatype.as_str()) {
            return refuse(format!(
                "The value field \"{}\" has datatype <{}>, which this profile does not read; use xsd:integer, xsd:decimal or xsd:double.",
                f.column, f.datatype
            ));
        }
        let variable = format!("{{{}}}", meta.time.column);
        if f.point_template.matches(&variable).count() != 1
            || f.point_template.matches('{').count() != 1
            || f.point_template.matches('}').count() != 1
        {
            return refuse(format!(
                "The point template of field \"{}\" must hold the one variable {variable} and no other; rewrite it.",
                f.column
            ));
        }
        if meta.values[..i]
            .iter()
            .any(|other| other.point_template == f.point_template)
        {
            return refuse(format!(
                "The point template of field \"{}\" is also another field's, so two readings of one row would share a name; give each field its own.",
                f.column
            ));
        }
        let example = expand(
            &f.point_template,
            &meta.time.column,
            "2000-01-01T00:00:00.000Z",
        );
        check_iri("point name made by the template", &example)?;
    }
    Ok(())
}

/// RFC 6570 simple expansion of the one variable: every byte outside the unreserved set is
/// percent-encoded, so the colons of the time become `%3A`.
fn expand(template: &str, column: &str, instant: &str) -> String {
    let mut encoded = String::new();
    for b in instant.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    template.replace(&format!("{{{column}}}"), &encoded)
}

// ---------------------------------------------------------------------------------------------
// Times and values

fn digits(s: &str) -> Option<u32> {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse().ok()
    } else {
        None
    }
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (i64::from(m) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `YYYY-MM-DDThh:mm:ss[.f+](Z|±hh:mm)` to `YYYY-MM-DDThh:mm:ss.fffZ` in UTC. Exactly
/// [`FRACTION_DIGITS`] fraction digits are kept: fewer are padded with zeros, and more are
/// accepted only when the extra digits are zeros, because nothing is ever rounded.
pub fn canonical_utc(s: &str) -> Result<String, String> {
    const FORM: &str =
        "write it as YYYY-MM-DDThh:mm:ss with an optional fraction and a zone, Z or +hh:mm";
    let (body, offset) = if let Some(b) = s.strip_suffix('Z') {
        (b, 0i64)
    } else if s.len() > 6 && matches!(s.as_bytes()[s.len() - 6], b'+' | b'-') {
        let (b, z) = s.split_at(s.len() - 6);
        let sign = if z.starts_with('-') { -1 } else { 1 };
        let (zh, zm) = (z.get(1..3).and_then(digits), z.get(4..6).and_then(digits));
        match (zh, zm, z.as_bytes()[3]) {
            (Some(h), Some(m), b':') if m < 60 && (h < 14 || (h == 14 && m == 0)) => {
                (b, sign * i64::from(h * 60 + m))
            }
            _ => {
                return Err(format!(
                    "its zone is not Z or an offset from -14:00 to +14:00; {FORM}"
                ))
            }
        }
    } else {
        return Err(format!("it has no zone; {FORM}"));
    };
    let (main, fraction) = match body.split_once('.') {
        Some((m, f)) if !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) => (m, f),
        Some(_) => return Err(format!("its fraction of a second is not digits; {FORM}")),
        None => (body, ""),
    };
    let b = main.as_bytes();
    if b.len() != 19
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(FORM.to_owned());
    }
    let field = |r: std::ops::Range<usize>| main.get(r).and_then(digits);
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se)) = (
        field(0..4),
        field(5..7),
        field(8..10),
        field(11..13),
        field(14..16),
        field(17..19),
    ) else {
        return Err(FORM.to_owned());
    };
    let y = i64::from(y);
    if y == 0 || !(1..=12).contains(&mo) || d == 0 || d > days_in_month(y, mo) {
        return Err("its date is not a real day".to_owned());
    }
    if h > 23 || mi > 59 || se > 59 {
        return Err(
            "its time of day is out of range (hours 00 to 23, minutes and seconds 00 to 59)"
                .to_owned(),
        );
    }
    let (kept, rest) = fraction.split_at(fraction.len().min(FRACTION_DIGITS));
    if rest.bytes().any(|b| b != b'0') {
        return Err(format!(
            "it has more than {FRACTION_DIGITS} significant fraction digits, and this profile keeps milliseconds and never rounds"
        ));
    }
    let minutes = days_from_civil(y, mo, d) * 1440 + i64::from(h * 60 + mi) - offset;
    let (uy, um, ud) = civil_from_days(minutes.div_euclid(1440));
    let of_day = minutes.rem_euclid(1440);
    if !(1..=9999).contains(&uy) {
        return Err("in UTC it falls outside the years 0001 to 9999".to_owned());
    }
    Ok(format!(
        "{uy:04}-{um:02}-{ud:02}T{:02}:{:02}:{se:02}.{kept:0<width$}Z",
        of_day / 60,
        of_day % 60,
        width = FRACTION_DIGITS
    ))
}

fn check_value(value: &str, datatype: &str) -> Result<(), &'static str> {
    fn int(s: &str) -> bool {
        let s = s.strip_prefix(['+', '-']).unwrap_or(s);
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }
    fn dec(s: &str) -> bool {
        let s = s.strip_prefix(['+', '-']).unwrap_or(s);
        match s.split_once('.') {
            Some((a, b)) => {
                (!a.is_empty() || !b.is_empty())
                    && a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit())
            }
            None => !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()),
        }
    }
    match datatype {
        XSD_INTEGER if int(value) => Ok(()),
        XSD_INTEGER => Err("an xsd:integer"),
        XSD_DECIMAL if dec(value) => Ok(()),
        XSD_DECIMAL => Err("an xsd:decimal"),
        _ => {
            let ok = matches!(value, "INF" | "+INF" | "-INF" | "NaN")
                || match value.split_once(['e', 'E']) {
                    Some((m, e)) => dec(m) && int(e),
                    None => dec(value),
                };
            if ok {
                Ok(())
            } else {
                Err("an xsd:double")
            }
        }
    }
}

#[cfg(feature = "tss")]
fn check_row_bytes(label: &str, len: usize) -> Result<(), Refusal> {
    if len > MAX_ROW_BYTES {
        return refuse(format!(
            "{label} is {len} bytes, over the limit of {MAX_ROW_BYTES} bytes for one row (MAX_ROW_BYTES); shorten it."
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// CSV

#[cfg(not(feature = "tss"))]
fn read_csv(_: &Metadata, _: &[u8]) -> Result<Vec<RawRow>, Refusal> {
    refuse("This build reads no CSV source; build ikigai-log with the `tss` feature.".to_owned())
}

#[cfg(not(feature = "tss"))]
fn read_json(_: &Metadata, _: &[u8]) -> Result<Vec<RawRow>, Refusal> {
    refuse(
        "This build reads no embedded JSON source; build ikigai-log with the `tss` feature."
            .to_owned(),
    )
}

#[cfg(not(feature = "tss"))]
fn read_rdf(_: &Metadata, _: &[u8], _: String) -> Result<Snapshot, Refusal> {
    refuse(
        "This build reads no embedded RDF source; build ikigai-log with the `tss` feature."
            .to_owned(),
    )
}

#[cfg(feature = "tss")]
fn read_csv(meta: &Metadata, rows: &[u8]) -> Result<Vec<RawRow>, Refusal> {
    let quotes = rows.iter().filter(|&&b| b == b'"').count();
    if !rows.ends_with(b"\n") || quotes % 2 == 1 {
        return refuse(
            "The CSV does not end at a complete row (a line end outside quotes); drop the partial last row or wait until it is written."
                .to_owned(),
        );
    }
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(rows);
    let mut record = csv::ByteRecord::new();
    let mut start = 0usize;
    let mut header: Option<Vec<Option<usize>>> = None;
    let mut width = 0usize;
    let mut time_at = 0usize;
    let mut out = Vec::new();
    loop {
        let more = reader.read_byte_record(&mut record).map_err(|e| {
            let e = cut(&e);
            Refusal::new(format!(
                "The CSV could not be read near byte {start}: {e}; write it as RFC 4180 CSV."
            ))
        })?;
        if !more {
            break;
        }
        let line = record.position().map_or(0, |p| p.line());
        let end = reader.position().byte() as usize;
        let label = format!("CSV line {line}");
        check_row_bytes(&label, end - start)?;
        start = end;
        let cell = |i: usize| -> Result<String, Refusal> {
            String::from_utf8(record[i].to_vec()).map_err(|_| {
                Refusal::new(format!(
                    "{label} is not UTF-8 in cell {}; write the file as UTF-8.",
                    i + 1
                ))
            })
        };
        let Some(map) = &header else {
            if record.len() > MAX_FIELDS {
                return refuse(format!(
                    "The CSV header has {} columns, over the limit of {MAX_FIELDS} (MAX_FIELDS); split the source.",
                    record.len()
                ));
            }
            let mut map = vec![None; meta.values.len()];
            let mut time = None;
            for i in 0..record.len() {
                let name = cell(i)?;
                if name == meta.time.column && time.is_none() {
                    time = Some(i);
                } else if let Some(v) = meta.values.iter().position(|f| f.column == name) {
                    if map[v].is_some() {
                        let name = cut(&name);
                        return refuse(format!(
                            "The CSV header names column \"{name}\" twice; name it once."
                        ));
                    }
                    map[v] = Some(i);
                } else {
                    let name = cut(&name);
                    return refuse(format!(
                        "The CSV header names column \"{name}\", which no field of the source describes; describe it or remove the column."
                    ));
                }
            }
            let Some(t) = time else {
                return refuse(format!(
                    "The CSV header has no time column \"{}\"; add it.",
                    meta.time.column
                ));
            };
            if let Some(v) = map.iter().position(Option::is_none) {
                return refuse(format!(
                    "The CSV header has no column \"{}\" for its field; add it, with empty cells where there is no value, or leave the field out of the source.",
                    meta.values[v].column
                ));
            }
            time_at = t;
            width = record.len();
            header = Some(map);
            continue;
        };
        if record.len() > width {
            return refuse(format!(
                "{label} has {} cells, more than the {width} columns of the header; remove the extra cells or quote a cell that holds the delimiter.",
                record.len()
            ));
        }
        if record.len() < width {
            return refuse(format!(
                "{label} has {} cells, fewer than the {width} columns of the header; write an empty cell for each missing value.",
                record.len()
            ));
        }
        let some = |s: String| (!s.is_empty()).then_some(s);
        let mut cells = Vec::with_capacity(map.len());
        for i in map {
            cells.push(match i {
                Some(i) => some(cell(*i)?),
                None => None,
            });
        }
        let time = some(cell(time_at)?);
        out.push(RawRow { label, time, cells });
        if out.len() > MAX_ROWS {
            return refuse(format!(
                "CSV line {line} is past the limit of {MAX_ROWS} rows (MAX_ROWS); split the series into more snapshots."
            ));
        }
    }
    if header.is_none() {
        return refuse("The CSV has no header line; write one naming the columns.".to_owned());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// JSON

/// Walks the JSON text without building anything, so nesting is bounded before the parse.
/// Answers the byte span of each row object.
#[cfg(feature = "tss")]
fn json_shape(rows: &[u8]) -> Result<Vec<(usize, usize)>, Refusal> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut spans = Vec::new();
    let mut open = 0usize;
    for (i, &b) in rows.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return refuse(format!(
                        "The JSON rows nest deeper than {MAX_JSON_DEPTH} levels (MAX_JSON_DEPTH) at byte {i}; write one array of flat row objects."
                    ));
                }
                if depth == 2 {
                    open = i;
                }
            }
            b']' | b'}' => {
                if depth == 2 {
                    spans.push((open, i + 1));
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    if depth != 0 || in_string {
        return refuse(
            "The JSON rows do not end at a complete row (the array is not closed); drop the partial last row or wait until it is written."
                .to_owned(),
        );
    }
    Ok(spans)
}

/// One row object with every key kept in order: a map would keep the last of two equal keys
/// and lose a reading without a word.
#[cfg(feature = "tss")]
struct JsonRow(Vec<(String, serde_json::Value)>);

#[cfg(feature = "tss")]
impl<'de> serde::Deserialize<'de> for JsonRow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Row;
        impl<'de> serde::de::Visitor<'de> for Row {
            type Value = JsonRow;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a row object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<JsonRow, A::Error> {
                let mut row = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    row.push(entry);
                }
                Ok(JsonRow(row))
            }
        }
        deserializer.deserialize_map(Row)
    }
}

#[cfg(feature = "tss")]
fn read_json(meta: &Metadata, rows: &[u8]) -> Result<Vec<RawRow>, Refusal> {
    use serde_json::Value;
    let spans = json_shape(rows)?;
    for (n, (a, b)) in spans.iter().enumerate() {
        check_row_bytes(&format!("JSON row {}", n + 1), b - a)?;
    }
    if spans.len() > MAX_ROWS {
        return refuse(format!(
            "The JSON has {} rows, over the limit of {MAX_ROWS} (MAX_ROWS); split the series into more snapshots.",
            spans.len()
        ));
    }
    let parsed: Vec<JsonRow> = serde_json::from_slice(rows).map_err(|e| {
        let e = cut(&e);
        Refusal::new(format!(
            "The JSON rows are not one array of row objects ({e}); write them as one."
        ))
    })?;
    let mut out = Vec::with_capacity(parsed.len());
    for (n, JsonRow(object)) in parsed.into_iter().enumerate() {
        let label = format!("JSON row {}", n + 1);
        for (i, (key, _)) in object.iter().enumerate() {
            if object[..i].iter().any(|(other, _)| other == key) {
                let key = cut(key);
                return refuse(format!(
                    "{label} has key \"{key}\" twice; write it once, because only one of the two can be the reading."
                ));
            }
        }
        let mut time = None;
        let mut cells = vec![None; meta.values.len()];
        for (key, value) in object {
            let text = match value {
                Value::Null => None,
                Value::String(s) if s.is_empty() => None,
                Value::String(s) => Some(s),
                _ => {
                    let key = cut(&key);
                    return refuse(format!(
                        "{label} has a value under key \"{key}\" that is not a JSON string; write it as a string holding its lexical form."
                    ));
                }
            };
            if key == meta.time.column {
                time = text;
            } else if let Some(v) = meta.values.iter().position(|f| f.column == key) {
                cells[v] = text;
            } else {
                let key = cut(&key);
                return refuse(format!(
                    "{label} has key \"{key}\", which no field of the source describes; describe it or remove the key."
                ));
            }
        }
        out.push(RawRow { label, time, cells });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Embedded RDF

#[cfg(feature = "tss")]
#[derive(Default)]
struct RdfPoint {
    linked: bool,
    field: Vec<String>,
    time: Vec<(String, String)>,
    value: Vec<(String, String)>,
}

/// A refusal of the shared RDF bounds, as this profile's one sentence.
#[cfg(feature = "tss")]
fn rdf_bound(error: ikigai_core::Error) -> Refusal {
    Refusal::new(match error {
        ikigai_core::Error::OverBudget { .. } => format!(
            "The embedded RDF holds more than {MAX_RDF_HELD_BYTES} bytes once parsed, every name counted in full (MAX_RDF_HELD_BYTES); shorten its names or split the series into more snapshots."
        ),
        _ => format!(
            "The embedded RDF nests statements deeper than {} levels; write each point as plain statements about a named node.",
            ikigai_rdf::MAX_TURTLE_NESTING
        ),
    })
}

#[cfg(feature = "tss")]
fn read_rdf(meta: &Metadata, rows: &[u8], name: String) -> Result<Snapshot, Refusal> {
    use oxrdf::{NamedOrBlankNode, Term};
    use oxrdfio::{RdfFormat, RdfParser};
    if !rows.is_empty() && !rows.ends_with(b"\n") {
        return refuse(
            "The embedded RDF does not end at a complete line; drop the partial last statement or wait until it is written."
                .to_owned(),
        );
    }
    for (n, line) in rows.split(|&b| b == b'\n').enumerate() {
        check_row_bytes(&format!("RDF line {}", n + 1), line.len() + 1)?;
    }
    let Ok(text) = std::str::from_utf8(rows) else {
        return refuse("The embedded RDF is not UTF-8; write it as UTF-8.".to_owned());
    };
    let mut held = ikigai_rdf::ParsedBytes::for_turtle(text, None, MAX_RDF_HELD_BYTES, "rows")
        .map_err(rdf_bound)?;
    let mut points: BTreeMap<String, RdfPoint> = BTreeMap::new();
    for quad in RdfParser::from_format(RdfFormat::Turtle).for_slice(rows) {
        let quad = quad.map_err(|e| {
            let e = cut(&e);
            Refusal::new(format!(
                "The embedded RDF is not complete Turtle ({e}); write whole statements."
            ))
        })?;
        held.add_quad(&quad).map_err(rdf_bound)?;
        let subject = match &quad.subject {
            NamedOrBlankNode::NamedNode(n) => n.as_str().to_owned(),
            other => {
                let other = cut(other);
                return refuse(format!(
                    "The RDF node {other} is an unnamed (blank) node; name every point and metadata node with an IRI."
                ));
            }
        };
        let predicate = quad.predicate.as_str();
        let object = &quad.object;
        if let Term::BlankNode(b) = object {
            let subject = cut(&subject);
            let predicate = cut(predicate);
            let b = cut(b);
            return refuse(format!(
                "The object of <{subject}> <{predicate}> is an unnamed (blank) node {b}; name it with an IRI."
            ));
        }
        match (predicate, object) {
            (TSS_HAS_POINT, Term::NamedNode(p)) if subject == meta.source => {
                points.entry(p.as_str().to_owned()).or_default().linked = true;
            }
            (TSS_HAS_POINT, _) => {
                let subject = cut(&subject);
                return refuse(format!(
                    "<{subject}> links a point with tss:hasPoint but is not the source <{}>; keep one source per snapshot.",
                    meta.source
                ));
            }
            (RDF_TYPE, Term::NamedNode(t)) if t.as_str() == TSS_POINT => {
                points.entry(subject).or_default();
            }
            (TSS_FIELD, Term::NamedNode(f)) => points
                .entry(subject)
                .or_default()
                .field
                .push(f.as_str().to_owned()),
            (TSS_TIME, Term::Literal(l)) => points
                .entry(subject)
                .or_default()
                .time
                .push((l.value().to_owned(), l.datatype().as_str().to_owned())),
            (TSS_VALUE, Term::Literal(l)) => points
                .entry(subject)
                .or_default()
                .value
                .push((l.value().to_owned(), l.datatype().as_str().to_owned())),
            _ => {
                let subject = cut(&subject);
                let predicate = cut(predicate);
                return refuse(format!(
                    "<{subject}> states <{predicate}>, which an embedded point of this profile does not; keep only tss:hasPoint, tss:field, tss:time and tss:value."
                ));
            }
        }
    }
    // Rows are the points of one time as written; a second spelling of the same instant is a
    // second row, refused in `name_rows`.
    let mut rows_by_time: BTreeMap<String, RawRow> = BTreeMap::new();
    let mut named: Vec<(String, usize, String)> = Vec::new();
    for (iri, p) in points {
        let label = format!("RDF point <{}>", cut(&iri));
        if !p.linked {
            return refuse(format!(
                "{label} is not linked from the source with tss:hasPoint; link it or remove it."
            ));
        }
        let one = |what: &str, n: usize| -> Result<(), Refusal> {
            if n == 1 {
                Ok(())
            } else {
                refuse(format!(
                    "{label} has {n} {what} statements; a point has exactly one."
                ))
            }
        };
        one("tss:field", p.field.len())?;
        one("tss:time", p.time.len())?;
        one("tss:value", p.value.len())?;
        let Some(v) = meta.values.iter().position(|f| f.iri == p.field[0]) else {
            return refuse(format!(
                "{label} names field <{}>, which is not a value field of the source; name one of its value fields.",
                cut(&p.field[0])
            ));
        };
        let (time, time_type) = &p.time[0];
        if *time_type != meta.time.datatype {
            let time_type = cut(time_type);
            return refuse(format!(
                "{label} has a time of datatype <{time_type}>, not the time field's <{}>; write it with that datatype.",
                meta.time.datatype
            ));
        }
        let (value, value_type) = &p.value[0];
        if *value_type != meta.values[v].datatype {
            let value_type = cut(value_type);
            return refuse(format!(
                "{label} has a value of datatype <{value_type}>, outside its field's declared <{}>; write it with that datatype.",
                meta.values[v].datatype
            ));
        }
        let row = rows_by_time.entry(time.clone()).or_insert_with(|| RawRow {
            label: format!("The RDF row at time \"{}\"", cut(time)),
            time: Some(time.clone()),
            cells: vec![None; meta.values.len()],
        });
        if row.cells[v].is_some() {
            let time = cut(time);
            return refuse(format!(
                "{label} is a second point for field \"{}\" at time \"{time}\"; one source holds one reading per field and instant, so move one to a separate source.",
                meta.values[v].column
            ));
        }
        row.cells[v] = Some(value.clone());
        named.push((time.clone(), v, iri));
    }
    let readings = name_rows(meta, rows_by_time.into_values().collect())?;
    let names: HashMap<(&str, &str), &str> = readings
        .iter()
        .map(|r| ((r.time.as_str(), r.field.as_str()), r.point.as_str()))
        .collect();
    for (time, v, iri) in named {
        let expected = names
            .get(&(time.as_str(), meta.values[v].iri.as_str()))
            .copied()
            .unwrap_or_default();
        if iri != expected {
            let iri = cut(&iri);
            return refuse(format!(
                "RDF point <{iri}> is not named as this profile names it; name it <{expected}>."
            ));
        }
    }
    Ok(finish(meta, name, readings))
}
