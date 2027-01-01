//! The time series snapshot transreptor (ledger #5050): one series written three times (CSV,
//! embedded JSON, embedded RDF) gives the same named readings and the same bytes as a graph
//! written by hand; each refusal and each bound; the snapshot name and its pinned vector.
//! Nothing here fetches anything: the fixtures are in `tests/fixtures/tss`.

use ikigai_log::tss::{
    canonical_utc, pin, snapshot_name, transrept, Field, Form, Metadata, Snapshot, FRACTION_DIGITS,
    MAX_FIELDS, PROFILE_VERSION, XSD_DATE_TIME, XSD_DECIMAL, XSD_INTEGER,
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tss/");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}{name}")).unwrap()
}

fn meta(source: u32, form: Form) -> Metadata {
    let field = |name: &str| Field {
        iri: format!("urn:log:field:publisher:demo:source:{source}:name:{name}"),
        column: name.to_owned(),
        datatype: XSD_INTEGER.to_owned(),
        point_template: format!(
            "urn:log:point:publisher:demo:source:{source}:field:{name}:time:{{time}}"
        ),
    };
    Metadata {
        profile: PROFILE_VERSION.to_owned(),
        form,
        source: format!("urn:log:series:publisher:demo:id:{source}"),
        time: Field {
            point_template: String::new(),
            datatype: XSD_DATE_TIME.to_owned(),
            ..field("time")
        },
        values: vec![field("dur"), field("wait")],
    }
}

fn refusal(m: &Metadata, rows: &[u8]) -> String {
    transrept(m, rows).unwrap_err().to_string()
}

fn ok(m: &Metadata, rows: &[u8]) -> Snapshot {
    transrept(m, rows).unwrap_or_else(|e| panic!("refused: {e}"))
}

#[test]
fn rdf_gives_the_hand_written_graph() {
    for source in [42, 43] {
        let s = ok(&meta(source, Form::Rdf), &fixture(&format!("{source}.ttl")));
        let expected = String::from_utf8(fixture(&format!("{source}.expected.ttl"))).unwrap();
        assert_eq!(s.turtle(), expected, "source {source}");
        assert!(!s.turtle().contains("_:"), "no blank node");
        assert!(!s.turtle().contains('['), "no anonymous node");
    }
}

#[test]
fn the_graph_parses_back_with_no_blank_node() {
    use oxrdfio::{RdfFormat, RdfParser};
    let s = ok(&meta(42, Form::Rdf), &fixture("42.ttl"));
    let quads: Vec<_> = RdfParser::from_format(RdfFormat::Turtle)
        .for_slice(s.turtle().as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(quads.len(), 4 + 4 * 3);
    for q in quads {
        assert!(q.subject.is_named_node());
        assert!(!q.object.is_blank_node());
    }
}

#[test]
fn offsets_name_one_instant_in_separate_sources() {
    let a = ok(&meta(42, Form::Rdf), &fixture("42.ttl"));
    let b = ok(&meta(43, Form::Rdf), &fixture("43.ttl"));
    assert_eq!(a.readings()[0].instant, b.readings()[0].instant);
    assert_ne!(a.readings()[0].time, b.readings()[0].time);
    assert_ne!(a.readings()[0].point, b.readings()[0].point);
    // The half-hour offset: 05:30:31.5+05:30 is 00:00:31.500Z.
    assert_eq!(a.readings()[2].instant, "2026-12-16T00:00:31.500Z");
}

#[test]
fn times_are_canonical_utc_with_milliseconds_and_never_rounded() {
    assert_eq!(FRACTION_DIGITS, 3);
    for (input, want) in [
        ("2026-12-16T00:00:32Z", "2026-12-16T00:00:32.000Z"),
        ("2026-12-16T00:00:30.1200Z", "2026-12-16T00:00:30.120Z"),
        ("2026-12-16T05:30:31.5+05:30", "2026-12-16T00:00:31.500Z"),
        ("2026-12-31T23:15:00.000-00:45", "2027-01-01T00:00:00.000Z"),
        ("2024-03-01T05:45:00+05:45", "2024-03-01T00:00:00.000Z"),
        ("2024-03-01T00:00:00+14:00", "2024-02-29T10:00:00.000Z"),
    ] {
        assert_eq!(canonical_utc(input).unwrap(), want, "{input}");
    }
    for bad in [
        "2026-12-16T00:00:30.1205Z", // would need rounding
        "2026-12-16T00:00:30",       // no zone
        "2026-02-29T00:00:00Z",      // no such day
        "2026-12-16T24:00:00Z",
        "2026-12-16T00:00:30.Z",
        "2026-12-16T00:00:30+14:30",
        "2026-12-16 00:00:30Z",
    ] {
        assert!(canonical_utc(bad).is_err(), "{bad}");
    }
}

#[test]
fn pin_is_the_one_in_the_item() {
    assert_eq!(
        pin::REPOSITORY,
        "https://github.com/KNowledgeOnWebScale/rdf-tss"
    );
    assert_eq!(pin::COMMIT, "82fcaf73473c0eaf257680cd3586ee5611e7f834");
    assert_eq!(
        pin::TSS_TTL_SHA256,
        "df200090c259a426d61dc07eaa2fe6d85ad09a8211b0d9165d33a57e3057f5d9"
    );
    assert_eq!(
        pin::SPEC_BS_SHA256,
        "696aa0947f4c2c5b6b480fe78b1e9f2ab860ba6a16be2e08b4922e05b35439f6"
    );
}

/// The vector in `docs/tss-snapshot.md`.
#[test]
fn snapshot_name_pinned_vector() {
    let rows = b"time,dur,wait\n2026-12-16T00:00:30.120Z,12,0\n";
    assert_eq!(
        snapshot_name(&meta(42, Form::Csv), rows).unwrap(),
        "urn:log:snapshot:sha256:639e02c538ea24c3d010aac3ade577911bc3ed776fc64ea42119b333a62636f3"
    );
}

#[test]
fn a_snapshot_never_changes_under_its_name() {
    let m = meta(42, Form::Rdf);
    let rows = fixture("42.ttl");
    let a = ok(&m, &rows);
    let b = ok(&m, &rows);
    assert_eq!(a, b);
    assert!(a.name().starts_with("urn:log:snapshot:sha256:"));
    assert_eq!(a.name().len(), "urn:log:snapshot:sha256:".len() + 64);
    // Any change to the rows or the metadata is another name.
    let mut changed = rows.clone();
    changed.extend_from_slice(b"\n");
    assert_ne!(ok(&m, &changed).name(), a.name());
    let mut m2 = m.clone();
    m2.values[1].datatype = XSD_DECIMAL.to_owned();
    assert_ne!(snapshot_name(&m2, &rows).unwrap(), a.name());
    let mut m3 = m.clone();
    m3.form = Form::Csv;
    assert_ne!(snapshot_name(&m3, &rows).unwrap(), a.name());
}

#[test]
fn rdf_refusals() {
    let m = meta(42, Form::Rdf);
    let head = "@prefix tss: <https://w3id.org/tss#> .\n@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n";
    let point = |iri: &str, field: &str, time: &str, value: &str| {
        format!(
            "<urn:log:series:publisher:demo:id:42> tss:hasPoint <{iri}> .\n<{iri}> tss:field <urn:log:field:publisher:demo:source:42:name:{field}> ; tss:time \"{time}\"^^xsd:dateTime ; tss:value {value} .\n"
        )
    };
    let p = |field: &str, t: &str| {
        format!("urn:log:point:publisher:demo:source:42:field:{field}:time:{t}")
    };
    // A second row at one instant, in another spelling.
    let rows = format!(
        "{head}{}{}",
        point(
            &p("dur", "2026-12-16T00%3A00%3A30.120Z"),
            "dur",
            "2026-12-16T00:00:30.120Z",
            "\"1\"^^xsd:integer"
        ),
        point(
            &p("wait", "2026-12-16T00%3A00%3A30.120Z"),
            "wait",
            "2026-12-16T00:00:30.12Z",
            "\"1\"^^xsd:integer"
        ),
    );
    let e = refusal(&m, rows.as_bytes());
    assert!(
        e.contains("second row at instant 2026-12-16T00:00:30.120Z"),
        "{e}"
    );
    // A value outside its declared datatype.
    let rows = format!(
        "{head}{}",
        point(
            &p("dur", "2026-12-16T00%3A00%3A30.120Z"),
            "dur",
            "2026-12-16T00:00:30.120Z",
            "\"1.5\"^^xsd:decimal"
        ),
    );
    let e = refusal(&m, rows.as_bytes());
    assert!(e.contains("outside its field's declared"), "{e}");
    let rows = format!(
        "{head}{}",
        point(
            &p("dur", "2026-12-16T00%3A00%3A30.120Z"),
            "dur",
            "2026-12-16T00:00:30.120Z",
            "\"x\"^^xsd:integer"
        ),
    );
    let e = refusal(&m, rows.as_bytes());
    assert!(
        e.contains("column \"dur\", which is not an xsd:integer"),
        "{e}"
    );
    // A malformed time.
    let rows = format!(
        "{head}{}",
        point(
            &p("dur", "2026-12-16T00%3A00%3A30.120Z"),
            "dur",
            "2026-12-16T00:00:30",
            "\"1\"^^xsd:integer"
        ),
    );
    let e = refusal(&m, rows.as_bytes());
    assert!(e.contains("malformed time \"2026-12-16T00:00:30\""), "{e}");
    // A blank point.
    let rows = format!(
        "{head}<urn:log:series:publisher:demo:id:42> tss:hasPoint [ tss:value \"1\"^^xsd:integer ] .\n"
    );
    let e = refusal(&m, rows.as_bytes());
    assert!(e.contains("unnamed (blank) node"), "{e}");
    // A point not named as the profile names it.
    let rows = format!(
        "{head}{}",
        point(
            "urn:x:other",
            "dur",
            "2026-12-16T00:00:30.120Z",
            "\"1\"^^xsd:integer"
        ),
    );
    let e = refusal(&m, rows.as_bytes());
    assert!(e.contains("name it <urn:log:point:"), "{e}");
    // A file that does not end at a complete line.
    let e = refusal(&m, format!("{head}<urn:a> tss:hasPoint").as_bytes());
    assert!(e.contains("does not end at a complete line"), "{e}");
    let e = refusal(&m, format!("{head}<urn:a> tss:hasPoint\n").as_bytes());
    assert!(e.contains("not complete Turtle"), "{e}");
}

#[test]
fn metadata_refusals() {
    let mut m = meta(42, Form::Rdf);
    m.profile = "2".to_owned();
    let e = refusal(&m, b"");
    assert!(e.contains("Profile version \"2\" is unknown"), "{e}");
    for blank in ["_:b0", ""] {
        let mut m = meta(42, Form::Rdf);
        m.source = blank.to_owned();
        let e = refusal(&m, b"");
        assert!(e.contains("source node is an unnamed (blank) node"), "{e}");
        let mut m = meta(42, Form::Rdf);
        m.values[0].iri = blank.to_owned();
        let e = refusal(&m, b"");
        assert!(
            e.contains("value field node is an unnamed (blank) node"),
            "{e}"
        );
    }
    let mut m = meta(42, Form::Rdf);
    m.values[0].point_template = "urn:x:{time}:{dur}".to_owned();
    assert!(refusal(&m, b"").contains("one variable {time}"));
}

#[test]
fn refusals_escape_and_cut_quoted_input() {
    let m = meta(42, Form::Rdf);
    let head = "@prefix tss: <https://w3id.org/tss#> .\n@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n";
    let rows = |time: &str| {
        format!(
            "{head}<urn:log:series:publisher:demo:id:42> tss:hasPoint <urn:x:p> .\n<urn:x:p> tss:field <urn:log:field:publisher:demo:source:42:name:dur> ; tss:time \"{time}\"^^xsd:dateTime ; tss:value \"1\"^^xsd:integer .\n"
        )
    };
    // Turtle escapes: an escape character and a right-to-left override in the time.
    let e = refusal(&m, rows("2026\\u001B[2J\\u202Ex").as_bytes());
    assert!(e.contains(r"2026\u{1b}[2J\u{202e}x"), "{e}");
    assert!(!e.chars().any(|c| c.is_control() || c == '\u{202e}'), "{e}");
    let long = "9".repeat(500);
    let e = refusal(&m, rows(&long).as_bytes());
    assert!(e.contains(&format!("\"{}… (cut)\"", "9".repeat(80))), "{e}");
    assert!(e.len() < 400, "{e}");
}

fn with_fields(n: usize, form: Form) -> Metadata {
    let mut m = meta(42, form);
    m.values = (0..n - 1)
        .map(|i| Field {
            iri: format!("urn:x:f{i}"),
            column: format!("f{i}"),
            datatype: XSD_INTEGER.to_owned(),
            point_template: format!("urn:x:p{i}:{{time}}"),
        })
        .collect();
    m
}

#[test]
fn field_bound() {
    assert!(transrept(&with_fields(MAX_FIELDS, Form::Rdf), b"").is_ok());
    let e = refusal(&with_fields(MAX_FIELDS + 1, Form::Rdf), b"");
    assert!(e.contains("MAX_FIELDS"), "{e}");
}

#[test]
fn an_empty_source_has_no_readings() {
    let s = ok(&meta(42, Form::Rdf), b"");
    assert!(s.readings().is_empty());
    assert_eq!(s.turtle(), "@prefix tss: <https://w3id.org/tss#> .\n\n");
}

#[cfg(not(feature = "tss"))]
#[test]
fn without_the_feature_csv_and_json_are_refused_by_name() {
    assert!(refusal(&meta(42, Form::Csv), &fixture("42.csv")).contains("`tss` feature"));
    assert!(refusal(&meta(42, Form::Json), &fixture("42.json")).contains("`tss` feature"));
}

#[cfg(feature = "tss")]
mod formats {
    use super::*;
    use ikigai_log::tss::{Refusal, MAX_BYTES, MAX_ROWS, MAX_ROW_BYTES};

    fn csv(rows: &[&str]) -> Vec<u8> {
        let mut s = String::from("time,dur,wait\n");
        for r in rows {
            s.push_str(r);
            s.push('\n');
        }
        s.into_bytes()
    }

    #[test]
    fn csv_json_and_rdf_give_the_same_named_readings_and_bytes() {
        for source in [42, 43] {
            let expected = String::from_utf8(fixture(&format!("{source}.expected.ttl"))).unwrap();
            let rdf = ok(&meta(source, Form::Rdf), &fixture(&format!("{source}.ttl")));
            for (form, ext) in [(Form::Csv, "csv"), (Form::Json, "json")] {
                let s = ok(&meta(source, form), &fixture(&format!("{source}.{ext}")));
                assert_eq!(s.turtle(), expected, "{source}.{ext}");
                assert_eq!(s.readings(), rdf.readings(), "{source}.{ext}");
                assert_ne!(
                    s.name(),
                    rdf.name(),
                    "each representation is its own snapshot"
                );
            }
        }
    }

    #[test]
    fn empty_cells_omit_points() {
        let s = ok(
            &meta(42, Form::Csv),
            &csv(&["2026-12-16T00:00:30Z,,", "2026-12-16T00:00:31Z,1,"]),
        );
        assert_eq!(s.readings().len(), 1);
        let s = ok(
            &meta(42, Form::Json),
            br#"[{"time":"2026-12-16T00:00:30Z","dur":"","wait":null},{"time":"2026-12-16T00:00:31Z","dur":"1"}]"#,
        );
        assert_eq!(s.readings().len(), 1);
    }

    #[test]
    fn csv_refusals() {
        let m = meta(42, Form::Csv);
        let e = refusal(
            &m,
            &csv(&[
                "2026-12-16T00:00:30.120Z,1,1",
                "2026-12-16T05:30:30.12+05:30,2,2",
            ]),
        );
        assert!(e.contains("CSV line 3 is a second row at instant 2026-12-16T00:00:30.120Z, already used by CSV line 2"), "{e}");
        let e = refusal(&m, &csv(&[",1,1"]));
        assert!(
            e.contains("CSV line 2 has no time in column \"time\""),
            "{e}"
        );
        let e = refusal(&m, &csv(&["yesterday,1,1"]));
        assert!(
            e.contains("CSV line 2 has a malformed time \"yesterday\""),
            "{e}"
        );
        let e = refusal(&m, &csv(&["2026-12-16T00:00:30Z,1.5,1"]));
        assert!(
            e.contains("CSV line 2 has \"1.5\" in column \"dur\", which is not an xsd:integer"),
            "{e}"
        );
        let e = refusal(&m, &csv(&["2026-12-16T00:00:30Z,1,1,9"]));
        assert!(
            e.contains("CSV line 2 has 4 cells, more than the 3 columns of the header"),
            "{e}"
        );
        let e = refusal(&m, b"time,dur,wait\n2026-12-16T00:00:30Z,1,1");
        assert!(e.contains("does not end at a complete row"), "{e}");
        let e = refusal(&m, b"time,dur,wait\n2026-12-16T00:00:30Z,\"1,1\n");
        assert!(e.contains("does not end at a complete row"), "{e}");
        let e = refusal(&m, b"time,speed\n");
        assert!(e.contains("column \"speed\""), "{e}");
    }

    #[test]
    fn json_refusals() {
        let m = meta(42, Form::Json);
        let e = refusal(&m, br#"[{"time":"2026-12-16T00:00:30.120Z","dur":"1"},{"time":"2026-12-15T23:30:30.120-00:30","dur":"2"}]"#);
        assert!(e.contains("JSON row 2 is a second row at instant"), "{e}");
        let e = refusal(&m, br#"[{"dur":"1"}]"#);
        assert!(e.contains("JSON row 1 has no time"), "{e}");
        let e = refusal(&m, br#"[{"time":"2026-12-16","dur":"1"}]"#);
        assert!(e.contains("JSON row 1 has a malformed time"), "{e}");
        let e = refusal(&m, br#"[{"time":"2026-12-16T00:00:30Z","dur":"one"}]"#);
        assert!(e.contains("which is not an xsd:integer"), "{e}");
        let e = refusal(&m, br#"[{"time":"2026-12-16T00:00:30Z","dur":1}]"#);
        assert!(e.contains("key \"dur\" that is not a JSON string"), "{e}");
        let e = refusal(&m, br#"[{"time":"2026-12-16T00:00:30Z","speed":"1"}]"#);
        assert!(e.contains("key \"speed\""), "{e}");
        let e = refusal(
            &m,
            br#"[{"time":"2026-12-16T00:00:30Z","dur":"1"},{"time":"#,
        );
        assert!(e.contains("do not end at a complete row"), "{e}");
        let e = refusal(&m, br#"[{"time":"2026-12-16T00:00:30Z","dur":["1"]}]"#);
        assert!(e.contains("MAX_JSON_DEPTH"), "{e}");
    }

    #[test]
    fn byte_bound() {
        let m = meta(42, Form::Csv);
        let pad = |total: usize| {
            let mut v = b"time,dur,wait\n".to_vec();
            v.resize(total - 1, b' ');
            v.push(b'\n');
            v
        };
        // Just under: the bytes are accepted and read (spaces after the header are one
        // row of blank cells, refused for its own reason, not for size).
        let e = refusal(&m, &pad(MAX_BYTES));
        assert!(!e.contains("MAX_BYTES"), "{e}");
        let e = refusal(&m, &pad(MAX_BYTES + 1));
        assert!(e.contains("MAX_BYTES"), "{e}");
    }

    #[test]
    fn row_byte_bound() {
        let m = meta(42, Form::Csv);
        let row = |len: usize| {
            let head = "2026-12-16T00:00:30Z,";
            let mut r = String::from(head);
            r.push_str(&"1".repeat(len - head.len() - 2));
            r.push(',');
            csv(&[&r])
        };
        // A record's bytes include its line end.
        assert!(transrept(&m, &row(MAX_ROW_BYTES)).is_ok());
        let e = refusal(&m, &row(MAX_ROW_BYTES + 1));
        assert!(
            e.contains("CSV line 2") && e.contains("MAX_ROW_BYTES"),
            "{e}"
        );
    }

    #[test]
    fn row_bound() {
        let m = meta(42, Form::Csv);
        let rows = |n: usize| {
            let mut s = String::from("time,dur,wait\n");
            for i in 0..n {
                s.push_str(&format!(
                    "2026-12-16T{:02}:{:02}:{:02}Z,1,\n",
                    i / 3600,
                    i / 60 % 60,
                    i % 60
                ));
            }
            s.into_bytes()
        };
        assert_eq!(ok(&m, &rows(MAX_ROWS)).readings().len(), MAX_ROWS);
        let e = refusal(&m, &rows(MAX_ROWS + 1));
        assert!(e.contains("MAX_ROWS"), "{e}");
    }

    #[test]
    fn csv_field_bound() {
        let header = |n: usize| {
            let mut s = String::from("time");
            for i in 0..n - 1 {
                s.push_str(&format!(",f{i}"));
            }
            s.push('\n');
            s.into_bytes()
        };
        assert!(transrept(&with_fields(MAX_FIELDS, Form::Csv), &header(MAX_FIELDS)).is_ok());
        let e = refusal(&with_fields(MAX_FIELDS, Form::Csv), &header(MAX_FIELDS + 1));
        assert!(e.contains("MAX_FIELDS"), "{e}");
    }

    /// Runs only in the child that `deep_json_is_refused_on_a_2_mib_thread` starts.
    #[test]
    fn deep_json_child() {
        if std::env::var_os("IKIGAI_LOG_TSS_DEEP_CHILD").is_none() {
            return;
        }
        let worker = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(|| {
                let deep = "[".repeat(MAX_BYTES - 1);
                let e: Refusal = transrept(&meta(42, Form::Json), deep.as_bytes()).unwrap_err();
                assert!(e.to_string().contains("MAX_JSON_DEPTH"), "{e}");
            })
            .unwrap();
        worker.join().unwrap();
        println!("deep json refused on a 2 MiB thread");
    }

    #[test]
    fn deep_json_is_refused_on_a_2_mib_thread() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "formats::deep_json_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("IKIGAI_LOG_TSS_DEEP_CHILD", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("deep json refused on a 2 MiB thread"),
            "{stdout}"
        );
        assert!(stdout.contains("1 passed"), "{stdout}");
    }
}
