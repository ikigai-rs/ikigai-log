//! Door tracing, step 3 (ledger #5117): the `otlp` feature. A door line becomes
//! a server span whose every attribute is one of the line's own columns, and
//! export never makes a request wait.

mod otlp_common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use ikigai_log::otlp::{
    fold_to_first_segment, span_for, DoorSpans, Protocol, RenderOptions, TraceConfig, TraceError,
};
use ikigai_log::{Access, Caller, Entry, Timestamp};
use opentelemetry::trace::{SpanKind, Status};
use opentelemetry::Value;

use otlp_common::*;

fn attributes(span: &opentelemetry_sdk::trace::SpanData) -> Vec<(String, String)> {
    span.attributes
        .iter()
        .map(|kv| (kv.key.as_str().to_string(), kv.value.as_str().into_owned()))
        .collect()
}

/// Which line column each attribute is the rendering of. `rpc.system.name` is
/// the one constant; `network.protocol.name` says which door.
fn column_of(attribute: &str) -> &'static str {
    match attribute {
        "rpc.system.name" => "(constant)",
        "rpc.method" => "verb",
        "ikigai.door" | "network.protocol.name" => "door",
        "ikigai.resource" => "(subject)",
        "ikigai.outcome" | "error.type" => "outcome",
        "ikigai.wait_ms" => "wait",
        "ikigai.eval_ms" => "eval",
        "ikigai.budget_ms" => "budget",
        "ikigai.response.bytes" | "http.response.body.size" => "bytes",
        "enduser.id" => "principal",
        other => panic!("{other} is not the rendering of any door line column"),
    }
}

#[test]
fn a_span_is_the_line_s_ids_and_times_never_core_s_spans() {
    let mut line = traced_line();
    // Core's internal spans on the same line must not reach the span.
    line.fields.push(("span".into(), "7".into()));
    line.fields.push(("parent".into(), "6".into()));
    let span = span_for(&line, &RenderOptions::default()).expect("a traced line is a span");

    assert_eq!(span.span_context.trace_id().to_string(), TRACE_HEX);
    assert_eq!(span.span_context.span_id().to_string(), SPAN_HEX);
    assert_eq!(span.parent_span_id.to_string(), PARENT_HEX);
    assert!(span.parent_span_is_remote);
    assert_eq!(span.span_kind, SpanKind::Server);
    assert_eq!(span.name, "http source");
    assert_eq!(span.start_time, UNIX_EPOCH + Duration::from_millis(T0));
    assert_eq!(span.end_time, UNIX_EPOCH + Duration::from_millis(T0 + 12));
    assert_eq!(span.status, Status::Unset);
    assert_eq!(
        span.instrumentation_scope.schema_url(),
        Some("https://opentelemetry.io/schemas/1.42.0")
    );
}

#[test]
fn every_attribute_is_one_of_the_line_s_columns() {
    let line = traced_line().with("eval", "4");
    let options = RenderOptions {
        principal: true,
        ..RenderOptions::default()
    };
    let span = span_for(&line, &options).unwrap();
    let columns: BTreeSet<&str> = line.fields.iter().map(|(k, _)| k.as_str()).collect();
    for (attribute, value) in attributes(&span) {
        match column_of(&attribute) {
            "(constant)" => assert_eq!(value, "ikigai"),
            "(subject)" => assert_eq!(value, "urn:iki:{rest}"),
            "door" if attribute == "network.protocol.name" => assert_eq!(value, "http"),
            column => {
                assert!(columns.contains(column), "{attribute} has no {column}=");
                assert_eq!(Some(value.as_str()), line.get(column), "{attribute}");
            }
        }
    }
    // Never sent: the query, the grant, the session, the credential, the full subject.
    let sent: Vec<String> = attributes(&span).into_iter().map(|(_, v)| v).collect();
    assert!(!sent.iter().any(|v| v.contains("lang")));
    assert!(!sent.iter().any(|v| v.contains("4820")));
    assert!(!sent.iter().any(|v| v.contains("passkey")));
}

#[test]
fn the_principal_is_not_sent_unless_the_host_asks() {
    let line = traced_line();
    let span = span_for(&line, &RenderOptions::default()).unwrap();
    assert!(!attributes(&span).iter().any(|(k, _)| k == "enduser.id"));
    assert!(!attributes(&span)
        .iter()
        .any(|(_, v)| v.contains("urn:agent:alice")));

    let asked = RenderOptions {
        principal: true,
        ..RenderOptions::default()
    };
    let span = span_for(&line, &asked).unwrap();
    assert!(attributes(&span).contains(&("enduser.id".into(), "urn:agent:alice".into())));
}

#[test]
fn eval_is_absent_unless_the_line_has_it() {
    let span = span_for(&traced_line(), &RenderOptions::default()).unwrap();
    let keys: Vec<String> = attributes(&span).into_iter().map(|(k, _)| k).collect();
    assert!(keys.contains(&"ikigai.wait_ms".to_string()));
    assert!(keys.contains(&"ikigai.budget_ms".to_string()));
    assert!(!keys.contains(&"ikigai.eval_ms".to_string()));

    let span = span_for(&traced_line().with("eval", "4"), &RenderOptions::default()).unwrap();
    assert!(span
        .attributes
        .iter()
        .any(|kv| kv.key.as_str() == "ikigai.eval_ms" && kv.value == Value::I64(4)));
}

#[test]
fn no_span_without_the_caller_s_context() {
    // An anonymous caller: the door writes no trace columns, so there is no span.
    let anonymous = Access::new(
        Timestamp::from_millis(T0),
        "urn:x:page",
        "http",
        "source",
        "ok",
        Caller::Anonymous,
    )
    .trace(context(true), bytes(SPAN_HEX))
    .entry()
    .unwrap();
    assert!(span_for(&anonymous, &RenderOptions::default()).is_none());

    // An authenticated caller that sent nothing, with core's spans on the line.
    let untraced = Access::new(
        Timestamp::from_millis(T0),
        "urn:x:page",
        "http",
        "source",
        "ok",
        alice(),
    )
    .entry()
    .unwrap()
    .with("span", "7")
    .with("parent", "6");
    assert!(span_for(&untraced, &RenderOptions::default()).is_none());

    // Ids of the wrong width, uppercase or all zero are not a context.
    for (key, value) in [
        ("trace-id", "4bf92f3577b34da6"),
        ("trace-id", "4BF92F3577B34DA6A3CE929D0E0E4736"),
        ("trace-id", "00000000000000000000000000000000"),
        ("trace-span", "0000000000000000"),
        ("trace-parent", "00f067aa0ba902b700"),
    ] {
        let mut line = traced_line();
        for field in &mut line.fields {
            if field.0 == key {
                field.1 = value.to_string();
            }
        }
        assert!(
            span_for(&line, &RenderOptions::default()).is_none(),
            "{key}={value}"
        );
    }

    // Not a door line.
    let mut other = traced_line();
    other.class = "https://ikigai-rs.dev/ns/log#Message".into();
    assert!(span_for(&other, &RenderOptions::default()).is_none());
}

#[test]
fn status_is_error_only_for_an_outcome_the_server_caused() {
    let with_outcome = |outcome: &str| -> Entry {
        Access::new(
            Timestamp::from_millis(T0),
            "urn:x:page",
            "socket",
            "meta",
            outcome,
            alice(),
        )
        .trace(context(true), bytes(SPAN_HEX))
        .entry()
        .unwrap()
    };
    for outcome in ["denied", "not-found", "over-budget", "retry-after"] {
        let span = span_for(&with_outcome(outcome), &RenderOptions::default()).unwrap();
        assert_eq!(span.status, Status::Unset, "{outcome}");
        assert!(attributes(&span).contains(&("error.type".into(), outcome.into())));
    }
    for outcome in ["timeout", "unavailable", "endpoint", "something-new"] {
        let span = span_for(&with_outcome(outcome), &RenderOptions::default()).unwrap();
        assert!(matches!(span.status, Status::Error { .. }), "{outcome}");
    }
    // Not the HTTP door: no HTTP attribute.
    let span = span_for(&with_outcome("ok"), &RenderOptions::default()).unwrap();
    assert!(!attributes(&span)
        .iter()
        .any(|(k, _)| k.starts_with("http.") || k.starts_with("network.")));
}

#[test]
fn the_host_s_fold_names_the_resource() {
    let options = RenderOptions {
        principal: false,
        fold: Arc::new(|subject: &str| subject.replace("4820", "{n}")),
    };
    let span = span_for(&traced_line(), &options).unwrap();
    assert!(attributes(&span).contains(&(
        "ikigai.resource".into(),
        "urn:iki:ledger:default:item:{n}".into()
    )));
}

#[test]
fn a_configuration_this_release_cannot_build_is_refused_in_words() {
    let with = |f: fn(&mut TraceConfig)| {
        let mut config = TraceConfig {
            endpoint: Some("http://127.0.0.1:4318/v1/traces".into()),
            ..TraceConfig::default()
        };
        f(&mut config);
        DoorSpans::start(config).unwrap_err()
    };
    assert!(matches!(
        with(|c| c.protocol = Protocol::Grpc),
        TraceError::Protocol(_)
    ));
    assert!(matches!(with(|c| c.roots = 1.5), TraceError::Roots(_)));
    assert!(matches!(with(|c| c.queue = 0), TraceError::Queue));
    let refused = with(|c| c.endpoint = Some("https://collector.example/v1/traces".into()));
    assert_eq!(
        refused.to_string(),
        "https://collector.example/v1/traces cannot be a collector endpoint: it must be an http:// URL"
    );
}

#[test]
fn sampled_spans_reach_the_collector_and_are_counted() {
    let collector = collector();
    let spans = DoorSpans::start(TraceConfig {
        endpoint: Some(collector.url.clone()),
        service_name: "ikigai-gonk".into(),
        ..TraceConfig::default()
    })
    .unwrap()
    .expect("configured");

    assert!(spans.record(&traced_line(), true));
    assert!(spans.record(&traced_line(), true));
    // The caller did not sample: written on the line, never exported.
    assert!(!spans.record(&traced_line(), false));
    spans.flush().unwrap();
    let counts = spans.shutdown(Duration::from_secs(5));
    assert_eq!((counts.handed, counts.sent, counts.failed), (2, 2, 0));
    assert_eq!(counts.unaccounted(), 0);

    let received = collector.received.lock().unwrap().clone();
    assert!(!received.is_empty());
    for request in &received {
        assert_eq!(request.path, "/v1/traces");
        let names: Vec<&str> = request.headers.iter().map(|(n, _)| n.as_str()).collect();
        for name in &names {
            assert!(
                [
                    "content-type",
                    "content-encoding",
                    "content-length",
                    "host",
                    "accept"
                ]
                .contains(name),
                "{name} left the host"
            );
        }
        let body = gunzip(&request.body);
        assert!(contains(&body, "ikigai-gonk"));
        assert!(!contains(&body, "urn:agent:alice"));
        assert!(!contains(&body, "lang"));
    }
}

#[test]
fn a_stopped_collector_makes_no_request_wait_and_drops_are_counted() {
    let spans = DoorSpans::start(TraceConfig {
        endpoint: Some(wedged_collector()),
        queue: 16,
        export_timeout: Duration::from_millis(200),
        ..TraceConfig::default()
    })
    .unwrap()
    .unwrap();

    let line = traced_line();
    let mut slowest = Duration::ZERO;
    let started = Instant::now();
    for _ in 0..5_000 {
        let one = Instant::now();
        assert!(spans.record(&line, true));
        slowest = slowest.max(one.elapsed());
    }
    let total = started.elapsed();
    // A wedged collector holds the exporter thread for 200 ms and more per try;
    // a request that waited on it would show that here.
    assert!(slowest < Duration::from_millis(100), "slowest {slowest:?}");
    assert!(total < Duration::from_secs(2), "total {total:?}");

    let counts = spans.shutdown(Duration::from_secs(10));
    assert_eq!(counts.handed, 5_000);
    assert_eq!(counts.sent, 0);
    // Almost every span was dropped at the full queue and is counted.
    assert!(counts.unaccounted() >= 5_000 - 16 - 512, "{counts:?}");
    assert_eq!(counts.failed + counts.unaccounted(), 5_000);
}

#[test]
fn a_refused_endpoint_is_quoted_escaped_on_one_line() {
    let error = DoorSpans::start(TraceConfig {
        endpoint: Some("ftp://x\n\u{202E}y".into()),
        ..TraceConfig::default()
    })
    .unwrap_err()
    .to_string();
    assert!(
        !error.contains('\n') && !error.contains('\u{202E}'),
        "{error}"
    );
    assert!(error.ends_with("cannot be a collector endpoint: it must be an http:// URL"));
}

/// A collector's redirect is an answer that is not a success. Following it would send the spans
/// to an address the operator never configured.
#[test]
fn a_redirect_is_not_followed_and_its_spans_count_as_failed() {
    let elsewhere = collector();
    let spans = DoorSpans::start(TraceConfig {
        endpoint: Some(redirecting_to(&elsewhere.url)),
        ..TraceConfig::default()
    })
    .unwrap()
    .expect("configured");
    assert!(spans.record(&traced_line(), true));
    let _ = spans.flush();
    let counts = spans.shutdown(Duration::from_secs(5));
    assert!(
        elsewhere.received.lock().unwrap().is_empty(),
        "the spans went to an address the operator did not configure"
    );
    assert_eq!((counts.handed, counts.sent, counts.failed), (1, 0, 1));
}

/// A line's subject can be any IRI a caller asked for. Only a `urn:` has a first segment that
/// names a kind of thing; in any other scheme what follows the colon can be the content itself.
#[test]
fn the_default_fold_keeps_no_content_of_another_scheme() {
    for (subject, folded) in [
        ("urn:iki:ledger:default:item:4820", "urn:iki:{rest}"),
        ("URN:iki:ledger", "URN:iki:{rest}"),
        ("urn:iki", "urn:iki:{rest}"),
        ("https://example.org/a/b", "https://example.org/{rest}"),
        (
            "https://pat:secret@example.org/a",
            "https://example.org/{rest}",
        ),
        ("mailto:pat@example.org", "mailto:{rest}"),
        ("data:text/plain,a%20private%20note", "data:{rest}"),
        ("tel:+15550100", "tel:{rest}"),
        ("no scheme at all", "{rest}"),
    ] {
        assert_eq!(fold_to_first_segment(subject), folded, "{subject}");
    }
}
