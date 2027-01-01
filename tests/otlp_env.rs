//! Door tracing, step 3 (ledger #5117): no `OTEL_*` variable changes what the
//! `otlp` feature does. A binary of its own, because it sets the process's
//! environment.

mod otlp_common;

use std::time::Duration;

use ikigai_log::otlp::{DoorSpans, TraceConfig};

use otlp_common::*;

/// Every `OTEL_BSP_*` and `OTEL_EXPORTER_OTLP_*` variable the 0.33.1 crates
/// define, plus the resource and SDK switches, each set to a value that would
/// change the outcome if it were read.
const VARIABLES: [(&str, &str); 24] = [
    ("OTEL_BSP_MAX_QUEUE_SIZE", "1"),
    ("OTEL_BSP_SCHEDULE_DELAY", "600000"),
    ("OTEL_BSP_MAX_EXPORT_BATCH_SIZE", "1"),
    ("OTEL_BSP_EXPORT_TIMEOUT", "1"),
    ("OTEL_BSP_MAX_CONCURRENT_EXPORTS", "9"),
    ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:9"),
    (
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "http://127.0.0.1:9/v1/traces",
    ),
    ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
    ("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "grpc"),
    (
        "OTEL_EXPORTER_OTLP_HEADERS",
        "x-env-header=leaked,authorization=Bearer%20leaked",
    ),
    (
        "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
        "x-env-traces-header=leaked",
    ),
    ("OTEL_EXPORTER_OTLP_TIMEOUT", "1"),
    ("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "1"),
    ("OTEL_EXPORTER_OTLP_COMPRESSION", "zstd"),
    ("OTEL_EXPORTER_OTLP_TRACES_COMPRESSION", "zstd"),
    ("OTEL_EXPORTER_OTLP_INSECURE", "false"),
    ("OTEL_EXPORTER_OTLP_TRACES_INSECURE", "false"),
    ("OTEL_EXPORTER_OTLP_CERTIFICATE", "/nonexistent/ca.pem"),
    ("OTEL_EXPORTER_OTLP_CLIENT_KEY", "/nonexistent/key.pem"),
    (
        "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
        "/nonexistent/cert.pem",
    ),
    ("OTEL_SERVICE_NAME", "env-service-name"),
    (
        "OTEL_RESOURCE_ATTRIBUTES",
        "env.attribute=env-resource-value",
    ),
    ("OTEL_TRACES_SAMPLER", "always_off"),
    ("OTEL_SDK_DISABLED", "true"),
];

/// The usual proxy variables. An HTTP client reads them by default, and every span would then go
/// to the proxy.
const PROXY_VARIABLES: [&str; 6] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];

#[test]
fn setting_every_otel_variable_changes_nothing() {
    for (name, value) in VARIABLES {
        std::env::set_var(name, value);
    }
    let proxy = collector();
    for name in PROXY_VARIABLES {
        std::env::set_var(name, proxy.url.trim_end_matches("/v1/traces"));
    }
    for name in ["NO_PROXY", "no_proxy"] {
        std::env::remove_var(name);
    }
    let collector = collector();
    let spans = DoorSpans::start(TraceConfig {
        endpoint: Some(collector.url.clone()),
        service_name: "ikigai-gonk".into(),
        queue: 64,
        ..TraceConfig::default()
    })
    .unwrap()
    .expect("configured");

    // With OTEL_BSP_MAX_QUEUE_SIZE=1 read, nine of these would be dropped.
    for _ in 0..10 {
        assert!(spans.record(&traced_line(), true));
    }
    spans.flush().unwrap();
    let counts = spans.shutdown(Duration::from_secs(5));
    // With the 1 ms timeouts, the endpoint on port 9, or the sampler read, none would be sent.
    assert_eq!((counts.handed, counts.sent, counts.failed), (10, 10, 0));

    assert!(
        proxy.received.lock().unwrap().is_empty(),
        "the spans went to a proxy named in the environment"
    );
    let received = collector.received.lock().unwrap().clone();
    assert!(
        !received.is_empty(),
        "the configured collector got the spans"
    );
    for request in &received {
        for (name, value) in &request.headers {
            assert!(!name.contains("x-env"), "{name} left the host");
            assert_ne!(name, "authorization");
            if name == "content-encoding" {
                assert_eq!(value, "gzip", "compression is set in code");
            }
        }
        let body = gunzip(&request.body);
        assert!(contains(&body, "ikigai-gonk"));
        assert!(!contains(&body, "env-service-name"));
        assert!(!contains(&body, "env-resource-value"));
    }
}
