//! Door tracing, step 3 (ledger #5117): with no endpoint configured, the `otlp`
//! feature builds nothing. A binary of its own, because it counts the
//! process's threads.

use ikigai_log::otlp::{DoorSpans, TraceConfig};

#[cfg(target_os = "linux")]
fn threads() -> usize {
    std::fs::read_dir("/proc/self/task").unwrap().count()
}

#[test]
fn off_when_not_configured_no_processor_no_thread_no_queue() {
    #[cfg(target_os = "linux")]
    let before = threads();
    let spans = DoorSpans::start(TraceConfig::default()).expect("the default is valid");
    assert!(spans.is_none(), "no endpoint, no exporter");
    #[cfg(target_os = "linux")]
    assert_eq!(threads(), before, "no thread was started");
}
