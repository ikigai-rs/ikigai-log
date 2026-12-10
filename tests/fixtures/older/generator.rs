//! The program that wrote the segments in this directory and the older-reader output beside
//! them. Not compiled here: build it as its own package, in a scratch directory outside the
//! repository, once per release.
//!
//! - **An older release** (`segment-<version>.log`): pin `ikigai-log = "=<version>"` and that
//!   release's ikigai-core (0.16.0: 0.5, 0.15.1: =0.5.7, 0.12.0: =0.3.0, 0.9.2: =0.2.1), plus
//!   `futures = "0.3"`. `gen <dir>` writes one segment holding a traced resolution, through
//!   `Kernel::issue_traced` and a `LogTracer`.
//! - **This release** (`segment-0.16.1.log`): depend on this tree by path and build with
//!   `--features record` (declare `[features] record = []`). `gen record <dir>` writes one
//!   segment through `TraceRecorder::record`, with `LogTracer::with_trace` as the forward, so
//!   its line carries `trace=`.
//! - **What an older release does with this release's segment**
//!   (`older-readers-of-0.16.1.txt`): `gen read segment-0.16.1.log`, built against each older
//!   release in turn; each run's output is one section of the file.
use std::sync::Arc;

use ikigai_core::{
    Capability, Clock, EndpointSpace, Exact, FnEndpoint, Iri, Kernel, ReprType, Representation,
    Request, Time, Verb,
};
use ikigai_log::{Destination, LogConfig, LogHandle, LogTracer, Timestamp, Vocabulary};

struct Fixed(u64);
impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

const OPENED: u64 = 1_700_000_000_000;
const RAN: u64 = 1_700_000_000_100;
const CLOSED: u64 = 1_700_000_001_000;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("read") => read(&args[2]),
        #[cfg(feature = "record")]
        Some("record") => write(&args[2], true),
        Some(dir) => write(dir, false),
        None => panic!("usage: gen <dir> | gen record <dir> | gen read <segment>"),
    }
}

/// Verify and transrept one segment with the release this package pins, and print the
/// Turtle lines that mention `trace`.
fn read(path: &str) {
    let text = std::fs::read_to_string(path).unwrap();
    let vocab = Vocabulary::builtin();
    let report = ikigai_log::verify_segment(&text, &vocab, None);
    println!("verify ok: {}", report.ok());
    match ikigai_log::to_turtle(&text, &vocab, &ikigai_log::Options::all()) {
        Ok(t) => {
            println!("transrept ok");
            for l in t.lines().filter(|l| l.contains("trace")) {
                println!("turtle: {l}");
            }
        }
        Err(e) => println!("transrept error: {e}"),
    }
}

/// Write one segment into `dir` holding one resolution of `urn:fixture:parent`: recorded
/// through `TraceRecorder::record` when `recorded`, else traced by `Kernel::issue_traced`.
fn write(dir: &str, recorded: bool) {
    let dir = std::path::PathBuf::from(dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = LogConfig::default()
        .with_instance("fixture")
        .with_level("trace")
        .unwrap()
        .with_destination(Destination::File)
        .with_directory(dir.clone());
    let handle = Arc::new(LogHandle::new(Some(dir.clone()), None, config));
    handle
        .open(Vocabulary::shared_builtin(), Timestamp::from_millis(OPENED))
        .unwrap();
    let space = EndpointSpace::new().bind(
        Exact::new("urn:fixture:parent"),
        FnEndpoint::new("parent", |_| {
            Ok(Representation::new(
                ReprType::new("text/plain"),
                b"p".to_vec(),
            ))
        }),
    );
    let kernel = Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(RAN)));
    let tracer = LogTracer::new(handle.clone(), Arc::new(Fixed(RAN)));
    let request = Request::new(Verb::Source, Iri::parse("urn:fixture:parent").unwrap());
    if recorded {
        record(&kernel, request, tracer);
    } else {
        futures::executor::block_on(kernel.issue_traced(
            request,
            &Capability::root(),
            Arc::new(tracer),
        ))
        .unwrap();
    }
    handle.close(Timestamp::from_millis(CLOSED)).unwrap();
}

#[cfg(feature = "record")]
fn record(kernel: &Kernel, request: Request, tracer: LogTracer) {
    // A fixed seed: the fixture's trace id is the same on every run.
    let recorder = ikigai_log::TraceRecorder::new([16; 32]);
    let forward: &ikigai_log::trace::Forward =
        &move |id: &str| -> Arc<dyn ikigai_core::Tracer> { Arc::new(tracer.with_trace(id)) };
    let (_, result) = futures::executor::block_on(recorder.record(
        kernel,
        request,
        &Capability::root(),
        Some(forward),
    ));
    result.unwrap();
}

#[cfg(not(feature = "record"))]
fn record(_: &Kernel, _: Request, _: LogTracer) {
    unreachable!("`gen record` is built with --features record, against this tree")
}
