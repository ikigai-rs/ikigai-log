//! Not compiled here. For 0.16.0 and 0.16.1 the same program was built as `gen-old` against
//! `ikigai-log = "=0.16.0"` (it wrote `segment-0.16.0.log` and produced
//! `older-readers-of-0.16.1.txt` with `gen read`), and a variant calling
//! `TraceRecorder::record` with `LogTracer::with_trace` as the forward, built against this
//! tree by path, wrote `segment-0.16.1.log`. Regenerate in a scratch directory outside the repo. Built as its own package once per release, pinned with
//! `ikigai-log = "=<version>"` and that release's ikigai-core (0.15.1: 0.5.7, 0.12.0: 0.3.0,
//! 0.9.2: 0.2.1); `gen <dir>` wrote each `segment-<version>.log` here, and `gen read <file>`
//! produced `older-readers-of-0.15.2.txt`. The 0.15.2 segment was written the same way
//! through `TraceRecorder::record` with `LogTracer::with_trace` as the forward tracer.
//! Writes one segment holding a traced resolution with the ikigai-log release
//! this package pins, then (given a segment path) reads it with that release.
use std::sync::Arc;
use ikigai_core::{Capability, Clock, EndpointSpace, Exact, FnEndpoint, Iri, Kernel, ReprType, Representation, Request, Time, Verb};
use ikigai_log::{Destination, LogConfig, LogHandle, LogTracer, Timestamp, Vocabulary};

struct Fixed(u64);
impl Clock for Fixed { fn now(&self) -> Time { Time::from_millis(self.0) } }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 2 && args[1] == "read" {
        let text = std::fs::read_to_string(&args[2]).unwrap();
        let vocab = Vocabulary::builtin();
        let report = ikigai_log::verify_segment(&text, &vocab, None);
        println!("verify ok: {}", report.ok());
        let turtle = ikigai_log::to_turtle(&text, &vocab, &ikigai_log::Options::all());
        match turtle {
            Ok(t) => {
                println!("transrept ok");
                for l in t.lines().filter(|l| l.contains("trace")) { println!("turtle: {l}"); }
            }
            Err(e) => println!("transrept error: {e}"),
        }
        return;
    }
    let dir = std::path::PathBuf::from(&args[1]);
    std::fs::create_dir_all(&dir).unwrap();
    let config = LogConfig::default().with_instance("fixture").with_level("trace").unwrap()
        .with_destination(Destination::File).with_directory(dir.clone());
    let handle = Arc::new(LogHandle::new(Some(dir.clone()), None, config));
    handle.open(Vocabulary::shared_builtin(), Timestamp::from_millis(1_700_000_000_000)).unwrap();
    let space = EndpointSpace::new()
        .bind(Exact::new("urn:fixture:parent"), FnEndpoint::new("parent", |_| Ok(Representation::new(ReprType::new("text/plain"), b"p".to_vec()))));
    let kernel = Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(1_700_000_000_100)));
    let tracer = Arc::new(LogTracer::new(handle.clone(), Arc::new(Fixed(1_700_000_000_100))));
    let req = Request::new(Verb::Source, Iri::parse("urn:fixture:parent").unwrap());
    futures::executor::block_on(kernel.issue_traced(req, &Capability::root(), tracer)).unwrap();
    handle.close(Timestamp::from_millis(1_700_000_001_000)).unwrap();
}
