//! The measured cost of a recorded resolution beside an unrecorded one (ledger
//! #4774). Ignored by default; run in a release build:
//!
//! ```text
//! cargo test --release --test trace_cost -- --ignored --nocapture
//! ```
//!
//! Method: one kernel over a three-span tree (a parent issuing two leaves, none
//! cacheable, so every run computes all three), 2,000 warm-up runs, then
//! 20,000 runs of each kind alternating in blocks of 1,000, reporting the
//! median per-run time of the blocks. The recorder is bounded to 64 traces so
//! the store stays full and its drop path is in the measurement.

use std::sync::Arc;
use std::time::Instant;

use futures::executor::block_on;
use ikigai_core::{
    AsyncFnEndpoint, Capability, EndpointSpace, Exact, FnEndpoint, Iri, Kernel, ReprType,
    Representation, Request, Verb,
};
use ikigai_log::TraceRecorder;

fn text(body: &str) -> Representation {
    Representation::new(ReprType::new("text/plain"), body.as_bytes().to_vec())
}

#[test]
#[ignore = "a measurement: run with --release -- --ignored --nocapture"]
fn recorded_beside_unrecorded() {
    let space = EndpointSpace::new()
        .bind(
            Exact::new("urn:cost:leaf"),
            FnEndpoint::new("leaf", |_| Ok(text("leaf"))),
        )
        .bind(
            Exact::new("urn:cost:parent"),
            AsyncFnEndpoint::new("parent", |inv| {
                Box::pin(async move {
                    let leaf = Iri::parse("urn:cost:leaf").unwrap();
                    inv.source(&leaf).await?;
                    inv.source(&leaf).await?;
                    Ok(text("parent"))
                })
            }),
        );
    let kernel = Kernel::new(Arc::new(space));
    let recorder = TraceRecorder::bounded([3; 32], 64, 1024, 1 << 18);
    let request = || Request::new(Verb::Source, Iri::parse("urn:cost:parent").unwrap());
    let root = Capability::root();
    let plain = || block_on(kernel.issue(request(), &root)).unwrap();
    let recorded = || {
        block_on(recorder.record(&kernel, request(), &root, None))
            .1
            .unwrap()
    };
    for _ in 0..2_000 {
        plain();
        recorded();
    }
    let (mut a, mut b) = (Vec::new(), Vec::new());
    for _ in 0..20 {
        let t = Instant::now();
        for _ in 0..1_000 {
            plain();
        }
        a.push(t.elapsed().as_nanos() as f64 / 1_000.0);
        let t = Instant::now();
        for _ in 0..1_000 {
            recorded();
        }
        b.push(t.elapsed().as_nanos() as f64 / 1_000.0);
    }
    let median = |v: &mut Vec<f64>| {
        v.sort_by(|x, y| x.partial_cmp(y).unwrap());
        v[v.len() / 2]
    };
    let (a, b) = (median(&mut a), median(&mut b));
    println!(
        "unrecorded {:.2} µs, recorded {:.2} µs, difference {:.2} µs per resolution of three spans ({:.0}%)",
        a / 1_000.0,
        b / 1_000.0,
        (b - a) / 1_000.0,
        (b - a) / a * 100.0
    );
}
