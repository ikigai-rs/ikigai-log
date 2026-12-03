//! The probe for ledger #4721: a `wait=` column on the door line, the time a
//! request spent waiting for one of the store's evaluation slots, apart from
//! `dur=`. Design: `docs/design/access-wait.md`.
//!
//! Two questions, each answered with the real code rather than a stand-in:
//!
//! 1. **Does `dur` hide queueing?** ([`a_slot_wait_is_inside_the_callers_time_and_unreported`]).
//!    A read that finds the store's slots full waits for one inside the call the
//!    door times, and nothing the call returns says how long it waited.
//! 2. **Does an existing per-request seam carry a measurement from a store read
//!    to the door?** ([`a_trace_note_reaches_the_per_request_tracer_from_every_sub_request`]).
//!    `Invocation::trace_note` on a sub-request reaches the tracer the door
//!    handed `Kernel::issue_traced`, summed over the request's reads, with no
//!    new kernel concept; it also lands on each `log:Resolution` line.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ikigai_core::{
    AsyncFnEndpoint, Capability, Clock, EndpointSpace, Exact, FnEndpoint, Iri, Kernel, ReprType,
    Representation, Request, Time, TraceEvent, Tracer, Verb,
};
use ikigai_log::{
    Access, AccessLog, Caller, ClosureSink, Entry, Header, Line, LogConfig, LogHandle, Timestamp,
    Vocabulary, WaitTally, RESOLUTION_CLASS, WAIT_KEY,
};
use ikigai_store::budget::{EvaluationBudget, TimeBudget};

const T0: u64 = 1_700_000_000_000;

/// How long the first read holds the only slot.
const HELD: Duration = Duration::from_millis(400);

#[test]
fn a_slot_wait_is_inside_the_callers_time_and_unreported() {
    // One slot, no reserve, so one caller's second read must wait for its first.
    let budget = EvaluationBudget::new(TimeBudget::new(Duration::from_secs(5)).with_max_overdue(1));
    assert_eq!(budget.time_budget().reserve(), 0);
    let anonymous = Capability::scoped(["urn:cap:space:read"]);

    let (started, has_slot) = mpsc::channel::<()>();
    let first = {
        let budget = budget.clone();
        let anonymous = anonymous.clone();
        std::thread::spawn(move || {
            budget.run("ASK {}", &anonymous, None, move |_| {
                started.send(()).expect("the probe is listening");
                std::thread::sleep(HELD);
                Ok(())
            })
        })
    };
    has_slot.recv().expect("the first read holds the slot");

    // The second read, timed the way a door times a request: around the call.
    let door_clock = Instant::now();
    let worked = Arc::new(Mutex::new(Duration::ZERO));
    let into = Arc::clone(&worked);
    let answer: bool = budget
        .run("ASK {}", &anonymous, None, move |_| {
            let work = Instant::now();
            let answer = true; // the cheapest evaluation there is
            *into.lock().unwrap() = work.elapsed();
            Ok(answer)
        })
        .expect("it gets the slot within its budget");
    let dur = door_clock.elapsed();
    first.join().unwrap().expect("the first read finishes");

    assert!(answer);
    let worked = *worked.lock().unwrap();
    // The door's `dur` is mostly the wait for the first read's slot …
    assert!(
        dur >= HELD / 2,
        "dur {dur:?} should include most of the {HELD:?} the first read held the slot"
    );
    // … while the read itself did next to nothing.
    assert!(
        worked < Duration::from_millis(50),
        "the read's own work took {worked:?}"
    );
    // And the answer is the work's value, nothing more: `run` returns `T`, so a
    // caller (and the door above it) has no number for the wait. That is the
    // defect the item names: `dur` mixes the two and nothing separates them.
    println!(
        "dur={dur:?} worked={worked:?} unreported wait≈{:?}",
        dur - worked
    );
}

/// A tracer that sums every `wait` note it is handed: the accumulator a door
/// would read once the request is answered.
#[derive(Default)]
struct Waits {
    sum: AtomicU64,
    notes: AtomicU64,
}

impl Tracer for Waits {
    fn record(&self, event: TraceEvent) {
        for (key, value) in &event.notes {
            if key == "wait" {
                let ms: u64 = value.parse().expect("a wait is whole milliseconds");
                self.sum.fetch_add(ms, Ordering::Relaxed);
                self.notes.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

struct Fixed(u64);

impl Clock for Fixed {
    fn now(&self) -> Time {
        Time::from_millis(self.0)
    }
}

fn get(iri: &str) -> Request {
    Request::new(Verb::Source, Iri::parse(iri).unwrap())
}

/// A page that makes two store-like reads, each noting how long it waited for
/// a slot, as the store would around `Evaluations::reserve`.
fn kernel() -> Kernel {
    let read = |name: &'static str, waited: &'static str| {
        FnEndpoint::new(name, move |inv| {
            inv.trace_note("wait", waited);
            Ok(Representation::new(
                ReprType::new("text/plain"),
                b"read".to_vec(),
            ))
        })
    };
    let page = AsyncFnEndpoint::new("probePage", |inv| {
        Box::pin(async move {
            inv.issue(get("urn:probe:read:a")).await?;
            inv.issue(get("urn:probe:nested")).await?;
            Ok(Representation::new(
                ReprType::new("text/plain"),
                b"page".to_vec(),
            ))
        })
    });
    let nested = AsyncFnEndpoint::new("nested", |inv| {
        Box::pin(async move { inv.issue(get("urn:probe:read:b")).await })
    });
    let space = EndpointSpace::new()
        .bind(Exact::new("urn:probe:page"), page)
        .bind(Exact::new("urn:probe:nested"), nested)
        .bind(Exact::new("urn:probe:read:a"), read("probeReadA", "7"))
        .bind(Exact::new("urn:probe:read:b"), read("probeReadB", "5"));
    Kernel::new(Arc::new(space)).with_clock(Arc::new(Fixed(T0)))
}

#[test]
fn a_trace_note_reaches_the_per_request_tracer_from_every_sub_request() {
    let kernel = kernel();
    let anyone = Capability::scoped(Vec::<String>::new());

    let waits = Arc::new(Waits::default());
    futures::executor::block_on(kernel.issue_traced(
        get("urn:probe:page"),
        &anyone,
        Arc::clone(&waits) as Arc<dyn Tracer>,
    ))
    .expect("it resolves");
    assert_eq!(
        waits.sum.load(Ordering::Relaxed),
        12,
        "both reads' waits reach the door's tracer, two levels below the door"
    );
    assert_eq!(waits.notes.load(Ordering::Relaxed), 2);
    // Off the trace path (`Kernel::issue`, as gonk's doors issue today)
    // `trace_note` returns before it records anything, and an endpoint has no
    // way to read the notes its sub-requests made: the seam is the tracer's.
}

#[test]
fn a_wait_tally_forwards_every_resolution_and_declares_the_note() {
    let config = LogConfig::default()
        .with_instance("bug:probe")
        .with_level("debug")
        .expect("a real level");
    let handle = Arc::new(LogHandle::new(None, None, config));
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&lines);
    handle
        .open_with_sink(
            Vocabulary::shared_builtin(),
            ikigai_log::Timestamp::from_millis(T0),
            Box::new(ClosureSink(move |line: &str| {
                sink.lock().unwrap().push(line.to_string())
            })),
        )
        .expect("the segment opens");
    let doors = AccessLog::new(Arc::clone(&handle), Arc::new(Fixed(T0)));
    let tally = Arc::new(WaitTally::around(doors.tracer_for(&Caller::Anonymous)));
    assert_eq!(tally.waited_ms(), None);
    futures::executor::block_on(kernel().issue_traced(
        get("urn:probe:page"),
        &Capability::scoped(Vec::<String>::new()),
        tally.clone(),
    ))
    .expect("it resolves");

    assert_eq!(tally.waited_ms(), Some(12));
    let mut text = lines.lock().unwrap().join("\n");
    text.push('\n');
    let (header, _) = Header::parse(&text).expect("the header parses");
    let resolutions: Vec<Entry> = text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('@') && !l.starts_with('#'))
        .filter_map(|l| match Line::parse(l, &header.prefixes) {
            Ok(Line::Entry(entry)) if entry.class == RESOLUTION_CLASS => Some(entry),
            _ => None,
        })
        .collect();
    assert_eq!(resolutions.len(), 4, "all events reach the wrapped tracer");
    let wait_of = |subject: &str| {
        resolutions
            .iter()
            .find(|e| e.subject == subject)
            .and_then(|e| e.get("wait").map(str::to_string))
    };
    assert_eq!(wait_of("urn:probe:read:a").as_deref(), Some("7"));
    assert_eq!(wait_of("urn:probe:read:b").as_deref(), Some("5"));
    assert_eq!(wait_of("urn:probe:page"), None, "the page noted nothing");

    assert_eq!(WAIT_KEY, "wait", "the store probe's note key");
    assert!(Vocabulary::shared_builtin().key(WAIT_KEY).is_some());
}

#[test]
fn zero_and_missing_notes_stay_distinct_and_invalid_notes_are_ignored() {
    let tally = Arc::new(WaitTally::new());
    let access = || {
        Access::new(
            Timestamp::from_millis(T0),
            "urn:test:zero",
            "web",
            "GET",
            "ok",
            Caller::Anonymous,
        )
    };
    assert_eq!(tally.waited_ms(), None);
    assert_eq!(access().entry().unwrap().get(WAIT_KEY), None);
    let endpoint = FnEndpoint::new("notes", |inv| {
        inv.trace_note("wait", "invalid");
        inv.trace_note("wait", "-1");
        inv.trace_note("wait", "0");
        Ok(Representation::new(ReprType::new("text/plain"), vec![]))
    });
    let kernel = Kernel::new(Arc::new(
        EndpointSpace::new().bind(Exact::new("urn:test:zero"), endpoint),
    ));
    futures::executor::block_on(kernel.issue_traced(
        get("urn:test:zero"),
        &Capability::scoped(Vec::<String>::new()),
        tally.clone(),
    ))
    .unwrap();
    assert_eq!(tally.waited_ms(), Some(0));
    assert_eq!(
        access()
            .wait_ms(tally.waited_ms().unwrap())
            .entry()
            .unwrap()
            .get(WAIT_KEY),
        Some("0")
    );
}
