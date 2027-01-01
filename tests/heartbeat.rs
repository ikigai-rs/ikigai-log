//! The opt-in host heartbeat (ledger #5051): a `log:Heartbeat` every 30 s with
//! 5 s of grace, bound to one host writer, off by default, configured through
//! the config home. Every test here drives the schedule with a fake monotonic
//! clock: plain integers handed to `Heartbeat::poll`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ikigai_log::config::Patch;
use ikigai_log::{
    Beat, ClosureSink, Destination, Entry, Heartbeat, LogConfig, LogHandle, Pulse, RotationPolicy,
    Timestamp, Vocabulary, HEARTBEAT_CLASS, HEARTBEAT_GRACE_MILLIS, HEARTBEAT_PERIOD_MILLIS,
    MESSAGE_CLASS,
};

const T0: u64 = 1_700_000_000_000;
const P: u64 = HEARTBEAT_PERIOD_MILLIS;
const G: u64 = HEARTBEAT_GRACE_MILLIS;

fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}

/// A handle writing to an in-memory buffer, opened at `T0`.
fn buffered(config: LogConfig) -> (Arc<LogHandle>, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = lines.clone();
    let handle = Arc::new(LogHandle::new(None, None, config));
    handle
        .open_with_sink(
            Vocabulary::shared_builtin(),
            at(T0),
            Box::new(ClosureSink(move |line: &str| {
                sink.lock().unwrap().push(line.to_string())
            })),
        )
        .unwrap();
    (handle, lines)
}

fn on() -> LogConfig {
    let mut config = LogConfig::default()
        .with_instance("bug:beat")
        .with_destination(Destination::Console);
    config.heartbeat = true;
    config
}

/// The `tick=` of every heartbeat line, in order.
fn ticks(lines: &[String]) -> Vec<u64> {
    lines
        .iter()
        .filter(|l| l.contains(" log:Heartbeat "))
        .map(|l| {
            l.split(' ')
                .find_map(|f| f.strip_prefix("tick="))
                .expect("a heartbeat names its tick")
                .parse()
                .unwrap()
        })
        .collect()
}

fn wrote(beat: &Beat) -> Option<u64> {
    match beat.pulse {
        Some(Pulse::Wrote { tick, .. }) => Some(tick),
        _ => None,
    }
}

#[test]
fn the_schedule_is_30_seconds_with_5_seconds_of_grace() {
    assert_eq!(P, 30_000);
    assert_eq!(G, 5_000);
    let beat = Heartbeat::start(1_000);
    assert_eq!(beat.due(0), 31_000);
    assert_eq!(beat.due(2), 91_000);
    assert_eq!(beat.wait_millis(1_000), 30_000);
}

#[test]
fn off_by_default_writes_nothing() {
    assert!(!LogConfig::default().heartbeat);
    let mut config = on();
    config.heartbeat = false;
    assert!(Heartbeat::for_config(&config, 0).is_none());
    assert!(Heartbeat::for_config(&LogConfig::default(), 0).is_none());

    // A host that asks and is told no holds no schedule, so a whole hour of
    // its life writes no pulse.
    let (handle, lines) = buffered(config.clone());
    let mut schedule = Heartbeat::for_config(&handle.config(), 0);
    for now in (0..3_600_000).step_by(1_000) {
        if let Some(beat) = schedule.as_mut() {
            beat.poll(&handle, now, at(T0 + now));
        }
    }
    handle.close(at(T0 + 3_600_000)).unwrap();
    assert!(ticks(&lines.lock().unwrap()).is_empty());
    assert!(!lines
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("Heartbeat")));
}

#[test]
fn opted_in_through_the_config_home() {
    let home = scratch("home");
    std::fs::write(home.join("log.toml"), "heartbeat = true\n").unwrap();
    let config = ikigai_log::load::complete_in(&home, None, LogConfig::default()).unwrap();
    assert!(config.heartbeat);
    assert!(Heartbeat::for_config(&config, 0).is_some());

    // Key-wise: an application layer turns it back off for itself alone.
    std::fs::write(home.join("quiet.log.toml"), "heartbeat = false\n").unwrap();
    let quiet = ikigai_log::load::complete_in(&home, Some("quiet"), LogConfig::default()).unwrap();
    assert!(!quiet.heartbeat);

    // Both faces report it, and the TOML face round-trips.
    assert!(config.to_toml().contains("heartbeat = true\n"));
    let back = Patch::parse(&config.to_toml(), None).unwrap();
    assert_eq!(back.heartbeat, Some(true));
    assert!(config
        .to_turtle("urn:log:config", None)
        .contains("log:heartbeat true"));

    // Present and wrong stops, naming the file.
    let refused = Patch::parse("heartbeat = \"yes\"\n", Some(PathBuf::from("log.toml")))
        .unwrap_err()
        .to_string();
    assert!(refused.starts_with("log.toml: "), "{refused}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn pulses_land_on_time_at_the_actual_utc_instant() {
    let (handle, lines) = buffered(on());
    let mut beat = Heartbeat::start(0);
    assert!(beat.poll(&handle, P - 1, at(T0 + P - 1)).is_none());
    let first = beat.poll(&handle, P, at(T0 + P)).unwrap();
    assert_eq!(wrote(&first), Some(0));
    assert!(first.missed.is_empty());
    // Inside the grace is on time; a second poll for the same tick is not due.
    assert!(beat.poll(&handle, P + 1, at(T0 + P + 1)).is_none());
    let second = beat.poll(&handle, 2 * P + G, at(T0 + 2 * P + G)).unwrap();
    assert_eq!(wrote(&second), Some(1));
    assert!(second.missed.is_empty());
    assert_eq!(beat.wait_millis(2 * P + G), P - G);

    let lines = lines.lock().unwrap();
    assert_eq!(ticks(&lines), vec![0, 1]);
    let pulse = lines.iter().find(|l| l.contains("tick=1")).unwrap();
    // Stamped with the UTC it was written at, attributed to the instance.
    assert!(pulse.starts_with(&at(T0 + 2 * P + G).render()), "{pulse}");
    assert!(pulse.contains("urn:ikigai:instance:bug:beat"), "{pulse}");
}

#[test]
fn missed_ticks_are_skipped_never_backfilled() {
    let (handle, lines) = buffered(on());
    let mut beat = Heartbeat::start(0);
    assert_eq!(wrote(&beat.poll(&handle, P, at(T0 + P)).unwrap()), Some(0));

    // One millisecond past tick 1's grace: nothing is written for it.
    let late = beat.poll(&handle, 2 * P + G + 1, at(T0)).unwrap();
    assert_eq!(late.missed, 1..2);
    assert!(late.pulse.is_none());

    // A stall across ticks 2..=5, woken inside tick 6's grace: 2..6 are
    // missed and only tick 6 is written, at its own slot.
    let woke = beat.poll(&handle, 7 * P + 2, at(T0 + 7 * P + 2)).unwrap();
    assert_eq!(woke.missed, 2..6);
    assert_eq!(wrote(&woke), Some(6));

    handle.close(at(T0 + 8 * P)).unwrap();
    assert_eq!(ticks(&lines.lock().unwrap()), vec![0, 6]);
}

#[test]
fn quiet_levels_do_not_silence_the_heartbeat() {
    for level in ["error", "warn", "info"] {
        let (handle, lines) = buffered(on().with_level(level).unwrap());
        let mut beat = Heartbeat::start(0);
        handle
            .write(Entry::new(at(T0 + 1), MESSAGE_CLASS, "urn:x").with("msg", "hi"))
            .unwrap();
        for i in 1..=3 {
            let b = beat.poll(&handle, i * P, at(T0 + i * P)).unwrap();
            assert_eq!(wrote(&b), Some(i - 1), "at {level}");
        }
        assert!(handle.emits(HEARTBEAT_CLASS), "at {level}");
        assert_eq!(ticks(&lines.lock().unwrap()), vec![0, 1, 2], "at {level}");
    }
}

#[test]
fn the_schedule_continues_across_rotation() {
    let dir = scratch("rotate");
    let config = LogConfig {
        rotation: RotationPolicy {
            max_entries: Some(3),
            max_age_millis: None,
        },
        ..on()
            .with_destination(Destination::File)
            .with_directory(&dir)
    };
    let handle = Arc::new(LogHandle::new(None, None, config));
    assert!(handle.open(Vocabulary::shared_builtin(), at(T0)).unwrap());
    let first = handle.open_segment().unwrap().0;
    let mut beat = Heartbeat::start(0);
    for i in 1..=6 {
        let b = beat.poll(&handle, i * P, at(T0 + i * P)).unwrap();
        assert_eq!(wrote(&b), Some(i - 1));
        assert!(b.missed.is_empty());
    }
    assert_ne!(handle.open_segment().unwrap().0, first, "it rotated");
    beat.stop();
    handle.close(at(T0 + 7 * P)).unwrap();

    let segments = segment_files(&dir);
    assert!(segments.len() >= 2, "{segments:?}");
    let all: Vec<String> = segments
        .iter()
        .flat_map(|p| read_lines(p))
        .collect::<Vec<_>>();
    // Every tick once, in order, across the linked segments.
    assert_eq!(ticks(&all), vec![0, 1, 2, 3, 4, 5]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shutdown_stops_it_and_restart_starts_a_new_schedule() {
    let dir = scratch("restart");
    let config = on()
        .with_destination(Destination::File)
        .with_directory(&dir);

    // Run 1: two ticks, then an orderly shutdown: the schedule stops first.
    let handle = Arc::new(LogHandle::new(None, None, config.clone()));
    assert!(handle.open(Vocabulary::shared_builtin(), at(T0)).unwrap());
    let mut beat = Heartbeat::for_config(&handle.config(), 0).unwrap();
    beat.poll(&handle, P, at(T0 + P)).unwrap();
    beat.poll(&handle, 2 * P, at(T0 + 2 * P)).unwrap();
    beat.stop();
    handle.close(at(T0 + 2 * P + 1)).unwrap();

    // A schedule left running past close writes nothing and says so.
    let mut stray = Heartbeat::start(0);
    let b = stray.poll(&handle, P, at(T0 + 3 * P)).unwrap();
    assert!(matches!(b.pulse, Some(Pulse::NotOpen { tick: 0 })), "{b:?}");

    // Run 2: a new process, a new monotonic origin, a new schedule from tick 0.
    let handle = Arc::new(LogHandle::new(None, None, config));
    let restart = T0 + 10 * P;
    assert!(handle
        .open(Vocabulary::shared_builtin(), at(restart))
        .unwrap());
    let mut beat = Heartbeat::for_config(&handle.config(), 0).unwrap();
    assert!(beat.poll(&handle, P - 1, at(restart + P - 1)).is_none());
    let b = beat.poll(&handle, P, at(restart + P)).unwrap();
    assert_eq!(wrote(&b), Some(0));
    beat.stop();
    handle.close(at(restart + P + 1)).unwrap();

    let segments = segment_files(&dir);
    assert_eq!(segments.len(), 2, "{segments:?}");
    let run1 = read_lines(&segments[0]);
    let run2 = read_lines(&segments[1]);
    assert_eq!(ticks(&run1), vec![0, 1]);
    assert_eq!(ticks(&run2), vec![0]);
    // Each run's pulses sit between its own start and orderly stop.
    for run in [&run1, &run2] {
        let start = run.iter().position(|l| l.contains("log:ProcessStart"));
        let first = run.iter().position(|l| l.contains("log:Heartbeat"));
        let last = run.iter().rposition(|l| l.contains("log:Heartbeat"));
        let stop = run.iter().position(|l| l.contains("log:ProcessStop"));
        assert!(start < first && last < stop, "{run:#?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_write_is_reported_and_the_schedule_goes_on() {
    struct Flaky(Arc<Mutex<bool>>, Arc<Mutex<Vec<String>>>);
    impl ikigai_log::LineSink for Flaky {
        fn write_line(&mut self, line: &str) -> std::io::Result<()> {
            if *self.0.lock().unwrap() {
                return Err(std::io::Error::other("disk full"));
            }
            self.1.lock().unwrap().push(line.to_string());
            Ok(())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let failing = Arc::new(Mutex::new(false));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let handle = LogHandle::new(None, None, on());
    handle
        .open_with_sink(
            Vocabulary::shared_builtin(),
            at(T0),
            Box::new(Flaky(failing.clone(), lines.clone())),
        )
        .unwrap();
    let mut beat = Heartbeat::start(0);
    *failing.lock().unwrap() = true;
    let b = beat.poll(&handle, P, at(T0 + P)).unwrap();
    match &b.pulse {
        Some(Pulse::Failed { tick: 0, error }) => {
            assert!(error.to_string().contains("disk full"), "{error}")
        }
        other => panic!("expected a failed pulse, got {other:?}"),
    }
    *failing.lock().unwrap() = false;
    let b = beat.poll(&handle, 2 * P, at(T0 + 2 * P)).unwrap();
    assert_eq!(wrote(&b), Some(1));
    assert!(b.missed.is_empty());
    assert_eq!(ticks(&lines.lock().unwrap()), vec![1]);
}

#[test]
fn a_heartbeat_transrepts_to_a_skolemized_graph() {
    let (handle, lines) = buffered(on());
    let mut beat = Heartbeat::start(0);
    beat.poll(&handle, P, at(T0 + P)).unwrap();
    handle.close(at(T0 + P + 1)).unwrap();
    let text = lines.lock().unwrap().join("\n") + "\n";
    let turtle = ikigai_log::to_turtle(&text, Vocabulary::builtin(), &Default::default()).unwrap();
    assert!(turtle.contains("log:Heartbeat"), "{turtle}");
    assert!(turtle.contains("log:tick"), "{turtle}");
    assert!(!turtle.contains("undeclaredKey"), "{turtle}");
    assert!(!turtle.contains("_:"), "no blank nodes: {turtle}");
}

fn scratch(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "ikl-5051-{}-{}-{tag}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn segment_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "log"))
        .collect();
    v.sort();
    v
}

fn read_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn the_native_driver_spawns_only_when_opted_in_and_stops_promptly() {
    let (off, _) = buffered(LogConfig::default().with_destination(Destination::Console));
    assert!(ikigai_log::HeartbeatThread::spawn(off, |_| {})
        .expect("not opted in is not an error")
        .is_none());

    let (handle, lines) = buffered(on());
    let thread = ikigai_log::HeartbeatThread::spawn(handle.clone(), |_| {})
        .expect("started")
        .expect("opted in");
    let started = std::time::Instant::now();
    // Stopped long before the first tick is due: it returns at once, not
    // after 30 seconds, and no pulse landed.
    thread.stop();
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    handle.close(at(T0 + 1)).unwrap();
    assert!(ticks(&lines.lock().unwrap()).is_empty());
}

fn sink_config(handle: &Arc<LogHandle>, body: &str) -> Result<String, String> {
    use ikigai_core::{ArgRef, Capability, Clock, Iri, Kernel, Request, Time, Verb};
    struct Fixed;
    impl Clock for Fixed {
        fn now(&self) -> Time {
            Time::from_millis(T0 + 100_000)
        }
    }
    let kernel = Kernel::new(Arc::new(ikigai_log::endpoints::space(handle.clone())))
        .with_clock(Arc::new(Fixed));
    let r = Request::new(Verb::Sink, Iri::parse(ikigai_log::CONFIG_IRI).unwrap())
        .with_arg("content", ArgRef::Inline(body.as_bytes().to_vec()));
    futures::executor::block_on(kernel.issue(r, &Capability::root()))
        .map(|repr| String::from_utf8(repr.bytes.to_vec()).unwrap())
        .map_err(|e| e.to_string())
}

fn lines_in(dir: &Path, needle: &str) -> Vec<String> {
    segment_files(dir)
        .iter()
        .flat_map(|p| read_lines(p))
        .filter(|l| l.contains(needle))
        .collect()
}

/// Round 2, point 1: `heartbeat` written through `urn:log:config` reaches the
/// layer file, is recorded as a `log:ConfigChange`, and the answer says it
/// takes effect at the next start of the host. On, then off.
#[test]
fn the_config_sink_writes_and_records_the_heartbeat_on_and_off() {
    let home = scratch("sink-home");
    let dir = scratch("sink-dir");
    let handle = Arc::new(LogHandle::new(
        Some(home.clone()),
        None,
        LogConfig::default()
            .with_instance("bug:beat")
            .with_destination(Destination::File)
            .with_directory(&dir),
    ));
    assert!(handle
        .open(Vocabulary::shared_builtin(), at(T0))
        .expect("open"));
    let layer = ikigai_log::load::target_layer(&home, None).unwrap();

    for (to, from) in [(true, false), (false, true)] {
        let said = sink_config(&handle, &format!("heartbeat = {to}\n")).unwrap();
        assert!(!said.contains("nothing changed"), "{said}");
        assert!(
            said.contains("heartbeat: effective at the next process start"),
            "{said}"
        );
        assert!(said.contains("recorded: heartbeat"), "{said}");
        assert_eq!(handle.config().heartbeat, to);
        let text = std::fs::read_to_string(&layer).unwrap();
        assert!(text.contains(&format!("heartbeat = {to}\n")), "{text}");
        let changes = lines_in(&dir, "log:ConfigChange");
        assert!(
            changes.iter().any(|l| l.contains("key=heartbeat")
                && l.contains(&format!("from={from}"))
                && l.contains(&format!("to={to}"))
                && l.contains("effective=next-process-start")),
            "{changes:?}"
        );
        // What the file says is what a restarted host reads.
        let reread = ikigai_log::load::complete_in(&home, None, LogConfig::default()).unwrap();
        assert_eq!(reread.heartbeat, to);
    }
    // Restating the value in force is not a change.
    let said = sink_config(&handle, "heartbeat = false\n").unwrap();
    assert!(said.contains("nothing changed"), "{said}");
    handle.close(at(T0 + 200_000)).unwrap();
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Round 2, point 2: the schedule is recorded when it starts, at the level
/// that is always written, naming the period, the grace, the instance and the
/// run, so a silent hour with the heartbeat on reads differently from a silent
/// hour with it off.
#[test]
fn a_reader_can_tell_a_silent_hour_on_from_a_silent_hour_off() {
    let hour = |config: LogConfig| -> String {
        let (handle, lines) = buffered(config);
        // Started right after the writer opened, then an hour with no pulse:
        // the host stalled before tick 0 and never polled again.
        let beat = Heartbeat::begin(&handle, 0, at(T0 + 1)).unwrap();
        assert_eq!(beat.is_some(), handle.config().heartbeat);
        handle.close(at(T0 + 3_600_000)).unwrap();
        let lines = lines.lock().unwrap();
        assert!(ticks(&lines).is_empty());
        lines.join("\n") + "\n"
    };
    let quiet = on().with_level("error").unwrap();
    let on_text = hour(quiet.clone());
    let off_text = hour(LogConfig {
        heartbeat: false,
        ..quiet
    });

    // The line: after the run's log:ProcessStart, attributed to the instance,
    // with the period, the grace and the run's pid.
    let schedule = on_text
        .lines()
        .find(|l| l.contains(" log:HeartbeatSchedule "))
        .expect("the schedule is recorded even at level error");
    let start = on_text.find("log:ProcessStart").unwrap();
    assert!(start < on_text.find("log:HeartbeatSchedule").unwrap());
    assert!(schedule.starts_with(&at(T0 + 1).render()), "{schedule}");
    assert!(
        schedule.contains(" urn:ikigai:instance:bug:beat "),
        "{schedule}"
    );
    assert!(schedule.contains(" period-ms=30000"), "{schedule}");
    assert!(schedule.contains(" grace-ms=5000"), "{schedule}");
    let pid = format!(" pid={}", std::process::id());
    assert!(schedule.contains(&pid), "{schedule}");
    let process_start = on_text
        .lines()
        .find(|l| l.contains("log:ProcessStart"))
        .unwrap();
    assert!(
        process_start.contains(&pid),
        "the same run: {process_start}"
    );
    assert!(!off_text.contains("HeartbeatSchedule"), "{off_text}");

    // In the graph: a typed node with declared, typed properties; no blank
    // node and no undeclared key.
    let on_graph =
        ikigai_log::to_turtle(&on_text, Vocabulary::builtin(), &Default::default()).unwrap();
    let off_graph =
        ikigai_log::to_turtle(&off_text, Vocabulary::builtin(), &Default::default()).unwrap();
    assert!(on_graph.contains("log:HeartbeatSchedule"), "{on_graph}");
    assert!(
        on_graph.contains("log:heartbeatPeriodMillis 30000"),
        "{on_graph}"
    );
    assert!(
        on_graph.contains("log:heartbeatGraceMillis 5000"),
        "{on_graph}"
    );
    assert!(!on_graph.contains("undeclaredKey"), "{on_graph}");
    assert!(!on_graph.contains("_:"), "no blank nodes: {on_graph}");
    assert!(!off_graph.contains("HeartbeatSchedule"), "{off_graph}");
}

#[test]
fn begin_refuses_when_no_segment_is_open() {
    let handle = LogHandle::new(None, None, on());
    let refused = Heartbeat::begin(&handle, 0, at(T0))
        .unwrap_err()
        .to_string();
    assert!(refused.contains("no log segment is open"), "{refused}");
    assert!(refused.contains("open the writer"), "{refused}");
    // Off is never an error, open or not.
    assert!(
        Heartbeat::begin(&LogHandle::new(None, None, LogConfig::default()), 0, at(T0))
            .unwrap()
            .is_none()
    );
}

/// Round 2, point 3: a jump of the wall clock and none of the monotonic one,
/// as after a suspend, leaves consecutive ticks; only the written times show
/// the hour the schedule did not run.
#[test]
fn a_wall_clock_jump_keeps_the_tick_count_and_shows_in_the_times() {
    let (handle, lines) = buffered(on());
    let mut beat = Heartbeat::start(0);
    assert_eq!(wrote(&beat.poll(&handle, P, at(T0 + P)).unwrap()), Some(0));
    let jump = 3_600_000;
    let after = beat.poll(&handle, 2 * P, at(T0 + 2 * P + jump)).unwrap();
    assert!(after.missed.is_empty(), "no tick is missed: {after:?}");
    assert_eq!(wrote(&after), Some(1));

    let lines = lines.lock().unwrap();
    assert_eq!(ticks(&lines), vec![0, 1]);
    let stamps: Vec<&str> = lines
        .iter()
        .filter(|l| l.contains(" log:Heartbeat "))
        .map(|l| l.split(' ').next().unwrap())
        .collect();
    // What a reader compares: the written times are an hour and 30 seconds
    // apart, far more than period plus grace, though the ticks run on.
    assert_eq!(
        stamps,
        vec![at(T0 + P).render(), at(T0 + 2 * P + jump).render()]
    );
    assert!(2 * P + jump - P > P + G);
}

/// Round 2, point 5: a thread the system refuses is an error naming why and
/// what to do, never `None`, and no schedule line claims it runs.
#[test]
fn a_thread_that_cannot_start_is_an_error() {
    let (handle, lines) = buffered(on());
    // A petabyte of stack: more address space than the system has.
    let builder = std::thread::Builder::new().stack_size(1 << 50);
    let refused = ikigai_log::HeartbeatThread::spawn_with(builder, handle.clone(), |_| {});
    let error = match refused {
        Err(error) => error,
        Ok(Some(_)) => panic!("the thread started"),
        Ok(None) => panic!("None means not opted in, and this host opted in"),
    };
    assert!(
        matches!(error, ikigai_log::HeartbeatError::Spawn(_)),
        "{error:?}"
    );
    let text = error.to_string();
    assert!(text.starts_with("heartbeat not started: "), "{text}");
    assert!(text.contains("heartbeat = false"), "{text}");
    handle.close(at(T0 + 1)).unwrap();
    assert!(!lines
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("Heartbeat")));
}

#[test]
fn the_native_driver_records_its_schedule() {
    let (handle, lines) = buffered(on());
    let thread = ikigai_log::HeartbeatThread::spawn(handle.clone(), |_| {})
        .unwrap()
        .unwrap();
    thread.stop();
    handle.close(at(T0 + 1)).unwrap();
    let lines = lines.lock().unwrap();
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains(" log:HeartbeatSchedule "))
            .count(),
        1,
        "{lines:#?}"
    );
}
