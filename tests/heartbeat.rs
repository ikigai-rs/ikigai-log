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
    assert!(ikigai_log::HeartbeatThread::spawn(off, |_| {}).is_none());

    let (handle, lines) = buffered(on());
    let thread = ikigai_log::HeartbeatThread::spawn(handle.clone(), |_| {}).expect("opted in");
    let started = std::time::Instant::now();
    // Stopped long before the first tick is due: it returns at once, not
    // after 30 seconds, and no pulse landed.
    thread.stop();
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    handle.close(at(T0 + 1)).unwrap();
    assert!(ticks(&lines.lock().unwrap()).is_empty());
}
