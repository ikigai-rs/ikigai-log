//! The opt-in host heartbeat: one `log:Heartbeat` every 30 seconds, written
//! only inside 5 seconds of grace.
//!
//! The first build item of `docs/design/time-series-sources.md`: a schedule
//! bound to one host writer, so that a quiet hour and an hour in which the
//! writer stalled stop looking alike. A gap in the pulses says **no heartbeat
//! was recorded for an expected tick**; it cannot say whether the host, the
//! writer or the clock failed, and nothing here pretends it can.
//!
//! ## Off by default, configured through the config home
//!
//! ```toml
//! heartbeat = true   # in log.toml or {app}.log.toml
//! ```
//!
//! [`Heartbeat::for_config`] answers `None` unless the effective config says
//! `heartbeat = true`, and a host that holds no [`Heartbeat`] writes no pulse.
//! Even a heartbeat reveals operating hours, so an operator opts in.
//!
//! The setting is read once, when the host starts the schedule after opening
//! its writer, so a change through `urn:log:config` takes effect at the next
//! start of the host, not at the next segment. The setting alone starts
//! nothing: the host must also start [`HeartbeatThread`] (or drive
//! [`Heartbeat`] itself).
//!
//! ## The schedule
//!
//! A host starts the schedule **after** opening its writer. Tick `i` is due at
//! `D + 30 s · i`, where `D` is 30 seconds after the start, and is accepted in
//! `[due, due + 5 s]`. The schedule runs on a **monotonic** clock, so a UTC
//! step moves no tick; each pulse is stamped with the actual UTC time and the
//! effective instance, through the ordinary serialized writer.
//!
//! - **The schedule is recorded.** [`Heartbeat::begin`] (and
//!   [`HeartbeatThread::spawn`]) write one always-land `log:HeartbeatSchedule`
//!   line when the schedule starts, with `period-ms=30000 grace-ms=5000`, the
//!   instance as its subject and the run's `pid=`. An hour with the heartbeat
//!   on and no pulse follows that line; an hour with it off has none.
//! - **Sleep leaves no gap in the tick count.** The monotonic clock stops
//!   while the machine sleeps (as `std::time::Instant` does on Linux and
//!   macOS), so a suspended hour misses no tick: the pulse after waking carries
//!   the next tick number. A reader looking for an outage must compare the
//!   written UTC times as well as the tick count: consecutive ticks more than
//!   35 seconds apart in time mean the host was not running the schedule in
//!   between, whether it slept or its wall clock was stepped.
//!
//! - **Missed ticks are skipped, never backfilled.** A poll that arrives after
//!   a tick's grace writes nothing for it: a late pulse would not fill its
//!   tick, so writing one would only make the record look healthier than it
//!   was. The skipped range is reported in [`Beat::missed`].
//! - **Quiet levels do not silence it.** `log:Heartbeat` is always-land, the
//!   same threshold as `log:ProcessStart`.
//! - **Rotation does not interrupt it.** The pulse goes through
//!   [`LogHandle::write`], so it lands in whichever segment is open and the
//!   tick count runs on across the linked successor.
//! - **Write failures are reported, not retried.** [`Pulse::Failed`] carries the
//!   error and the schedule goes on to the next tick.
//! - **Shutdown stops it; restart starts a new one.** [`Heartbeat::stop`] ends
//!   the schedule before the host closes its writer, and a restarted process
//!   starts at tick 0 again, inside a run its `log:ProcessStart` bounds.
//!
//! [`Heartbeat`] itself holds no thread and reads no clock: the host calls
//! [`Heartbeat::poll`] with the monotonic and UTC instants, and
//! [`Heartbeat::wait_millis`] says how long it may sleep. That is what lets
//! every rule above be tested with a fake clock. [`HeartbeatThread`] is the
//! native driver over the real clocks.

use std::ops::Range;

use crate::config::LogConfig;
use crate::endpoints::LogHandle;
use crate::line::{Entry, Timestamp};
use crate::vocabulary::{HEARTBEAT_CLASS, HEARTBEAT_SCHEDULE_CLASS};
use crate::writer::WriteError;

/// Milliseconds between ticks, and from the start to the first tick.
pub const HEARTBEAT_PERIOD_MILLIS: u64 = 30_000;

/// Milliseconds after a tick's due time in which its pulse is still on time.
pub const HEARTBEAT_GRACE_MILLIS: u64 = 5_000;

/// The column a `log:Heartbeat` names its tick in.
pub const TICK_KEY: &str = "tick";

/// The column a `log:HeartbeatSchedule` names its period in, in milliseconds.
pub const PERIOD_KEY: &str = "period-ms";

/// The column a `log:HeartbeatSchedule` names its grace in, in milliseconds.
pub const GRACE_KEY: &str = "grace-ms";

/// Why a heartbeat schedule could not start. A host that opted in and gets
/// one of these runs without a heartbeat, and should say so on its own
/// channel: the log may be the thing that failed.
#[derive(Debug)]
pub enum HeartbeatError {
    /// No segment is open, so the schedule line had nowhere to land.
    NotOpen,
    /// Writing the schedule line failed.
    Write(WriteError),
    /// The operating system refused the heartbeat thread.
    Spawn(std::io::Error),
}

impl std::fmt::Display for HeartbeatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeartbeatError::NotOpen => write!(
                f,
                "heartbeat not started: no log segment is open; open the writer, then start the heartbeat"
            ),
            HeartbeatError::Write(error) => write!(
                f,
                "heartbeat not started: the schedule line could not be written ({error}); fix the log destination and restart the host"
            ),
            HeartbeatError::Spawn(error) => write!(
                f,
                "heartbeat not started: the system refused its thread ({error}); free threads or memory and restart the host, or set heartbeat = false"
            ),
        }
    }
}

impl std::error::Error for HeartbeatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HeartbeatError::NotOpen => None,
            HeartbeatError::Write(error) => Some(error),
            HeartbeatError::Spawn(error) => Some(error),
        }
    }
}

/// One run's heartbeat schedule: when it started, and the next tick it has not
/// yet judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    /// Monotonic milliseconds of tick 0's due time.
    first_due: u64,
    /// The first tick not yet written, skipped or reported.
    next: u64,
}

/// What one [`Heartbeat::poll`] did.
#[derive(Debug)]
pub struct Beat {
    /// Ticks whose grace expired with no pulse, lowest first. Empty when none
    /// were. Never backfilled.
    pub missed: Range<u64>,
    /// The tick this poll was on time for, and what happened to its pulse.
    /// `None` when the poll came after every due tick's grace.
    pub pulse: Option<Pulse>,
}

/// What happened to the one pulse a poll was on time for.
#[derive(Debug)]
pub enum Pulse {
    /// Written, at this sequence of the open segment.
    Wrote {
        /// The tick it fills.
        tick: u64,
        /// Its `seq=`.
        seq: u64,
    },
    /// Not written, because no segment is open: the host closed its writer
    /// without stopping the schedule first.
    NotOpen {
        /// The tick that went unfilled.
        tick: u64,
    },
    /// The write failed. The schedule continues; the tick stays unfilled.
    Failed {
        /// The tick that went unfilled.
        tick: u64,
        /// Why.
        error: WriteError,
    },
}

impl Heartbeat {
    /// Start a schedule at the monotonic instant `started_millis`: tick 0 is
    /// due 30 seconds later.
    pub fn start(started_millis: u64) -> Heartbeat {
        Heartbeat {
            first_due: started_millis.saturating_add(HEARTBEAT_PERIOD_MILLIS),
            next: 0,
        }
    }

    /// Start a schedule only if `config` opts in with `heartbeat = true`.
    ///
    /// Pure: it writes nothing. A host that runs the schedule records it with
    /// [`announce`](Self::announce), or starts and records it in one step with
    /// [`begin`](Self::begin).
    pub fn for_config(config: &LogConfig, started_millis: u64) -> Option<Heartbeat> {
        config.heartbeat.then(|| Heartbeat::start(started_millis))
    }

    /// Start the schedule for `handle` if its config opts in, and record it
    /// with one `log:HeartbeatSchedule` line stamped `utc`.
    ///
    /// `Ok(None)` when the config does not opt in: nothing is written. An
    /// error when the schedule line could not be written; the host then holds
    /// no schedule, because pulses with no recorded schedule would be read as
    /// a host with the heartbeat off.
    pub fn begin(
        handle: &LogHandle,
        started_millis: u64,
        utc: Timestamp,
    ) -> Result<Option<Heartbeat>, HeartbeatError> {
        let Some(heartbeat) = Heartbeat::for_config(&handle.config(), started_millis) else {
            return Ok(None);
        };
        heartbeat.announce(handle, utc)?;
        Ok(Some(heartbeat))
    }

    /// Record that this schedule runs: one always-land `log:HeartbeatSchedule`
    /// line naming the period and the grace in milliseconds, with the
    /// effective instance as its subject and, natively, the `pid=` its run's
    /// `log:ProcessStart` names. Answers the line's `seq=`.
    ///
    /// This is what lets a reader tell an hour with the heartbeat on and no
    /// pulse from an hour with it off: the first has this line and the second
    /// does not.
    pub fn announce(&self, handle: &LogHandle, utc: Timestamp) -> Result<u64, HeartbeatError> {
        let Some((_, instance)) = handle.open_segment() else {
            return Err(HeartbeatError::NotOpen);
        };
        #[allow(unused_mut)]
        let mut entry = Entry::new(utc, HEARTBEAT_SCHEDULE_CLASS, instance)
            .with(PERIOD_KEY, HEARTBEAT_PERIOD_MILLIS.to_string())
            .with(GRACE_KEY, HEARTBEAT_GRACE_MILLIS.to_string());
        #[cfg(not(target_family = "wasm"))]
        {
            entry = entry.with("pid", std::process::id().to_string());
        }
        match handle.write(entry) {
            Ok(Some(seq)) => Ok(seq),
            Ok(None) => Err(HeartbeatError::NotOpen),
            Err(error) => Err(HeartbeatError::Write(error)),
        }
    }

    /// The monotonic instant tick `tick` is due.
    pub fn due(&self, tick: u64) -> u64 {
        self.first_due
            .saturating_add(tick.saturating_mul(HEARTBEAT_PERIOD_MILLIS))
    }

    /// The next tick this schedule has not yet judged.
    pub fn next_tick(&self) -> u64 {
        self.next
    }

    /// How long a host may sleep from `now_millis` before the next tick is
    /// due. Zero when it already is.
    pub fn wait_millis(&self, now_millis: u64) -> u64 {
        self.due(self.next).saturating_sub(now_millis)
    }

    /// Judge the schedule at monotonic `now_millis`, and write the pulse for
    /// the tick `now_millis` is on time for, stamped `utc`.
    ///
    /// `None` when no tick is due yet. Otherwise every tick before the current
    /// one that was not judged is reported missed; the current one is written
    /// if `now_millis` is inside its grace, and reported missed if not.
    pub fn poll(&mut self, handle: &LogHandle, now_millis: u64, utc: Timestamp) -> Option<Beat> {
        if now_millis < self.due(self.next) {
            return None;
        }
        // The latest tick already due. Never behind `next`: the check above
        // says tick `next` is due.
        let current = ((now_millis - self.first_due) / HEARTBEAT_PERIOD_MILLIS).max(self.next);
        let on_time = now_millis <= self.due(current).saturating_add(HEARTBEAT_GRACE_MILLIS);
        let missed_end = if on_time { current } else { current + 1 };
        let missed = self.next..missed_end;
        self.next = current + 1;
        let pulse = on_time.then(|| pulse(handle, current, utc));
        Some(Beat { missed, pulse })
    }

    /// End the schedule at an orderly shutdown, before the writer is closed.
    /// No pulse is written after this; a restart starts a new schedule.
    pub fn stop(self) {}
}

fn pulse(handle: &LogHandle, tick: u64, utc: Timestamp) -> Pulse {
    let Some((_, instance)) = handle.open_segment() else {
        return Pulse::NotOpen { tick };
    };
    let entry = Entry::new(utc, HEARTBEAT_CLASS, instance).with(TICK_KEY, tick.to_string());
    match handle.write(entry) {
        Ok(Some(seq)) => Pulse::Wrote { tick, seq },
        // Always-land, so `None` can only mean the segment closed between the
        // two calls above.
        Ok(None) => Pulse::NotOpen { tick },
        Err(error) => Pulse::Failed { tick, error },
    }
}

/// The native driver: a thread that runs one [`Heartbeat`] over the real
/// monotonic and UTC clocks until [`stop`](Self::stop).
#[cfg(not(target_family = "wasm"))]
pub struct HeartbeatThread {
    stop: std::sync::mpsc::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(not(target_family = "wasm"))]
impl HeartbeatThread {
    /// Start the heartbeat for `handle` if its config opts in, and record it.
    /// Call after opening the writer.
    ///
    /// `Ok(None)` means only "not opted in": nothing is spawned or written.
    /// A host that opted in and could not get a running, recorded schedule
    /// gets an [`HeartbeatError`], never `None`.
    ///
    /// `report` hears every [`Beat`], so a host can surface missed ticks and
    /// failed writes on its own channel: a failed pulse cannot be reported in
    /// the log it failed to reach.
    pub fn spawn(
        handle: std::sync::Arc<LogHandle>,
        report: impl FnMut(&Beat) + Send + 'static,
    ) -> Result<Option<HeartbeatThread>, HeartbeatError> {
        HeartbeatThread::spawn_with(
            std::thread::Builder::new().name("ikigai-log-heartbeat".to_string()),
            handle,
            report,
        )
    }

    /// [`spawn`](Self::spawn) with the host's own thread builder, for a host
    /// that names its threads or sizes their stacks.
    ///
    /// The thread is started first and the schedule line written second, so a
    /// refused thread leaves no line claiming a schedule that never ran.
    pub fn spawn_with(
        builder: std::thread::Builder,
        handle: std::sync::Arc<LogHandle>,
        mut report: impl FnMut(&Beat) + Send + 'static,
    ) -> Result<Option<HeartbeatThread>, HeartbeatError> {
        let origin = std::time::Instant::now();
        let elapsed = move || u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        let Some(heartbeat) = Heartbeat::for_config(&handle.config(), elapsed()) else {
            return Ok(None);
        };
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let (go, gone) = std::sync::mpsc::channel::<Heartbeat>();
        let driven = handle.clone();
        let thread = builder
            .spawn(move || {
                // Nothing runs until the schedule line is written: a dropped
                // sender means it was not, and the thread ends.
                let Ok(mut heartbeat) = gone.recv() else {
                    return;
                };
                loop {
                    let wait = heartbeat.wait_millis(elapsed());
                    match stopped.recv_timeout(std::time::Duration::from_millis(wait)) {
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        // A stop, or the handle to this thread dropped: either
                        // way the host is shutting down.
                        _ => return,
                    }
                    if let Some(beat) = heartbeat.poll(&driven, elapsed(), utc_now()) {
                        report(&beat);
                    }
                }
            })
            .map_err(HeartbeatError::Spawn)?;
        let mut running = HeartbeatThread {
            stop,
            thread: Some(thread),
        };
        if let Err(error) = heartbeat.announce(&handle, utc_now()) {
            drop(go);
            running.halt();
            return Err(error);
        }
        // The thread is alive and waiting on `gone`, so this cannot fail.
        let _ = go.send(heartbeat);
        Ok(Some(running))
    }

    /// Stop the schedule and wait for the thread, so no pulse lands after
    /// this returns. Call before closing the writer.
    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        let _ = self.stop.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(not(target_family = "wasm"))]
impl Drop for HeartbeatThread {
    fn drop(&mut self) {
        self.halt();
    }
}

#[cfg(not(target_family = "wasm"))]
fn utc_now() -> Timestamp {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    Timestamp::from_millis(millis)
}
