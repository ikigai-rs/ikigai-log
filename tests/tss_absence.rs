//! Design probe only. Input is one validated heartbeat field in milliseconds
//! since the first scheduled tick. The caller supplies the count of closed slots.
use std::hint::black_box;
use std::ops::Range;
use std::time::Instant;

const PERIOD: u64 = 30_000;
const GRACE: u64 = 5_000;

fn gaps(rows: &[u64], closed: u64) -> Result<Vec<Range<u64>>, &'static str> {
    let mut missing = Vec::new();
    let mut next = 0;
    let mut previous = None;
    for &time in rows {
        let slot = time / PERIOD;
        if previous.is_some_and(|p| time <= p) || slot >= closed {
            return Err("Check the clock, order and window");
        }
        previous = Some(time);
        if time % PERIOD > GRACE {
            continue;
        }
        if slot < next {
            return Err("Duplicate tick");
        }
        if slot > next {
            missing.push(next..slot);
        }
        next = slot + 1;
    }
    if next < closed {
        missing.push(next..closed);
    }
    Ok(missing)
}

#[test]
fn heartbeat_day() {
    let slots = 86_400_000 / PERIOD;
    let expected = [0..1, 720..730, 1440..1441, 2878..2880];
    let rows: Vec<_> = (0..slots)
        .filter(|i| !expected.iter().any(|gap| gap.contains(i)))
        .map(|i| i * PERIOD + (i * 137 % 1001))
        .collect();
    assert_eq!(rows.len(), 2866);
    assert_eq!(gaps(&rows, slots).unwrap(), expected);
    assert_eq!(
        gaps(&[], 3).unwrap(),
        std::iter::once(0..3).collect::<Vec<_>>()
    );
    assert!(gaps(&[], 0).unwrap().is_empty());
    assert!(gaps(&[GRACE, PERIOD], 2).unwrap().is_empty());
    for invalid in [&[0, 0][..], &[0, 1], &[PERIOD, 0], &[2 * PERIOD]] {
        assert!(gaps(invalid, 2).is_err());
    }

    let mut samples = [0; 21];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..1000 {
            drop(black_box(gaps(black_box(&rows), black_box(slots)).unwrap()));
        }
        *sample = start.elapsed().as_nanos() / 1000;
    }
    samples.sort_unstable();
    println!(
        "Median nanoseconds per day scan across 21 batches of 1000 scans = {}",
        samples[10]
    );
}

#[test]
fn late_heartbeat_is_a_missing_tick() {
    assert_eq!(gaps(&[GRACE + 1, PERIOD], 2).unwrap(), vec![0..1]);
}
