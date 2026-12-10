//! The index of the trace ids on the log's disk (ledger #4774).
//!
//! A read-back of the log keeps, per segment file, one small entry per trace
//! id with a line in it, never the assembled traces: a keyed 64-bit hash of
//! the id, the earliest start, the owner, the root's target and the line it
//! first appears on. An entry is 48 bytes with its key, before the hash map's own overhead;
//! the principals and root targets are held once per segment. A segment is
//! parsed once and its entry kept until the file changes (its size or time),
//! so a line appended to the live segment reparses that segment alone, a new
//! or retired segment only itself.
//!
//! A trace is assembled from the index only when it is read: a found read
//! parses only the lines that hold its id, in only the segments that hold it.
//! The set assembles at most the recorder's trace bound of the newest traces
//! on disk and says how many more there are. Assembled traces are kept, at
//! most that many (each held to the recorder's byte bound), until a segment
//! holding them changes.

use std::path::PathBuf;
use std::time::SystemTime;

use super::*;

/// A 64-bit hash of a trace id keyed by the recorder's seed, so a log's
/// writer cannot choose ids that collide in it. A collision costs only an extra
/// trace assembled: every id is compared whole when a trace is assembled.
#[derive(Clone)]
pub(super) struct IdHasher(Sha256);

impl IdHasher {
    pub(super) fn new(keyed: Sha256) -> IdHasher {
        IdHasher(keyed)
    }

    pub(super) fn hash_one(&self, id: &str) -> u64 {
        let mut h = self.0.clone();
        h.update(id.as_bytes());
        let digest = h.finalize();
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        u64::from_le_bytes(first)
    }
}

/// A segment file as it was when it was indexed: a change to its size or time
/// is a change to the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SegmentKey {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
}

/// One trace id's lines in one segment.
#[derive(Clone, Copy, Debug)]
struct Seen {
    /// The earliest start of a span of it here.
    started: Option<u64>,
    /// The principal of its first line whose own columns parse (an index into
    /// the segment's principals; `Some(None)` for a line with none).
    owner: Option<Option<u32>>,
    /// The target of its root span, when the root is here.
    root: Option<u32>,
    /// The line, within the segment, it first appears on.
    first_line: u32,
}

/// What one segment file holds of the traces.
struct SegmentIndex {
    key: SegmentKey,
    seen: HashMap<u64, Seen>,
    principals: Vec<String>,
    targets: Vec<String>,
    /// The file could not be read, or begins with no header.
    unreadable: bool,
    header_cut: bool,
    torn: bool,
    lines_unreadable: usize,
}

impl SegmentIndex {
    fn unreadable(key: SegmentKey) -> SegmentIndex {
        SegmentIndex {
            key,
            seen: HashMap::new(),
            principals: Vec::new(),
            targets: Vec::new(),
            unreadable: true,
            header_cut: false,
            torn: false,
            lines_unreadable: 0,
        }
    }

    /// Index one segment's text: the same lines, read the same way, as
    /// [`assemble`] reads them.
    fn of(key: SegmentKey, text: &str, hasher: &IdHasher) -> SegmentIndex {
        use crate::line::{Header, Line};
        let mut out = SegmentIndex::unreadable(key);
        let Ok((header, offset)) = Header::parse(text) else {
            return out;
        };
        out.unreadable = false;
        if !text[..offset].ends_with("\n\n") && !text[..offset].ends_with("\r\n\r\n") {
            out.header_cut = true;
            return out;
        }
        let mut body = &text[offset..];
        if !body.is_empty() && !body.ends_with('\n') {
            out.torn = true;
            body = body.rfind('\n').map_or("", |i| &body[..=i]);
        }
        let mut principals: HashMap<String, u32> = HashMap::new();
        let mut targets: HashMap<String, u32> = HashMap::new();
        for (n, raw) in body.lines().enumerate() {
            if !raw.contains("trace=") {
                continue;
            }
            let entry = match Line::parse(raw, &header.prefixes) {
                Ok(Line::Entry(entry)) => entry,
                Ok(_) => continue,
                Err(_) => {
                    out.lines_unreadable += 1;
                    continue;
                }
            };
            let own = OwnColumns::of(&entry.fields);
            let Some(trace_id) = own.trace else {
                continue;
            };
            let seen = out.seen.entry(hasher.hash_one(trace_id)).or_insert(Seen {
                started: None,
                owner: None,
                root: None,
                first_line: u32::try_from(n).unwrap_or(u32::MAX),
            });
            if own.span.is_none() {
                // A broken line names its trace and nothing else.
                continue;
            }
            let started = entry.time.as_millis();
            seen.started = Some(seen.started.map_or(started, |s| s.min(started)));
            if seen.owner.is_none() {
                seen.owner = Some(own.principal.map(|p| {
                    let next = out.principals.len() as u32;
                    *principals.entry(p.to_string()).or_insert_with(|| {
                        out.principals.push(p.to_string());
                        next
                    })
                }));
            }
            if own.parent.is_none() && seen.root.is_none() {
                let next = out.targets.len() as u32;
                seen.root = Some(*targets.entry(entry.subject.clone()).or_insert_with(|| {
                    out.targets.push(entry.subject.clone());
                    next
                }));
            }
        }
        out
    }
}

/// One trace id across the segments that hold it.
struct Merged<'a> {
    hash: u64,
    started: Option<u64>,
    owner: Option<Option<&'a str>>,
    root: Option<&'a str>,
    first: (usize, u32),
    /// The first and last segment holding a line of it: read as a range.
    segments: (usize, usize),
}

/// The index of the log on disk, and the traces assembled from it.
pub(super) struct DiskIndex {
    hasher: IdHasher,
    segments: Vec<SegmentIndex>,
    scan: LogScan,
    assembled: VecDeque<(Vec<SegmentKey>, Arc<RecordedTrace>)>,
}

impl DiskIndex {
    pub(super) fn new(hasher: IdHasher) -> Self {
        DiskIndex {
            hasher,
            segments: Vec::new(),
            scan: LogScan::default(),
            assembled: VecDeque::new(),
        }
    }
}

/// The current state of one listed segment file.
fn key_of(path: PathBuf) -> SegmentKey {
    // ambient: fs: the size and time of one of the log's own segment files
    #[allow(clippy::disallowed_methods)]
    let meta = std::fs::metadata(&path).ok();
    SegmentKey {
        len: meta.as_ref().map_or(0, |m| m.len()),
        modified: meta.and_then(|m| m.modified().ok()),
        path,
    }
}

impl DiskIndex {
    /// Bring the index up to the log on disk: reparse the segment files that
    /// are new or changed, forget those gone. When `may_parse` is false and
    /// any file needs parsing, nothing is changed and `false` is answered.
    pub(super) fn refresh(
        &mut self,
        directory: &std::path::Path,
        total: usize,
        may_parse: bool,
    ) -> bool {
        let (files, cut) = crate::segments::segment_listing(directory);
        let keys: Vec<SegmentKey> = files.into_iter().map(|(_, p)| key_of(p)).collect();
        let current = |k: &SegmentKey| self.segments.iter().any(|s| &s.key == k);
        let mut scan = LogScan {
            scan_bound: total,
            headers_cut: cut,
            ..LogScan::default()
        };
        // Which files lie within the bounds, from their sizes alone.
        let mut within = Vec::new();
        let mut read = 0u64;
        let mut stopped = false;
        for key in keys {
            if !stopped && key.len > SEGMENT_BOUND_BYTES as u64 {
                scan.segments_too_large += 1;
                scan.bytes_too_large += key.len;
                continue;
            }
            if stopped || read + key.len > total as u64 {
                stopped = true;
                scan.segments_past_scan_bound += 1;
                scan.bytes_past_scan_bound += key.len;
                continue;
            }
            read += key.len;
            within.push(key);
        }
        if !may_parse && !within.iter().all(current) {
            return false;
        }
        let mut old: Vec<SegmentIndex> = std::mem::take(&mut self.segments);
        for key in within {
            if let Some(at) = old.iter().position(|s| s.key == key) {
                self.segments.push(old.swap_remove(at));
                continue;
            }
            match crate::segments::read_segment(&key.path) {
                Ok(text) => self
                    .segments
                    .push(SegmentIndex::of(key, &text, &self.hasher)),
                Err(Error::OverBudget { .. }) => {
                    scan.segments_too_large += 1;
                    scan.bytes_too_large += key.len;
                }
                Err(_) => self.segments.push(SegmentIndex::unreadable(key)),
            }
        }
        for s in &self.segments {
            scan.segments_unreadable += usize::from(s.unreadable);
            scan.headers_cut += usize::from(s.header_cut);
            scan.lines_torn += usize::from(s.torn);
            scan.lines_unreadable += s.lines_unreadable;
        }
        // An assembled trace carries what the scan did not read: when that
        // changed, every one is assembled again. Otherwise one whose segments
        // are gone or changed is dropped.
        if scan != self.scan {
            self.assembled.clear();
        }
        self.scan = scan;
        let segments = &self.segments;
        self.assembled
            .retain(|(keys, _)| keys.iter().all(|k| segments.iter().any(|s| &s.key == k)));
        true
    }

    /// What the last refresh did not read.
    pub(super) fn scan(&self) -> &LogScan {
        &self.scan
    }

    /// The entries counted: for the README's bound and its measurement.
    pub(super) fn entries(&self) -> usize {
        self.segments.iter().map(|s| s.seen.len()).sum()
    }

    fn merged(&self, only_hash: Option<u64>) -> Vec<Merged<'_>> {
        let mut out: Vec<Merged<'_>> = Vec::new();
        let mut at: HashMap<u64, usize> = HashMap::new();
        for (n, s) in self.segments.iter().enumerate() {
            let mut add = |hash: u64, seen: &Seen| {
                let i = *at.entry(hash).or_insert_with(|| {
                    out.push(Merged {
                        hash,
                        started: None,
                        owner: None,
                        root: None,
                        first: (n, seen.first_line),
                        segments: (n, n),
                    });
                    out.len() - 1
                });
                let m = &mut out[i];
                m.segments.1 = n;
                if let Some(t) = seen.started {
                    m.started = Some(m.started.map_or(t, |s| s.min(t)));
                }
                if m.owner.is_none() {
                    m.owner = seen
                        .owner
                        .map(|o| o.map(|p| s.principals[p as usize].as_str()));
                }
                if m.root.is_none() {
                    m.root = seen.root.map(|r| s.targets[r as usize].as_str());
                }
            };
            match only_hash {
                Some(h) => {
                    if let Some(seen) = s.seen.get(&h) {
                        add(h, seen);
                    }
                }
                None => {
                    for (h, seen) in &s.seen {
                        add(*h, seen);
                    }
                }
            }
        }
        out
    }

    /// Assemble the traces of `wanted` from the segments that hold them: one
    /// read of each such segment, and only the lines naming them parsed.
    fn assemble(
        &mut self,
        wanted: &[&Merged<'_>],
        one: Option<&str>,
        recorder: &TraceRecorder,
    ) -> Vec<Arc<RecordedTrace>> {
        let mut segments: Vec<usize> = wanted
            .iter()
            .flat_map(|m| m.segments.0..=m.segments.1)
            .collect();
        segments.sort_unstable();
        segments.dedup();
        let texts: Vec<String> = segments
            .iter()
            .filter_map(|&n| crate::segments::read_segment(&self.segments[n].key.path).ok())
            .collect();
        let hashes: HashSet<u64> = wanted.iter().map(|m| m.hash).collect();
        let want = match one {
            Some(id) => Want::One(id),
            None => Want::Keys(&hashes, &self.hasher),
        };
        let (traces, _, in_torn) = assemble(texts.iter().map(String::as_str), want);
        let mut out = Vec::new();
        for mut t in traces {
            recorder.hold(&mut t);
            t.log_scan = scan_for(&self.scan, &t.id, &in_torn);
            let h = self.hasher.hash_one(t.id.as_str());
            let keys: Vec<SegmentKey> = wanted
                .iter()
                .find(|m| m.hash == h)
                .map(|m| self.keys_of(m.segments))
                .unwrap_or_default();
            let t = Arc::new(t);
            self.assembled.retain(|(_, kept)| kept.id != t.id);
            self.assembled.push_back((keys, t.clone()));
            out.push(t);
        }
        while self.assembled.len() > recorder.max_traces {
            self.assembled.pop_front();
        }
        out
    }

    fn keys_of(&self, (first, last): (usize, usize)) -> Vec<SegmentKey> {
        self.segments[first..=last]
            .iter()
            .map(|s| s.key.clone())
            .collect()
    }

    /// The trace `id` as assembled before, if the segments holding it are
    /// still the ones it was assembled from.
    fn kept(&self, id: &str, keys: &[SegmentKey]) -> Option<Arc<RecordedTrace>> {
        self.assembled
            .iter()
            .find(|(k, t)| t.id == id && k.as_slice() == keys)
            .map(|(_, t)| t.clone())
    }

    /// The trace `id`, if the index has it and `reader` may read it: assembled
    /// from the segments holding it, with only its own lines parsed.
    pub(super) fn get(
        &mut self,
        id: &str,
        reader: &Capability,
        recorder: &TraceRecorder,
    ) -> Option<Arc<RecordedTrace>> {
        let hash = self.hasher.hash_one(id);
        let merged = self.merged(Some(hash));
        let m = merged.first()?;
        if !reads_all(reader) && m.owner.flatten() != reader.principal() {
            return None;
        }
        if let Some(t) = self.kept(id, &self.keys_of(m.segments)) {
            return Some(t);
        }
        // Owned copies: `assemble` borrows the index mutably.
        let wanted = Merged {
            hash,
            started: m.started,
            owner: None,
            root: None,
            first: m.first,
            segments: m.segments,
        };
        drop(merged);
        self.assemble(&[&wanted], Some(id), recorder)
            .into_iter()
            .find(|t| t.id == id)
    }

    /// The newest traces on disk `reader` may read and `only` wants, at most
    /// the recorder's trace bound of them, leaving out those `held`; and how
    /// many more there are.
    pub(super) fn list(
        &mut self,
        reader: &Capability,
        only: Only<'_>,
        held: &HashSet<String>,
        recorder: &TraceRecorder,
    ) -> (Vec<Arc<RecordedTrace>>, usize) {
        let held: HashSet<u64> = held.iter().map(|id| self.hasher.hash_one(id)).collect();
        let all = reads_all(reader);
        let principal = reader.principal();
        let mut merged: Vec<Merged<'_>> = self
            .merged(None)
            .into_iter()
            .filter(|m| !held.contains(&m.hash))
            .filter(|m| all || (principal.is_some() && m.owner.flatten() == principal))
            .filter(|m| match only {
                Only::Every => true,
                Only::Owner(p) => m.owner.flatten() == Some(p),
                Only::Root(iri) => m.root == Some(iri),
            })
            .collect();
        // Newest first: by start, and among equal starts the later in the log.
        merged.sort_by_key(|m| std::cmp::Reverse((m.started, m.first)));
        let not_listed = merged.len().saturating_sub(recorder.max_traces);
        merged.truncate(recorder.max_traces);
        // Owned: `assemble` borrows the index mutably.
        let merged: Vec<(Merged<'static>, Option<u64>, (usize, u32))> = merged
            .into_iter()
            .map(|m| {
                (
                    Merged {
                        hash: m.hash,
                        started: m.started,
                        owner: None,
                        root: None,
                        first: m.first,
                        segments: m.segments,
                    },
                    m.started,
                    m.first,
                )
            })
            .collect();
        let kept: HashMap<u64, Arc<RecordedTrace>> = self
            .assembled
            .iter()
            .filter_map(|(keys, t)| {
                let h = self.hasher.hash_one(t.id.as_str());
                let m = merged.iter().find(|(m, _, _)| m.hash == h)?;
                (keys == &self.keys_of(m.0.segments)).then(|| (h, t.clone()))
            })
            .collect();
        let missing: Vec<&Merged<'_>> = merged
            .iter()
            .map(|(m, _, _)| m)
            .filter(|m| !kept.contains_key(&m.hash))
            .collect();
        let mut fresh: HashMap<u64, Vec<Arc<RecordedTrace>>> = HashMap::new();
        if !missing.is_empty() {
            for t in self.assemble(&missing, None, recorder) {
                fresh
                    .entry(self.hasher.hash_one(t.id.as_str()))
                    .or_default()
                    .push(t);
            }
        }
        let mut out = Vec::new();
        for (m, _, _) in &merged {
            match kept.get(&m.hash) {
                Some(t) => out.push(t.clone()),
                None => out.extend(fresh.remove(&m.hash).unwrap_or_default()),
            }
        }
        (out, not_listed)
    }
}

#[cfg(test)]
mod tests {
    /// The README and the module say an index entry is 48 bytes with its key.
    #[test]
    fn an_index_entry_is_48_bytes_with_its_key() {
        assert_eq!(
            std::mem::size_of::<u64>() + std::mem::size_of::<super::Seen>(),
            48
        );
    }
}
