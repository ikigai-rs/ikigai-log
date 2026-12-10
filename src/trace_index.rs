//! The index of the trace ids on the log's disk (ledger #4774).
//!
//! A read-back of the log keeps, per segment file, one small entry per trace
//! id with a line in it, never the assembled traces: a keyed 64-bit hash of
//! the id, the earliest start, the owner, the root's target and the line it
//! first appears on. An entry is 32 bytes with its key, in a vector sorted by
//! key and sized to fit; each segment's principals are held once, and its root
//! targets once, end to end in one string with 4 bytes of offset each. A
//! segment is parsed once and its entry kept until the file changes (its size
//! or time), so a line appended to the live segment reparses that segment
//! alone, a new or retired segment only itself.
//!
//! A trace is assembled from the index only when it is read: a found read
//! parses only the lines that hold its id, in only the segments that hold it.
//! The set merges the segments' sorted entries as a stream, keeping only the
//! recorder's trace bound of the newest it may list, assembles those and says
//! how many more there are. A caller who can read nothing on disk merges
//! nothing; an owner merges only the entries of their own traces. Assembled
//! traces are kept, at most that many (each held to the recorder's byte
//! bound), until a segment holding them changes.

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

/// [`Seen`] as kept, with its key: 32 bytes, in a vector sorted by key and
/// sized to fit, so the index holds no hash map's empty buckets.
#[derive(Clone, Copy, Debug)]
struct Entry {
    hash: u64,
    /// `u64::MAX` for none.
    started: u64,
    /// [`UNSET`] for no line whose own columns parse, [`NO_PRINCIPAL`] for a
    /// line with none.
    owner: u32,
    /// [`UNSET`] for none.
    root: u32,
    first_line: u32,
}

const UNSET: u32 = u32::MAX;
const NO_PRINCIPAL: u32 = u32::MAX - 1;

impl Entry {
    fn pack(hash: u64, seen: &Seen) -> Entry {
        Entry {
            hash,
            started: seen.started.unwrap_or(u64::MAX),
            owner: match seen.owner {
                None => UNSET,
                Some(None) => NO_PRINCIPAL,
                Some(Some(p)) => p,
            },
            root: seen.root.unwrap_or(UNSET),
            first_line: seen.first_line,
        }
    }

    fn seen(&self) -> Seen {
        Seen {
            started: (self.started != u64::MAX).then_some(self.started),
            owner: match self.owner {
                UNSET => None,
                NO_PRINCIPAL => Some(None),
                p => Some(Some(p)),
            },
            root: (self.root != UNSET).then_some(self.root),
            first_line: self.first_line,
        }
    }
}

/// What one segment file holds of the traces.
struct SegmentIndex {
    key: SegmentKey,
    /// Sorted by hash.
    seen: Vec<Entry>,
    principals: Vec<String>,
    /// The root targets, one after another; `target_ends[i]` is where the
    /// i-th ends.
    targets: String,
    target_ends: Vec<u32>,
    /// The file could not be read, or begins with no header.
    unreadable: bool,
    header_cut: bool,
    torn: bool,
    lines_unreadable: usize,
}

impl SegmentIndex {
    fn get(&self, hash: u64) -> Option<Seen> {
        self.seen
            .binary_search_by_key(&hash, |e| e.hash)
            .ok()
            .map(|i| self.seen[i].seen())
    }

    fn target(&self, i: u32) -> &str {
        let i = i as usize;
        let start = if i == 0 {
            0
        } else {
            self.target_ends[i - 1] as usize
        };
        &self.targets[start..self.target_ends[i] as usize]
    }

    fn unreadable(key: SegmentKey) -> SegmentIndex {
        SegmentIndex {
            key,
            seen: Vec::new(),
            principals: Vec::new(),
            targets: String::new(),
            target_ends: Vec::new(),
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
        let mut seen: HashMap<u64, Seen> = HashMap::new();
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
            let seen = seen.entry(hasher.hash_one(trace_id)).or_insert(Seen {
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
                let next = out.target_ends.len() as u32;
                seen.root = Some(*targets.entry(entry.subject.clone()).or_insert_with(|| {
                    out.targets.push_str(&entry.subject);
                    out.target_ends.push(out.targets.len() as u32);
                    next
                }));
            }
        }
        drop(targets);
        drop(principals);
        out.seen = seen.iter().map(|(h, v)| Entry::pack(*h, v)).collect();
        drop(seen);
        out.seen.sort_unstable_by_key(|e| e.hash);
        out.targets.shrink_to_fit();
        out.target_ends.shrink_to_fit();
        out.principals.shrink_to_fit();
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

/// A listed trace's order (its start, then where it first appears), its hash
/// and the segments holding it.
type Newest = ((Option<u64>, (usize, u32)), u64, (usize, usize));

/// Which entries a merge visits.
enum Keep<'a> {
    Hash(u64),
    Hashes(&'a HashSet<u64>),
    Every,
}

/// The index of the log on disk, and the traces assembled from it.
pub(super) struct DiskIndex {
    hasher: IdHasher,
    segments: Vec<SegmentIndex>,
    scan: LogScan,
    assembled: VecDeque<(Vec<SegmentKey>, Arc<RecordedTrace>)>,
    /// How many index entries the merges have visited, for the tests that a
    /// listing merges only what its caller may read.
    merged_entries: std::cell::Cell<u64>,
}

impl DiskIndex {
    pub(super) fn new(hasher: IdHasher) -> Self {
        DiskIndex {
            hasher,
            segments: Vec::new(),
            scan: LogScan::default(),
            assembled: VecDeque::new(),
            merged_entries: std::cell::Cell::new(0),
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

    /// How many index entries the merges have visited.
    pub(super) fn merged_entries(&self) -> u64 {
        self.merged_entries.get()
    }

    /// The hashes of the traces with a line owned by `principal` in any
    /// segment: every trace whose merged owner is `principal` is among them.
    fn owned_by(&self, principal: &str) -> HashSet<u64> {
        let mut out = HashSet::new();
        for s in &self.segments {
            let Some(p) = s.principals.iter().position(|q| q == principal) else {
                continue;
            };
            let p = p as u32;
            out.extend(s.seen.iter().filter(|e| e.owner == p).map(|e| e.hash));
        }
        out
    }

    /// One trace id's entries, in segment order, merged.
    fn fold(&self, hash: u64, parts: &[(usize, Seen)]) -> Merged<'_> {
        let (n0, first) = parts[0];
        let mut m = Merged {
            hash,
            started: None,
            owner: None,
            root: None,
            first: (n0, first.first_line),
            segments: (n0, n0),
        };
        for &(n, seen) in parts {
            self.merged_entries.set(self.merged_entries.get() + 1);
            let s = &self.segments[n];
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
                m.root = seen.root.map(|r| s.target(r));
            }
        }
        m
    }

    /// Each trace id `only` keeps, merged across the segments holding it,
    /// handed to `each` one at a time: nothing is gathered here. Every id is
    /// visited by merging the segments' entries, each sorted by hash.
    fn each_merged<'a>(&'a self, only: Keep<'_>, mut each: impl FnMut(Merged<'a>)) {
        let mut parts: Vec<(usize, Seen)> = Vec::new();
        let mut one = |h: u64, parts: &mut Vec<(usize, Seen)>| {
            parts.clear();
            for (n, s) in self.segments.iter().enumerate() {
                if let Some(seen) = s.get(h) {
                    parts.push((n, seen));
                }
            }
            if !parts.is_empty() {
                each(self.fold(h, parts));
            }
        };
        match only {
            Keep::Hash(h) => one(h, &mut parts),
            Keep::Hashes(hashes) => {
                for h in hashes.iter() {
                    one(*h, &mut parts);
                }
            }
            Keep::Every => {
                use std::cmp::Reverse;
                use std::collections::BinaryHeap;
                let mut at = vec![0usize; self.segments.len()];
                let mut next: BinaryHeap<Reverse<(u64, usize)>> = self
                    .segments
                    .iter()
                    .enumerate()
                    .filter_map(|(n, s)| s.seen.first().map(|e| Reverse((e.hash, n))))
                    .collect();
                while let Some(Reverse((h, _))) = next.peek().copied() {
                    parts.clear();
                    // Equal hashes come off in segment order.
                    while let Some(Reverse((g, n))) = next.peek().copied() {
                        if g != h {
                            break;
                        }
                        next.pop();
                        let s = &self.segments[n];
                        parts.push((n, s.seen[at[n]].seen()));
                        at[n] += 1;
                        if let Some(e) = s.seen.get(at[n]) {
                            next.push(Reverse((e.hash, n)));
                        }
                    }
                    each(self.fold(h, &parts));
                }
            }
        }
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
        let mut merged = None;
        self.each_merged(Keep::Hash(hash), |m| merged = Some(m));
        let m = merged.as_ref()?;
        // As the list's filter: an ownerless trace is not the trace of a
        // caller with no principal.
        let principal = reader.principal();
        if !reads_all(reader) && (principal.is_none() || m.owner.flatten() != principal) {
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
        let all = reads_all(reader);
        let principal = reader.principal();
        // A caller who reads neither every trace nor any of its own reads
        // nothing on disk: answered at once, with nothing merged.
        if !all && principal.is_none() {
            return (Vec::new(), 0);
        }
        let held: HashSet<u64> = held.iter().map(|id| self.hasher.hash_one(id)).collect();
        // Only an owner's traces (the caller's own, or the owner partition's)
        // are merged when the listing is of one owner's.
        let owner = match (all, only) {
            (false, _) => principal,
            (true, Only::Owner(p)) => Some(p),
            (true, _) => None,
        };
        let owned = owner.map(|p| self.owned_by(p));
        let keep = owned.as_ref().map_or(Keep::Every, Keep::Hashes);
        // Newest first: by start, and among equal starts the later in the
        // log. Only the newest of the trace bound are kept while merging.
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;
        let bound = recorder.max_traces;
        let mut newest: BinaryHeap<Reverse<Newest>> = BinaryHeap::new();
        let mut matched = 0usize;
        self.each_merged(keep, |m| {
            let wanted = !held.contains(&m.hash)
                && (all || (principal.is_some() && m.owner.flatten() == principal))
                && match only {
                    Only::Every => true,
                    Only::Owner(p) => m.owner.flatten() == Some(p),
                    Only::Root(iri) => m.root == Some(iri),
                };
            if !wanted {
                return;
            }
            matched += 1;
            newest.push(Reverse(((m.started, m.first), m.hash, m.segments)));
            if newest.len() > bound {
                newest.pop();
            }
        });
        let not_listed = matched.saturating_sub(bound);
        let mut newest: Vec<Newest> = newest.into_iter().map(|Reverse(e)| e).collect();
        newest.sort_by_key(|e| Reverse(e.0));
        // Owned: `assemble` borrows the index mutably.
        let merged: Vec<(Merged<'static>, Option<u64>, (usize, u32))> = newest
            .into_iter()
            .map(|((started, first), hash, segments)| {
                (
                    Merged {
                        hash,
                        started,
                        owner: None,
                        root: None,
                        first,
                        segments,
                    },
                    started,
                    first,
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
    /// The README and the module say an index entry is 32 bytes with its key.
    #[test]
    fn an_index_entry_is_32_bytes_with_its_key() {
        assert_eq!(std::mem::size_of::<super::Entry>(), 32);
    }
}
