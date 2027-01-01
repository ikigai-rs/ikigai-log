//! Retention: bounding a log directory without deleting anything.
//!
//! `[rotation]` splits segments; `[retention]` retires the old ones. Four
//! decisions shape it (ledger #4812), and none is open:
//!
//! 1. **Several bounds.** A count (`max_segments`), an age (`max_age_millis`) and
//!    a size (`max_bytes`), any or all, whichever is met first.
//! 2. **Move, never delete.** A retired segment goes to the `archive` directory.
//!    Emptying or shipping that directory is the operator's.
//! 3. **A sentence, never `BROKEN`,** when the old end is gone with no record of
//!    it. A host that pruned by hand still verifies `OK`.
//! 4. **A small per-instance record file** holds the durable account of what was
//!    retired, because the segment holding a tombstone is itself retired later.
//!
//! ## What is retired
//!
//! Only whole, closed segments, from the old end of one instance's chain, in
//! chain order. A segment is closed when a later segment of the same chain
//! names it in `@prev`; the end marker (`log:Rotation` or `log:ProcessStop`) is
//! not required, so a segment a crash left is retired like any other, and its
//! recorded seal is the head its successor's `@prev` states. Never the open
//! segment, and never the segment the open one chains from. Retention runs at a
//! rotation and at process start, under the lock they already hold; there is
//! no timer. Closed segments are counted and summed per instance, including the
//! one the open segment chains from.
//!
//! A segment's file name and IRI carry the second it opened in, and a later
//! segment never takes an earlier second (the stamp clamp). So a segment is
//! retired only once the open segment opened in a later second: its name can
//! then never be taken again. A log whose clock is held back retires nothing
//! until the clock moves on, and the preview says so; it is not an error.
//!
//! When several bounds are met by one segment, the one named is the first of
//! `count`, `age`, `size`. The age of a closed segment is judged from the time
//! its successor opened, which is its last entry's time for a rotated segment
//! and no earlier than that after a crash; so deciding reads only segment
//! headers and file sizes, and a segment's content is read only when it is
//! retired, streamed line by line, never held whole.
//!
//! ## The order, so a crash at any point is finished by the next start
//!
//! For each retired segment:
//!
//! 1. write a `log:Tombstone` entry in the open segment and seal at once;
//! 2. append one line to the record file and sync it;
//! 3. move the file to the archive (rename; across filesystems copy, sync and
//!    unlink).
//!
//! The next start looks at the open segment and the one it chains from for a
//! tombstone whose segment is still in the directory, and at the record for a
//! segment still in the directory, and finishes the steps that are missing. A
//! segment is its name AND its final seal: one whose seal is not the
//! recorded one is a different segment and is left. The open segment and the
//! one it chains from are never moved this way. A
//! rotation does the same only when an earlier run in this process failed. A
//! recovered move goes to the archive configured now; when that differs from
//! the place the record names, one more record line says where it went. It
//! stops at the oldest segment that cannot move, because retiring past it would
//! leave a hole in the chain. Nothing is ever absent without a record.
//!
//! With every bound `"never"`, a rotation in a process where retention has not
//! failed lists no directory and reads no segment.
//!
//! ## The record file
//!
//! `{instance slug}.retired`, in the log directory beside the segments. The
//! segment listing filters on `.log`, so it never reads it. Append-only, one
//! line per retired segment, and each line is a `log:Tombstone` entry line:
//! `<time> log:Tombstone <segment IRI> seal=… entries=… first=… last=… bound=…
//! moved-to=…`. Written only by the writer. When a segment has more than one
//! line (a recovered move to a corrected archive), the last one wins. It is
//! read line by line in one indexed pass; a line that cannot be read is
//! skipped and counted, and verify says how many. It is never compacted.
//!
//! Before recovery or retirement, the pass checks readable headers and the
//! record for another instance with the same record file name. A conflict
//! or a record read failure stops the pass before any append or move. Verify
//! reports files whose headers cannot be read.
//!
//! ## Never fatal
//!
//! Like rotation, a retention failure lands once as `log:Error` with
//! `reason=retention-failed` and is readable from
//! [`LogHandle::retention_error`](crate::LogHandle::retention_error); the log
//! keeps writing.

use std::path::PathBuf;

use oxrdf::{Literal, NamedNode, Term, Triple};

use crate::config::{Bound, ConfigError, RetentionPatch};
use crate::vocabulary::LOG_NS;

/// The class of the entry written for each retired segment.
pub const TOMBSTONE_CLASS: &str = "https://ikigai-rs.dev/ns/log#Tombstone";

/// The extension of the per-instance record file.
pub const RECORD_EXTENSION: &str = "retired";

/// The retention state of one instance, as a resource.
pub const RETENTION_IRI: &str = "urn:log:retention";

/// The `reason=` token of the `log:Error` a failed retention run lands.
pub const RETENTION_FAILED: &str = "retention-failed";

/// When a closed segment is retired, and where it goes.
///
/// The default is every bound off: nothing is ever retired.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Closed segments to keep, per instance.
    pub max_segments: Option<u64>,
    /// Retire a closed segment whose last entry is older than this.
    pub max_age_millis: Option<u64>,
    /// Total bytes of closed segments to keep, per instance.
    pub max_bytes: Option<u64>,
    /// Where a retired segment is moved.
    pub archive: Option<PathBuf>,
}

impl RetentionPolicy {
    /// Whether any bound is set.
    pub fn is_live(&self) -> bool {
        self.max_segments.is_some() || self.max_age_millis.is_some() || self.max_bytes.is_some()
    }

    /// A live bound with no archive is a config error that names the key.
    ///
    /// The check against the log directory needs the file system; the loader
    /// and `urn:log:config` make it too (an archive equal to the log directory
    /// is refused naming `retention.archive`).
    pub fn check(&self) -> Result<(), ConfigError> {
        if self.is_live() && self.archive.is_none() {
            return Err(no_archive());
        }
        Ok(())
    }

    pub(crate) fn apply(&mut self, patch: &RetentionPatch) {
        // Shape-checked by `Patch::parse`, like the other tables.
        if let Some(Ok(v)) = patch
            .max_segments
            .as_ref()
            .map(|b| b.resolve("retention.max_segments"))
        {
            self.max_segments = v;
        }
        if let Some(Ok(v)) = patch
            .max_age_millis
            .as_ref()
            .map(|b| b.resolve("retention.max_age_millis"))
        {
            self.max_age_millis = v;
        }
        if let Some(Ok(v)) = patch
            .max_bytes
            .as_ref()
            .map(|b| b.resolve("retention.max_bytes"))
        {
            self.max_bytes = v;
        }
        if let Some(archive) = &patch.archive {
            self.archive = Some(PathBuf::from(archive));
        }
    }

    pub(crate) fn to_toml(&self) -> String {
        let mut out = String::from("\n[retention]\n");
        out.push_str(&format!(
            "max_segments = {}\n",
            Bound::from_optional(self.max_segments).render()
        ));
        out.push_str(&format!(
            "max_age_millis = {}\n",
            Bound::from_optional(self.max_age_millis).render()
        ));
        out.push_str(&format!(
            "max_bytes = {}\n",
            Bound::from_optional(self.max_bytes).render()
        ));
        if let Some(archive) = &self.archive {
            out.push_str(&format!(
                "archive = {}\n",
                crate::config::toml_string(&archive.display().to_string())
            ));
        }
        out
    }

    /// The keys that differ between `self` and `after`, as `(key, from, to)`
    /// in their config-file spelling: what `urn:log:config` records.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn changes(&self, after: &RetentionPolicy) -> Vec<(&'static str, String, String)> {
        let mut out = Vec::new();
        for (key, from, to) in [
            (
                "retention.max_segments",
                self.max_segments,
                after.max_segments,
            ),
            (
                "retention.max_age_millis",
                self.max_age_millis,
                after.max_age_millis,
            ),
            ("retention.max_bytes", self.max_bytes, after.max_bytes),
        ] {
            if from != to {
                out.push((key, bound_text(from), bound_text(to)));
            }
        }
        if self.archive != after.archive {
            let shown = |a: &Option<PathBuf>| {
                a.as_ref()
                    .map_or_else(|| "none".to_string(), |a| a.display().to_string())
            };
            out.push((
                "retention.archive",
                shown(&self.archive),
                shown(&after.archive),
            ));
        }
        out
    }

    /// The policy as triples on `node`, a `log:RetentionPolicy`: one property
    /// per bound, a bound that is `"never"` stated positively with
    /// `log:unbounded`, and the archive. Shared by the config's graph face and
    /// `urn:log:retention`.
    pub(crate) fn triples(&self, node: &NamedNode) -> Vec<Triple> {
        let log = |l: &str| NamedNode::new_unchecked(format!("{LOG_NS}{l}"));
        let mut out = vec![Triple::new(
            node.clone(),
            NamedNode::new_unchecked("http://www.w3.org/1999/02/22-rdf-syntax-ns#type"),
            log("RetentionPolicy"),
        )];
        for (property, value) in [
            ("maxSegments", self.max_segments),
            ("maxAgeMillis", self.max_age_millis),
            ("maxBytes", self.max_bytes),
        ] {
            out.push(match value {
                Some(v) => Triple::new(
                    node.clone(),
                    log(property),
                    Literal::new_typed_literal(v.to_string(), oxrdf::vocab::xsd::INTEGER),
                ),
                None => Triple::new(node.clone(), log("unbounded"), Term::from(log(property))),
            });
        }
        if let Some(archive) = &self.archive {
            out.push(Triple::new(
                node.clone(),
                log("archiveDirectory"),
                Literal::new_simple_literal(archive.display().to_string()),
            ));
        }
        out
    }
}

#[cfg(not(target_family = "wasm"))]
fn bound_text(v: Option<u64>) -> String {
    v.map_or_else(|| "never".to_string(), |n| n.to_string())
}

fn no_archive() -> ConfigError {
    ConfigError::BadValue {
        key: "retention.archive",
        value: String::new(),
        expected: "a directory path: a retention bound is set, and a retired segment is moved \
                   there, never deleted"
            .to_string(),
    }
}

/// Shape-check one layer's `[retention]` table.
pub(crate) fn validate_patch(patch: &RetentionPatch) -> Result<(), ConfigError> {
    if let Some(b) = &patch.max_segments {
        b.resolve("retention.max_segments")?;
    }
    if let Some(b) = &patch.max_age_millis {
        b.resolve("retention.max_age_millis")?;
    }
    if let Some(b) = &patch.max_bytes {
        b.resolve("retention.max_bytes")?;
    }
    if let Some(archive) = &patch.archive {
        if archive.trim().is_empty() {
            return Err(ConfigError::BadValue {
                key: "retention.archive",
                value: archive.clone(),
                expected: "a path".to_string(),
            });
        }
        check_no_parent(archive, std::path::Path::new(archive))?;
    }
    Ok(())
}

/// An `archive` with a `..` component is refused: a directory that does not
/// exist yet cannot be resolved, so its `..` components remain in the path.
/// It could name the log directory and pass the comparison.
fn check_no_parent(text: &str, archive: &std::path::Path) -> Result<(), ConfigError> {
    if archive
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(ConfigError::BadValue {
            key: "retention.archive",
            value: text.to_string(),
            expected: "a path with no `..` component".to_string(),
        });
    }
    Ok(())
}

/// Fold `change`'s stated keys into `into`, key-wise: what a `urn:log:config`
/// write does to the layer file, as it does for `[seal]` and `[rotation]`.
#[cfg(not(target_family = "wasm"))]
pub(crate) fn merge_patch(into: &mut RetentionPatch, change: &RetentionPatch) {
    if let Some(b) = &change.max_segments {
        into.max_segments = Some(b.clone());
    }
    if let Some(b) = &change.max_age_millis {
        into.max_age_millis = Some(b.clone());
    }
    if let Some(b) = &change.max_bytes {
        into.max_bytes = Some(b.clone());
    }
    if let Some(a) = &change.archive {
        into.archive = Some(a.clone());
    }
}

/// One layer's `[retention]` table as TOML, stated keys only.
pub(crate) fn patch_toml(patch: &RetentionPatch) -> String {
    let mut table = String::new();
    if let Some(b) = &patch.max_segments {
        table.push_str(&format!("max_segments = {}\n", b.render()));
    }
    if let Some(b) = &patch.max_age_millis {
        table.push_str(&format!("max_age_millis = {}\n", b.render()));
    }
    if let Some(b) = &patch.max_bytes {
        table.push_str(&format!("max_bytes = {}\n", b.render()));
    }
    if let Some(a) = &patch.archive {
        table.push_str(&format!("archive = {}\n", crate::config::toml_string(a)));
    }
    if table.is_empty() {
        table
    } else {
        format!("\n[retention]\n{table}")
    }
}

#[cfg(not(target_family = "wasm"))]
pub use native::{check_config, record_path, RetiredSegment};
#[cfg(not(target_family = "wasm"))]
pub(crate) use native::{run, verify_notes, RetentionEndpoint};

#[cfg(not(target_family = "wasm"))]
mod native {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use async_trait::async_trait;
    use ikigai_core::{
        ActionSpec, ArgSpec, Description, Endpoint, Error, Invocation, ReprType, Representation,
        Result, Verb,
    };

    use super::{RetentionPolicy, RECORD_EXTENSION, TOMBSTONE_CLASS};
    use crate::chain::ChainReport;
    use crate::config::{ConfigError, LogConfig};
    use crate::endpoints::{opt, LogHandle, CAP_READ};
    use crate::line::{shown, shown_path, Entry, Header, Line, Prev, Timestamp};
    use crate::vocabulary::LOG_NS;
    use crate::writer::{slug, Writer};

    const TEXT_PLAIN: &str = "text/plain;charset=utf-8";

    /// The preview's sentence when a bound is met by a segment kept for the
    /// second it opened in (ledger #4812 send-back, point A).
    pub(crate) const DEFERRED: &str = "deferred: a segment that opened in the same second as \
        the open segment is kept until the clock moves past that second, so its name can never \
        be taken again; a log whose clock is held back retires nothing until the clock moves on";
    const TEXT_PLAIN_BARE: &str = "text/plain";
    const TURTLE: &str = "text/turtle";
    const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
    const RDFS_RESOURCE: &str = "http://www.w3.org/2000/01/rdf-schema#Resource";

    /// How much file-system work retention did on this thread, so a test can
    /// bound it rather than time it.
    #[cfg(test)]
    pub(super) mod work {
        use std::cell::Cell;
        thread_local! {
            pub(crate) static LISTINGS: Cell<u64> = const { Cell::new(0) };
            pub(crate) static HEADERS: Cell<u64> = const { Cell::new(0) };
            pub(crate) static CONTENTS: Cell<u64> = const { Cell::new(0) };
            pub(crate) static RECORD_READS: Cell<u64> = const { Cell::new(0) };
            pub(crate) static RECORD_LINES: Cell<u64> = const { Cell::new(0) };
        }
        pub(crate) fn bump(counter: &'static std::thread::LocalKey<Cell<u64>>) {
            counter.with(|c| c.set(c.get() + 1));
        }
        pub(crate) fn read(counter: &'static std::thread::LocalKey<Cell<u64>>) -> u64 {
            counter.with(Cell::get)
        }
    }

    macro_rules! count {
        ($counter:ident) => {
            #[cfg(test)]
            work::bump(&work::$counter);
        };
    }

    /// What the record file says about one retired segment.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RetiredSegment {
        /// The segment's IRI.
        pub segment: String,
        /// Its final seal: the head its successor's `@prev` states.
        pub seal: String,
        /// How many entries it held.
        pub entries: u64,
        /// Its first entry's time.
        pub first: Timestamp,
        /// Its last entry's time.
        pub last: Timestamp,
        /// When retention retired it (or, on a later line for the same
        /// segment, when a recovered move went to a corrected archive).
        pub retired_at: Timestamp,
        /// Which bound retired it: `count`, `age` or `size`.
        pub bound: String,
        /// Where it went.
        pub moved_to: String,
    }

    impl RetiredSegment {
        fn from_entry(entry: &Entry) -> Option<RetiredSegment> {
            if entry.class != TOMBSTONE_CLASS {
                return None;
            }
            Some(RetiredSegment {
                segment: entry.subject.clone(),
                seal: entry.get("seal")?.to_string(),
                entries: entry.get("entries")?.parse().ok()?,
                first: Timestamp::parse(entry.get("first")?).ok()?,
                last: Timestamp::parse(entry.get("last")?).ok()?,
                retired_at: entry.time,
                bound: entry.get("bound")?.to_string(),
                moved_to: entry.get("moved-to")?.to_string(),
            })
        }

        fn to_entry(&self) -> Entry {
            Entry::new(self.retired_at, TOMBSTONE_CLASS, self.segment.clone())
                .with("seal", self.seal.clone())
                .with("entries", self.entries.to_string())
                .with("first", self.first.render())
                .with("last", self.last.render())
                .with("bound", self.bound.clone())
                .with("moved-to", self.moved_to.clone())
        }
    }

    fn record_prefixes() -> BTreeMap<String, String> {
        BTreeMap::from([("log".to_string(), LOG_NS.to_string())])
    }

    /// The record file of `instance` (an instance IRI or bare name) in `directory`.
    pub fn record_path(directory: &Path, instance: &str) -> PathBuf {
        let name = crate::writer::instance_name_of(instance);
        directory.join(format!("{}.{RECORD_EXTENSION}", slug(name)))
    }

    /// Check both live headers and old record lines. The record may outlive
    /// every segment of its original instance.
    fn check_record_owner(
        name: &str,
        folded: &str,
        other: &str,
    ) -> std::result::Result<(), String> {
        if other != name && slug(other) == folded {
            return Err(format!(
                "this run retired nothing because instances {} and {} share a retention record file name — choose a different instance name before retrying retention",
                shown(name), shown(other)
            ));
        }
        Ok(())
    }

    /// The longest line read whole. A longer line is cut: only its first
    /// `LINE_BUDGET` bytes are kept, and the rest is read past, so no line of
    /// any length is ever held whole.
    const LINE_BUDGET: usize = 64 * 1024;

    /// The most a segment's header may hold.
    const HEADER_BUDGET: usize = 64 * 1024;

    /// One line from `reader` into `buffer`, without its line ending, keeping
    /// at most `budget` bytes. `None` at the end of the file; otherwise whether
    /// the line was cut.
    fn bounded_line(
        reader: &mut impl std::io::BufRead,
        buffer: &mut Vec<u8>,
        budget: usize,
    ) -> std::io::Result<Option<bool>> {
        buffer.clear();
        let (mut cut, mut any) = (false, false);
        loop {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                return Ok(any.then_some(cut));
            }
            any = true;
            let (chunk, used, done) = match available.iter().position(|&b| b == b'\n') {
                Some(i) => (&available[..i], i + 1, true),
                None => (available, available.len(), false),
            };
            let room = budget.saturating_sub(buffer.len());
            if chunk.len() > room {
                cut = true;
            }
            buffer.extend_from_slice(&chunk[..chunk.len().min(room)]);
            reader.consume(used);
            if done {
                if buffer.last() == Some(&b'\r') {
                    buffer.pop();
                }
                return Ok(Some(cut));
            }
        }
    }

    /// One line of a segment's body, as [`each_line`] hands it over.
    enum BodyLine<'a> {
        /// A line read whole.
        Whole(&'a str),
        /// A line longer than [`LINE_BUDGET`], or not UTF-8: its first bytes.
        Cut(&'a [u8]),
    }

    /// Read a segment's header, then hand each line of its body to `f`,
    /// streaming: the file is never held whole, so a segment of any size can
    /// be summarized (ledger #4812 send-back, point B).
    fn each_line(
        path: &Path,
        mut f: impl FnMut(&Header, BodyLine<'_>),
    ) -> std::result::Result<Header, String> {
        let at = |e: &dyn std::fmt::Display| format!("{}: {e}", shown_path(path));
        // ambient: fs: reads one of the log's own segment files, line by line
        #[allow(clippy::disallowed_methods)]
        let file = std::fs::File::open(path).map_err(|e| at(&e))?;
        let mut reader = std::io::BufReader::new(file);
        let mut buffer = Vec::new();
        let mut head = String::new();
        loop {
            match bounded_line(&mut reader, &mut buffer, HEADER_BUDGET).map_err(|e| at(&e))? {
                None => break,
                Some(true) => return Err(at(&"the header is longer than a header can be")),
                Some(false) => {}
            }
            let line = std::str::from_utf8(&buffer).map_err(|e| at(&e))?;
            head.push_str(line);
            head.push('\n');
            if line.trim().is_empty() {
                break;
            }
            if head.len() > HEADER_BUDGET {
                return Err(at(&"the header is longer than a header can be"));
            }
        }
        head.push('\n');
        let (header, _) = Header::parse(&head).map_err(|e| at(&e))?;
        while let Some(cut) =
            bounded_line(&mut reader, &mut buffer, LINE_BUDGET).map_err(|e| at(&e))?
        {
            match (cut, std::str::from_utf8(&buffer)) {
                (false, Ok(line)) => f(&header, BodyLine::Whole(line)),
                _ => f(&header, BodyLine::Cut(&buffer)),
            }
        }
        Ok(header)
    }

    /// The record of one instance, read line by line.
    #[derive(Default)]
    pub(crate) struct Record {
        /// One item per retired segment, in the order segments were retired.
        pub(crate) segments: Vec<RetiredSegment>,
        /// Lines that could not be read: not UTF-8, too long, or not a
        /// tombstone line.
        pub(crate) damaged: usize,
        /// Why the record file, which is there, could not be read, or could
        /// not be read to its end: then what it says was not checked (ledger
        /// #4924). An absent record is no record, not this.
        pub(crate) unread: Option<String>,
    }

    impl Record {
        /// The item for the segment `name` whose final seal is `seal`.
        fn find(&self, name: &str, seal: &str) -> Option<&RetiredSegment> {
            self.segments
                .iter()
                .find(|r| r.segment == name && r.seal == seal)
        }
    }

    /// The record, one item per retired segment: a segment is its name AND
    /// its final seal, because a name can be reused. The LAST line for a
    /// segment wins, at the place its FIRST line holds (the order segments
    /// were retired in). One pass, indexed; a line that cannot be read is
    /// counted and skipped, never taken as the end of the record.
    pub(crate) fn read_record(directory: &Path, instance: &str) -> Record {
        let mut record = Record::default();
        count!(RECORD_READS);
        // ambient: fs: reads the log's own record file of retired segments
        #[allow(clippy::disallowed_methods)]
        let path = record_path(directory, instance);
        let file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return record,
            Err(e) => {
                record.unread = Some(format!("{}: {e}", shown_path(&path)));
                return record;
            }
        };
        let mut reader = std::io::BufReader::new(file);
        let prefixes = record_prefixes();
        let mut index: std::collections::HashMap<(String, String), usize> =
            std::collections::HashMap::new();
        let mut buffer = Vec::new();
        loop {
            let cut = match bounded_line(&mut reader, &mut buffer, LINE_BUDGET) {
                Ok(Some(cut)) => cut,
                Ok(None) => break,
                Err(e) => {
                    record.unread = Some(format!("{}: {e}", shown_path(&path)));
                    break;
                }
            };
            count!(RECORD_LINES);
            let parsed = match (cut, std::str::from_utf8(&buffer)) {
                (false, Ok(line)) if line.trim().is_empty() => continue,
                (false, Ok(line)) => Entry::parse(line, &prefixes)
                    .ok()
                    .and_then(|e| RetiredSegment::from_entry(&e)),
                _ => None,
            };
            let Some(r) = parsed else {
                record.damaged += 1;
                continue;
            };
            match index.entry((r.segment.clone(), r.seal.clone())) {
                std::collections::hash_map::Entry::Occupied(at) => {
                    record.segments[*at.get()] = r;
                }
                std::collections::hash_map::Entry::Vacant(at) => {
                    at.insert(record.segments.len());
                    record.segments.push(r);
                }
            }
        }
        record
    }

    fn append_record(path: &Path, entry: &Entry) -> std::result::Result<(), String> {
        let line = entry
            .render(&record_prefixes())
            .map_err(|e| format!("the record line could not be written: {e}"))?;
        // ambient: fs: reads the log's own record file to see whether its last line was torn
        #[allow(clippy::disallowed_methods)]
        let torn = std::fs::read(path).is_ok_and(|b| !b.is_empty() && b.last() != Some(&b'\n'));
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        // ambient: fs: appends one line to the log's own record file of retired segments
        #[allow(clippy::disallowed_methods)]
        let mut file = options
            .open(path)
            .map_err(|e| format!("{}: {e}", shown_path(path)))?;
        let text = format!("{}{line}\n", if torn { "\n" } else { "" });
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("{}: {e}", shown_path(path)))
    }

    /// Whether two files hold the same bytes.
    fn same_content(a: &Path, b: &Path) -> std::io::Result<bool> {
        // ambient: fs: opens a retired segment and the archive file of the same name to compare them
        #[allow(clippy::disallowed_methods)]
        let (mut a, mut b) = (std::fs::File::open(a)?, std::fs::File::open(b)?);
        let (mut x, mut y) = (vec![0u8; 64 * 1024], vec![0u8; 64 * 1024]);
        loop {
            let n = read_full(&mut a, &mut x)?;
            let m = read_full(&mut b, &mut y)?;
            if n != m || x[..n] != y[..m] {
                return Ok(false);
            }
            if n == 0 {
                return Ok(true);
            }
        }
    }

    fn read_full(file: &mut std::fs::File, buffer: &mut [u8]) -> std::io::Result<usize> {
        let mut filled = 0;
        while filled < buffer.len() {
            match file.read(&mut buffer[filled..])? {
                0 => break,
                n => filled += n,
            }
        }
        Ok(filled)
    }

    /// Move `src` to `dst`: rename, or copy, sync and unlink across filesystems.
    fn move_file(src: &Path, dst: &Path) -> std::result::Result<(), String> {
        // ambient: fs: renames a retired segment into the operator's archive directory
        #[allow(clippy::disallowed_methods)]
        let rename = |a: &Path, b: &Path| std::fs::rename(a, b);
        move_file_with(src, dst, rename)
    }

    /// [`move_file`] with the rename as a seam, so the copy path is testable on
    /// one filesystem. Finished already (source gone, destination there) is
    /// success; a destination holding other bytes is refused.
    fn move_file_with(
        src: &Path,
        dst: &Path,
        rename: impl Fn(&Path, &Path) -> std::io::Result<()>,
    ) -> std::result::Result<(), String> {
        let io = |p: &Path, e: std::io::Error| format!("{}: {e}", shown_path(p));
        // ambient: fs: whether the retired segment is still in the log directory
        #[allow(clippy::disallowed_methods)]
        let src_there = src.exists();
        // ambient: fs: whether the archive already holds a file of the segment's name
        #[allow(clippy::disallowed_methods)]
        let dst_there = dst.exists();
        if !src_there {
            return if dst_there {
                Ok(())
            } else {
                Err(format!(
                    "{}: the segment is in neither place",
                    shown_path(src)
                ))
            };
        }
        if let Some(parent) = dst.parent() {
            // ambient: fs: creates the operator's archive directory
            #[allow(clippy::disallowed_methods)]
            std::fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
        }
        if dst_there {
            if !same_content(src, dst).map_err(|e| io(dst, e))? {
                return Err(format!(
                    "{} already holds a different file; nothing was overwritten",
                    shown_path(dst)
                ));
            }
            // The same bytes are already archived: a copy finished before a
            // crash. The source goes, as the unlink step would have.
            // ambient: fs: unlinks a retired segment whose archived copy holds the same bytes
            #[allow(clippy::disallowed_methods)]
            return std::fs::remove_file(src).map_err(|e| io(src, e));
        }
        if rename(src, dst).is_ok() {
            return Ok(());
        }
        let partial = dst.with_extension("partial");
        // ambient: fs: copies a retired segment into the archive when a rename cannot cross filesystems
        #[allow(clippy::disallowed_methods)]
        std::fs::copy(src, &partial).map_err(|e| io(&partial, e))?;
        // ambient: fs: syncs the archive copy before the source is unlinked
        #[allow(clippy::disallowed_methods)]
        std::fs::File::open(&partial)
            .and_then(|f| f.sync_all())
            .map_err(|e| io(&partial, e))?;
        // ambient: fs: renames the synced copy into place inside the archive directory
        #[allow(clippy::disallowed_methods)]
        std::fs::rename(&partial, dst).map_err(|e| io(dst, e))?;
        // ambient: fs: unlinks the retired segment once its archive copy is synced
        #[allow(clippy::disallowed_methods)]
        std::fs::remove_file(src).map_err(|e| io(src, e))
    }

    /// A path as the file system resolves it: canonical when it exists, else
    /// absolute, for comparing two configured directories.
    fn resolved(path: &Path) -> PathBuf {
        // ambient: fs: resolves a configured directory to compare the archive with the log directory
        #[allow(clippy::disallowed_methods)]
        let canonical = std::fs::canonicalize(path);
        canonical
            .unwrap_or_else(|_| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()))
    }

    fn check_archive(archive: &Path, directory: &Path) -> std::result::Result<(), ConfigError> {
        super::check_no_parent(&archive.display().to_string(), archive)?;
        if resolved(archive) == resolved(directory) {
            return Err(ConfigError::BadValue {
                key: "retention.archive",
                value: archive.display().to_string(),
                expected: "a directory other than the log directory: a segment moved there \
                           would still be a segment"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// The whole retention check on an effective config: a live bound needs an
    /// `archive`, and the archive must not be the log directory (compared as
    /// resolved paths). Each refusal names `retention.archive`.
    pub fn check_config(config: &LogConfig) -> std::result::Result<(), ConfigError> {
        config.retention.check()?;
        if let (Some(archive), Some(directory)) = (
            &config.retention.archive,
            crate::writer::resolve_directory(config),
        ) {
            check_archive(archive, &directory)?;
        }
        Ok(())
    }

    /// One segment of an instance, as its header and a stat say: no content.
    struct Listed {
        header: Header,
        path: PathBuf,
        size: u64,
    }

    /// One instance's segments in `directory`, oldest first: by the time each
    /// opened. One instance has one writer at a time, and a successor never
    /// opens before its predecessor (the stamp clamp), so this is chain order
    /// up to ties. Segments that opened in the same millisecond are put in
    /// the order their `@prev` links say, read from the end of each file;
    /// where the links do not form one chain, by name, with the `-n` suffix
    /// compared as a number. A retired segment's content is checked against
    /// this order before it goes.
    fn list(directory: &Path, instance: &str) -> Vec<Listed> {
        list_checked(directory, instance, |_| Ok(())).unwrap_or_default()
    }

    /// Check other instances during the same scan, before recovery or retirement.
    /// A header we cannot read belongs to no known instance. Verify reports it.
    fn list_checked(
        directory: &Path,
        instance: &str,
        check_other: impl Fn(&str) -> std::result::Result<(), String>,
    ) -> std::result::Result<Vec<Listed>, String> {
        count!(LISTINGS);
        let failed = |e: std::io::Error| {
            format!(
                "this run retired nothing because it could not list {}: {e}",
                shown_path(directory)
            )
        };
        // ambient: fs: lists the log's own segment directory for retention
        #[allow(clippy::disallowed_methods)]
        let entries = std::fs::read_dir(directory).map_err(failed)?;
        let mut found = Vec::new();
        for entry in entries {
            let path = entry.map_err(failed)?.path();
            if !path.extension().is_some_and(|e| e == "log") {
                continue;
            }
            count!(HEADERS);
            let Ok(header) = crate::segments::read_header(&path) else {
                continue;
            };
            if header.instance != instance {
                check_other(crate::writer::instance_name_of(&header.instance))?;
                continue;
            }
            // ambient: fs: the size of one of the log's own segment files
            #[allow(clippy::disallowed_methods)]
            if let Ok(metadata) = std::fs::metadata(&path) {
                found.push(Listed {
                    header,
                    path,
                    size: metadata.len(),
                });
            }
        }
        found.sort_by(|a, b| {
            (a.header.started.as_millis(), name_order(&a.header.name))
                .cmp(&(b.header.started.as_millis(), name_order(&b.header.name)))
        });
        let mut start = 0;
        while start < found.len() {
            let at = found[start].header.started.as_millis();
            let end = start
                + found[start..]
                    .iter()
                    .take_while(|l| l.header.started.as_millis() == at)
                    .count();
            if end - start > 1 {
                let group: Vec<Listed> = found.drain(start..end).collect();
                found.splice(start..start, order_by_links(group));
            }
            start = end;
        }
        Ok(found)
    }

    /// A segment name as a sort key: `…-n` after its base, `n` as a number,
    /// so `-10` follows `-2`.
    fn name_order(name: &str) -> (&str, u64) {
        match name.rsplit_once('-') {
            Some((base, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
                (base, n.parse().unwrap_or(u64::MAX))
            }
            _ => (name, 0),
        }
    }

    /// Put segments that opened at one instant in their `@prev` order, when
    /// their links form one chain; otherwise leave the name order.
    fn order_by_links(group: Vec<Listed>) -> Vec<Listed> {
        let mut links = Vec::with_capacity(group.len());
        for l in &group {
            let Some(head) = crate::segments::stated_head_of_file(&l.path, &l.header) else {
                return group;
            };
            links.push((l.header.prev.clone(), head));
        }
        let Some(order) = crate::segments::link_order(&links) else {
            return group;
        };
        let mut slots: Vec<Option<Listed>> = group.into_iter().map(Some).collect();
        order.into_iter().filter_map(|i| slots[i].take()).collect()
    }

    struct Summary {
        entries: u64,
        first: Option<Timestamp>,
        last: Option<Timestamp>,
        /// The last `#seal` hash, or `None` when nothing was sealed.
        seal: Option<String>,
    }

    /// What a segment holds: its entry count, first and last entry time and
    /// last seal, streamed line by line and never held whole. A torn last
    /// line (a crash) is skipped rather than refused. A line too long to read
    /// whole is an entry when it starts with an entry's time.
    fn summarize(path: &Path) -> std::result::Result<Summary, String> {
        count!(CONTENTS);
        let mut summary = Summary {
            entries: 0,
            first: None,
            last: None,
            seal: None,
        };
        let entry = |summary: &mut Summary, time: Timestamp| {
            summary.entries += 1;
            summary.first.get_or_insert(time);
            summary.last = Some(time);
        };
        each_line(path, |header, line| match line {
            BodyLine::Whole(raw) => match Line::parse(raw, &header.prefixes) {
                Ok(Line::Entry(e)) => entry(&mut summary, e.time),
                Ok(Line::Seal(s)) => summary.seal = Some(s.hash),
                _ => {}
            },
            BodyLine::Cut(bytes) => {
                let token = bytes
                    .split(|b| b.is_ascii_whitespace())
                    .next()
                    .and_then(|t| std::str::from_utf8(t).ok())
                    .and_then(|t| Timestamp::parse(t).ok());
                if let Some(time) = token {
                    entry(&mut summary, time);
                }
            }
        })?;
        Ok(summary)
    }

    /// A segment retention would retire: an index into the listing, and the
    /// bound that retires it.
    struct Planned {
        index: usize,
        bound: &'static str,
    }

    /// What the policy retires now.
    struct Plan {
        /// Oldest first.
        retire: Vec<Planned>,
        /// A bound is met by a segment that is kept because it opened in the
        /// same second as the open segment (a held-back clock, or rotations
        /// inside one second).
        deferred: bool,
    }

    /// Which segments the policy retires now, oldest first, from headers and
    /// sizes alone.
    ///
    /// `open` is the open segment, never retired. The newest closed segment is
    /// the one the open segment chains from (or the one a next open would), so
    /// it is never retired either; nor is `protected`, the predecessor the
    /// writer names. Every candidate therefore has a successor in the listing,
    /// which is what makes it closed.
    ///
    /// A segment's file name and IRI carry the second it opened in, and a
    /// segment opened later never takes an earlier second (the stamp clamp).
    /// So a candidate is retired only when it opened in a second strictly
    /// older than the open segment's: then no later segment can take its name
    /// again (ledger #4812 send-back, point A). Retention stops at the first
    /// candidate that is not, and says so.
    fn plan(
        listed: &[Listed],
        policy: &RetentionPolicy,
        now: Timestamp,
        open: Option<&str>,
        protected: Option<&str>,
    ) -> Plan {
        let mut out = Plan {
            retire: Vec::new(),
            deferred: false,
        };
        if !policy.is_live() {
            return out;
        }
        // The second the open segment started in; with no open segment, the
        // newest listed, which a next open is clamped to.
        let floor = listed
            .iter()
            .find(|l| Some(l.header.name.as_str()) == open)
            .or(listed.last())
            .map(|l| l.header.started.as_millis() / 1000);
        let closed: Vec<usize> = (0..listed.len())
            .filter(|&i| Some(listed[i].header.name.as_str()) != open)
            .collect();
        let mut count = closed.len() as u64;
        let mut bytes: u64 = closed.iter().map(|&i| listed[i].size).sum();
        for (k, &i) in closed.iter().enumerate() {
            if k + 1 == closed.len() {
                break; // the newest closed segment
            }
            if Some(listed[i].header.name.as_str()) == protected {
                break;
            }
            // The successor in the listing, the open segment included.
            let Some(successor) = listed.get(i + 1) else {
                break;
            };
            let age = now
                .as_millis()
                .saturating_sub(successor.header.started.as_millis());
            let bound = if policy.max_segments.is_some_and(|m| count > m) {
                "count"
            } else if policy.max_age_millis.is_some_and(|m| age > m) {
                "age"
            } else if policy.max_bytes.is_some_and(|m| bytes > m) {
                "size"
            } else {
                break;
            };
            if floor.is_some_and(|f| listed[i].header.started.as_millis() / 1000 >= f) {
                out.deferred = true;
                break;
            }
            count -= 1;
            bytes = bytes.saturating_sub(listed[i].size);
            out.retire.push(Planned { index: i, bound });
        }
        out
    }

    /// Tombstones read from `paths` (the open segment and the one it chains
    /// from), streamed.
    fn tombstones_in(paths: &[&Path]) -> Vec<RetiredSegment> {
        let mut out = Vec::new();
        for path in paths {
            count!(CONTENTS);
            let _ = each_line(path, |header, line| {
                if let BodyLine::Whole(raw) = line {
                    if raw.contains("Tombstone") {
                        if let Ok(Line::Entry(e)) = Line::parse(raw, &header.prefixes) {
                            out.extend(RetiredSegment::from_entry(&e));
                        }
                    }
                }
            });
        }
        out
    }

    /// What this run did before it stopped, for a sentence.
    fn done(moved: usize) -> String {
        match moved {
            0 => "this run retired nothing before it".to_string(),
            1 => "this run retired 1 older segment first".to_string(),
            n => format!("this run retired {n} older segments first"),
        }
    }

    /// A segment that was not retired, and why: nothing newer is retired
    /// either.
    fn halted(segment: &str, why: &str, moved: usize) -> String {
        format!(
            "segment {} was not retired: {why}; {}, and no newer segment is retired until it \
             is, because retiring past it would leave a hole in the chain",
            shown(segment),
            done(moved)
        )
    }

    fn stuck(segment: &str, to: &str, why: &str, moved: usize) -> String {
        format!(
            "segment {} could not be moved to {}: {}; {}, and no newer segment is retired until \
             it moves, because retiring past it would leave a hole in the chain",
            shown(segment),
            shown(to),
            why,
            done(moved)
        )
    }

    /// Run retention for the open segment, under the lock the caller holds.
    ///
    /// `recover` finishes what a crash or an earlier failure left: the caller
    /// asks for it at process start and, at a rotation, only when an earlier
    /// run failed. With `recover` off and no live bound this touches nothing.
    /// Returns the segments moved out.
    pub(crate) fn run(
        writer: &mut Writer,
        policy: &RetentionPolicy,
        now: Timestamp,
        recover: bool,
    ) -> std::result::Result<Vec<String>, String> {
        if !recover && !policy.is_live() {
            return Ok(Vec::new());
        }
        let Some(directory) = writer
            .path()
            .and_then(|p| p.parent())
            .map(Path::to_path_buf)
        else {
            return Ok(Vec::new());
        };
        if policy.is_live() {
            policy.check().map_err(|e| e.to_string())?;
        }
        if let Some(archive) = &policy.archive {
            check_archive(archive, &directory).map_err(|e| e.to_string())?;
        }
        let instance = writer.instance().to_string();
        let open = writer.segment().to_string();
        let protected = writer.predecessor().map(|p| p.name.clone());
        let record = record_path(&directory, &instance);
        let mut moved = Vec::new();
        let name = crate::writer::instance_name_of(&instance);
        let folded = slug(name);
        let check_owner = |other: &str| check_record_owner(name, &folded, other);
        let mut listed = list_checked(&directory, &instance, check_owner)?;
        let mut recorded = read_record(&directory, &instance);
        if let Some(why) = recorded.unread {
            return Err(format!(
                "this run retired nothing because the retention record could not be read: {why}"
            ));
        }
        for retired in &recorded.segments {
            if let Some((other, _stamp)) = retired
                .segment
                .strip_prefix("urn:log:")
                .and_then(|s| s.rsplit_once(':'))
            {
                check_owner(other)?;
            }
        }

        if recover {
            // A segment is its name AND its final seal: a name the record
            // holds may have been taken again by a later segment (before the
            // send-back's point A), and that segment is not the retired one.
            // Never the open segment, nor the one it chains from.
            let movable = |l: &Listed| {
                l.header.name != open && Some(l.header.name.as_str()) != protected.as_deref()
            };
            let mut heads: Vec<Option<String>> = vec![None; listed.len()];
            let mut head_of = |i: usize, listed: &[Listed]| -> Option<String> {
                if heads[i].is_none() {
                    heads[i] =
                        crate::segments::stated_head_of_file(&listed[i].path, &listed[i].header);
                }
                heads[i].clone()
            };
            // Step 1 done, step 2 not: the tombstone is in the chain and the
            // record lacks it.
            let mut scan: Vec<&Path> = Vec::new();
            if let Some(p) = writer.path() {
                scan.push(p);
            }
            let predecessor_path = writer.predecessor().and_then(|p| p.path.clone());
            if let Some(p) = predecessor_path.as_deref() {
                scan.push(p);
            }
            for tomb in tombstones_in(&scan) {
                if recorded.find(&tomb.segment, &tomb.seal).is_some() {
                    continue;
                }
                let Some(i) = listed.iter().position(|l| l.header.name == tomb.segment) else {
                    continue;
                };
                if !movable(&listed[i]) || head_of(i, &listed).as_deref() != Some(&tomb.seal) {
                    continue;
                }
                append_record(&record, &tomb.to_entry()).map_err(|e| {
                    halted(
                        &tomb.segment,
                        &format!("the record could not be written: {e}"),
                        moved.len(),
                    )
                })?;
                recorded.segments.push(tomb);
            }
            // Step 2 done, step 3 not: the record names a segment still here,
            // the same segment by its seal. Oldest first, to the archive
            // configured NOW, stopping at the first that cannot move.
            let names: std::collections::HashSet<&str> = recorded
                .segments
                .iter()
                .map(|r| r.segment.as_str())
                .collect();
            let mut gone = Vec::new();
            for i in 0..listed.len() {
                let l = &listed[i];
                if !names.contains(l.header.name.as_str()) || !movable(l) {
                    continue;
                }
                let Some(head) = head_of(i, &listed) else {
                    continue;
                };
                let Some(r) = recorded.find(&l.header.name, &head) else {
                    continue; // a different segment under a reused name
                };
                let target = match (&policy.archive, l.path.file_name()) {
                    (Some(archive), Some(file)) => archive.join(file),
                    _ => PathBuf::from(&r.moved_to),
                };
                let target_text = target.display().to_string();
                if target_text != r.moved_to {
                    let corrected = RetiredSegment {
                        retired_at: now,
                        moved_to: target_text.clone(),
                        ..r.clone()
                    };
                    append_record(&record, &corrected.to_entry())
                        .map_err(|e| stuck(&r.segment, &target_text, &e, moved.len()))?;
                }
                move_file(&l.path, &target)
                    .map_err(|e| stuck(&r.segment, &target_text, &e, moved.len()))?;
                moved.push(l.header.name.clone());
                gone.push(i);
            }
            for i in gone.into_iter().rev() {
                listed.remove(i);
            }
        }

        if !policy.is_live() {
            return Ok(moved);
        }
        let archive = policy
            .archive
            .clone()
            .ok_or_else(|| super::no_archive().to_string())?;
        let planned = plan(&listed, policy, now, Some(&open), protected.as_deref());
        for p in planned.retire {
            let listed_one = &listed[p.index];
            let name = listed_one.header.name.clone();
            let halt = |why: String| halted(&name, &why, moved.len());
            let file = listed_one.path.file_name().ok_or_else(|| {
                halt(format!("{} has no file name", shown_path(&listed_one.path)))
            })?;
            let successor = &listed[p.index + 1];
            let summary = summarize(&listed_one.path).map_err(halt)?;
            // Closed means a later segment names it: its successor's @prev is
            // the seal recorded, and it must be this segment's head.
            let Prev::Seal(seal) = &successor.header.prev else {
                return Err(halt(format!(
                    "segment {} starts a new chain, so it does not close it",
                    shown(&successor.header.name)
                )));
            };
            let head = match &summary.seal {
                Some(s) => Some(s.clone()),
                None => crate::segments::stated_head_of_file(&listed_one.path, &listed_one.header),
            };
            if head.as_deref() != Some(seal.as_str()) {
                return Err(halt(format!(
                    "segment {} does not chain from it (its @prev is {})",
                    shown(&successor.header.name),
                    shown(seal)
                )));
            }
            let target = archive.join(file);
            let retired = RetiredSegment {
                segment: name.clone(),
                seal: seal.clone(),
                entries: summary.entries,
                first: summary.first.unwrap_or(listed_one.header.started),
                last: summary.last.unwrap_or(listed_one.header.started),
                retired_at: now,
                bound: p.bound.to_string(),
                moved_to: target.display().to_string(),
            };
            let entry = retired.to_entry();
            // 1. the tombstone, in the chain, sealed at once.
            let seq = writer
                .write(entry.clone())
                .map_err(|e| halt(e.to_string()))?;
            if seq.is_none() {
                return Err(halt(
                    "the tombstone was not written at this level".to_string(),
                ));
            }
            writer
                .seal(now)
                .map_err(|e| halt(format!("the tombstone could not be sealed: {e}")))?;
            // 2. the record line, synced.
            append_record(&record, &entry)
                .map_err(|e| halt(format!("the record could not be written: {e}")))?;
            // 3. the move.
            move_file(&listed_one.path, &target)
                .map_err(|e| stuck(&name, &retired.moved_to, &e, moved.len()))?;
            moved.push(name);
        }
        Ok(moved)
    }

    /// The sentences `urn:log:verify` adds to one whole chain's report. The
    /// verdict is not touched.
    pub(crate) fn verify_notes(directory: &Path, report: &ChainReport) -> Vec<String> {
        let Some(first) = report.segments.first().filter(|s| !s.is_unreadable()) else {
            return Vec::new();
        };
        let instance = first.instance.clone();
        let who = shown(&instance);
        let record = read_record(directory, &instance);
        // A segment is its name and its final seal: a name the record holds
        // may belong to a later segment now, which is not the one retired.
        let here: std::collections::HashSet<(&str, &str)> = report
            .segments
            .iter()
            .map(|s| (s.name.as_str(), s.head.as_str()))
            .collect();
        let present = |r: &RetiredSegment| here.contains(&(r.segment.as_str(), r.seal.as_str()));
        let accounted: Vec<&RetiredSegment> =
            record.segments.iter().filter(|r| !present(r)).collect();
        let mut notes = Vec::new();
        if let Some(why) = &record.unread {
            // Said instead of the sentences below, which would read a record
            // that was never read as one that holds nothing, and call what it
            // accounts for a loss (ledger #4924).
            notes.push(format!(
                "unchecked retention: the retention record for {who} could not be read, so \
                 whether retention moved out any segment before the first one here could not \
                 be checked: {}",
                shown(why),
            ));
            return notes;
        }
        if record.damaged > 0 {
            notes.push(format!(
                "noted retention: the retention record for {who} is damaged: {} line{} could \
                 not be read and {} skipped, so what follows is said from the lines that could",
                record.damaged,
                if record.damaged == 1 { "" } else { "s" },
                if record.damaged == 1 { "was" } else { "were" },
            ));
        }
        let prev = match &first.prev {
            Prev::Seal(h) => Some(h.as_str()),
            Prev::Genesis => None,
        };
        match (accounted.last(), prev) {
            (Some(last), Some(p)) if last.seal == p => {
                let n = accounted.len();
                notes.push(format!(
                    "noted retention: {n} segment{} of {who} {} moved out by retention, and the \
                     first remaining segment's @prev equals the last recorded seal {}",
                    if n == 1 { "" } else { "s" },
                    if n == 1 { "was" } else { "were" },
                    shown(&last.seal),
                ));
            }
            (Some(last), _) => {
                notes.push(format!(
                "noted retention: the retention record for {who} ends at seal {}, but the first \
                 remaining segment chains from {}: more was removed than retention recorded",
                shown(&last.seal),
                prev.map_or_else(|| "the start of the chain".to_string(), |p| shown(p).to_string()),
            ))
            }
            (None, Some(p)) => notes.push(format!(
                "noted retention: the first remaining segment of {who} chains from {}, which no \
                 segment here holds, and no retention record accounts for it: older segments \
                 were removed by hand or lost",
                shown(p),
            )),
            (None, None) => {}
        }
        for r in record.segments.iter().filter(|r| present(r)) {
            notes.push(format!(
                "noted retention: segment {} is named by the retention record but is still in \
                 the directory: a move did not finish, and the next start finishes it",
                shown(&r.segment),
            ));
        }
        notes
    }

    /// `urn:log:retention`: the policy in force, what it would retire now, and
    /// what the record says was retired. A Source only; nothing here triggers
    /// retention.
    pub(crate) struct RetentionEndpoint {
        handle: Arc<LogHandle>,
    }

    impl RetentionEndpoint {
        pub(crate) fn new(handle: Arc<LogHandle>) -> RetentionEndpoint {
            RetentionEndpoint { handle }
        }
    }

    #[async_trait]
    impl Endpoint for RetentionEndpoint {
        async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
            if inv.request.verb != Verb::Source {
                return Err(Error::Endpoint(format!(
                    "{} is a Source; it does not answer {:?}",
                    super::RETENTION_IRI,
                    inv.request.verb
                )));
            }
            if !inv.capability.allows(CAP_READ) {
                return Err(Error::Denied(
                    format!("reading the retention state requires `{CAP_READ}`").into(),
                ));
            }
            let config = self.handle.config();
            let directory = crate::writer::resolve_directory(&config).ok_or_else(|| {
                Error::Endpoint(crate::writer::WriteError::NoDirectory.to_string())
            })?;
            let instance = match opt(inv, "instance")? {
                Some(i) => crate::config::instance_iri(i),
                None => self
                    .handle
                    .open_segment()
                    .map(|(_, instance)| instance)
                    .unwrap_or_else(|| config.instance.clone()),
            };
            // Both faces refuse what the graph face could not name.
            if oxrdf::NamedNode::new(instance.as_str()).is_err()
                || oxrdf::NamedNode::new(subject(&instance)).is_err()
            {
                return Err(Error::InvalidArgument {
                    name: "instance".to_string(),
                    detail: format!(
                        "expected an instance name or IRI that is a valid IRI, got {}",
                        shown(&instance)
                    ),
                });
            }
            let turtle = match opt(inv, "as")? {
                None | Some(TEXT_PLAIN_BARE) => false,
                Some(TURTLE) => true,
                Some(other) => {
                    return Err(Error::InvalidArgument {
                        name: "as".to_string(),
                        detail: format!(
                            "expected one of {TEXT_PLAIN_BARE}|{TURTLE}, got {}",
                            shown(other)
                        ),
                    })
                }
            };
            let now = inv
                .now()
                .map(|t| Timestamp::from_millis(t.as_millis()))
                .ok_or_else(|| Error::Endpoint("the kernel has no clock".to_string()))?;
            let policy = &config.retention;
            let (open, protected) = match self.handle.open_segment() {
                Some((segment, i)) if i == instance => {
                    (Some(segment), self.handle.predecessor_name())
                }
                _ => (None, None),
            };
            let listed = if policy.is_live() {
                list(&directory, &instance)
            } else {
                Vec::new()
            };
            let planned = plan(&listed, policy, now, open.as_deref(), protected.as_deref());
            let would: Vec<(String, &str)> = planned
                .retire
                .iter()
                .map(|p| (listed[p.index].header.name.clone(), p.bound))
                .collect();
            let record = read_record(&directory, &instance);
            let body = if turtle {
                render_turtle(&instance, policy, &would, &record.segments)
            } else {
                render_text(&instance, policy, &would, planned.deferred, &record)
            };
            let media = if turtle { TURTLE } else { TEXT_PLAIN_BARE };
            Ok(Representation::new(
                ReprType::new(media).with_param("charset", "utf-8"),
                body.into_bytes(),
            ))
        }

        fn name(&self) -> &str {
            "log-retention"
        }

        fn describe(&self) -> Description {
            Description::new("log-retention")
                .title("Retention state")
                .summary(
                    "The retention policy in force, what it would retire now (a preview; \
                     nothing is retired by reading this), and what the per-instance record \
                     file says was retired. A Source only: retention runs at a rotation and \
                     at process start, and no endpoint triggers it. Uncacheable.",
                )
                .verb(Verb::Source)
                .verb(Verb::Meta)
                .action(
                    ActionSpec::new(Verb::Source)
                        .summary("the retention state of one instance")
                        .requires(CAP_READ)
                        .input(
                            ArgSpec::new("instance")
                                .summary("the instance to describe; default is this process's")
                                .class(RDFS_RESOURCE)
                                .optional(),
                        )
                        .input(
                            ArgSpec::new("as")
                                .summary("the face: text by default, or the graph")
                                .class(XSD_STRING)
                                .one_of([TEXT_PLAIN_BARE, TURTLE])
                                .default_value(TEXT_PLAIN_BARE),
                        )
                        .output(TEXT_PLAIN)
                        .output(TURTLE),
                )
        }
    }

    fn render_text(
        instance: &str,
        policy: &RetentionPolicy,
        would: &[(String, &str)],
        deferred: bool,
        record: &Record,
    ) -> String {
        let mut out = format!("retention {}\n", shown(instance));
        out.push_str(&format!(
            "policy max_segments={} max_age_millis={} max_bytes={} archive={}\n",
            super::bound_text(policy.max_segments),
            super::bound_text(policy.max_age_millis),
            super::bound_text(policy.max_bytes),
            policy
                .archive
                .as_ref()
                .map_or_else(|| "none".to_string(), |a| shown_path(a)),
        ));
        if !policy.is_live() {
            out.push_str("would retire nothing: every bound is never\n");
        } else if would.is_empty() {
            out.push_str("would retire nothing now\n");
        } else {
            out.push_str(&format!(
                "would retire {} segment{} now\n",
                would.len(),
                if would.len() == 1 { "" } else { "s" }
            ));
            for (name, bound) in would {
                out.push_str(&format!("  {} bound={bound}\n", shown(name)));
            }
        }
        if deferred {
            out.push_str(&format!("{DEFERRED}\n"));
        }
        let n = record.segments.len();
        out.push_str(&format!(
            "record {n} segment{} retired\n",
            if n == 1 { "" } else { "s" }
        ));
        if record.damaged > 0 {
            out.push_str(&format!(
                "record damaged: {} line{} could not be read\n",
                record.damaged,
                if record.damaged == 1 { "" } else { "s" }
            ));
        }
        for r in &record.segments {
            out.push_str(&format!(
                "  {} seal={} entries={} bound={} moved-to={} at {}\n",
                shown(&r.segment),
                shown(&r.seal),
                r.entries,
                shown(&r.bound),
                shown(&r.moved_to),
                r.retired_at.render(),
            ));
        }
        out
    }

    /// The graph subject of one instance's retention state.
    pub(crate) fn subject(instance: &str) -> String {
        format!(
            "{}:instance:{}",
            super::RETENTION_IRI,
            crate::writer::instance_name_of(instance)
        )
    }

    fn render_turtle(
        instance: &str,
        policy: &RetentionPolicy,
        would: &[(String, &str)],
        record: &[RetiredSegment],
    ) -> String {
        use oxrdf::{vocab::xsd, Literal, NamedNode, Triple};
        let log = |l: &str| NamedNode::new_unchecked(format!("{LOG_NS}{l}"));
        let rdf_type = NamedNode::new_unchecked("http://www.w3.org/1999/02/22-rdf-syntax-ns#type");
        // Checked by the caller, which refuses the argument otherwise.
        let subject = NamedNode::new_unchecked(subject(instance));
        let mut triples = vec![Triple::new(
            subject.clone(),
            rdf_type.clone(),
            log("Retention"),
        )];
        if let Ok(policy_node) = NamedNode::new(format!("{}#policy", subject.as_str())) {
            triples.push(Triple::new(
                subject.clone(),
                log("retentionPolicy"),
                policy_node.clone(),
            ));
            triples.extend(policy.triples(&policy_node));
        }
        for (name, bound) in would {
            if let Ok(n) = NamedNode::new(name.as_str()) {
                triples.push(Triple::new(subject.clone(), log("wouldRetire"), n.clone()));
                triples.push(Triple::new(
                    n,
                    log("retentionBound"),
                    Literal::new_simple_literal(*bound),
                ));
            }
        }
        for r in record {
            let Ok(n) = NamedNode::new(r.segment.as_str()) else {
                continue;
            };
            triples.push(Triple::new(subject.clone(), log("retired"), n.clone()));
            triples.push(Triple::new(n.clone(), rdf_type.clone(), log("Segment")));
            let string = |v: &str| Literal::new_simple_literal(v);
            let time = |t: Timestamp| Literal::new_typed_literal(t.render(), xsd::DATE_TIME);
            for (property, value) in [
                ("finalSeal", string(&r.seal)),
                (
                    "entryCount",
                    Literal::new_typed_literal(r.entries.to_string(), xsd::INTEGER),
                ),
                ("firstEntryTime", time(r.first)),
                ("lastEntryTime", time(r.last)),
                ("retentionBound", string(&r.bound)),
                ("movedTo", string(&r.moved_to)),
            ] {
                triples.push(Triple::new(n.clone(), log(property), value));
            }
        }
        crate::graph::serialize(&triples).unwrap_or_default()
    }

    #[cfg(test)]
    mod tests {
        use std::path::{Path, PathBuf};

        use super::{move_file_with, work};
        use crate::config::{Destination, LogConfig};
        use crate::line::{Entry, Timestamp};
        use crate::retention::RetentionPolicy;
        use crate::vocabulary::{Vocabulary, MESSAGE_CLASS};
        use crate::LogHandle;

        const T0: u64 = 1_700_000_000_000;

        struct Scratch(PathBuf);
        impl Scratch {
            fn new(tag: &str) -> Scratch {
                let dir = std::env::temp_dir()
                    .join(format!("ikl-4812-unit-{}-{tag}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).unwrap();
                Scratch(dir)
            }
        }
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn logs(dir: &Path) -> usize {
            std::fs::read_dir(dir)
                .unwrap()
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "log"))
                .count()
        }

        fn counts() -> (u64, u64, u64) {
            (
                work::read(&work::LISTINGS),
                work::read(&work::HEADERS),
                work::read(&work::CONTENTS),
            )
        }

        /// Open, then rotate `n` times with one entry each; returns the work
        /// done by the rotations alone (the start is not counted).
        fn rotations(dir: &Path, policy: RetentionPolicy, n: u64) -> (u64, u64, u64) {
            let config = LogConfig::default()
                .with_instance("bug:unit")
                .with_destination(Destination::File)
                .with_directory(dir)
                .with_retention(policy);
            let handle = LogHandle::new(None, None, config);
            assert!(handle
                .open(Vocabulary::shared_builtin(), Timestamp::from_millis(T0))
                .unwrap());
            let before = counts();
            for i in 1..=n {
                let at = T0 + i * 10_000;
                handle
                    .write(
                        Entry::new(Timestamp::from_millis(at - 5_000), MESSAGE_CLASS, "urn:x")
                            .with("msg", "hello"),
                    )
                    .unwrap();
                handle.rotate(Timestamp::from_millis(at)).unwrap();
            }
            assert_eq!(handle.retention_error(), None);
            let after = counts();
            (after.0 - before.0, after.1 - before.1, after.2 - before.2)
        }

        #[test]
        fn a_rotation_with_every_bound_never_lists_no_directory_and_reads_no_segment() {
            let dir = Scratch::new("free");
            let (listings, headers, contents) = rotations(&dir.0, RetentionPolicy::default(), 40);
            assert_eq!((listings, headers, contents), (0, 0, 0));
            assert_eq!(logs(&dir.0), 41);
        }

        #[test]
        fn a_live_bound_reads_content_only_for_the_segments_it_retires() {
            let dir = Scratch::new("live");
            let archive = Scratch::new("live-archive");
            let policy = RetentionPolicy {
                max_segments: Some(2),
                archive: Some(archive.0.clone()),
                ..RetentionPolicy::default()
            };
            let (listings, headers, contents) = rotations(&dir.0, policy, 20);
            // Two closed segments kept and the open one; 18 retired.
            assert_eq!(logs(&dir.0), 3);
            assert_eq!(logs(&archive.0), 18);
            assert_eq!(contents, 18, "one content read per retired segment");
            assert_eq!(listings, 20, "one listing per rotation");
            // Each listing reads the header of each file present: at most the
            // kept segments, the one being retired and the open one.
            assert!(headers <= 20 * 4, "{headers}");
        }

        #[test]
        fn verify_reads_and_parses_the_record_once_for_many_segments() {
            use ikigai_core::{Capability, Iri, Kernel, Request, Verb};
            use std::sync::Arc;
            for n in [1, 10, 100] {
                let dir = Scratch::new(&format!("verify-work-{n}"));
                let config = LogConfig::default()
                    .with_instance("bug:work")
                    .with_destination(Destination::File)
                    .with_directory(&dir.0);
                let handle = Arc::new(LogHandle::new(None, None, config));
                handle
                    .open(Vocabulary::shared_builtin(), Timestamp::from_millis(T0))
                    .unwrap();
                for i in 1..n {
                    handle
                        .rotate(Timestamp::from_millis(T0 + i * 10_000))
                        .unwrap();
                }
                handle
                    .close(Timestamp::from_millis(T0 + n * 10_000))
                    .unwrap();
                let mut text = String::new();
                for i in 0..n {
                    let entry = super::RetiredSegment {
                        segment: format!("urn:old:{i}"),
                        seal: format!("sha256:{i:064x}"),
                        entries: 1,
                        first: Timestamp::from_millis(T0),
                        last: Timestamp::from_millis(T0),
                        retired_at: Timestamp::from_millis(T0),
                        bound: "count".into(),
                        moved_to: "/archive/old".into(),
                    }
                    .to_entry();
                    text.push_str(&entry.render(&super::record_prefixes()).unwrap());
                    text.push('\n');
                }
                std::fs::write(
                    super::record_path(&dir.0, "urn:ikigai:instance:bug:work"),
                    text,
                )
                .unwrap();
                let kernel = Kernel::new(Arc::new(crate::endpoints::space(handle)));
                let request = Request::new(Verb::Source, Iri::parse(crate::VERIFY_IRI).unwrap());
                let reads = work::read(&work::RECORD_READS);
                let lines = work::read(&work::RECORD_LINES);
                let response =
                    futures::executor::block_on(kernel.issue(request, &Capability::root()))
                        .unwrap();
                assert!(std::str::from_utf8(&response.bytes)
                    .unwrap()
                    .contains("0 broken"));
                assert_eq!(work::read(&work::RECORD_READS) - reads, 1);
                assert_eq!(work::read(&work::RECORD_LINES) - lines, n);
            }
        }

        fn recovery_keeps_protected_segment(open: bool) {
            use crate::writer::Writer;
            let dir = Scratch::new(if open { "guard-open" } else { "guard-prev" });
            let archive = Scratch::new(if open {
                "guard-open-archive"
            } else {
                "guard-prev-archive"
            });
            let config = LogConfig::default()
                .with_instance("bug:guard")
                .with_destination(Destination::File)
                .with_directory(&dir.0);
            let vocab = Vocabulary::shared_builtin();
            let mut first = Writer::open(&config, vocab.clone(), Timestamp::from_millis(T0))
                .unwrap()
                .unwrap();
            first
                .write(Entry::new(
                    Timestamp::from_millis(T0 + 1),
                    MESSAGE_CLASS,
                    "urn:x",
                ))
                .unwrap();
            first.close(Timestamp::from_millis(T0 + 2)).unwrap();
            let mut writer =
                Writer::open(&config, vocab.clone(), Timestamp::from_millis(T0 + 10_000))
                    .unwrap()
                    .unwrap();
            let open_path = writer.path().unwrap().to_path_buf();
            let prev = writer.predecessor().unwrap();
            let prev_path = prev.path.clone().unwrap();
            let (name, path) = if open {
                (writer.segment().to_string(), open_path.clone())
            } else {
                (prev.name.clone(), prev_path.clone())
            };
            let header = crate::segments::read_header(&path).unwrap();
            let seal = crate::segments::stated_head_of_file(&path, &header).unwrap();
            let entry = super::RetiredSegment {
                segment: name,
                seal,
                entries: 1,
                first: Timestamp::from_millis(T0),
                last: Timestamp::from_millis(T0 + 1),
                retired_at: Timestamp::from_millis(T0 + 20_000),
                bound: "count".into(),
                moved_to: archive
                    .0
                    .join(path.file_name().unwrap())
                    .display()
                    .to_string(),
            }
            .to_entry();
            super::append_record(&super::record_path(&dir.0, writer.instance()), &entry).unwrap();
            let policy = RetentionPolicy {
                archive: Some(archive.0.clone()),
                ..RetentionPolicy::default()
            };
            super::run(
                &mut writer,
                &policy,
                Timestamp::from_millis(T0 + 20_000),
                true,
            )
            .unwrap();
            assert!(open_path.exists());
            assert!(prev_path.exists());
            writer.close(Timestamp::from_millis(T0 + 30_000)).unwrap();
            let mut paths: Vec<_> = std::fs::read_dir(&dir.0)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "log"))
                .collect();
            paths.sort();
            let segments: Vec<_> = paths
                .iter()
                .map(|p| (p.display().to_string(), std::fs::read_to_string(p).unwrap()))
                .collect();
            let report = crate::chain::verify_chain(&segments, &vocab);
            assert_eq!(report.broken(), 0, "{}", report.render());
        }

        #[test]
        fn recovery_does_not_move_a_recorded_open_segment() {
            recovery_keeps_protected_segment(true);
        }

        #[test]
        fn recovery_does_not_move_a_recorded_predecessor() {
            recovery_keeps_protected_segment(false);
        }

        fn writer_with_retirable_segment(dir: &Path) -> crate::writer::Writer {
            let config = LogConfig::default()
                .with_instance("bug:errors")
                .with_destination(Destination::File)
                .with_directory(dir);
            let vocab = Vocabulary::shared_builtin();
            for i in 0..2 {
                let mut writer = crate::writer::Writer::open(
                    &config,
                    vocab.clone(),
                    Timestamp::from_millis(T0 + i * 10_000),
                )
                .unwrap()
                .unwrap();
                writer
                    .write(Entry::new(
                        Timestamp::from_millis(T0 + i * 10_000 + 1),
                        MESSAGE_CLASS,
                        "urn:x",
                    ))
                    .unwrap();
                writer
                    .close(Timestamp::from_millis(T0 + i * 10_000 + 2))
                    .unwrap();
            }
            crate::writer::Writer::open(&config, vocab, Timestamp::from_millis(T0 + 20_000))
                .unwrap()
                .unwrap()
        }

        fn failure_policy(archive: &Path) -> RetentionPolicy {
            RetentionPolicy {
                max_segments: Some(1),
                archive: Some(archive.to_path_buf()),
                ..RetentionPolicy::default()
            }
        }

        fn make_record_unwritable(path: &Path) -> String {
            std::fs::write(path, "").unwrap();
            let mut permissions = std::fs::metadata(path).unwrap().permissions();
            permissions.set_readonly(true);
            std::fs::set_permissions(path, permissions).unwrap();
            // Root can append to a read-only file. In that case a missing
            // parent lets the read see no record but prevents creating one.
            #[cfg(unix)]
            if std::fs::OpenOptions::new().append(true).open(path).is_ok() {
                std::fs::remove_file(path).unwrap();
                std::os::unix::fs::symlink("missing/record", path).unwrap();
            }
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(path)
                .unwrap_err()
                .to_string()
        }

        #[test]
        fn normal_record_failure_names_the_segment_and_progress() {
            let dir = Scratch::new("normal-record-error");
            let archive = Scratch::new("normal-record-error-archive");
            let mut writer = writer_with_retirable_segment(&dir.0);
            let name = super::list(&dir.0, writer.instance())[0]
                .header
                .name
                .clone();
            let path = super::record_path(&dir.0, writer.instance());
            let reason = make_record_unwritable(&path);
            let error = super::run(
                &mut writer,
                &failure_policy(&archive.0),
                Timestamp::from_millis(T0 + 30_000),
                false,
            )
            .unwrap_err();
            assert_eq!(error, format!("segment {name} was not retired: the record could not be written: {}: {reason}; this run retired nothing before it, and no newer segment is retired until it is, because retiring past it would leave a hole in the chain", path.display()));
        }

        #[test]
        fn recovery_record_failure_names_the_segment_and_progress() {
            let dir = Scratch::new("recovery-record-error");
            let archive = Scratch::new("recovery-record-error-archive");
            let mut writer = writer_with_retirable_segment(&dir.0);
            let listed = super::list(&dir.0, writer.instance());
            let first = &listed[0];
            let entry = super::RetiredSegment {
                segment: first.header.name.clone(),
                seal: crate::segments::stated_head_of_file(&first.path, &first.header).unwrap(),
                entries: 1,
                first: Timestamp::from_millis(T0),
                last: Timestamp::from_millis(T0 + 1),
                retired_at: Timestamp::from_millis(T0 + 30_000),
                bound: "count".into(),
                moved_to: archive
                    .0
                    .join(first.path.file_name().unwrap())
                    .display()
                    .to_string(),
            }
            .to_entry();
            writer.write(entry).unwrap();
            writer.seal(Timestamp::from_millis(T0 + 30_000)).unwrap();
            let name = first.header.name.clone();
            let path = super::record_path(&dir.0, writer.instance());
            let reason = make_record_unwritable(&path);
            let error = super::run(
                &mut writer,
                &failure_policy(&archive.0),
                Timestamp::from_millis(T0 + 30_000),
                true,
            )
            .unwrap_err();
            assert_eq!(error, format!("segment {name} was not retired: the record could not be written: {}: {reason}; this run retired nothing before it, and no newer segment is retired until it is, because retiring past it would leave a hole in the chain", path.display()));
        }

        struct RefuseSeal;
        impl crate::writer::LineSink for RefuseSeal {
            fn write_line(&mut self, line: &str) -> std::io::Result<()> {
                if line.starts_with("#seal") {
                    Err(std::io::Error::other("seal refused"))
                } else {
                    Ok(())
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        #[test]
        fn seal_failure_names_the_segment_and_progress() {
            let dir = Scratch::new("seal-error");
            let archive = Scratch::new("seal-error-archive");
            let mut writer = writer_with_retirable_segment(&dir.0);
            let name = super::list(&dir.0, writer.instance())[0]
                .header
                .name
                .clone();
            let path = writer.path().unwrap().to_path_buf();
            writer.replace_sink_for_test(Box::new(RefuseSeal));
            let error = super::run(
                &mut writer,
                &failure_policy(&archive.0),
                Timestamp::from_millis(T0 + 30_000),
                false,
            )
            .unwrap_err();
            assert_eq!(error, format!("segment {name} was not retired: the tombstone could not be sealed: {}: seal refused; this run retired nothing before it, and no newer segment is retired until it is, because retiring past it would leave a hole in the chain", path.display()));
        }

        #[test]
        fn backward_probe_finds_a_seal_split_across_blocks() {
            use std::io::Write;
            let dir = Scratch::new("split-seal");
            let writer = writer_with_retirable_segment(&dir.0);
            let path = super::list(&dir.0, writer.instance())[0].path.clone();
            let original = std::fs::read_to_string(&path).unwrap();
            let expected = crate::chain::head_of(&original).unwrap();
            let seal_start = original.rfind("#seal ").unwrap();
            let desired_len = seal_start + 3 + 256 * 1024;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            let mut tail = vec![b'x'; desired_len - original.len()];
            tail[0] = b'#';
            file.write_all(&tail).unwrap();
            let header = crate::segments::read_header(&path).unwrap();
            assert_eq!(
                crate::segments::stated_head_of_file(&path, &header),
                Some(expected)
            );
        }

        #[test]
        fn backward_probe_without_any_seal_returns_the_header_head() {
            use std::io::Write;
            let dir = Scratch::new("no-seal-long-tail");
            let config = LogConfig::default()
                .with_instance("bug:unsealed")
                .with_destination(Destination::File)
                .with_directory(&dir.0);
            let writer = crate::writer::Writer::open(
                &config,
                Vocabulary::shared_builtin(),
                Timestamp::from_millis(T0),
            )
            .unwrap()
            .unwrap();
            let path = writer.path().unwrap();
            let header = crate::segments::read_header(path).unwrap();
            let expected = crate::chain::Chain::open(&header).head().to_string();
            let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
            file.write_all(b"# ").unwrap();
            for _ in 0..257 {
                file.write_all(&[b'x'; 64 * 1024]).unwrap();
            }
            assert_eq!(
                crate::segments::stated_head_of_file(path, &header),
                Some(expected)
            );
        }

        #[test]
        fn backward_probe_refuses_an_oversized_seal_instead_of_returning_an_older_one() {
            use std::io::Write;
            let dir = Scratch::new("oversized-seal");
            let writer = writer_with_retirable_segment(&dir.0);
            let path = super::list(&dir.0, writer.instance())[0].path.clone();
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            file.write_all(b"#seal ").unwrap();
            for _ in 0..257 {
                file.write_all(&[b'x'; 64 * 1024]).unwrap();
            }
            file.write_all(b"\n").unwrap();
            let header = crate::segments::read_header(&path).unwrap();
            assert_eq!(crate::segments::stated_head_of_file(&path, &header), None);
        }

        #[test]
        fn a_move_that_cannot_rename_copies_syncs_and_unlinks() {
            let dir = Scratch::new("copy");
            let src = dir.0.join("a.log");
            let dst = dir.0.join("archive").join("a.log");
            std::fs::write(&src, b"segment bytes\n").unwrap();
            let refuse = |_: &Path, _: &Path| -> std::io::Result<()> {
                Err(std::io::Error::other("cross-device link"))
            };
            move_file_with(&src, &dst, refuse).unwrap();
            assert!(!src.exists());
            assert_eq!(std::fs::read(&dst).unwrap(), b"segment bytes\n");
            assert!(!dst.with_extension("partial").exists());
        }

        #[test]
        fn an_archive_file_of_the_same_name_is_compared_by_content() {
            let dir = Scratch::new("same-name");
            let archive = dir.0.join("archive");
            std::fs::create_dir_all(&archive).unwrap();
            let rename = |a: &Path, b: &Path| std::fs::rename(a, b);

            // Same length, other bytes: refused, both kept.
            let src = dir.0.join("a.log");
            std::fs::write(&src, b"AAAA").unwrap();
            std::fs::write(archive.join("a.log"), b"BBBB").unwrap();
            let err = move_file_with(&src, &archive.join("a.log"), rename).unwrap_err();
            assert!(err.contains("already holds a different file"), "{err}");
            assert!(src.exists());
            assert_eq!(std::fs::read(archive.join("a.log")).unwrap(), b"BBBB");

            // The same bytes: a copy finished before a crash; the source goes.
            let src = dir.0.join("b.log");
            std::fs::write(&src, b"CCCC").unwrap();
            std::fs::write(archive.join("b.log"), b"CCCC").unwrap();
            move_file_with(&src, &archive.join("b.log"), rename).unwrap();
            assert!(!src.exists());
            assert_eq!(std::fs::read(archive.join("b.log")).unwrap(), b"CCCC");
        }
    }
}
