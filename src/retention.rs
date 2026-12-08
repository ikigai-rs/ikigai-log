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
//! Only whole, closed segments (ended by `log:Rotation` or `log:ProcessStop`
//! and sealed), from the old end of one instance's chain, in chain order. Never
//! the open segment, and never the segment the open one chains from. Retention
//! runs at a rotation and at process start, under the lock they already hold;
//! there is no timer. Closed segments are counted and summed per instance,
//! including the one the open segment chains from.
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
//! The next start (and the next rotation) looks at the open segment and the one
//! it chains from for a tombstone whose segment is still in the directory, and
//! at the record for a segment still in the directory, and finishes the steps
//! that are missing. Nothing is ever absent without a record.
//!
//! ## The record file
//!
//! `{instance slug}.retired`, in the log directory beside the segments. The
//! segment listing filters on `.log`, so it never reads it. Append-only, one
//! line per retired segment, and each line is a `log:Tombstone` entry line:
//! `<time> log:Tombstone <segment IRI> seal=… entries=… first=… last=… bound=…
//! moved-to=…`. Written only by the writer.
//!
//! The keys `seal`, `entries`, `first`, `last`, `bound` and `moved-to` are not
//! bound in `vocabulary.ttl` yet, so the transreptor counts them as unclaimed
//! columns until they are (a vocabulary change is a deploy that is not part of
//! this change).
//!
//! ## Never fatal
//!
//! Like rotation, a retention failure lands once as `log:Error` with
//! `reason=retention-failed` and is readable from
//! [`LogHandle::retention_error`](crate::LogHandle::retention_error); the log
//! keeps writing.

use std::path::PathBuf;

use crate::config::{Bound, ConfigError, RetentionPatch};

/// The class of the entry written for each retired segment.
pub const TOMBSTONE_CLASS: &str = "https://ikigai-rs.dev/ns/log#Tombstone";

/// The extension of the per-instance record file.
pub const RECORD_EXTENSION: &str = "retired";

/// The retention state of one instance, as a resource.
pub const RETENTION_IRI: &str = "urn:log:retention";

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
    }
    Ok(())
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
pub use native::{record_path, RetiredSegment};
#[cfg(not(target_family = "wasm"))]
pub(crate) use native::{run, verify_notes, RetentionEndpoint};

#[cfg(not(target_family = "wasm"))]
mod native {
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use async_trait::async_trait;
    use ikigai_core::{
        ActionSpec, ArgSpec, Description, Endpoint, Error, Invocation, ReprType, Representation,
        Result, Verb,
    };

    use super::{RetentionPolicy, RECORD_EXTENSION, TOMBSTONE_CLASS};
    use crate::chain::ChainReport;
    use crate::endpoints::{opt, LogHandle, CAP_READ};
    use crate::line::{shown, shown_path, Entry, Header, Line, Prev, Timestamp};
    use crate::vocabulary::{LOG_NS, PROCESS_STOP_CLASS, ROTATION_CLASS};
    use crate::writer::{slug, Writer};

    const TEXT_PLAIN: &str = "text/plain;charset=utf-8";
    const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
    const RDFS_RESOURCE: &str = "http://www.w3.org/2000/01/rdf-schema#Resource";

    /// What the record file says about one retired segment.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RetiredSegment {
        /// The segment's IRI.
        pub segment: String,
        /// Its final seal.
        pub seal: String,
        /// How many entries it held.
        pub entries: u64,
        /// When retention retired it.
        pub retired_at: Timestamp,
        /// Which bound retired it: `count`, `age` or `size`.
        pub bound: String,
        /// Where it went.
        pub moved_to: String,
        entry: Entry,
    }

    impl RetiredSegment {
        fn from_entry(entry: Entry) -> Option<RetiredSegment> {
            if entry.class != TOMBSTONE_CLASS {
                return None;
            }
            Some(RetiredSegment {
                segment: entry.subject.clone(),
                seal: entry.get("seal")?.to_string(),
                entries: entry.get("entries")?.parse().ok()?,
                retired_at: entry.time,
                bound: entry.get("bound")?.to_string(),
                moved_to: entry.get("moved-to")?.to_string(),
                entry,
            })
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

    // ambient: fs: reads the log's own record file of retired segments
    #[allow(clippy::disallowed_methods)]
    fn read_record(directory: &Path, instance: &str) -> Vec<RetiredSegment> {
        let Ok(text) = std::fs::read_to_string(record_path(directory, instance)) else {
            return Vec::new();
        };
        let prefixes = record_prefixes();
        text.lines()
            .filter_map(|l| Entry::parse(l, &prefixes).ok())
            .filter_map(RetiredSegment::from_entry)
            .collect()
    }

    // ambient: fs: appends one line to the log's own record file and syncs it
    #[allow(clippy::disallowed_methods)]
    fn append_record(path: &Path, entry: &Entry) -> std::result::Result<(), String> {
        let line = entry
            .render(&record_prefixes())
            .map_err(|e| format!("the record line could not be written: {e}"))?;
        let torn = std::fs::read(path).is_ok_and(|b| !b.is_empty() && b.last() != Some(&b'\n'));
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|e| format!("{}: {e}", shown_path(path)))?;
        let text = format!("{}{line}\n", if torn { "\n" } else { "" });
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("{}: {e}", shown_path(path)))
    }

    /// Move `src` to `dst`: rename, or copy, sync and unlink across filesystems.
    /// Finished already (source gone, destination there) is success.
    // ambient: fs: moves a retired segment into the operator's archive directory
    #[allow(clippy::disallowed_methods)]
    fn move_file(src: &Path, dst: &Path) -> std::result::Result<(), String> {
        let io = |p: &Path, e: std::io::Error| format!("{}: {e}", shown_path(p));
        if !src.exists() && dst.exists() {
            return Ok(());
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
        }
        if let Ok(existing) = std::fs::metadata(dst) {
            let ours = std::fs::metadata(src).map_err(|e| io(src, e))?;
            if existing.len() != ours.len() {
                return Err(format!(
                    "{} already holds a different file; nothing was overwritten",
                    shown_path(dst)
                ));
            }
        }
        if std::fs::rename(src, dst).is_ok() {
            return Ok(());
        }
        let partial = dst.with_extension("partial");
        std::fs::copy(src, &partial).map_err(|e| io(&partial, e))?;
        std::fs::File::open(&partial)
            .and_then(|f| f.sync_all())
            .map_err(|e| io(&partial, e))?;
        std::fs::rename(&partial, dst).map_err(|e| io(dst, e))?;
        std::fs::remove_file(src).map_err(|e| io(src, e))
    }

    struct Listed {
        header: Header,
        path: PathBuf,
        head: String,
        size: u64,
    }

    /// One instance's segments in `directory`, name order.
    // ambient: fs: lists the log's own segment directory for retention
    #[allow(clippy::disallowed_methods)]
    fn list(directory: &Path, instance: &str) -> Vec<Listed> {
        let Ok(entries) = std::fs::read_dir(directory) else {
            return Vec::new();
        };
        let mut found: Vec<Listed> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "log"))
            .filter_map(|path| {
                let header = crate::segments::read_header(&path).ok()?;
                if header.instance != instance {
                    return None;
                }
                let head = crate::segments::stated_head_of_file(&path, &header)?;
                let size = std::fs::metadata(&path).ok()?.len();
                Some(Listed {
                    header,
                    path,
                    head,
                    size,
                })
            })
            .collect();
        found.sort_by(|a, b| a.header.name.cmp(&b.header.name));
        found
    }

    /// `list`, in chain order; `None` when the links do not form one chain.
    fn chain_order(listed: Vec<Listed>) -> Option<Vec<Listed>> {
        let links: Vec<(Prev, String)> = listed
            .iter()
            .map(|l| (l.header.prev.clone(), l.head.clone()))
            .collect();
        let order = crate::segments::link_order(&links)?;
        let mut slots: Vec<Option<Listed>> = listed.into_iter().map(Some).collect();
        Some(
            order
                .into_iter()
                .map(|i| slots[i].take().expect("each index once"))
                .collect(),
        )
    }

    struct Summary {
        entries: u64,
        first: Timestamp,
        last: Timestamp,
        seal: String,
    }

    /// What a closed segment holds; `None` when it is not whole and closed.
    fn summarize(path: &Path) -> Option<Summary> {
        let text = crate::segments::read_segment(path).ok()?;
        let (header, offset) = Header::parse(&text).ok()?;
        let (mut entries, mut first, mut last) = (0u64, None, None);
        let (mut ender, mut seal, mut sealed_last) = (None, None, false);
        for raw in text[offset..].lines() {
            match Line::parse(raw, &header.prefixes).ok()? {
                Line::Entry(e) => {
                    entries += 1;
                    first.get_or_insert(e.time);
                    last = Some(e.time);
                    ender = Some(e.class);
                    sealed_last = false;
                }
                Line::Seal(s) => {
                    seal = Some(s.hash);
                    sealed_last = true;
                }
                _ => {}
            }
        }
        let closed =
            sealed_last && ender.is_some_and(|c| c == ROTATION_CLASS || c == PROCESS_STOP_CLASS);
        closed.then_some(Summary {
            entries,
            first: first?,
            last: last?,
            seal: seal?,
        })
    }

    /// A segment retention would retire.
    struct Planned {
        listed: Listed,
        summary: Summary,
        bound: &'static str,
    }

    /// Which segments the policy retires now, oldest first.
    ///
    /// `open` is the open segment, never retired; `protected` is the one it
    /// chains from, never retired. With nothing open, the newest segment is
    /// the one a next open would chain from, so it is protected.
    fn plan(
        directory: &Path,
        instance: &str,
        policy: &RetentionPolicy,
        now: Timestamp,
        open: Option<&str>,
        protected: Option<&str>,
    ) -> std::result::Result<Vec<Planned>, String> {
        if !policy.is_live() {
            return Ok(Vec::new());
        }
        let chain = chain_order(list(directory, instance)).ok_or_else(|| {
            "this instance's segments do not form one chain; nothing was retired".to_string()
        })?;
        let closed: Vec<Listed> = chain
            .into_iter()
            .filter(|l| Some(l.header.name.as_str()) != open)
            .collect();
        let protected = protected.map(str::to_string).or_else(|| {
            open.is_none()
                .then(|| closed.last().map(|l| l.header.name.clone()))
                .flatten()
        });
        let mut count = closed.len() as u64;
        let mut bytes: u64 = closed.iter().map(|l| l.size).sum();
        let mut out = Vec::new();
        for listed in closed {
            if Some(&listed.header.name) == protected.as_ref() {
                break;
            }
            // Count and size are judged before the file is read; age needs it.
            let Some(summary) = summarize(&listed.path) else {
                break; // not whole and closed: nothing past it is retired
            };
            let bound = if policy.max_segments.is_some_and(|m| count > m) {
                "count"
            } else if policy
                .max_age_millis
                .is_some_and(|m| now.as_millis().saturating_sub(summary.last.as_millis()) > m)
            {
                "age"
            } else if policy.max_bytes.is_some_and(|m| bytes > m) {
                "size"
            } else {
                break;
            };
            count -= 1;
            bytes = bytes.saturating_sub(listed.size);
            out.push(Planned {
                listed,
                summary,
                bound,
            });
        }
        Ok(out)
    }

    /// Tombstones for segments still in the directory and not yet recorded,
    /// read from the open segment and the one it chains from.
    // ambient: fs: reads the open segment and its predecessor for unfinished tombstones
    #[allow(clippy::disallowed_methods)]
    fn pending_tombstones(paths: &[&Path], present: &[String]) -> Vec<RetiredSegment> {
        let mut out = Vec::new();
        for path in paths {
            let Ok(text) = crate::segments::read_segment(path) else {
                continue;
            };
            let Ok((header, offset)) = Header::parse(&text) else {
                continue;
            };
            for raw in text[offset..].lines().filter(|l| l.contains("Tombstone")) {
                if let Ok(Line::Entry(e)) = Line::parse(raw, &header.prefixes) {
                    if let Some(r) = RetiredSegment::from_entry(e) {
                        if present.contains(&r.segment) {
                            out.push(r);
                        }
                    }
                }
            }
        }
        out
    }

    /// Run retention for the open segment: finish what a crash left, then retire
    /// what the policy says. Returns the segments moved out.
    pub(crate) fn run(
        writer: &mut Writer,
        policy: &RetentionPolicy,
        now: Timestamp,
    ) -> std::result::Result<Vec<String>, String> {
        let Some(directory) = writer
            .path()
            .and_then(|p| p.parent())
            .map(Path::to_path_buf)
        else {
            return Ok(Vec::new());
        };
        let instance = writer.instance().to_string();
        let open = writer.segment().to_string();
        let protected = writer.predecessor().map(|p| p.name.clone());
        let record = record_path(&directory, &instance);
        let mut moved = Vec::new();

        // Finish what a crash (or an earlier failure) left.
        let listed = list(&directory, &instance);
        let present: Vec<String> = listed.iter().map(|l| l.header.name.clone()).collect();
        let path_of = |name: &str| {
            listed
                .iter()
                .find(|l| l.header.name == name)
                .map(|l| l.path.clone())
        };
        let mut recorded = read_record(&directory, &instance);
        let mut scan: Vec<&Path> = Vec::new();
        if let Some(p) = writer.path() {
            scan.push(p);
        }
        let predecessor_path = writer.predecessor().and_then(|p| p.path.clone());
        if let Some(p) = predecessor_path.as_deref() {
            scan.push(p);
        }
        for tomb in pending_tombstones(&scan, &present) {
            if recorded.iter().any(|r| r.segment == tomb.segment) {
                continue; // step 2 is done; the loop below does step 3
            }
            append_record(&record, &tomb.entry)?;
            recorded.push(tomb);
        }
        for r in &recorded {
            if let Some(src) = path_of(&r.segment) {
                if src.exists() {
                    move_file(&src, Path::new(&r.moved_to))?;
                    moved.push(r.segment.clone());
                }
            }
        }

        // Retire what the policy says.
        if !policy.is_live() {
            return Ok(moved);
        }
        policy.check().map_err(|e| e.to_string())?;
        let archive = policy.archive.clone().expect("checked above");
        let planned = plan(
            &directory,
            &instance,
            policy,
            now,
            Some(&open),
            protected.as_deref(),
        )?;
        for p in planned {
            let name = p.listed.header.name.clone();
            let file = p
                .listed
                .path
                .file_name()
                .ok_or_else(|| format!("{}: no file name", shown_path(&p.listed.path)))?;
            let entry = Entry::new(now, TOMBSTONE_CLASS, name.clone())
                .with("seal", p.summary.seal.clone())
                .with("entries", p.summary.entries.to_string())
                .with("first", p.summary.first.render())
                .with("last", p.summary.last.render())
                .with("bound", p.bound)
                .with("moved-to", archive.join(file).display().to_string());
            // 1. the tombstone, in the chain, sealed at once.
            let seq = writer.write(entry.clone()).map_err(|e| e.to_string())?;
            if seq.is_none() {
                return Err("the tombstone was not written at this level".to_string());
            }
            writer.seal(now).map_err(|e| e.to_string())?;
            // 2. the record line, synced.
            append_record(&record, &entry)?;
            // 3. the move.
            move_file(&p.listed.path, &archive.join(file))?;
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
        let present = |r: &RetiredSegment| report.segments.iter().any(|s| s.name == r.segment);
        let accounted: Vec<&RetiredSegment> = record.iter().filter(|r| !present(r)).collect();
        let mut notes = Vec::new();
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
        for r in record.iter().filter(|r| present(r)) {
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
            let turtle = match opt(inv, "as")? {
                None | Some("text/plain") => false,
                Some("text/turtle") => true,
                Some(other) => {
                    return Err(Error::InvalidArgument {
                        name: "as".to_string(),
                        detail: format!(
                            "expected one of text/plain|text/turtle, got {}",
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
            let open = self.handle.open_segment().map(|(s, _)| s);
            let protected = self.handle.predecessor_name();
            let preview = plan(
                &directory,
                &instance,
                policy,
                now,
                open.as_deref(),
                protected.as_deref(),
            );
            let record = read_record(&directory, &instance);
            let would: Vec<(String, &str)> = preview
                .as_ref()
                .map(|p| {
                    p.iter()
                        .map(|p| (p.listed.header.name.clone(), p.bound))
                        .collect()
                })
                .unwrap_or_default();
            let body = if turtle {
                render_turtle(&instance, policy, &would, &record)
            } else {
                render_text(&instance, policy, &would, preview.as_ref().err(), &record)
            };
            let media = if turtle { "text/turtle" } else { TEXT_PLAIN };
            Ok(Representation::new(
                ReprType::new(media.split(';').next().unwrap_or(media))
                    .with_param("charset", "utf-8"),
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
                                .summary("text/plain (default) or text/turtle")
                                .class(XSD_STRING)
                                .optional(),
                        )
                        .output(TEXT_PLAIN)
                        .output("text/turtle"),
                )
        }
    }

    fn bound_text(v: Option<u64>) -> String {
        v.map_or_else(|| "never".to_string(), |n| n.to_string())
    }

    fn render_text(
        instance: &str,
        policy: &RetentionPolicy,
        would: &[(String, &str)],
        failed: Option<&String>,
        record: &[RetiredSegment],
    ) -> String {
        let mut out = format!("retention {}\n", shown(instance));
        out.push_str(&format!(
            "policy max_segments={} max_age_millis={} max_bytes={} archive={}\n",
            bound_text(policy.max_segments),
            bound_text(policy.max_age_millis),
            bound_text(policy.max_bytes),
            policy
                .archive
                .as_ref()
                .map_or_else(|| "none".to_string(), |a| shown_path(a)),
        ));
        if !policy.is_live() {
            out.push_str("would retire nothing: every bound is never\n");
        } else if let Some(why) = failed {
            out.push_str(&format!("would retire unknown: {}\n", shown(why)));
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
        out.push_str(&format!(
            "record {} segment{} retired\n",
            record.len(),
            if record.len() == 1 { "" } else { "s" }
        ));
        for r in record {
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

    fn render_turtle(
        instance: &str,
        policy: &RetentionPolicy,
        would: &[(String, &str)],
        record: &[RetiredSegment],
    ) -> String {
        use oxrdf::{vocab::xsd, Literal, NamedNode, Triple};
        let log = |l: &str| NamedNode::new_unchecked(format!("{LOG_NS}{l}"));
        let Ok(subject) = NamedNode::new(format!("urn:log:retention:{instance}")) else {
            return String::new();
        };
        let mut triples = vec![Triple::new(
            subject.clone(),
            log("policy"),
            Literal::new_simple_literal(format!(
                "max_segments={} max_age_millis={} max_bytes={}",
                bound_text(policy.max_segments),
                bound_text(policy.max_age_millis),
                bound_text(policy.max_bytes)
            )),
        )];
        for (name, bound) in would {
            if let Ok(n) = NamedNode::new(name.as_str()) {
                triples.push(Triple::new(subject.clone(), log("wouldRetire"), n.clone()));
                triples.push(Triple::new(
                    n,
                    log("bound"),
                    Literal::new_simple_literal(*bound),
                ));
            }
        }
        for r in record {
            if let Ok(n) = NamedNode::new(r.segment.as_str()) {
                triples.push(Triple::new(subject.clone(), log("retired"), n.clone()));
                triples.push(Triple::new(
                    n.clone(),
                    log("seal"),
                    Literal::new_simple_literal(r.seal.clone()),
                ));
                triples.push(Triple::new(
                    n,
                    log("entries"),
                    Literal::new_typed_literal(r.entries.to_string(), xsd::INTEGER),
                ));
            }
        }
        crate::graph::serialize(&triples).unwrap_or_default()
    }
}
