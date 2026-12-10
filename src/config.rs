//! The log's configuration: the schema, the key-wise layering, and the two
//! faces the effective config is served as.
//!
//! Pure — parsing, merging and rendering only. Nothing here touches a
//! filesystem (that is [`crate::load`], native-only), so this half compiles to
//! `wasm32-unknown-unknown` and a browser host configures a `console.log`
//! destination through exactly the same type.
//!
//! ## Four flat keys, and two cadence tables
//!
//! ```toml
//! level       = "info"       # a bare level name, a log: CURIE, or an absolute IRI
//! destination = "file"       # off | console | file
//! directory   = "/var/log/ikigai"   # segments land here (file destination only)
//! instance    = "bug:serve"  # the attribution key; urn:ikigai:instance:{name}
//!
//! [seal]                     # when a #seal line is written
//! every_entries = 1000
//! every_millis  = 60000
//!
//! [rotation]                 # when a segment rolls over
//! max_entries    = 100000
//! max_age_millis = 86400000
//! ```
//!
//! **The cadences nest and the rest stays flat**, because `every_entries` names
//! nothing on its own — it is a bound *of a cadence*, and the two cadences have
//! the same shape. Flattening them would need a prefix on every key
//! (`seal_every_entries`), which is a table spelled badly; nesting also gives
//! each table its own `deny_unknown_fields`, so a typo is blamed on the table it
//! was written in. The four scalars above are properties of the log itself and
//! have no such pair to belong to.
//!
//! Both cadences fire on **whichever bound is met first**, and a bound is a
//! positive integer or the word `"never"`. Zero is not "disabled" — it is a
//! bound that was met before anything happened — so it is refused, and disabling
//! a trigger has its own spelling:
//!
//! ```toml
//! [rotation]
//! max_entries    = "never"   # roll over on age alone
//! max_age_millis = 3600000
//! ```
//!
//! **A cadence change takes effect at the next segment**, exactly like a level
//! change and for the same reason: a verifier reasons per sealed segment, and a
//! cadence that shifted inside sealed content would make "was this segment
//! sealed on schedule?" unanswerable from the segment itself.
//!
//! ## Which endpoint notes stay text
//!
//! ```toml
//! [notes]
//! keep = ["model", "provider", "cost"]
//! ```
//!
//! An endpoint's own trace note is written to disk as a `sha256:` digest
//! unless its key is core's or the vocabulary's ([`crate::persisted_note`]).
//! A key in `keep` is written as text: **its text reaches disk**. Each entry
//! must be a `key=` column name, and the list takes effect at the next
//! segment, which declares the kept keys in its vocabulary.
//!
//! Layered lowest-precedence-first over the host's own defaults:
//! **host defaults → `log.toml` → `{app}.log.toml`**, merged **key-wise**, so a
//! shared `level = "debug"` survives one application that overrides only its
//! destination. `ikigai_core::config::layered_paths_in` names the files;
//! [`Patch`] is one file's contents and [`LogConfig::apply`] folds one in.
//!
//! ## Environment variables are the banned third channel
//!
//! Config home plus explicit arguments, and nothing else. There is no
//! `IKIGAI_LOG_LEVEL`, and there will not be one: an environment variable is a
//! channel that no config file records, no `urn:log:config` read reports, and
//! no operator finds. The only variables that reach this crate are the two
//! `ikigai_core::config` reads to locate the config home itself.
//!
//! ## Absent takes the default; present-but-wrong stops
//!
//! An absent key means "the layer below decides". A key that is *present* and
//! unparseable — `destination = "flie"`, an unknown TOML key, a level that is
//! not a usable IRI — is a hard error naming the file. The operator asked for
//! something; giving them something else without saying so is the failure this
//! crate exists to make impossible elsewhere.
//!
//! One check is deliberately *not* here: whether the configured level is a
//! level the **vocabulary defines**. Levels are extensible (a module may load
//! its own), so only the writer — which holds the vocabulary it will actually
//! run against — can judge that, and it does, loudly, at
//! [`crate::Writer::open`].

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use oxrdf::{Literal, NamedNode, Term, Triple};
use serde::Deserialize;

use crate::chain::{RotationPolicy, SealPolicy};
use crate::line::{is_iri, shown, shown_path};
use crate::vocabulary::LOG_NS;

/// The config file stem the log layers: `log.toml` shared, `{app}.log.toml` as
/// one application's override.
pub const STEM: &str = "log.toml";

/// The instance-IRI prefix a bare configured name is skolemized under.
pub const INSTANCE_NS: &str = "urn:ikigai:instance:";

/// The level a segment runs at when nothing states one.
pub const DEFAULT_LEVEL: &str = "https://ikigai-rs.dev/ns/log#info";

/// The instance name assumed when nothing states one — deliberately the same
/// string `ikigai_embedded::instance_name()` falls back to, so a host that has
/// not been told its own name and a log that has not been told either agree
/// rather than disagreeing quietly.
pub const DEFAULT_INSTANCE_NAME: &str = "repl";

/// The subdirectory of the ikigai data home that segments land in when no
/// `directory` is configured.
pub const DEFAULT_DIRECTORY_STEM: &str = "log";

/// Where a segment's lines go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Destination {
    /// Nothing is written, and no segment is opened.
    ///
    /// **The default, and the default is the quiet one on purpose.** A one-shot
    /// `ikigai -c` or a REPL session that opened a segment would put a process
    /// that did nothing into the journal beside the daemons — the same hazard
    /// `ikigai-embedded` already dodges by scheduling its heartbeat only when
    /// reactive. A host that means to log says so.
    #[default]
    Off,
    /// The process's own diagnostic stream — stderr natively, and whatever the
    /// host installs (`console.log`) in a browser.
    ///
    /// **stderr, never stdout**: stdout is the pipeline's data channel, and a
    /// log line landing in it corrupts the very composition this system is for.
    Console,
    /// A segment file under [`LogConfig::directory`].
    File,
}

impl Destination {
    /// The token an operator writes in `log.toml`, and the one the plain face
    /// prints back.
    pub fn as_str(self) -> &'static str {
        match self {
            Destination::Off => "off",
            Destination::Console => "console",
            Destination::File => "file",
        }
    }

    /// The vocabulary individual this destination is, for the graph face.
    pub fn iri(self) -> String {
        format!("{LOG_NS}{}", self.as_str())
    }

    /// Parse a `destination =` value.
    pub fn parse(token: &str) -> Option<Destination> {
        match token {
            "off" => Some(Destination::Off),
            "console" => Some(Destination::Console),
            "file" => Some(Destination::File),
            _ => None,
        }
    }
}

/// One cadence bound, exactly as an operator wrote it: a positive integer, or
/// the word `"never"`.
///
/// Deliberately un-normalized at parse time. Serde could reject a bad value
/// itself, but its error would carry the deserializer's words and not the key —
/// and every other error in this module names the key, because the operator's
/// next move is to edit that line. So the shape is accepted here and judged by
/// [`Patch::validate`], which knows what it is called.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Bound {
    /// A count or a duration in milliseconds, as written.
    Count(i64),
    /// A word. `never` is the only one this crate accepts; anything else is a
    /// loud error rather than a fallback.
    Word(String),
}

impl Bound {
    /// The bound as the writer means it: `Some(n)` for a live trigger, `None`
    /// for `"never"`.
    ///
    /// `key` is what a rejection blames, so it is the dotted spelling the
    /// operator typed (`seal.every_entries`), not the Rust field name.
    pub fn resolve(&self, key: &'static str) -> Result<Option<u64>, ConfigError> {
        let bad = |value: String| ConfigError::BadValue {
            key,
            value,
            expected: "a positive integer, or \"never\" to disable this trigger".to_string(),
        };
        match self {
            // Zero is refused rather than read as "off": a bound of zero is met
            // before anything has happened, so a writer that honored it would
            // seal or rotate on every single entry — and an operator who meant
            // "off" has a word for it.
            Bound::Count(n) if *n > 0 => Ok(Some(*n as u64)),
            Bound::Count(n) => Err(bad(n.to_string())),
            Bound::Word(w) if w == "never" => Ok(None),
            Bound::Word(w) => Err(bad(w.clone())),
        }
    }

    /// The bound as an operator would write it back.
    pub(crate) fn from_optional(value: Option<u64>) -> Bound {
        match value {
            Some(n) => Bound::Count(n as i64),
            None => Bound::Word("never".to_string()),
        }
    }

    pub(crate) fn render(&self) -> String {
        match self {
            Bound::Count(n) => n.to_string(),
            Bound::Word(w) => toml_string(w),
        }
    }
}

/// A string as the TOML basic string that says it — through the `toml` crate's
/// own encoder, never Rust's `{:?}`.
///
/// `{:?}` LOOKS like a TOML string and is not one: it writes U+200B as
/// `\u{200b}`, which TOML does not read, so a layer file `urn:log:config` wrote
/// could not be read back and took the log's configuration with it (#904
/// item 11).
///
/// ```
/// # use ikigai_log::config::Patch;
/// let patch = Patch {
///     directory: Some("/var/log/odd\u{200b} \"name\"".to_string()),
///     ..Patch::default()
/// };
/// let back = Patch::parse(&patch.to_toml(), None).unwrap();
/// assert_eq!(back.directory, patch.directory);
/// ```
pub(crate) fn toml_string(value: &str) -> String {
    toml::Value::String(value.to_string()).to_string()
}

/// A list of strings as a TOML array.
fn toml_list<'a>(values: impl IntoIterator<Item = &'a String>) -> String {
    let items: Vec<String> = values.into_iter().map(|v| toml_string(v)).collect();
    format!("[{}]", items.join(", "))
}

/// The `[seal]` table of one layer.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SealPatch {
    /// Seal once this many entries have accumulated since the last seal.
    pub every_entries: Option<Bound>,
    /// Seal once this many milliseconds have passed since the last seal.
    pub every_millis: Option<Bound>,
}

/// The `[rotation]` table of one layer.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RotationPatch {
    /// Roll over once the open segment holds this many entries.
    pub max_entries: Option<Bound>,
    /// Roll over once the open segment is this many milliseconds old.
    pub max_age_millis: Option<Bound>,
}

/// The `[retention]` table of one layer.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RetentionPatch {
    /// Closed segments to keep, per instance.
    pub max_segments: Option<Bound>,
    /// Retire a closed segment whose last entry is older than this many milliseconds.
    pub max_age_millis: Option<Bound>,
    /// Total bytes of closed segments to keep, per instance.
    pub max_bytes: Option<Bound>,
    /// Where a retired segment is moved.
    pub archive: Option<String>,
}

/// The `[notes]` table of one layer (ledger #4852).
///
/// ```toml
/// [notes]
/// keep = ["model", "provider", "cost"]
/// ```
///
/// An endpoint's note under a key that neither core nor the vocabulary
/// declares is written to disk as a `sha256:` digest. A key in `keep` is
/// written as TEXT instead: the operator's statement that its values are fit
/// to keep. That text reaches disk and is read by anyone who can read the log.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NotesPatch {
    /// The note keys to write as text. Replaces the list a lower layer stated,
    /// so `keep = []` keeps nothing.
    #[serde(default, deserialize_with = "keep_list")]
    pub keep: Option<Vec<String>>,
}

/// `keep` as a list of strings, refused in a sentence naming the key and the
/// form to write when it is anything else: serde's own "expected a sequence"
/// names neither.
fn keep_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    let value = toml::Value::deserialize(d)?;
    let refuse = || {
        serde::de::Error::custom(
            "notes.keep: write a list of note keys in quotes, like keep = [\"model\", \"provider\"]",
        )
    };
    let toml::Value::Array(items) = value else {
        return Err(refuse());
    };
    items
        .into_iter()
        .map(|item| match item {
            toml::Value::String(key) => Ok(key),
            _ => Err(refuse()),
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// The `expected` of a malformed `[notes] keep` entry: the `key=` grammar.
const NOTE_KEY_EXPECTED: &str =
    "a note key: a letter, then letters, digits, underscores, dots or hyphens (write the key as it appears before the equals sign on a log line)";

/// Check one `[notes] keep` entry against the `key=` grammar the log writes.
pub(crate) fn check_note_key(key: &str) -> Result<(), ConfigError> {
    if crate::line::is_key(key) {
        Ok(())
    } else {
        Err(ConfigError::BadValue {
            key: "notes.keep",
            value: key.to_string(),
            expected: NOTE_KEY_EXPECTED.to_string(),
        })
    }
}

/// What went wrong reading or merging a config. Every variant names the key it
/// blames, because the operator's next move is to edit that line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The TOML did not parse, or carried a key the schema does not define.
    Parse {
        /// The file it came from, when it came from one.
        path: Option<PathBuf>,
        /// The parser's own message.
        message: String,
    },
    /// A value that is present and unusable.
    BadValue {
        /// The key, as written in the file.
        key: &'static str,
        /// What was written.
        value: String,
        /// What was expected instead.
        expected: String,
    },
    /// A config file exists but could not be read.
    Unreadable {
        /// The file.
        path: PathBuf,
        /// The OS error.
        message: String,
    },
    /// A config file could not be written.
    Unwritable {
        /// The file.
        path: PathBuf,
        /// The OS error.
        message: String,
    },
    /// Neither `XDG_CONFIG_HOME` nor `HOME` is set, so there is no config home
    /// to layer within. Not the same as "no config file": an absent file means
    /// the layer below decides, an absent config HOME means the process cannot
    /// tell whether there was one.
    NoConfigHome,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Parse { path, message } => match path {
                Some(path) => write!(f, "{}: {}", shown_path(path), shown(message)),
                None => write!(f, "{}", shown(message)),
            },
            ConfigError::BadValue {
                key,
                value,
                expected,
            } => write!(f, "{key}: {value:?} is not {expected}"),
            ConfigError::Unreadable { path, message } => {
                write!(f, "{}: {}", shown_path(path), shown(message))
            }
            ConfigError::Unwritable { path, message } => {
                write!(f, "{}: {}", shown_path(path), shown(message))
            }
            ConfigError::NoConfigHome => {
                f.write_str("no ikigai config home: neither XDG_CONFIG_HOME nor HOME is set")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// The **effective** log config: every key resolved, nothing optional except a
/// `directory` that has not been stated and is therefore the data home's.
///
/// This is what `urn:log:config` serves. It is never the contents of one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogConfig {
    /// The level this process's segment runs at, as an absolute IRI. Resolved
    /// against the vocabulary once, at [`crate::Writer::open`].
    pub level: String,
    /// Where the lines go.
    pub destination: Destination,
    /// Where segment files land. `None` is not "nowhere" — it is "the data
    /// home's `log` directory", which only a process that knows its `$HOME` can
    /// name, so the resolution belongs at open time and not here.
    pub directory: Option<PathBuf>,
    /// The writing process, as an absolute IRI: the attribution key, since the
    /// log is per-process rather than per-machine.
    pub instance: String,
    /// When a `#seal` line is written. Read once, at [`crate::Writer::open`]:
    /// a cadence belongs to a segment for that segment's whole life.
    pub seals: SealPolicy,
    /// When a segment rolls over. Read once, at open, for the same reason.
    pub rotation: RotationPolicy,
    /// When a closed segment is retired, and where it goes. Read at each
    /// rotation and process start. See [`crate::retention`].
    pub retention: crate::retention::RetentionPolicy,
    /// The endpoint note keys written to disk as text rather than as a digest:
    /// `[notes] keep` (ledger #4852). Read at each segment open, which declares
    /// them in that segment's vocabulary. See [`crate::persisted_note`].
    pub kept_notes: BTreeSet<String>,
    /// The files that contributed, lowest precedence first — provenance, not
    /// configuration. Skipped in the TOML face so that face round-trips as a
    /// config file; present in the graph face, where it answers "why is the
    /// level debug?" without a second lookup.
    pub layers: Vec<PathBuf>,
}

impl Default for LogConfig {
    /// The quiet default: `off`, at `info`, attributed to `repl`.
    ///
    /// A host that logs overrides this before layering the files on top —
    /// `LogConfig::default().with_destination(Destination::Console)` for a
    /// server or a browser. The module cannot make that call itself; it does
    /// not know what it is inside.
    fn default() -> Self {
        LogConfig {
            level: DEFAULT_LEVEL.to_string(),
            destination: Destination::Off,
            directory: None,
            instance: instance_iri(DEFAULT_INSTANCE_NAME),
            // The cadences an operator who states nothing gets — and they are
            // the policy defaults themselves rather than a second set of
            // numbers, so making these configurable cannot move them.
            seals: SealPolicy::default(),
            rotation: RotationPolicy::default(),
            retention: crate::retention::RetentionPolicy::default(),
            kept_notes: BTreeSet::new(),
            layers: Vec::new(),
        }
    }
}

/// A configured instance name as the IRI it means: a bare `bug:serve` becomes
/// `urn:ikigai:instance:bug:serve`, and something already absolute is left
/// alone.
///
/// The bare form is what a host has (`ikigai_embedded::instance_name()` answers
/// `repl` until it is told otherwise) and the IRI is what the header needs; a
/// config that demanded the IRI would push string concatenation into every
/// host and get a different spelling from each.
pub fn instance_iri(name: &str) -> String {
    if name.starts_with(INSTANCE_NS) {
        name.to_string()
    } else {
        format!("{INSTANCE_NS}{name}")
    }
}

/// A name made unique among the processes running right now, by suffixing the
/// process id: `serve` → `serve-64213`.
///
/// **The pid, not a random token.** Both are self-assigned and both are unique
/// among *live* processes, which is exactly the span a name has to be unique
/// over — an instance name arbitrates who may write a segment now, and the
/// run boundary a span join keys off is `log:ProcessStart`, not the name. The
/// pid additionally points at something: an operator reading
/// `urn:ikigai:instance:serve-64213` in a graph can go and look at process
/// 64213, which a random token cannot offer. Uniqueness *over time* is carried
/// by the segment IRI, which embeds the instant the segment opened, so a pid
/// the OS reuses next week names a different segment either way.
pub fn disambiguated(name: &str, token: u32) -> String {
    format!("{name}-{token}")
}

/// A configured level as the IRI it means: a bare `info` and a `log:info` CURIE
/// both become `https://ikigai-rs.dev/ns/log#info`, and an absolute IRI (a
/// module's own level) is left alone.
pub fn level_iri(name: &str) -> Option<String> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    if let Some(local) = name.strip_prefix("log:") {
        return (!local.is_empty()).then(|| format!("{LOG_NS}{local}"));
    }
    if is_iri(name) {
        return Some(name.to_string());
    }
    // A bare token — the operator-facing spelling.
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        .then(|| format!("{LOG_NS}{name}"))
}

impl LogConfig {
    /// The destination this config uses (builder).
    #[must_use]
    pub fn with_destination(mut self, destination: Destination) -> Self {
        self.destination = destination;
        self
    }

    /// The instance name this process is attributed to — bare or absolute
    /// (builder). What `--name` and the `instance =` key both land in.
    #[must_use]
    pub fn with_instance(mut self, name: &str) -> Self {
        self.instance = instance_iri(name);
        self
    }

    /// A **self-assigned** instance name under `prefix`: `serve` becomes
    /// `serve-64213` (builder).
    ///
    /// This is the knob for the common case the policy creates — several
    /// `ikigai serve` processes on one machine, none of them given a `--name`.
    /// A host that has been told a name calls [`with_instance`](Self::with_instance);
    /// a host that has not calls this and gets one that will not contend.
    ///
    /// Native only: the process id is the token, and a browser has none. A wasm
    /// host names its own tab through `with_instance`.
    #[cfg(not(target_family = "wasm"))]
    #[must_use]
    pub fn with_self_assigned_instance(self, prefix: &str) -> Self {
        self.with_instance(&disambiguated(prefix, std::process::id()))
    }

    /// The level this process's segments run at — bare, CURIE or absolute
    /// (builder). An unusable spelling is rejected here rather than silently
    /// kept.
    pub fn with_level(mut self, level: &str) -> Result<Self, ConfigError> {
        self.level = level_iri(level).ok_or_else(|| ConfigError::BadValue {
            key: "level",
            value: level.to_string(),
            expected: "a level name, a log: CURIE, or an absolute IRI".to_string(),
        })?;
        Ok(self)
    }

    /// The directory segment files land in (builder).
    #[must_use]
    pub fn with_directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.directory = Some(directory.into());
        self
    }

    /// The seal cadence (builder).
    #[must_use]
    pub fn with_seals(mut self, seals: SealPolicy) -> Self {
        self.seals = seals;
        self
    }

    /// The rotation cadence (builder).
    #[must_use]
    pub fn with_rotation(mut self, rotation: RotationPolicy) -> Self {
        self.rotation = rotation;
        self
    }

    /// The retention policy (builder).
    #[must_use]
    pub fn with_retention(mut self, retention: crate::retention::RetentionPolicy) -> Self {
        self.retention = retention;
        self
    }

    /// The note keys to write as text, not as a digest (builder). Each key is
    /// checked against the `key=` grammar; see [`NotesPatch`].
    pub fn with_kept_notes<K: AsRef<str>>(
        mut self,
        keys: impl IntoIterator<Item = K>,
    ) -> Result<Self, ConfigError> {
        let mut kept = BTreeSet::new();
        for key in keys {
            check_note_key(key.as_ref())?;
            kept.insert(key.as_ref().to_string());
        }
        self.kept_notes = kept;
        Ok(self)
    }

    /// Fold one layer in, key-wise: a key the layer states wins, a key it stays
    /// silent about survives from below.
    ///
    /// **Never wholesale.** "The last file that exists wins" is the easy
    /// accidental implementation, and it drops the operator's shared level the
    /// moment one front end wants a different destination.
    pub fn apply(&mut self, patch: &Patch) {
        if let Some(level) = &patch.level {
            // Shape-checked by `Patch::parse`; unwrapping the expansion here
            // would re-derive a check the layer already passed.
            if let Some(iri) = level_iri(level) {
                self.level = iri;
            }
        }
        if let Some(destination) = patch.destination {
            self.destination = destination;
        }
        if let Some(directory) = &patch.directory {
            self.directory = Some(PathBuf::from(directory));
        }
        if let Some(instance) = &patch.instance {
            self.instance = instance_iri(instance);
        }
        // Key-wise INSIDE the table too, not table-wise. A layer that states
        // only `[seal] every_millis` must not silently reset `every_entries` to
        // the default — which is precisely the "last file wins" bug the outer
        // merge exists to avoid, one level down.
        if let Some(seal) = &patch.seal {
            if let Some(bound) = &seal.every_entries {
                // Shape-checked by `Patch::parse`; re-deriving the check here
                // would be a second implementation of one rule.
                if let Ok(resolved) = bound.resolve("seal.every_entries") {
                    self.seals.every_entries = resolved.unwrap_or(u64::MAX);
                }
            }
            if let Some(bound) = &seal.every_millis {
                if let Ok(resolved) = bound.resolve("seal.every_millis") {
                    self.seals.every_millis = resolved.unwrap_or(u64::MAX);
                }
            }
        }
        if let Some(rotation) = &patch.rotation {
            if let Some(bound) = &rotation.max_entries {
                if let Ok(resolved) = bound.resolve("rotation.max_entries") {
                    self.rotation.max_entries = resolved;
                }
            }
            if let Some(bound) = &rotation.max_age_millis {
                if let Ok(resolved) = bound.resolve("rotation.max_age_millis") {
                    self.rotation.max_age_millis = resolved;
                }
            }
        }
        if let Some(retention) = &patch.retention {
            self.retention.apply(retention);
        }
        // A list is one value: the layer that states `keep` decides it whole.
        // Entries are shape-checked by `Patch::parse`; one that is not is
        // skipped rather than kept, so text is never kept by mistake.
        if let Some(keep) = patch.notes.as_ref().and_then(|n| n.keep.as_ref()) {
            self.kept_notes = keep
                .iter()
                .filter(|k| crate::line::is_key(k))
                .cloned()
                .collect();
        }
    }

    /// The bare instance name — the IRI with [`INSTANCE_NS`] stripped. What a
    /// file name and a lock file are built from.
    pub fn instance_name(&self) -> &str {
        self.instance
            .strip_prefix(INSTANCE_NS)
            .unwrap_or(&self.instance)
    }

    /// The TOML face: the effective config as a file an operator could paste
    /// back. Provenance (`layers`) is deliberately absent — it is not
    /// configuration, and a face that round-trips must not carry it.
    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "level = {}\n",
            toml_string(short_level(&self.level))
        ));
        out.push_str(&format!(
            "destination = {}\n",
            toml_string(self.destination.as_str())
        ));
        if let Some(directory) = &self.directory {
            out.push_str(&format!(
                "directory = {}\n",
                toml_string(&directory.display().to_string())
            ));
        }
        out.push_str(&format!(
            "instance = {}\n",
            toml_string(self.instance_name())
        ));
        // The tables come last and the scalars first — in TOML a bare key after
        // a table header belongs to that table, so this ordering is what makes
        // the face round-trip rather than a matter of taste.
        out.push_str("\n[seal]\n");
        out.push_str(&format!(
            "every_entries = {}\n",
            seal_bound(self.seals.every_entries).render()
        ));
        out.push_str(&format!(
            "every_millis = {}\n",
            seal_bound(self.seals.every_millis).render()
        ));
        out.push_str("\n[rotation]\n");
        out.push_str(&format!(
            "max_entries = {}\n",
            Bound::from_optional(self.rotation.max_entries).render()
        ));
        out.push_str(&format!(
            "max_age_millis = {}\n",
            Bound::from_optional(self.rotation.max_age_millis).render()
        ));
        out.push_str(&self.retention.to_toml());
        out.push_str("\n[notes]\n");
        out.push_str(&format!("keep = {}\n", toml_list(&self.kept_notes)));
        out
    }

    /// The graph face — skolemized, no blank nodes, the layers included.
    ///
    /// `open_segment` is the segment being written right now, as
    /// `(name, effective instance)`. It is the question a reader of this
    /// resource most often has and the one the config alone cannot answer:
    /// `destination = "file"` in a process whose host never opened a writer
    /// means nothing is being logged — and the effective instance can differ
    /// from the configured one, since a name already held gets disambiguated
    /// rather than refused.
    pub fn to_turtle(&self, subject: &str, open_segment: Option<(&str, &str)>) -> String {
        // ★ Triples, serialized by the RDF writer — never format strings. A
        // directory is an operator's path and may hold anything a path may,
        // and `{:?}` is Rust escaping, not Turtle's: a U+200B wrote a face no
        // Turtle parser would read (#904 item 11). An IRI that RDF refuses is
        // stated as the literal it is rather than bracketed into broken syntax.
        let Ok(config) = NamedNode::new(subject) else {
            return format!("# not an IRI: {}\n", subject.escape_debug());
        };
        let mut out: Vec<Triple> = Vec::new();
        let mut say = |s: &NamedNode, p: &str, o: Term| {
            out.push(Triple::new(s.clone(), log_term(p), o));
        };
        let typed = |s: &NamedNode, class: &str| {
            Triple::new(
                s.clone(),
                NamedNode::new_unchecked(RDF_TYPE),
                log_term(class),
            )
        };

        let seal = node(&format!("{subject}#seal"));
        let rotation = node(&format!("{subject}#rotation"));
        say(&config, "level", resource(&self.level));
        say(&config, "destination", resource(&self.destination.iri()));
        if let Some(directory) = &self.directory {
            say(
                &config,
                "directory",
                Literal::new_simple_literal(directory.display().to_string()).into(),
            );
        }
        say(&config, "instance", resource(&self.instance));
        if let Some(seal) = &seal {
            say(&config, "sealCadence", seal.clone().into());
        }
        if let Some(rotation) = &rotation {
            say(&config, "rotationCadence", rotation.clone().into());
        }
        let retention = node(&format!("{subject}#retention"));
        if let Some(retention) = &retention {
            say(&config, "retentionPolicy", retention.clone().into());
        }
        for key in &self.kept_notes {
            say(
                &config,
                "keepsNote",
                Literal::new_simple_literal(key.clone()).into(),
            );
        }
        for layer in &self.layers {
            say(
                &config,
                "configLayer",
                Literal::new_simple_literal(layer.display().to_string()).into(),
            );
        }
        match open_segment {
            Some((name, _)) => say(&config, "currentSegment", resource(name)),
            None => say(&config, "currentSegment", log_term("none").into()),
        }
        let mut triples = vec![typed(&config, "Config")];
        triples.append(&mut out);

        let cadences = [
            (
                seal,
                [
                    (
                        "everyEntries",
                        (self.seals.every_entries != u64::MAX).then_some(self.seals.every_entries),
                    ),
                    (
                        "everyMillis",
                        (self.seals.every_millis != u64::MAX).then_some(self.seals.every_millis),
                    ),
                ],
            ),
            (
                rotation,
                [
                    ("everyEntries", self.rotation.max_entries),
                    ("everyMillis", self.rotation.max_age_millis),
                ],
            ),
        ];
        for (cadence, bounds) in cadences {
            let Some(cadence) = cadence else { continue };
            triples.push(typed(&cadence, "Cadence"));
            for (property, value) in bounds {
                triples.push(Triple::new(
                    cadence.clone(),
                    match value {
                        Some(_) => log_term(property),
                        // Explicitly off, stated positively: an omitted property
                        // and a disabled trigger must not read alike.
                        None => log_term("unbounded"),
                    },
                    match value {
                        Some(value) => Term::Literal(Literal::new_typed_literal(
                            value.to_string(),
                            NamedNode::new_unchecked(XSD_INTEGER),
                        )),
                        None => Term::NamedNode(log_term(property)),
                    },
                ));
            }
        }

        if let Some(retention) = &retention {
            triples.extend(self.retention.triples(retention));
        }
        if let Some(instance) = node(&self.instance) {
            triples.push(typed(&instance, "Instance"));
        }
        if let Some((name, instance)) = open_segment {
            if let Some(segment) = node(name) {
                triples.push(typed(&segment, "Segment"));
                triples.push(Triple::new(
                    segment.clone(),
                    log_term("level"),
                    resource(&self.level),
                ));
                triples.push(Triple::new(
                    segment,
                    NamedNode::new_unchecked(PROV_WAS_ATTRIBUTED_TO),
                    resource(instance),
                ));
            }
            if instance != self.instance {
                if let Some(effective) = node(instance) {
                    triples.push(typed(&effective, "Instance"));
                    triples.push(Triple::new(
                        effective,
                        log_term("configuredInstance"),
                        resource(&self.instance),
                    ));
                }
            }
        }
        crate::graph::serialize(&triples)
            .unwrap_or_else(|e| format!("# the graph would not serialize: {e}\n"))
    }
}

const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";
const PROV_WAS_ATTRIBUTED_TO: &str = "http://www.w3.org/ns/prov#wasAttributedTo";

/// A `log:` term. The local names are this module's constants, so they are
/// always valid IRIs.
fn log_term(local: &str) -> NamedNode {
    NamedNode::new_unchecked(format!("{LOG_NS}{local}"))
}

/// A node, when RDF accepts the IRI.
fn node(iri: &str) -> Option<NamedNode> {
    NamedNode::new(iri).ok()
}

/// An object that names a resource: the IRI when RDF accepts it, otherwise the
/// literal it is — never a bracketed string a Turtle parser would refuse.
fn resource(iri: &str) -> Term {
    match NamedNode::new(iri) {
        Ok(node) => node.into(),
        Err(_) => Literal::new_simple_literal(iri).into(),
    }
}

/// A [`SealPolicy`] bound as a [`Bound`]. `u64::MAX` is [`SealPolicy::manual`]'s
/// spelling of "never", and it is translated back into the word rather than
/// printed as 18 quintillion — a face that round-trips must not turn a disabled
/// trigger into a number no operator would recognize as one.
fn seal_bound(value: u64) -> Bound {
    Bound::from_optional((value != u64::MAX).then_some(value))
}

/// The short spelling of a level IRI — `info` for a `log:` level, the IRI
/// itself for one from somewhere else.
fn short_level(iri: &str) -> &str {
    iri.strip_prefix(LOG_NS).unwrap_or(iri)
}

/// One layer's contents: every key optional, because a layer states only its
/// differences. `deny_unknown_fields` is what makes a typo loud.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    /// The level this layer states.
    pub level: Option<String>,
    /// The destination this layer states.
    pub destination: Option<Destination>,
    /// The segment directory this layer states.
    pub directory: Option<String>,
    /// The instance name this layer states.
    pub instance: Option<String>,
    /// The `[seal]` cadence this layer states, key-wise within the table.
    pub seal: Option<SealPatch>,
    /// The `[rotation]` cadence this layer states, key-wise within the table.
    pub rotation: Option<RotationPatch>,
    /// The `[retention]` policy this layer states, key-wise within the table.
    pub retention: Option<RetentionPatch>,
    /// The `[notes]` keep-list this layer states.
    pub notes: Option<NotesPatch>,
}

impl Patch {
    /// Parse one layer from TOML text. `path` is carried only for the error
    /// message; parsing does not read it.
    pub fn parse(toml_text: &str, path: Option<PathBuf>) -> Result<Patch, ConfigError> {
        let patch: Patch = toml::from_str(toml_text).map_err(|e| ConfigError::Parse {
            path,
            message: e.message().to_string(),
        })?;
        patch.validate()?;
        Ok(patch)
    }

    /// Check every value this layer *states*, before it is merged.
    ///
    /// Validating each layer rather than only the merged result is deliberate:
    /// a misspelled level in the shared `log.toml` is a real defect even when
    /// one application's override happens to hide it, and hiding it is exactly
    /// how it reaches every OTHER application unnoticed.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(level) = &self.level {
            if level_iri(level).is_none() {
                return Err(ConfigError::BadValue {
                    key: "level",
                    value: level.clone(),
                    expected: "a level name, a log: CURIE, or an absolute IRI".to_string(),
                });
            }
        }
        if let Some(instance) = &self.instance {
            // RDF's test as well as the line grammar's: the name lands in every
            // segment's @instance and @name, and a header oxrdf refuses is a
            // segment with no graph face for its whole life.
            let iri = instance_iri(instance);
            let name = iri.strip_prefix(INSTANCE_NS).unwrap_or(&iri);
            if !is_iri(&iri)
                || oxrdf::NamedNode::new(iri.as_str()).is_err()
                || oxrdf::NamedNode::new(format!("urn:log:{name}:1970-01-01T00-00-00Z")).is_err()
            {
                return Err(ConfigError::BadValue {
                    key: "instance",
                    value: instance.clone(),
                    expected: "a name with no whitespace, or an absolute IRI".to_string(),
                });
            }
        }
        if let Some(directory) = &self.directory {
            if directory.trim().is_empty() {
                return Err(ConfigError::BadValue {
                    key: "directory",
                    value: directory.clone(),
                    expected: "a path".to_string(),
                });
            }
        }
        if let Some(seal) = &self.seal {
            if let Some(bound) = &seal.every_entries {
                bound.resolve("seal.every_entries")?;
            }
            if let Some(bound) = &seal.every_millis {
                bound.resolve("seal.every_millis")?;
            }
        }
        if let Some(rotation) = &self.rotation {
            if let Some(bound) = &rotation.max_entries {
                bound.resolve("rotation.max_entries")?;
            }
            if let Some(bound) = &rotation.max_age_millis {
                bound.resolve("rotation.max_age_millis")?;
            }
        }
        if let Some(retention) = &self.retention {
            crate::retention::validate_patch(retention)?;
        }
        if let Some(keep) = self.notes.as_ref().and_then(|n| n.keep.as_ref()) {
            for key in keep {
                check_note_key(key)?;
            }
        }
        Ok(())
    }

    /// This layer as the TOML file it came from — how a `urn:log:config` write
    /// lands on disk.
    ///
    /// **Comments do not survive.** The layer is read as values and written
    /// back as values, so an operator's annotations in the file being written
    /// are lost. That is the honest cost of a config resource that persists
    /// (and the reason the write names the file it touched in its response);
    /// nothing here rewrites a file the caller did not target.
    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        if let Some(level) = &self.level {
            out.push_str(&format!("level = {}\n", toml_string(level)));
        }
        if let Some(destination) = self.destination {
            out.push_str(&format!(
                "destination = {}\n",
                toml_string(destination.as_str())
            ));
        }
        if let Some(directory) = &self.directory {
            out.push_str(&format!("directory = {}\n", toml_string(directory)));
        }
        if let Some(instance) = &self.instance {
            out.push_str(&format!("instance = {}\n", toml_string(instance)));
        }
        // Tables after scalars — see `LogConfig::to_toml`. A table this layer
        // does not state is omitted entirely rather than written empty: an
        // empty `[seal]` and an absent one mean the same thing to the merge,
        // and writing one back would invent a statement the operator never made.
        if let Some(seal) = &self.seal {
            let mut table = String::new();
            if let Some(bound) = &seal.every_entries {
                table.push_str(&format!("every_entries = {}\n", bound.render()));
            }
            if let Some(bound) = &seal.every_millis {
                table.push_str(&format!("every_millis = {}\n", bound.render()));
            }
            if !table.is_empty() {
                out.push_str("\n[seal]\n");
                out.push_str(&table);
            }
        }
        if let Some(rotation) = &self.rotation {
            let mut table = String::new();
            if let Some(bound) = &rotation.max_entries {
                table.push_str(&format!("max_entries = {}\n", bound.render()));
            }
            if let Some(bound) = &rotation.max_age_millis {
                table.push_str(&format!("max_age_millis = {}\n", bound.render()));
            }
            if !table.is_empty() {
                out.push_str("\n[rotation]\n");
                out.push_str(&table);
            }
        }
        if let Some(retention) = &self.retention {
            out.push_str(&crate::retention::patch_toml(retention));
        }
        if let Some(keep) = self.notes.as_ref().and_then(|n| n.keep.as_ref()) {
            out.push_str("\n[notes]\n");
            out.push_str(&format!("keep = {}\n", toml_list(keep)));
        }
        out
    }

    /// Whether this layer states anything at all.
    pub fn is_empty(&self) -> bool {
        self.level.is_none()
            && self.destination.is_none()
            && self.directory.is_none()
            && self.instance.is_none()
            && self
                .seal
                .as_ref()
                .is_none_or(|s| s.every_entries.is_none() && s.every_millis.is_none())
            && self
                .rotation
                .as_ref()
                .is_none_or(|r| r.max_entries.is_none() && r.max_age_millis.is_none())
            && self.retention.as_ref().is_none_or(|r| {
                r.max_segments.is_none()
                    && r.max_age_millis.is_none()
                    && r.max_bytes.is_none()
                    && r.archive.is_none()
            })
            && self.notes.as_ref().is_none_or(|n| n.keep.is_none())
    }
}
