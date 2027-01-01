//! The chain, the seal, and verification — the four layers that make a segment
//! evidence rather than a file.
//!
//! ## 1. A per-entry hash chain, computed in memory and never written per line
//!
//! ```text
//! h₀ = sha256(the segment's canonical header)
//! hᵢ = sha256(hᵢ₋₁ ‖ "\n" ‖ the i-th entry line)
//! ```
//!
//! `hᵢ₋₁` enters as the **tagged ASCII string** it is rendered as (`sha256:…`),
//! not as raw digest bytes — so every input to every step is exactly what a
//! reader can see, and a verifier written in another language has no byte-order
//! question to get wrong.
//!
//! **Nothing per line lands on disk.** A hash column on every entry is precisely
//! the noise that would wreck `grep`, which is a first-order requirement of this
//! format; the chain is recomputed on read, which costs one SHA-256 per line and
//! is a rounding error beside the parse that has to happen anyway.
//!
//! The header enters as [`Header::render`]'s output rather than as the file's
//! literal bytes. Canonical, not raw, on purpose: the chain commits to what the
//! header *says* — its name, instance, level, start and `@prev` — and re-deriving
//! it from a parsed header is what lets a verifier compute h₀ without depending
//! on how many blank lines a writer happened to emit.
//!
//! ## 2. Seals: signed checkpoints every N entries **or** T milliseconds
//!
//! A `#seal first-last <hash> [<alg>:<base64>]` line lands periodically, which
//! localizes tampering to "between seal K and seal K+1". The **time** bound is
//! not optional and not a convenience: N alone leaves a quiet log unsealed for
//! days, and an unsealed tail is exactly what an attacker goes for.
//!
//! Seal lines are **not** themselves chained — a seal states the hash, so it
//! cannot be an input to it. Deleting one is caught two other ways: seal ranges
//! must be contiguous ([`Finding::SealRangeGap`]), and the **final** seal of a
//! segment is what the next segment's `@prev` names.
//!
//! ★ **The range is bound THROUGH the entries, not by the signature.** A seal's
//! `first-last` is in no hash and the signature covers only the tagged hash, so
//! on its own the range is a number anyone can edit — and widening `last` is how
//! an unsealed tail used to be made to look sealed. But every entry line carries
//! its own `seq=`, every line is chained, and the hash a seal states commits to
//! the line holding the sequence it covers. So the verifier checks the range
//! against that line ([`Finding::SealRangeMismatch`]) and from then on believes
//! only the entries. That is why the signature was deliberately NOT widened to
//! cover the range: it would be a format change buying nothing the chained
//! `seq=` column does not already give, and every segment already on disk
//! verifies exactly as before.
//!
//! ## 3. ★ The chain spans rotations
//!
//! This is the layer earlier designs missed. If each file chains from scratch,
//! **rotation is a seam at which history can be rewritten wholesale**: delete a
//! file, forge a replacement, and nothing detects it. So a segment's `@prev`
//! carries its predecessor's final seal hash, and [`head_of`] is the one
//! definition of what that is:
//!
//! * the hash on the segment's **last `#seal` line**, when it has one;
//! * otherwise **h₀**, the header hash — a segment that never checkpointed
//!   committed nothing beyond its own header, and saying so is better than
//!   refusing to chain from it (a crashed process must not break the successor).
//!
//! Segment ordering falls out of it: the chain is a linked list, and
//! [`verify_chain`] walks it rather than trusting a directory listing.
//!
//! ## 4. ★ Verify checks more than hashes
//!
//! A hash chain is **tamper-evident, not omission-evident**. It proves nothing
//! was ALTERED; it cannot prove nothing was LEFT OUT — and a level change is
//! legitimate, sanctioned omission. An attacker who lowers the level opens a
//! hole that a hash-only verifier then blesses as perfectly intact.
//!
//! So verification also checks that **every gap is BRACKETED by an always-land
//! marker**. Concretely, today:
//!
//! * two adjacent segments at different levels require a sealed
//!   `log:LevelChange` (or a `log:ConfigChange` naming `key=level`) in one of
//!   them, recording that change — [`Finding::UnbracketedLevelChange`];
//! * entry sequence numbers must be dense within a segment, because
//!   [`Writer::write`](crate::Writer::write) advances the counter only for
//!   entries it actually emits — a level-filtered entry consumes no sequence
//!   number, so a jump means lines were REMOVED, not filtered;
//! * seal coverage must be contiguous from 1, and each seal's range must be the
//!   run of entries its hash actually covers — [`Finding::SealRangeMismatch`];
//! * **nothing follows an orderly end.** The writer ends a segment by writing
//!   `log:ProcessStop` or `log:Rotation` and sealing it at once, so entries past
//!   that marker, or a marker no seal covers, were appended afterwards —
//!   [`Finding::AfterTheEnd`], breaking, where a crashed tail is only noted;
//! * a level bracket must say WHICH change it records (its `from=`/`to=` must
//!   lead from one segment's level to the next) and must sit under a seal — one
//!   in an unsealed tail is committed to nothing.
//!
//! ## ★ What verification does NOT establish
//!
//! **The level is checked as RECORDED, not as AUTHENTIC.** A `log:LevelChange`
//! entry brackets a gap, and the chain proves that entry was not altered after
//! the fact — but nothing here stops whoever holds the writer from lowering the
//! level and honestly recording that they did. A level MAC (`locked` mode) needs
//! a key the application itself cannot hold, which lands on the helper-app work
//! that does not exist yet. Verify says the gap is explained; it does not say the
//! explanation was involuntary.
//!
//! **The chain is unkeyed.** Anyone who can write the files and knows this
//! construction can recompute every hash from an edit forward and write seals
//! that match; what stops that writer is a SIGNATURE, checked somewhere that
//! holds the public key, or an external anchor of the head. Without either, an
//! `OK` means "not altered by anyone who did not recompute the chain".
//!
//! **Signatures are stated, not checked.** A seal's `<alg>:<base64>` token is
//! reported and carried into the graph as `sig:algorithm` + `sig:value`, and
//! checking it is `urn:sign:verify`'s job with the public key — this crate holds
//! no key and resolves none. **An unsigned seal still localizes tampering**,
//! which is why a segment written without a key chains and seals anyway.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::line::{shown, Entry, Header, Line, Prev, Seal, Timestamp};
use crate::vocabulary::{
    Vocabulary, CONFIG_CHANGE_CLASS, LEVEL_CHANGE_CLASS, PROCESS_STOP_CLASS, ROTATION_CLASS,
};

/// `log:successor` — the forward link a rotation marker writes.
const LOG_SUCCESSOR: &str = "https://ikigai-rs.dev/ns/log#successor";

/// The digest algorithm every hash in this module is tagged with.
///
/// Taken from `ikigai-sign`, not copied: the two crates write `sig:contentHash`
/// with the same predicate, so writing two lexical forms of one value would mean
/// they never join in a query — a silent failure rather than a loud one. That
/// export exists for exactly this consumer.
pub const HASH_ALGORITHM: &str = ikigai_sign::HASH_ALG_SHA256;

/// The lowercase hex of a SHA-256 digest, tagged with its algorithm.
///
/// Tagged at every boundary, never bare: a bare hex string is a permanent,
/// unrecoverable commitment to one hash function, and a verifier years later can
/// only guess what produced it.
///
/// ```
/// # use ikigai_log::chain::tagged;
/// // The shape is the contract: `sha256:` then 64 lowercase hex digits, and
/// // this is the literal that lands in `sig:contentHash` and on a `#seal` line.
/// let hash = tagged(b"abc");
/// assert_eq!(
///     hash,
///     "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
/// );
/// ```
pub fn tagged(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("{HASH_ALGORITHM}:{}", hex(&digest))
}

/// Lowercase hex, two digits a byte: this crate's one encoder.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

// =====================================================================================
// The chain
// =====================================================================================

/// The running hash of a segment: h₀ from the header, advanced once per entry.
///
/// Held by the writer as it appends and rebuilt by the verifier as it reads, from
/// the same two functions — so "the writer and the verifier agree" is not a
/// discipline, it is the same code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    head: String,
}

impl Chain {
    /// h₀: the chain rooted at a header. The header carries `@prev`, so the
    /// predecessor's final seal is bound into every hash that follows.
    pub fn open(header: &Header) -> Chain {
        // A header that will not render cannot have been written, so the fallback
        // is unreachable from a writer; a verifier reaching it hashes the token
        // that says so rather than panicking inside a log reader.
        let canonical = header
            .render()
            .unwrap_or_else(|e| format!("unrenderable header: {e}"));
        Chain {
            head: tagged(canonical.as_bytes()),
        }
    }

    /// hᵢ = sha256(hᵢ₋₁ ‖ "\n" ‖ line). `line` is the entry line exactly as it
    /// appears, with no trailing newline — so whitespace tampering inside a line
    /// is caught along with everything else.
    ///
    /// The step is spelled out here because a verifier in another language has to
    /// reproduce it exactly, and prose about a hash construction is the kind of
    /// documentation that drifts:
    ///
    /// ```
    /// # use ikigai_log::chain::tagged;
    /// # let head = tagged(b"whatever the header was");
    /// # let line = "2026-08-23T09:14:22.031Z log:Message urn:x seq=1";
    /// // What `Chain::advance` computes, written out:
    /// let next = tagged(format!("{head}\n{line}").as_bytes());
    /// # let mut chain = ikigai_log::chain::Chain::from_head(head);
    /// # chain.advance(line);
    /// # assert_eq!(chain.head(), next);
    /// ```
    pub fn advance(&mut self, line: &str) {
        let mut buffer = String::with_capacity(self.head.len() + 1 + line.len());
        buffer.push_str(&self.head);
        buffer.push('\n');
        buffer.push_str(line);
        self.head = tagged(buffer.as_bytes());
    }

    /// The chain hash after the last entry folded in, tagged.
    pub fn head(&self) -> &str {
        &self.head
    }

    /// A chain resumed at a head someone else computed — for a verifier written
    /// against this construction, and for the doctest above that spells the step
    /// out longhand.
    pub fn from_head(head: String) -> Chain {
        Chain { head }
    }
}

// =====================================================================================
// Signing
// =====================================================================================

/// What signs a seal.
///
/// The seam is a trait rather than a key, because **keys resolve as resources**:
/// a host wires this to `urn:sign:sign` over `key=urn:file:…` today and
/// `key=urn:secret:…` or a Secure Enclave slot tomorrow, and nothing in this
/// crate changes. This crate holds no key material and performs no cryptography
/// beyond SHA-256.
///
/// What is signed is the **ASCII bytes of the tagged chain hash** (`sha256:…`),
/// which is what a verifier reconstructs. So the host-side composition is
/// literally `urn:sign:sign in={the tagged hash} key={the key}`, and the check is
/// `urn:sign:verify in={the tagged hash} sig={the graph} key={the public key}`.
pub trait SealSigner: Send {
    /// The algorithm id, spelled as `ikigai-sign`'s `sig:algorithm` spells it —
    /// `Ed25519` or `ES256`.
    fn algorithm(&self) -> &str;

    /// Sign the tagged chain hash, returning the base64 signature.
    ///
    /// `None` is not an error: an unsigned seal still localizes tampering, so a
    /// signer that cannot reach its key right now yields a seal that chains and
    /// does not attest.
    fn sign(&self, tagged_hash: &str) -> Option<String>;
}

/// The `#seal` token for a signature: `{algorithm}:{base64}`.
pub(crate) fn signature_token(signer: &dyn SealSigner, tagged_hash: &str) -> Option<String> {
    signer
        .sign(tagged_hash)
        .map(|value| format!("{}:{value}", signer.algorithm()))
}

/// Split a `#seal` signature token back into `(algorithm, base64)`.
///
/// An untagged token is not guessed at: it has no algorithm, and inventing one
/// would make the tag decorative.
///
/// ```
/// # use ikigai_log::chain::split_signature;
/// // The `#seal` line's fourth column, and the shape the graph face splits into
/// // `sig:algorithm` + `sig:value`.
/// assert_eq!(split_signature("Ed25519:MEUCIQD"), Some(("Ed25519", "MEUCIQD")));
/// assert_eq!(split_signature("MEUCIQD"), None);
/// ```
pub fn split_signature(token: &str) -> Option<(&str, &str)> {
    let (algorithm, value) = token.split_once(':')?;
    (!algorithm.is_empty() && !value.is_empty()).then_some((algorithm, value))
}

// =====================================================================================
// Policy
// =====================================================================================

/// When a checkpoint lands: every N entries **or** every T milliseconds,
/// whichever comes first.
///
/// Both bounds, always. N alone leaves a log that is merely quiet unsealed
/// indefinitely, and the unsealed tail is the part an attacker can rewrite for
/// free; T alone would seal a busy log far too rarely to localize anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealPolicy {
    /// Seal once this many entries have accumulated since the last seal.
    pub every_entries: u64,
    /// Seal once this many milliseconds have passed since the last seal — judged
    /// when an entry is written, since a process writing nothing has nothing new
    /// to commit.
    pub every_millis: u64,
}

impl Default for SealPolicy {
    /// 1,000 entries or 60 seconds.
    ///
    /// A seal is one short line and one already-computed hash, so the cost is the
    /// line; 1,000 entries keeps that under a tenth of a percent of a segment's
    /// bytes, and 60 seconds bounds the rewritable tail of a quiet log at a
    /// minute of entries rather than at a day of them.
    fn default() -> SealPolicy {
        SealPolicy {
            every_entries: 1_000,
            every_millis: 60_000,
        }
    }
}

impl SealPolicy {
    /// Never seal on its own — for a caller that seals explicitly. Close and
    /// rotate still seal, because an unsealed segment cannot be chained from at
    /// anything better than its header.
    pub fn manual() -> SealPolicy {
        SealPolicy {
            every_entries: u64::MAX,
            every_millis: u64::MAX,
        }
    }

    fn due(&self, since_seal: u64, elapsed_millis: u64) -> bool {
        since_seal >= self.every_entries || elapsed_millis >= self.every_millis
    }
}

/// When a segment rolls over. Both bounds are optional and both are on by
/// default; `None` disables that trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationPolicy {
    /// Rotate once the open segment holds this many entries.
    pub max_entries: Option<u64>,
    /// Rotate once the open segment is this old.
    pub max_age_millis: Option<u64>,
}

impl Default for RotationPolicy {
    /// 100,000 entries or 24 hours.
    ///
    /// The day bound is the one that matters for reading: a segment is the unit
    /// a query names and the unit that caches, so "yesterday's log" should be one
    /// IRI. The entry bound is the guard against a burst turning that day into a
    /// file nothing wants to transrept.
    fn default() -> RotationPolicy {
        RotationPolicy {
            max_entries: Some(100_000),
            max_age_millis: Some(24 * 60 * 60 * 1_000),
        }
    }
}

impl RotationPolicy {
    /// Never rotate on its own — rotation stays an explicit act.
    pub fn manual() -> RotationPolicy {
        RotationPolicy {
            max_entries: None,
            max_age_millis: None,
        }
    }

    pub(crate) fn due(&self, entries: u64, age_millis: u64) -> bool {
        self.max_entries.is_some_and(|max| entries >= max)
            || self.max_age_millis.is_some_and(|max| age_millis >= max)
    }
}

// =====================================================================================
// Findings
// =====================================================================================

/// One thing verification found. Every variant names the range it is about,
/// because localization IS the product: "this segment is broken" is not an
/// answer, "between sequence 2001 and 3000 of this segment" is.
///
/// `#[non_exhaustive]` because what verify checks grows with what audits find,
/// and a new check should not be a breaking change for every exhaustive `match`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Finding {
    /// The segment's bytes do not parse as a segment.
    Malformed {
        /// The 1-based line the parser stopped on.
        line: usize,
        /// What was wrong with it.
        detail: String,
    },
    /// A seal states a chain hash that recomputation does not agree with.
    /// **This is the localization claim**: the alteration is inside this range.
    SealMismatch {
        /// First sequence the seal covers.
        first: u64,
        /// Last sequence the seal covers.
        last: u64,
        /// What the seal line says.
        stated: String,
        /// What the entries actually hash to.
        recomputed: String,
    },
    /// A seal states a range the entries do not support: its hash is the chain at
    /// sequence `covered` — the last entry before the seal line — but its range
    /// says `first`-`last`.
    ///
    /// ★ The range is not signed and is not an input to any hash, so on its own it
    /// is a number anyone can edit. It is bound to the evidence THROUGH the
    /// entries: every entry line carries its `seq=`, the line is chained, and the
    /// hash the seal states commits to the line holding `covered`. A range that
    /// disagrees with that line was edited, and an edited range is how a tail gets
    /// hidden (widen `last` and the unsealed entries look sealed).
    SealRangeMismatch {
        /// First sequence the seal claims.
        first: u64,
        /// Last sequence the seal claims.
        last: u64,
        /// The sequence its hash actually commits to.
        covered: u64,
    },
    /// Seal coverage is not contiguous — a checkpoint line was removed.
    SealRangeGap {
        /// The last sequence the previous seal covered (0 before the first).
        after: u64,
        /// The first sequence the next seal claims.
        next_first: u64,
    },
    /// Entry sequence numbers jump. Emission advances the counter only for
    /// entries that are actually written, so a level-filtered entry consumes no
    /// number and a jump means lines were REMOVED.
    SequenceGap {
        /// The last sequence seen.
        after: u64,
        /// The next one found.
        next: u64,
    },
    /// `@prev` does not name the predecessor's final seal. **This is the
    /// rotation seam**: a forged replacement segment fails exactly here.
    PrevMismatch {
        /// The predecessor this segment follows.
        predecessor: String,
        /// What `@prev` says.
        stated: String,
        /// The predecessor's actual chain head.
        expected: String,
    },
    /// The segment claims to start a chain, but a predecessor exists for this
    /// instance. A genesis claim on a log that is not new is a claim someone can
    /// check, which is why it is written explicitly rather than left absent.
    UnexpectedGenesis {
        /// The predecessor it should have chained from.
        predecessor: String,
    },
    /// A segment's rotation marker names a successor that is not in the chain.
    ///
    /// **This closes the hole `@prev` cannot**: `@prev` catches a segment
    /// replaced or removed from the MIDDLE, because the one after it still
    /// points at what it should have been. Nothing points forward at the LAST
    /// segment, so truncating a chain at its head would otherwise be free — and
    /// the head is the recent past, which is the part worth erasing.
    MissingSuccessor {
        /// The segment whose rotation named it.
        after: String,
        /// The successor that is not here.
        successor: String,
    },
    /// A failed link check that an unreadable, oversized header could explain.
    LinkUnverifiable {
        /// What did not match.
        link: String,
        /// Files whose headers exceeded the verification bound.
        oversized_headers: std::sync::Arc<[String]>,
    },
    /// The segment's file could not be read at all — permission, a failed read,
    /// gone between the listing and the open — so nothing in it was checked.
    ///
    /// **Could not check, not breaking** (ledger #4924): no byte was read, so no
    /// digest was compared and nothing was found altered. It is not OK either:
    /// the segment reports `UNCHECKED`, and [`SegmentReport::ok`] is false. A
    /// file whose bytes were read and are wrong is [`Finding::Malformed`] and
    /// breaking; only a read that failed lands here.
    CouldNotRead {
        /// What the operating system said, with the path.
        detail: String,
    },
    /// A failed link check that a segment file which could not be read could
    /// explain: the segment that belongs at the link may be that file. **Could
    /// not check, not breaking**, for the reason [`Finding::CouldNotRead`] is
    /// not: the link was never compared with the file that may complete it.
    LinkUnchecked {
        /// What did not match.
        link: String,
        /// Files that could not be read.
        unread: std::sync::Arc<[String]>,
    },
    /// Two adjacent segments ran at different levels and no SEALED entry in
    /// either records that change. **The omission check**: the chain would
    /// otherwise bless the hole as perfectly intact.
    ///
    /// A bracket counts only when its `from=`/`to=` lead from the earlier
    /// segment's level to the later one's (a run of recorded changes may get
    /// there in several steps), and only when a seal covers it: a bracket in an
    /// unsealed tail is committed to nothing and could have been appended by
    /// anyone.
    UnbracketedLevelChange {
        /// The earlier segment.
        from_segment: String,
        /// Its level.
        from: String,
        /// The later segment.
        to_segment: String,
        /// Its level.
        to: String,
    },
    /// The segment ended in an orderly way — a `log:ProcessStop` or `log:Rotation`
    /// at sequence `ended_at` — and yet sequences `from`-`to` sit past its end or
    /// past its final seal.
    ///
    /// **Breaking, because the writer cannot produce it.** An orderly end writes
    /// its marker, seals it at once, and writes nothing after: [`Writer::close`]
    /// and [`Writer::rotate_out`] both end that way. So entries after an end
    /// marker, or an end marker no seal covers, were appended afterwards. The one
    /// honest path to the second shape is a seal that failed to write (a full
    /// disk at the last line), and that is reported here too: a file alone cannot
    /// tell that apart from a forged ending, and the forged ending is the one a
    /// tamperer reaches for, because it is what makes a segment read as finished.
    ///
    /// [`Writer::close`]: crate::Writer::close
    /// [`Writer::rotate_out`]: crate::Writer::rotate_out
    AfterTheEnd {
        /// The sequence of the first end marker.
        ended_at: u64,
        /// First sequence past the end or past the final seal.
        from: u64,
        /// Last such sequence.
        to: u64,
    },
    /// The segment has no orderly end and its writer's state is unknown.
    UnmarkedEnd {
        /// The class of the last entry, when there was one.
        last_class: Option<String>,
    },
    /// This process holds the segment open for writing.
    OpenEnd,
    /// A later segment links to this unmarked segment's head.
    CrashedEnd {
        /// The class of the last entry, when there was one.
        last_class: Option<String>,
    },
    /// Entries past the final seal are committed to no checkpoint, so nothing
    /// carries them across the rotation boundary. **Noted, not breaking**: an
    /// orderly close or rotation always seals, so this only ever describes a
    /// crashed tail.
    UnsealedTail {
        /// First uncommitted sequence.
        from: u64,
        /// Last uncommitted sequence.
        to: u64,
    },
    /// The verifier was told the chain's head (a seal hash published somewhere
    /// the operator does not solely control) and no seal in the chain states
    /// it. **Breaking**: every link may hold and the chain still be a PREFIX of
    /// the one that was published, cut back to before its head (ledger #4510).
    /// A hash chain cannot tell a cut apart from a rewrite before the head, so
    /// the finding names both.
    ExpectedHeadMissing {
        /// The head the verifier expected to reach.
        head: String,
    },
    /// The verifier was told how many entries the chain holds and it holds
    /// fewer. **Breaking**, for the same reason as
    /// [`Finding::ExpectedHeadMissing`]: a valid prefix passes every link.
    ShortOfExpectedLength {
        /// The entries the verifier was told the chain holds.
        expected: u64,
        /// The entries the walk found.
        found: u64,
    },
}

impl Finding {
    /// Whether this finding means the record cannot be trusted, as opposed to
    /// describing something the record honestly says about itself.
    ///
    /// The split is deliberate and it is the difference between a verifier that
    /// gets read and one that gets ignored: a daemon that was killed leaves an
    /// unmarked end on every restart, and a tool that called that "BROKEN" would
    /// train its operator to disregard the word.
    ///
    /// A finding that something could not be checked is not breaking either —
    /// see [`Finding::is_unchecked`] — but unlike a noted one it keeps its
    /// segment from verifying.
    pub fn is_breaking(&self) -> bool {
        !matches!(
            self,
            Finding::UnmarkedEnd { .. }
                | Finding::OpenEnd
                | Finding::CrashedEnd { .. }
                | Finding::UnsealedTail { .. }
                | Finding::CouldNotRead { .. }
                | Finding::LinkUnchecked { .. }
        )
    }

    /// Whether this finding says something could not be checked — a file that
    /// could not be read, or a link that runs through one — rather than that
    /// something was found wrong (ledger #4924). An unreachable source is not
    /// tampering and is never reported as a mismatch; it is not verified either.
    pub fn is_unchecked(&self) -> bool {
        matches!(
            self,
            Finding::CouldNotRead { .. } | Finding::LinkUnchecked { .. }
        )
    }

    /// The word a report line puts before this finding: `BROKEN`, `unchecked`
    /// or `noted`.
    pub fn verdict(&self) -> &'static str {
        if self.is_breaking() {
            "BROKEN"
        } else if self.is_unchecked() {
            "unchecked"
        } else {
            "noted"
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Finding::Malformed { line, detail } => write!(f, "line {line}: {}", shown(detail)),
            Finding::SealMismatch {
                first,
                last,
                stated,
                recomputed,
            } => write!(
                f,
                "seal {first}-{last} states {} but the entries hash to {} — the alteration is \
                 between sequence {first} and {last}",
                shown(stated),
                shown(recomputed)
            ),
            Finding::SealRangeMismatch {
                first,
                last,
                covered,
            } => write!(
                f,
                "seal {first}-{last} states a range its hash does not cover: the hash is the \
                 chain at sequence {covered} — the range was edited"
            ),
            Finding::AfterTheEnd { ended_at, from, to } => write!(
                f,
                "the segment ended at sequence {ended_at}, yet sequences {from}-{to} lie past \
                 that end or its final seal: an orderly end is sealed at once and nothing \
                 follows it, so these were appended afterwards"
            ),
            Finding::SealRangeGap { after, next_first } => write!(
                f,
                "seal coverage jumps from {after} to {next_first}: a checkpoint line is missing"
            ),
            Finding::SequenceGap { after, next } => write!(
                f,
                "sequence jumps from {after} to {next}: entries were removed (filtering \
                 consumes no sequence number)"
            ),
            Finding::PrevMismatch {
                predecessor,
                stated,
                expected,
            } => write!(
                f,
                "@prev is {} but <{}> ends at {}: this segment does not follow the one before it",
                shown(stated),
                shown(predecessor),
                shown(expected)
            ),
            Finding::UnexpectedGenesis { predecessor } => write!(
                f,
                "@prev is genesis, but <{}> precedes this segment: a chain was restarted",
                shown(predecessor)
            ),
            Finding::MissingSuccessor { after, successor } => write!(
                f,
                "<{}> rotated into <{}>, which is not here: the chain was truncated at its head, \
                 where nothing points forward",
                shown(after),
                shown(successor)
            ),
            Finding::LinkUnverifiable {
                link,
                oversized_headers,
            } => {
                write!(f, "the chain link is unverifiable: {} and a segment may be hidden by oversized headers in ", shown(link))?;
                for (i, path) in oversized_headers.iter().enumerate() {
                    if i != 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "<{}>", shown(path))?;
                }
                Ok(())
            }
            Finding::CouldNotRead { detail } => write!(
                f,
                "could not be read, so nothing in it was checked and nothing is said about \
                 whether it was altered: {}",
                shown(detail)
            ),
            Finding::LinkUnchecked { link, unread } => {
                write!(
                    f,
                    "the chain link could not be checked: {}, and the segment that belongs \
                     there may be one that could not be read: ",
                    shown(link)
                )?;
                for (i, path) in unread.iter().enumerate() {
                    if i != 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "<{}>", shown(path))?;
                }
                Ok(())
            }
            Finding::UnbracketedLevelChange {
                from_segment,
                from,
                to_segment,
                to,
            } => write!(
                f,
                "the level went from {} (<{}>) to {} (<{}>) with no sealed log:LevelChange \
                 recording that change: the gap that opened is unexplained",
                shown(from),
                shown(from_segment),
                shown(to),
                shown(to_segment)
            ),
            Finding::UnmarkedEnd { last_class } => match last_class {
                Some(class) => write!(
                    f,
                    "ends on {}, not an orderly stop or a rotation: its process died or is still writing",
                    shown(class)
                ),
                None => f.write_str("has no entries at all"),
            },
            Finding::OpenEnd => f.write_str("is open: this process is writing it"),
            Finding::CrashedEnd { last_class } => match last_class {
                Some(class) => write!(f, "ends on {}, not an orderly stop or a rotation: the process died", shown(class)),
                None => f.write_str("has no entries at all"),
            },
            Finding::UnsealedTail { from, to } => write!(
                f,
                "sequences {from}-{to} are past the final seal and committed to no checkpoint"
            ),
            Finding::ExpectedHeadMissing { head } => write!(
                f,
                "no seal in this chain states its expected head {}: the chain ends before \
                 it, or was rewritten before it",
                shown(head)
            ),
            Finding::ShortOfExpectedLength { expected, found } => write!(
                f,
                "the chain holds {found} {} but {expected} {} expected: it ends before its \
                 expected head, so entries were removed from its end",
                if *found == 1 { "entry" } else { "entries" },
                if *expected == 1 { "was" } else { "were" },
            ),
        }
    }
}

// =====================================================================================
// Reports
// =====================================================================================

/// What verification found in one segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentReport {
    /// The segment's own IRI, from its `@name`.
    pub name: String,
    /// The instance that wrote it.
    pub instance: String,
    /// The one level it ran at.
    pub level: String,
    /// What it chains from.
    pub prev: Prev,
    /// Its chain head — the last seal's hash, or h₀ when it never sealed. This is
    /// what a successor's `@prev` must name.
    pub head: String,
    /// How many entries it holds.
    pub entries: u64,
    /// How many seals it holds.
    pub seals: usize,
    /// The hash every seal states, in the order written, so a head published
    /// elsewhere can be looked for anywhere in the chain, not only at its end
    /// (a chain that grew past a published head still reaches it).
    pub seal_hashes: Vec<String>,
    /// The algorithms its seals were signed with, in order of first appearance.
    pub signed_with: Vec<String>,
    /// The successor its rotation marker named, when it ended in one. The only
    /// FORWARD link in the chain, and the only thing that can notice a chain
    /// truncated at its head.
    pub successor: Option<String>,
    /// The level changes this segment RECORDS under a seal, as `(from, to)`
    /// absolute level IRIs, in the order they were written — the always-land
    /// markers that bracket the gap a change opens. Carried on the report rather
    /// than checked inline because the check spans two segments: the config
    /// write lands its entry in whatever segment was open at the time and the
    /// change takes effect at the next one, while a writer opening at a level
    /// its predecessor did not run at records the change in the NEW segment, so
    /// either end may hold the bracket.
    ///
    /// Only sealed brackets are here. One in an unsealed tail is committed to no
    /// checkpoint, and trusting it would let anyone explain a gap by appending a
    /// line.
    pub level_changes: Vec<(String, String)>,
    /// Everything found.
    pub findings: Vec<Finding>,
}

impl SegmentReport {
    /// Whether this segment records any sealed level change.
    pub fn records_level_change(&self) -> bool {
        !self.level_changes.is_empty()
    }

    /// Whether these bytes had no readable header at all — so nothing about the
    /// segment but the finding that says so is known.
    pub fn is_unreadable(&self) -> bool {
        self.instance.is_empty() && self.level.is_empty()
    }

    /// Whether the segment verified — no BREAKING finding, and nothing that
    /// could not be checked. See [`Finding::is_breaking`] for why that is not
    /// "no findings", and [`Finding::is_unchecked`] for why a file that could
    /// not be read is neither verified nor broken.
    pub fn ok(&self) -> bool {
        !self.is_broken() && !self.is_unchecked()
    }

    /// Whether the segment carries a BREAKING finding: something was found
    /// wrong, as opposed to not checked.
    pub fn is_broken(&self) -> bool {
        self.findings.iter().any(Finding::is_breaking)
    }

    /// Whether the segment is not broken but something about it could not be
    /// checked: its file could not be read, or a link runs through a file that
    /// could not be.
    pub fn is_unchecked(&self) -> bool {
        !self.is_broken() && self.findings.iter().any(Finding::is_unchecked)
    }

    /// The findings as lines, each prefixed `BROKEN`, `unchecked` or `noted`.
    pub fn render_findings(&self) -> String {
        self.findings
            .iter()
            .map(|finding| format!("{} {finding}\n", finding.verdict()))
            .collect()
    }
}

/// What verification found across a chain of segments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainReport {
    /// One report per segment, in chain order.
    pub segments: Vec<SegmentReport>,
    /// The head this chain was checked against, when the verifier was given
    /// one. `None` is link verification alone, which passes any valid prefix.
    pub expected: Option<ExpectedHead>,
    /// What checking the chain against [`ChainReport::expected`] found. Every
    /// finding here is about the chain as a whole, so it sits under no segment.
    pub findings: Vec<Finding>,
}

/// The head a chain must reach, learned from somewhere other than the chain:
/// a signed checkpoint published where the operator does not solely control
/// it, or a length someone stated. Link verification alone passes any valid
/// PREFIX of a chain (ledger #4510); checking against this is what refuses one.
///
/// Either part may be given, or both. A chain that grew past the head still
/// reaches it: the head is looked for in every seal, and the length is a floor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExpectedHead {
    /// A seal hash (`sha256:…`) some seal in the chain must state.
    pub head: Option<String>,
    /// The fewest entries the chain's segments must hold between them.
    ///
    /// Counted over the segments walked, so after retention drops old segments
    /// a stated length no longer fits; state the head instead.
    pub entries: Option<u64>,
}

impl ExpectedHead {
    /// Expect a seal stating `head`.
    pub fn seal(head: impl Into<String>) -> ExpectedHead {
        ExpectedHead {
            head: Some(head.into()),
            entries: None,
        }
    }

    /// Expect at least `entries` entries.
    pub fn entries(entries: u64) -> ExpectedHead {
        ExpectedHead {
            head: None,
            entries: Some(entries),
        }
    }

    /// Also expect at least `entries` entries.
    pub fn with_entries(mut self, entries: u64) -> ExpectedHead {
        self.entries = Some(entries);
        self
    }

    /// Whether this expects nothing at all.
    pub fn is_empty(&self) -> bool {
        self.head.is_none() && self.entries.is_none()
    }
}

impl ChainReport {
    /// Whether every segment verified, and the chain reached its expected head.
    pub fn ok(&self) -> bool {
        self.segments.iter().all(SegmentReport::ok)
            && !self.findings.iter().any(Finding::is_breaking)
    }

    /// Check this walked chain against `expected`, recording what it finds in
    /// [`ChainReport::findings`]. The walk must be one whole chain, oldest
    /// first: a head is looked for in every seal of every segment.
    pub fn check_expected(&mut self, expected: &ExpectedHead) {
        if let Some(head) = &expected.head {
            let reached = self
                .segments
                .iter()
                .any(|s| s.seal_hashes.iter().any(|h| h == head));
            if !reached {
                self.findings
                    .push(Finding::ExpectedHeadMissing { head: head.clone() });
            }
        }
        if let Some(wanted) = expected.entries {
            let found: u64 = self.segments.iter().map(|s| s.entries).sum();
            if found < wanted {
                self.findings.push(Finding::ShortOfExpectedLength {
                    expected: wanted,
                    found,
                });
            }
        }
        self.expected = Some(expected.clone());
    }

    /// How many segments carry a breaking finding.
    pub fn broken(&self) -> usize {
        self.segments.iter().filter(|s| s.is_broken()).count()
    }

    /// How many segments are not broken but could not be checked (ledger
    /// #4924): counted apart from [`ChainReport::broken`], because a file that
    /// could not be read is not a file that was found altered.
    pub fn unchecked(&self) -> usize {
        self.segments.iter().filter(|s| s.is_unchecked()).count()
    }

    /// The greppable report: one `segment <iri> OK|BROKEN|UNCHECKED …` line per
    /// segment, each finding indented beneath the segment it belongs to, and a
    /// total.
    ///
    /// Shaped for `grep`, like everything else in this crate: `grep '^segment'`
    /// is the summary and `grep BROKEN` is the alarm. `UNCHECKED` is a file
    /// that could not be read, or a link that runs through one (ledger #4924):
    /// not verified, and not called altered either, so it never matches the
    /// alarm. The total then adds `, N could not be checked`.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for report in &self.segments {
            if report.is_unreadable() {
                // No header, so no level, instance, chain link or head to state
                // — and stating defaults for them would read as facts.
                // Bytes that were read and are not a segment are damage; a
                // file that could not be read was not checked at all.
                out.push_str(&format!(
                    "segment {} {}\n",
                    shown(&report.name),
                    if report.is_unchecked()
                        && report
                            .findings
                            .iter()
                            .any(|f| matches!(f, Finding::CouldNotRead { .. }))
                    {
                        "UNCHECKED could not be read"
                    } else {
                        "BROKEN unreadable"
                    }
                ));
                for line in report.render_findings().lines() {
                    out.push_str(&format!("  {line}\n"));
                }
                continue;
            }
            out.push_str(&format!(
                "segment {} {} entries={} seals={} level={} prev={}",
                shown(&report.name),
                if report.is_broken() {
                    "BROKEN"
                } else if report.is_unchecked() {
                    "UNCHECKED"
                } else {
                    "OK"
                },
                report.entries,
                report.seals,
                shown(&report.level),
                shown(match &report.prev {
                    Prev::Genesis => "genesis",
                    Prev::Seal(hash) => hash.as_str(),
                })
            ));
            if report.signed_with.is_empty() {
                // Stated, not omitted: an unsigned seal still localizes tampering,
                // and a reader should not have to infer which guarantee they have.
                out.push_str(" signed=none");
            } else {
                out.push_str(&format!(" signed={}", shown(&report.signed_with.join(","))));
            }
            out.push_str(&format!(" head={}\n", shown(&report.head)));
            for line in report.render_findings().lines() {
                out.push_str(&format!("  {line}\n"));
            }
        }
        if let Some(expected) = &self.expected {
            out.push_str(&format!(
                "expected {}",
                if self.findings.iter().any(Finding::is_breaking) {
                    "BROKEN"
                } else {
                    "OK"
                }
            ));
            if let Some(head) = &expected.head {
                out.push_str(&format!(" head={}", shown(head)));
            }
            if let Some(entries) = expected.entries {
                out.push_str(&format!(" entries={entries}"));
            }
            out.push('\n');
            for finding in &self.findings {
                out.push_str(&format!("  {} {finding}\n", finding.verdict()));
            }
        }
        let unchecked = self.unchecked();
        out.push_str(&format!(
            "verified {} segment(s), {} broken{}{}\n",
            self.segments.len(),
            self.broken(),
            // Only when there are some, so every report that could be read in
            // full keeps the total it always had.
            if unchecked > 0 {
                format!(", {unchecked} could not be checked")
            } else {
                String::new()
            },
            if self.findings.iter().any(Finding::is_breaking) {
                ", expected head not reached"
            } else {
                ""
            }
        ));
        out
    }
}

// =====================================================================================
// Verification
// =====================================================================================

/// A segment's chain head: the hash on its last `#seal`, or h₀ when it has none.
///
/// The one definition of "what a successor's `@prev` must name". A segment with
/// no seal committed nothing beyond its header, and this says exactly that
/// instead of refusing — a crashed predecessor must not make its successor
/// unchainable, or a crash and an erasure would look alike.
pub fn head_of(text: &str) -> Option<String> {
    let (header, offset) = Header::parse(text).ok()?;
    let mut head = Chain::open(&header).head().to_string();
    for raw in text[offset..].lines() {
        if let Ok(Line::Seal(seal)) = Line::parse(raw, &header.prefixes) {
            head = seal.hash;
        }
    }
    Some(head)
}

/// Verify one segment's bytes, optionally against the predecessor it claims.
///
/// `predecessor` is `(its IRI, its chain head)`. Passing `None` verifies the
/// segment in isolation — everything except layer 3, and the report says so by
/// carrying no `PrevMismatch` rather than by asserting a link it could not check.
pub fn verify_segment(
    text: &str,
    vocab: &Vocabulary,
    predecessor: Option<(&str, &str)>,
) -> SegmentReport {
    let (header, offset) = match Header::parse(text) {
        Ok(parsed) => parsed,
        Err(error) => return unreadable(String::new(), error.to_string()),
    };

    let header_lines = text[..offset].lines().count();
    verify_lines(
        header,
        text[offset..]
            .lines()
            .map(|s| Ok::<_, std::convert::Infallible>(s.to_owned())),
        header_lines,
        vocab,
        predecessor,
    )
    .unwrap()
}

/// Verify framed lines without retaining the segment's text.
pub(crate) fn verify_lines<E>(
    header: Header,
    lines: impl Iterator<Item = Result<String, E>>,
    header_lines: usize,
    vocab: &Vocabulary,
    predecessor: Option<(&str, &str)>,
) -> Result<SegmentReport, E> {
    let mut findings = Vec::new();
    let mut chain = Chain::open(&header);
    let mut entries = 0u64;
    let mut seals = 0usize;
    let mut seal_hashes: Vec<String> = Vec::new();
    let mut signed_with: Vec<String> = Vec::new();
    let mut last_seq: Option<u64> = None;
    // The POSITION of the last entry read: its own `seq=`, or its ordinal in a
    // hand-assembled segment that writes none. A seal's range is checked
    // against this, so the range is only ever believed where the chained
    // entries agree with it.
    let mut position = 0u64;
    let mut sealed_through = 0u64;
    let mut head = chain.head().to_string();
    let mut last_class: Option<String> = None;
    // The first orderly end marker, by position. Nothing may follow it.
    let mut ended_at: Option<u64> = None;
    // `(position, from, to)` for every level bracket, sealed or not — which of
    // them a seal covers is only known once the last seal has been read.
    let mut brackets: Vec<(u64, String, String)> = Vec::new();
    let mut successor: Option<String> = None;
    // By PROPERTY, not by column name: `next` is what the built-in vocabulary
    // binds log:successor to, and a module that rebound it is still understood.
    let successor_key = vocab
        .keys()
        .find(|def| def.property == LOG_SUCCESSOR)
        .map(|def| def.key.clone());

    for (index, raw) in lines.enumerate() {
        let raw = raw?;
        let raw = raw.as_str();
        let number = header_lines + index + 1;
        match Line::parse(raw, &header.prefixes) {
            Ok(Line::Entry(entry)) => {
                entries += 1;
                // The chain folds in the line EXACTLY as written — not a
                // re-render of the parsed entry — so whitespace and quoting
                // tampering is caught along with everything else. `lines()` has
                // already taken off the line ending (`\n` or `\r\n`); nothing
                // more is trimmed, because the writer never puts a raw `\r` on
                // a line, so one left at the end is a byte added after the fact
                // and must change the hash (ledger #4359).
                chain.advance(raw);
                check_sequence(&entry, &mut last_seq, &mut findings);
                position = stated_seq(&entry).unwrap_or(entries);
                if let Some((from, to)) = level_bracket(&entry, vocab) {
                    brackets.push((position, from, to));
                }
                let ends = is_an_end(&entry.class, vocab);
                if ends && ended_at.is_none() {
                    ended_at = Some(position);
                }
                successor = successor_key
                    .as_deref()
                    .filter(|_| vocab.is_a(&entry.class, ROTATION_CLASS))
                    .and_then(|key| entry.get(key))
                    .map(str::to_string)
                    // A rotation is the LAST entry of the segment it ends, so a
                    // later entry means this was not one — clear rather than keep.
                    .or(None);
                last_class = Some(entry.class);
            }
            Ok(Line::Seal(seal)) => {
                seals += 1;
                if seal.first != sealed_through + 1 {
                    findings.push(Finding::SealRangeGap {
                        after: sealed_through,
                        next_first: seal.first,
                    });
                }
                // ★ The range, against the entries. The hash commits to the
                // chain at `position` — the last entry before this line — and
                // that entry's line states its own `seq=`, so a range that
                // says anything else was edited after the fact.
                if seal.last != position {
                    findings.push(Finding::SealRangeMismatch {
                        first: seal.first,
                        last: seal.last,
                        covered: position,
                    });
                }
                if seal.hash != chain.head() {
                    findings.push(Finding::SealMismatch {
                        first: seal.first,
                        last: seal.last,
                        stated: seal.hash.clone(),
                        recomputed: chain.head().to_string(),
                    });
                }
                if let Some(token) = &seal.signature {
                    if let Some((algorithm, _)) = split_signature(token) {
                        if !signed_with.iter().any(|a| a == algorithm) {
                            signed_with.push(algorithm.to_string());
                        }
                    }
                }
                // What the seal actually covers, not what it says: everything
                // computed from here on (the unsealed tail, which brackets are
                // trusted) rests on the entries, never on an editable number.
                sealed_through = position;
                seal_hashes.push(seal.hash.clone());
                head = seal.hash;
            }
            Ok(Line::Blank) | Ok(Line::Comment(_)) => {}
            Ok(Line::Directive { name, .. }) => findings.push(Finding::Malformed {
                line: number,
                detail: format!("@{} after the header block", shown(&name)),
            }),
            Err(error) => findings.push(Finding::Malformed {
                line: number,
                detail: error.to_string(),
            }),
        }
    }

    // An orderly end is a stop or a rotation, and it is FINAL: the writer seals
    // it at once and writes nothing after it. That is what makes an ended
    // segment immutable, and therefore cacheable — and it is why anything past
    // the end, or an end no seal covers, is breaking rather than noted.
    match ended_at {
        Some(end) if position > end || position > sealed_through => {
            findings.push(Finding::AfterTheEnd {
                ended_at: end,
                // Whichever comes first: the entry after the end marker, or the
                // first entry no seal covers (which may be the marker itself).
                from: (end + 1).min(sealed_through + 1),
                to: position,
            });
        }
        Some(_) => {}
        None => {
            findings.push(Finding::UnmarkedEnd {
                last_class: last_class.clone(),
            });
            // Entries past the final seal of a segment that never ended: a
            // crash, and a crash is not tampering. Noted.
            if position > sealed_through {
                findings.push(Finding::UnsealedTail {
                    from: sealed_through + 1,
                    to: position,
                });
            }
        }
    }

    let mut report = SegmentReport {
        name: header.name,
        instance: header.instance,
        level: header.level,
        prev: header.prev,
        head,
        entries,
        seals,
        seal_hashes,
        signed_with,
        successor,
        level_changes: brackets
            .into_iter()
            .filter(|(at, _, _)| *at <= sealed_through)
            .map(|(_, from, to)| (from, to))
            .collect(),
        findings,
    };
    if let Some(predecessor) = predecessor {
        check_link(&mut report, predecessor);
    }
    Ok(report)
}

/// Layer 3 for a segment already verified in isolation: its `@prev` against
/// `predecessor`, `(its IRI, its chain head)`. Appends exactly what
/// [`verify_segment`] would have appended had it been given the predecessor,
/// so a walk can verify each segment alone, drop its bytes, and link it later.
/// Bytes with no readable header have no `@prev` to check, and are left alone.
pub(crate) fn check_link(report: &mut SegmentReport, (predecessor, expected): (&str, &str)) {
    if report.is_unreadable() {
        return;
    }
    match &report.prev {
        Prev::Genesis => report.findings.push(Finding::UnexpectedGenesis {
            predecessor: predecessor.to_string(),
        }),
        Prev::Seal(stated) if stated != expected => {
            let stated = stated.clone();
            report.findings.push(Finding::PrevMismatch {
                predecessor: predecessor.to_string(),
                stated,
                expected: expected.to_string(),
            })
        }
        Prev::Seal(_) => {}
    }
}

/// The report for bytes that are not a segment at all — no header to read a
/// name, an instance or a level from. `name` is whatever the caller can call it
/// by (a file path, when it came from a directory).
pub(crate) fn unreadable(name: String, detail: String) -> SegmentReport {
    SegmentReport {
        name,
        instance: String::new(),
        level: String::new(),
        prev: Prev::Genesis,
        head: String::new(),
        entries: 0,
        seals: 0,
        seal_hashes: Vec::new(),
        signed_with: Vec::new(),
        successor: None,
        level_changes: Vec::new(),
        findings: vec![Finding::Malformed { line: 1, detail }],
    }
}

/// The report for a segment file that could not be read at all: nothing in it
/// was checked, and it says so rather than calling it damaged (ledger #4924).
#[cfg(not(target_family = "wasm"))]
pub(crate) fn could_not_read(name: String, detail: String) -> SegmentReport {
    SegmentReport {
        findings: vec![Finding::CouldNotRead { detail }],
        ..unreadable(name, String::new())
    }
}

/// Whether a class ends a segment for good: `log:ProcessStop` or `log:Rotation`,
/// or a module's subclass of either.
pub(crate) fn is_an_end(class: &str, vocab: &Vocabulary) -> bool {
    vocab.is_a(class, PROCESS_STOP_CLASS) || vocab.is_a(class, ROTATION_CLASS)
}

/// An entry's own `seq=`, when it states one that parses.
fn stated_seq(entry: &Entry) -> Option<u64> {
    entry.get("seq").and_then(|s| s.parse::<u64>().ok())
}

/// The level change an entry records, as `(from, to)` absolute IRIs — when it is
/// the always-land marker that brackets one AND it says which change it was.
///
/// A bracket that does not state both ends is not counted: "the level changed"
/// cannot explain a particular gap, and one that is about a different change is
/// exactly how a recorded change used to mask an unrecorded one.
fn level_bracket(entry: &Entry, vocab: &Vocabulary) -> Option<(String, String)> {
    let records = vocab.is_a(&entry.class, LEVEL_CHANGE_CLASS)
        // A module's own config-change class counts when it names the level
        // column — the bracket is the RECORDED fact, not one class name.
        || (vocab.is_a(&entry.class, CONFIG_CHANGE_CLASS) && entry.get("key") == Some("level"));
    if !records {
        return None;
    }
    let from = crate::config::level_iri(entry.get("from")?)?;
    let to = crate::config::level_iri(entry.get("to")?)?;
    Some((from, to))
}

/// Whether the recorded changes lead from `from` to `to`, in any number of steps.
///
/// A path rather than one matching pair, because a segment can record two
/// changes before its successor opens (info → debug, then debug → error), and
/// rather than a replay in order, because the two ends of a boundary record
/// independently: the earlier segment records what an operator asked for and
/// the later one records what it opened at.
fn bracketed(from: &str, to: &str, changes: &[&(String, String)]) -> bool {
    let mut reached = vec![from.to_string()];
    let mut frontier = vec![from.to_string()];
    while let Some(level) = frontier.pop() {
        for (step_from, step_to) in changes.iter().map(|c| (&c.0, &c.1)) {
            if step_from == &level && !reached.contains(step_to) {
                if step_to == to {
                    return true;
                }
                reached.push(step_to.clone());
                frontier.push(step_to.clone());
            }
        }
    }
    false
}

fn check_sequence(entry: &Entry, last_seq: &mut Option<u64>, findings: &mut Vec<Finding>) {
    // Only entries that state a sequence are checked. A hand-assembled segment
    // without `seq=` still transrepts (the transreptor supplies an ordinal), so
    // demanding one here would refuse a file the rest of the crate accepts.
    let Some(seq) = stated_seq(entry) else {
        return;
    };
    if let Some(previous) = *last_seq {
        if seq != previous + 1 {
            findings.push(Finding::SequenceGap {
                after: previous,
                next: seq,
            });
        }
    }
    *last_seq = Some(seq);
}

/// Verify a run of segments as one chain, in the order given.
///
/// Each segment is checked against its predecessor's chain head — which is the
/// whole of layer 3 — and each adjacent pair is checked for an unbracketed level
/// change, which is the whole of the omission check.
///
/// `segments` is `(name, bytes)`, oldest first. Ordering is the caller's: within
/// an instance the segment IRI sorts chronologically, because the stamp is
/// fixed-width UTC. The walk must include the head: a final segment that names
/// an absent successor is reported as a truncated chain.
pub fn verify_chain(segments: &[(String, String)], vocab: &Vocabulary) -> ChainReport {
    verify_chain_walk(segments, vocab, WalkExtent::WholeChain)
}

/// [`verify_chain`], then check that the chain reaches `expected`.
///
/// ★ **Link verification alone passes any valid prefix** (ledger #4510). A
/// chain cut back to an earlier seal has every link intact, and its missing
/// tail reads as a crash, which is `noted`. Only a head held outside the chain,
/// a signed checkpoint published elsewhere or a stated length, can say it
/// ends too soon; this refuses it, as [`Finding::ExpectedHeadMissing`] or
/// [`Finding::ShortOfExpectedLength`].
pub fn verify_chain_to(
    segments: &[(String, String)],
    vocab: &Vocabulary,
    expected: &ExpectedHead,
) -> ChainReport {
    let mut report = verify_chain(segments, vocab);
    report.check_expected(expected);
    report
}

/// Whether the walk reaches the chain's head or ends at a rotation boundary.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WalkExtent {
    WholeChain,
    /// The final segment's successor is intentionally outside this walk.
    #[cfg(not(target_family = "wasm"))] // Only file rotation verifies a window.
    Window,
}

pub(crate) fn verify_chain_walk(
    segments: &[(String, String)],
    vocab: &Vocabulary,
    extent: WalkExtent,
) -> ChainReport {
    let mut walk = ChainWalk::default();
    for (_, text) in segments {
        walk.push(verify_segment(text, vocab, None));
    }
    walk.finish(extent)
}

/// A chain walked one segment at a time: each segment is verified ALONE, its
/// bytes dropped, and its report linked here to the report before it. What
/// crosses a rotation is only what the previous REPORT carries (its name,
/// head, level, recorded level changes and named successor), so a walk over
/// any number of segments holds one segment's bytes at once.
#[derive(Default)]
pub(crate) struct ChainWalk {
    reports: Vec<SegmentReport>,
}

impl ChainWalk {
    /// Link `report`, verified in isolation, to the segment walked before it.
    pub(crate) fn push(&mut self, report: SegmentReport) {
        self.push_with_link(report, true);
    }

    pub(crate) fn push_with_link(&mut self, mut report: SegmentReport, link: bool) {
        if link {
            if let Some(previous) = self.reports.last() {
                check_link(&mut report, (&previous.name, &previous.head));
            }
            if let Some(previous) = self.reports.last_mut() {
                link_adjacent(previous, &mut report);
            }
        }
        self.reports.push(report);
    }

    /// The report, with a final segment that names an absent successor
    /// reported as a truncated chain when the walk reached the head.
    pub(crate) fn finish(mut self, extent: WalkExtent) -> ChainReport {
        if extent == WalkExtent::WholeChain {
            if let Some(last) = self.reports.last_mut() {
                missing_successor(last, None);
            }
        }
        ChainReport {
            segments: self.reports,
            ..ChainReport::default()
        }
    }
}

/// The checks between two adjacent segments beyond `@prev`: the level bracket
/// (on `report`) and the rotation's named successor (on `previous`).
pub(crate) fn link_adjacent(previous: &mut SegmentReport, report: &mut SegmentReport) {
    if matches!(&report.prev, Prev::Seal(hash) if hash == &previous.head) {
        mark_crashed_end(previous);
    }

    // The bracket for a level change may be recorded in EITHER segment: the
    // config write lands its entry in whatever segment was open at the time,
    // and the change takes effect at the next one. It must name THIS change.
    let changes: Vec<&(String, String)> = previous
        .level_changes
        .iter()
        .chain(report.level_changes.iter())
        .collect();
    if previous.level != report.level && !bracketed(&previous.level, &report.level, &changes) {
        report.findings.push(Finding::UnbracketedLevelChange {
            from_segment: previous.name.clone(),
            from: previous.level.clone(),
            to_segment: report.name.clone(),
            to: report.level.clone(),
        });
    }
    // A rotation named where it went. If the successor is not the segment
    // that follows, the chain was cut — and this is the only check that can
    // see a chain truncated at its HEAD, since nothing else points forward.
    missing_successor(previous, Some(&report.name));
}

/// A successor naming this head establishes that the unmarked segment ended.
pub(crate) fn mark_crashed_end(report: &mut SegmentReport) {
    for finding in &mut report.findings {
        if let Finding::UnmarkedEnd { last_class } = finding {
            *finding = Finding::CrashedEnd {
                last_class: last_class.take(),
            };
        }
    }
}

/// Report `report`'s named successor as missing unless it is `next`.
pub(crate) fn missing_successor(report: &mut SegmentReport, next: Option<&str>) {
    if let Some(named) = report.successor.clone() {
        if Some(named.as_str()) != next {
            report.findings.push(Finding::MissingSuccessor {
                after: report.name.clone(),
                successor: named,
            });
        }
    }
}

/// Whether a writer holding these counters owes a seal.
pub(crate) fn seal_due(
    policy: &SealPolicy,
    seq: u64,
    sealed_through: u64,
    now: Timestamp,
    last_seal_at: Timestamp,
) -> bool {
    seq > sealed_through
        && policy.due(
            seq - sealed_through,
            now.as_millis().saturating_sub(last_seal_at.as_millis()),
        )
}

/// Build a [`Seal`] over the range `sealed_through+1..=seq` at `head`.
pub(crate) fn seal_for(
    sealed_through: u64,
    seq: u64,
    head: &str,
    signer: Option<&dyn SealSigner>,
) -> Seal {
    Seal {
        first: sealed_through + 1,
        last: seq,
        hash: head.to_string(),
        signature: signer.and_then(|signer| signature_token(signer, head)),
    }
}
