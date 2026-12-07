//! Memory lifecycle (Issue #78, ADR-048): supersession, archive, deterministic dedup keys.
//!
//! A memory is *active* unless it was superseded (`superseded_by` names the memory that replaces
//! it) or archived. Recall only ever sees active memories.
//!
//! # The supersession trust rule
//!
//! An [`TrustTaint::UntrustedExternal`] memory (an email, a webhook, a dropped file) must never
//! hide a [`TrustTaint::TrustedUser`] one: otherwise a single crafted message could make the
//! assistant "forget" what the user told it. The store only marks a memory superseded through a
//! [`SupersessionWitness`], and that witness can only be built from two trust-branded
//! [`MemoryRef`]s whose levels implement [`MaySupersede`]. `Untrusted` does not implement
//! `MaySupersede<Trusted>`, so the forbidden pair does not compile:
//!
//! ```compile_fail
//! use core_types::lifecycle::{ClassifiedMemory, SupersessionWitness};
//! use core_types::TrustTaint;
//! use uuid::Uuid;
//!
//! let (ClassifiedMemory::Untrusted(successor), ClassifiedMemory::Trusted(predecessor)) = (
//!     ClassifiedMemory::classify(Uuid::new_v4(), TrustTaint::UntrustedExternal),
//!     ClassifiedMemory::classify(Uuid::new_v4(), TrustTaint::TrustedUser),
//! ) else {
//!     unreachable!()
//! };
//! // error[E0277]: `Untrusted: MaySupersede<Trusted>` is not satisfied
//! let _ = SupersessionWitness::new(&successor, &predecessor);
//! ```
//!
//! The allowed pairs do compile:
//!
//! ```
//! use core_types::lifecycle::{ClassifiedMemory, SupersessionWitness};
//! use core_types::TrustTaint;
//! use uuid::Uuid;
//!
//! let (ClassifiedMemory::Trusted(successor), ClassifiedMemory::Untrusted(predecessor)) = (
//!     ClassifiedMemory::classify(Uuid::new_v4(), TrustTaint::TrustedUser),
//!     ClassifiedMemory::classify(Uuid::new_v4(), TrustTaint::UntrustedExternal),
//! ) else {
//!     unreachable!()
//! };
//! assert!(SupersessionWitness::new(&successor, &predecessor).is_ok());
//! ```
//!
//! A branded reference cannot be made by hand, so an untrusted memory cannot be relabelled:
//!
//! ```compile_fail
//! use core_types::lifecycle::{MemoryRef, Trusted};
//! let _forged: MemoryRef<Trusted> = MemoryRef { id: uuid::Uuid::nil(), level: std::marker::PhantomData };
//! ```
//!
//! ```compile_fail
//! // Nor converted from one level to the other.
//! use core_types::lifecycle::{ClassifiedMemory, MemoryRef, Trusted, Untrusted};
//! fn launder(r: MemoryRef<Untrusted>) -> MemoryRef<Trusted> { r.into() }
//! ```
//!
//! The witness itself cannot be built by hand, deserialized from client input, or copied:
//!
//! ```compile_fail
//! let _ = core_types::lifecycle::SupersessionWitness {
//!     successor: uuid::Uuid::nil(),
//!     predecessor: uuid::Uuid::nil(),
//!     successor_trust: core_types::TrustTaint::UntrustedExternal,
//!     predecessor_trust: core_types::TrustTaint::TrustedUser,
//! };
//! ```
//!
//! ```compile_fail
//! fn needs<T: serde::de::DeserializeOwned>() {}
//! needs::<core_types::lifecycle::SupersessionWitness>();
//! ```
//!
//! ```compile_fail
//! fn needs<T: Clone>() {}
//! needs::<core_types::lifecycle::SupersessionWitness>();
//! ```
//!
//! Classification takes the trust the caller read; `SqliteStore` classifies only rows it has just
//! read inside the same write transaction, re-checks the pair before writing, and a SQLite trigger
//! refuses the forbidden pair as a last line (defense in depth).

use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::privacy::TrustTaint;

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Trusted {}
    impl Sealed for super::Untrusted {}
}

/// A type-level trust level. Sealed: only [`Trusted`] and [`Untrusted`] exist.
pub trait TrustLevel: sealed::Sealed {
    const TAINT: TrustTaint;
}

/// Type-level [`TrustTaint::TrustedUser`]. Uninhabited: only used as a brand.
#[derive(Debug)]
pub enum Trusted {}

/// Type-level [`TrustTaint::UntrustedExternal`]. Uninhabited: only used as a brand.
#[derive(Debug)]
pub enum Untrusted {}

impl TrustLevel for Trusted {
    const TAINT: TrustTaint = TrustTaint::TrustedUser;
}

impl TrustLevel for Untrusted {
    const TAINT: TrustTaint = TrustTaint::UntrustedExternal;
}

/// `Self` (the successor's level) may supersede a memory of level `P`.
///
/// Implemented for trusted over trusted, trusted over untrusted and untrusted over untrusted —
/// never for untrusted over trusted.
pub trait MaySupersede<P: TrustLevel>: TrustLevel {}

impl MaySupersede<Trusted> for Trusted {}
impl MaySupersede<Untrusted> for Trusted {}
impl MaySupersede<Untrusted> for Untrusted {}

/// A memory id branded with its trust level. Only [`ClassifiedMemory::classify`] makes one.
pub struct MemoryRef<L: TrustLevel> {
    id: Uuid,
    level: PhantomData<fn() -> L>,
}

impl<L: TrustLevel> MemoryRef<L> {
    #[must_use]
    pub const fn id(&self) -> Uuid {
        self.id
    }

    #[must_use]
    pub const fn trust(&self) -> TrustTaint {
        L::TAINT
    }
}

impl<L: TrustLevel> fmt::Debug for MemoryRef<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryRef")
            .field("id", &self.id)
            .field("trust", &L::TAINT)
            .finish()
    }
}

/// A memory sorted by its runtime trust into one of the two branded kinds.
#[derive(Debug)]
pub enum ClassifiedMemory {
    Trusted(MemoryRef<Trusted>),
    Untrusted(MemoryRef<Untrusted>),
}

impl ClassifiedMemory {
    /// Brands `id` with `trust`. The caller must pass the trust stored for that memory.
    #[must_use]
    pub const fn classify(id: Uuid, trust: TrustTaint) -> Self {
        match trust {
            TrustTaint::TrustedUser => Self::Trusted(MemoryRef {
                id,
                level: PhantomData,
            }),
            TrustTaint::UntrustedExternal => Self::Untrusted(MemoryRef {
                id,
                level: PhantomData,
            }),
        }
    }

    #[must_use]
    pub const fn id(&self) -> Uuid {
        match self {
            Self::Trusted(r) => r.id,
            Self::Untrusted(r) => r.id,
        }
    }

    #[must_use]
    pub const fn trust(&self) -> TrustTaint {
        match self {
            Self::Trusted(_) => TrustTaint::TrustedUser,
            Self::Untrusted(_) => TrustTaint::UntrustedExternal,
        }
    }
}

/// Why a supersession was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SupersessionError {
    /// An untrusted memory may never hide a trusted one.
    #[error("an untrusted memory cannot supersede a trusted one")]
    UntrustedOverTrusted,
    /// A memory cannot supersede itself.
    #[error("a memory cannot supersede itself")]
    SameMemory,
}

/// Proof that `successor` may supersede `predecessor` under the trust rule.
///
/// Private fields, no `Clone`, no `Default`, no `Deserialize`: the only ways to get one are
/// [`SupersessionWitness::new`] (whose bounds forbid untrusted over trusted at compile time) and
/// [`SupersessionWitness::for_pair`], which matches the runtime trusts onto those bounds.
#[derive(Debug, PartialEq, Eq)]
pub struct SupersessionWitness {
    successor: Uuid,
    predecessor: Uuid,
    successor_trust: TrustTaint,
    predecessor_trust: TrustTaint,
}

impl SupersessionWitness {
    /// Witnesses `successor` superseding `predecessor`. Fails only for the same memory.
    pub fn new<S, P>(successor: &MemoryRef<S>, predecessor: &MemoryRef<P>) -> Result<Self, SupersessionError>
    where
        S: MaySupersede<P>,
        P: TrustLevel,
    {
        if successor.id == predecessor.id {
            return Err(SupersessionError::SameMemory);
        }
        Ok(Self {
            successor: successor.id,
            predecessor: predecessor.id,
            successor_trust: S::TAINT,
            predecessor_trust: P::TAINT,
        })
    }

    /// Witnesses a runtime pair. The untrusted-over-trusted arm has no witness to build: any code
    /// that tried to build one there would not compile.
    pub fn for_pair(
        successor: &ClassifiedMemory,
        predecessor: &ClassifiedMemory,
    ) -> Result<Self, SupersessionError> {
        match (successor, predecessor) {
            (ClassifiedMemory::Trusted(s), ClassifiedMemory::Trusted(p)) => Self::new(s, p),
            (ClassifiedMemory::Trusted(s), ClassifiedMemory::Untrusted(p)) => Self::new(s, p),
            (ClassifiedMemory::Untrusted(s), ClassifiedMemory::Untrusted(p)) => Self::new(s, p),
            (ClassifiedMemory::Untrusted(_), ClassifiedMemory::Trusted(_)) => {
                Err(SupersessionError::UntrustedOverTrusted)
            }
        }
    }

    #[must_use]
    pub const fn successor(&self) -> Uuid {
        self.successor
    }

    #[must_use]
    pub const fn predecessor(&self) -> Uuid {
        self.predecessor
    }

    #[must_use]
    pub const fn successor_trust(&self) -> TrustTaint {
        self.successor_trust
    }

    #[must_use]
    pub const fn predecessor_trust(&self) -> TrustTaint {
        self.predecessor_trust
    }
}

/// The runtime form of the rule, for checks that hold no witness (the store's re-check).
#[must_use]
pub const fn may_supersede(successor: TrustTaint, predecessor: TrustTaint) -> bool {
    !matches!(
        (successor, predecessor),
        (TrustTaint::UntrustedExternal, TrustTaint::TrustedUser)
    )
}

/// Normalizes text for deterministic dedup (no LLM): lowercase, every run of characters that are
/// not letters or digits becomes one space, trimmed, and a leading "the " dropped. So
/// `"Call Alex!"`, `"call  alex"` and `"The call-Alex"` → `"call alex"`.
///
/// Numbers keep what changes their value (Issue #79, #78 review S1), so two different amounts
/// never normalize equal and silently supersede each other — they open a conflict instead:
///
/// - a sign (`-`, `+`, `−`) that starts a numeric token: `"-500"` ≠ `"500"`, while the hyphen in
///   `"call-Alex"` or `"covid-19"` still separates words;
/// - a decimal or grouping separator (`.`, `,`) between two digits: `"1,000"` ≠ `"1.000"`, while a
///   trailing `"500."` is still `"500"`;
/// - every currency symbol, glued to an adjacent number: `"$20"` ≠ `"€20"`, and `"20 €"` is
///   `"20€"`.
#[must_use]
pub fn normalize_dedup_text(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for (i, &ch) in chars.iter().enumerate() {
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let next = chars.get(i + 1).copied();
        let kept = if ch.is_alphanumeric() || is_currency_symbol(ch) {
            Some(ch)
        } else if is_sign(ch)
            && !prev.is_some_and(char::is_alphanumeric)
            && next.is_some_and(|n| n.is_ascii_digit() || is_currency_symbol(n))
        {
            Some(if ch == '+' { '+' } else { '-' })
        } else if matches!(ch, '.' | ',')
            && prev.is_some_and(|p| p.is_ascii_digit())
            && next.is_some_and(|n| n.is_ascii_digit())
        {
            Some(ch)
        } else {
            None
        };
        let Some(kept) = kept else {
            pending_space = true;
            continue;
        };
        if pending_space && !out.is_empty() && !glued(out.chars().next_back(), kept) {
            out.push(' ');
        }
        pending_space = false;
        out.extend(kept.to_lowercase());
    }
    match out.strip_prefix("the ") {
        Some(rest) => rest.to_owned(),
        None => out,
    }
}

/// `-`, `+` or the Unicode minus sign `−`.
const fn is_sign(ch: char) -> bool {
    matches!(ch, '-' | '+' | '\u{2212}')
}

/// A currency symbol: `$ ¢ £ ¤ ¥` or one of the Unicode Currency Symbols block (`€ ₹ ₩ ₽ ₿` …).
const fn is_currency_symbol(ch: char) -> bool {
    matches!(ch, '$' | '\u{a2}'..='\u{a5}' | '\u{20a0}'..='\u{20cf}')
}

/// Whether the space between `last` and `next` is dropped: a currency symbol and a number stay
/// one token (`"$ 20"` is `"$20"`, `"20 €"` is `"20€"`).
fn glued(last: Option<char>, next: char) -> bool {
    let Some(last) = last else { return false };
    (is_currency_symbol(last) && next.is_ascii_digit())
        || (last.is_ascii_digit() && is_currency_symbol(next))
}

/// What a memory's `fact_key` identifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FactKeyKind {
    /// The whole normalized fact (title and content, or a set of captured texts): a match is an
    /// exact duplicate.
    Exact,
    /// The normalized subject (the title): a match with the same normalized content is a
    /// duplicate, with other content a possible conflict.
    Subject,
}

impl FactKeyKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Subject => "subject",
        }
    }
}

/// The plaintext material of a memory's deterministic dedup key.
///
/// The store never writes it: it keeps only a keyed blind index (HMAC-SHA256 under a vault
/// subkey) of `(kind, domain, material)`, so the column reveals equality and nothing else.
#[derive(Clone, PartialEq, Eq)]
pub struct FactKey {
    kind: FactKeyKind,
    material: String,
}

impl FactKey {
    /// An exact key over the normalized title and content. `None` if both normalize to nothing.
    #[must_use]
    pub fn exact(title: &str, content: &str) -> Option<Self> {
        let title = normalize_dedup_text(title);
        let content = normalize_dedup_text(content);
        if title.is_empty() && content.is_empty() {
            return None;
        }
        Some(Self {
            kind: FactKeyKind::Exact,
            material: format!("{title}\u{1f}{content}"),
        })
    }

    /// An exact key over a set of texts (order and repeats ignored), such as the captures a
    /// consolidation batch was made from. `None` if they all normalize to nothing.
    #[must_use]
    pub fn exact_set<'a>(texts: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        let mut parts: Vec<String> = texts
            .into_iter()
            .map(normalize_dedup_text)
            .filter(|t| !t.is_empty())
            .collect();
        if parts.is_empty() {
            return None;
        }
        parts.sort();
        parts.dedup();
        Some(Self {
            kind: FactKeyKind::Exact,
            material: format!("set\u{1e}{}", parts.join("\u{1f}")),
        })
    }

    /// A subject key over the normalized title. `None` if it normalizes to nothing.
    #[must_use]
    pub fn subject(title: &str) -> Option<Self> {
        let title = normalize_dedup_text(title);
        (!title.is_empty()).then_some(Self {
            kind: FactKeyKind::Subject,
            material: title,
        })
    }

    #[must_use]
    pub const fn kind(&self) -> FactKeyKind {
        self.kind
    }

    /// The normalized material to blind-index. Never log or persist it.
    #[must_use]
    pub fn material(&self) -> &str {
        &self.material
    }
}

impl fmt::Debug for FactKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FactKey")
            .field("kind", &self.kind)
            .field("material", &"[REDACTED]")
            .finish()
    }
}

/// Where a stored conflict candidate stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictStatus {
    Open,
    Resolved,
    Dismissed,
}

impl ConflictStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Resolved => "resolved",
            Self::Dismissed => "dismissed",
        }
    }
}

/// How the user settled a conflict between an older and a newer memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolution {
    /// The older memory stays; the newer one is superseded by it.
    KeepOld,
    /// The newer memory stays; the older one is superseded by it.
    KeepNew,
    /// Both stay active: not a real conflict (the row becomes `dismissed`).
    KeepBoth,
}

impl ConflictResolution {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeepOld => "keep_old",
            Self::KeepNew => "keep_new",
            Self::KeepBoth => "keep_both",
        }
    }

    /// The status a conflict ends in.
    #[must_use]
    pub const fn status(self) -> ConflictStatus {
        match self {
            Self::KeepOld | Self::KeepNew => ConflictStatus::Resolved,
            Self::KeepBoth => ConflictStatus::Dismissed,
        }
    }
}

/// Why two memories were flagged (closed set; no text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    /// Same normalized subject (title) in the same domain, different content.
    SameSubject,
    /// Issue #80 (ADR-050): the idle-time local judge read the pair (same domain) as stating the
    /// same fact in other words.
    JudgedSame,
    /// Issue #80 (ADR-050): the idle-time local judge read the pair (same domain) as
    /// contradicting each other.
    JudgedContradicts,
}

impl ConflictKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameSubject => "same_subject",
            Self::JudgedSame => "judged_same",
            Self::JudgedContradicts => "judged_contradicts",
        }
    }
}

/// Error parsing a lifecycle enum stored as text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown memory lifecycle value: {0}")]
pub struct ParseLifecycleError(pub String);

impl FromStr for ConflictStatus {
    type Err = ParseLifecycleError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(Self::Open),
            "resolved" => Ok(Self::Resolved),
            "dismissed" => Ok(Self::Dismissed),
            other => Err(ParseLifecycleError(other.to_owned())),
        }
    }
}

impl FromStr for ConflictResolution {
    type Err = ParseLifecycleError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "keep_old" => Ok(Self::KeepOld),
            "keep_new" => Ok(Self::KeepNew),
            "keep_both" => Ok(Self::KeepBoth),
            other => Err(ParseLifecycleError(other.to_owned())),
        }
    }
}

impl FromStr for ConflictKind {
    type Err = ParseLifecycleError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "same_subject" => Ok(Self::SameSubject),
            "judged_same" => Ok(Self::JudgedSame),
            "judged_contradicts" => Ok(Self::JudgedContradicts),
            other => Err(ParseLifecycleError(other.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: TrustTaint = TrustTaint::TrustedUser;
    const U: TrustTaint = TrustTaint::UntrustedExternal;

    #[test]
    fn runtime_pairs_follow_the_trust_rule() {
        for (s, p, allowed) in [(T, T, true), (T, U, true), (U, U, true), (U, T, false)] {
            let successor = ClassifiedMemory::classify(Uuid::new_v4(), s);
            let predecessor = ClassifiedMemory::classify(Uuid::new_v4(), p);
            let result = SupersessionWitness::for_pair(&successor, &predecessor);
            assert_eq!(result.is_ok(), allowed, "{s:?} over {p:?}");
            assert_eq!(may_supersede(s, p), allowed);
            if let Ok(witness) = result {
                assert_eq!(witness.successor(), successor.id());
                assert_eq!(witness.predecessor(), predecessor.id());
                assert_eq!(witness.successor_trust(), s);
                assert_eq!(witness.predecessor_trust(), p);
            } else {
                assert_eq!(result, Err(SupersessionError::UntrustedOverTrusted));
            }
        }
    }

    #[test]
    fn a_memory_cannot_supersede_itself() {
        let id = Uuid::new_v4();
        let a = ClassifiedMemory::classify(id, T);
        let b = ClassifiedMemory::classify(id, T);
        assert_eq!(
            SupersessionWitness::for_pair(&a, &b),
            Err(SupersessionError::SameMemory)
        );
    }

    #[test]
    fn classification_keeps_the_trust_it_was_given() {
        let id = Uuid::new_v4();
        assert!(matches!(ClassifiedMemory::classify(id, T), ClassifiedMemory::Trusted(r) if r.trust() == T && r.id() == id));
        assert!(matches!(ClassifiedMemory::classify(id, U), ClassifiedMemory::Untrusted(r) if r.trust() == U));
    }

    #[test]
    fn dedup_normalization_ignores_case_punctuation_spacing_and_a_leading_the() {
        assert_eq!(normalize_dedup_text("Call Alex!"), "call alex");
        assert_eq!(normalize_dedup_text("  call   alex "), "call alex");
        assert_eq!(normalize_dedup_text("The call-Alex."), "call alex");
        assert_eq!(normalize_dedup_text("Ärger über Öl"), "ärger über öl");
        assert_eq!(normalize_dedup_text("?!"), "");
        assert_ne!(normalize_dedup_text("call Alex"), normalize_dedup_text("call Alexa"));
        assert_eq!(normalize_dedup_text("theatre"), "theatre");
    }

    /// Issue #79 (#78 review S1): values that differ only in sign, currency or decimal separator
    /// must not normalize equal, or a changed amount would silently supersede the old one.
    #[test]
    fn dedup_normalization_keeps_signs_currencies_and_decimal_separators_in_numbers() {
        for (a, b) in [
            ("-500", "500"),
            ("+500", "500"),
            ("-500", "+500"),
            ("Balance: -500", "balance: 500"),
            ("$20", "€20"),
            ("$20", "20"),
            ("£20", "¥20"),
            ("20 €", "20 $"),
            ("1,000", "1.000"),
            ("1,000", "1000"),
            ("3.5 kg", "35 kg"),
            ("−5 °C", "5 °C"),
        ] {
            assert_ne!(normalize_dedup_text(a), normalize_dedup_text(b), "{a:?} vs {b:?}");
        }
        assert_eq!(normalize_dedup_text("Balance: -$1,000.50."), "balance -$1,000.50");
        assert_eq!(normalize_dedup_text("−5"), normalize_dedup_text("-5"), "Unicode minus is a minus");
        assert_eq!(normalize_dedup_text("$ 20"), "$20");
        assert_eq!(normalize_dedup_text("20 €"), "20€");
        assert_eq!(normalize_dedup_text("Rent is 500."), "rent is 500");
        assert_eq!(normalize_dedup_text("items: 1, 2, 3"), "items 1 2 3");
    }

    #[test]
    fn dedup_normalization_still_collapses_prose() {
        assert_eq!(normalize_dedup_text("Wifi: plum"), normalize_dedup_text("wifi: plum."));
        assert_eq!(normalize_dedup_text("Wifi: plum"), "wifi plum");
        assert_eq!(normalize_dedup_text("plum-42"), normalize_dedup_text("Plum 42"));
        assert_eq!(normalize_dedup_text("covid-19"), "covid 19");
        assert_eq!(normalize_dedup_text("50% off"), normalize_dedup_text("50 off"));
        assert_eq!(normalize_dedup_text("- milk\n- eggs"), "milk eggs", "list dashes are not signs");
        assert_eq!(normalize_dedup_text("Mr. Smith, Jr."), "mr smith jr");
    }

    #[test]
    fn fact_keys_match_only_what_they_should() {
        assert_eq!(FactKey::exact("Wifi", "Code: 1234"), FactKey::exact("wifi.", "code 1234"));
        assert_ne!(FactKey::exact("Wifi", "1234"), FactKey::exact("Wifi", "1235"));
        assert_ne!(FactKey::exact("a", "b c"), FactKey::exact("a b", "c"), "title/content boundary kept");
        assert_eq!(FactKey::exact("", " ! "), None);
        assert_eq!(
            FactKey::exact_set(["Remind me to call Alex.", "milk"]),
            FactKey::exact_set(["MILK", "remind me to call alex", "milk"])
        );
        assert_eq!(FactKey::exact_set(["", "?"]), None);
        assert_ne!(
            FactKey::exact_set(["x"]).map(|k| k.material().to_owned()),
            FactKey::exact("x", "").map(|k| k.material().to_owned())
        );
        let subject = FactKey::subject("Alex's phone").expect("subject");
        assert_eq!(subject.kind(), FactKeyKind::Subject);
        assert_eq!(FactKey::subject("..."), None);
        assert!(!format!("{subject:?}").contains("alex"), "Debug never shows the material");
    }

    #[test]
    fn lifecycle_enums_round_trip_their_stored_names() {
        for s in [ConflictStatus::Open, ConflictStatus::Resolved, ConflictStatus::Dismissed] {
            assert_eq!(s.as_str().parse::<ConflictStatus>(), Ok(s));
        }
        for r in [ConflictResolution::KeepOld, ConflictResolution::KeepNew, ConflictResolution::KeepBoth] {
            assert_eq!(r.as_str().parse::<ConflictResolution>(), Ok(r));
        }
        assert_eq!(ConflictResolution::KeepBoth.status(), ConflictStatus::Dismissed);
        assert_eq!(ConflictResolution::KeepNew.status(), ConflictStatus::Resolved);
        for k in [ConflictKind::SameSubject, ConflictKind::JudgedSame, ConflictKind::JudgedContradicts] {
            assert_eq!(k.as_str().parse::<ConflictKind>(), Ok(k));
        }
        assert!("contradicts".parse::<ConflictKind>().is_err());
        assert!("bogus".parse::<ConflictStatus>().is_err());
    }
}
