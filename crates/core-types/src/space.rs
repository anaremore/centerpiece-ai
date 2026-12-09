//! Taint-scoped "Spaces" (Issue #107, `ADR-072`): project/topic scopes that bind a domain,
//! an optional `LocalOnly` privacy floor, a Zone 3 project brief, and pinned recall sources
//! onto chat threads without ever altering Zone 1 or deleting chats when a Space is removed.

use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::privacy::{DomainPolicy, DomainTag, PrivacyPolicy};

/// Maximum length of a Space's display name, in Unicode scalar values.
pub const MAX_SPACE_NAME_CHARS: usize = 80;
/// Maximum length of a Space's Zone 3 project brief, in Unicode scalar values.
pub const MAX_SPACE_BRIEF_CHARS: usize = 400;
/// Maximum number of pinned source slugs on one Space.
pub const MAX_SPACE_PINNED_SOURCES: usize = 16;
/// Maximum length of a single validated pinned source slug, in ASCII bytes/chars.
pub const MAX_SPACE_SOURCE_SLUG_CHARS: usize = 64;
/// Maximum number of Spaces stored in one vault.
pub const MAX_SPACES: usize = 64;

/// Validation error for [`CreateSpace`] or [`UpdateSpace`]. Never echoes user text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SpaceValidationError {
    #[error("space name must not be empty")]
    EmptyName,
    #[error("space name must be at most {MAX_SPACE_NAME_CHARS} characters")]
    NameTooLong,
    #[error("space name must not contain control characters")]
    NameControlChars,
    #[error("space brief must be at most {MAX_SPACE_BRIEF_CHARS} characters")]
    BriefTooLong,
    #[error("space brief must not contain control characters")]
    BriefControlChars,
    #[error("at most {MAX_SPACE_PINNED_SOURCES} pinned sources are allowed")]
    TooManyPinnedSources,
    #[error(
        "pinned source slugs must be 1 to {MAX_SPACE_SOURCE_SLUG_CHARS} characters of [a-zA-Z0-9._:-]"
    )]
    InvalidPinnedSource,
}

/// Validates and normalizes a Space name (trimmed, non-empty, `<= 80` chars, no control chars).
pub fn validate_space_name(raw: &str) -> Result<String, SpaceValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SpaceValidationError::EmptyName);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(SpaceValidationError::NameControlChars);
    }
    if trimmed.chars().count() > MAX_SPACE_NAME_CHARS {
        return Err(SpaceValidationError::NameTooLong);
    }
    Ok(trimmed.to_owned())
}

/// Validates and normalizes a Space brief (trimmed, `\r\n` -> `\n`, `<= 400` chars, no control
/// chars other than `\n` and `\t`).
pub fn validate_space_brief(raw: &str) -> Result<String, SpaceValidationError> {
    let normalized = raw.replace("\r\n", "\n");
    let trimmed = normalized.trim();
    if trimmed
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(SpaceValidationError::BriefControlChars);
    }
    if trimmed.chars().count() > MAX_SPACE_BRIEF_CHARS {
        return Err(SpaceValidationError::BriefTooLong);
    }
    Ok(trimmed.to_owned())
}

/// Validates one pinned source slug (`1..=64` ASCII chars in `[a-zA-Z0-9._:-]`, no `..`).
pub fn validate_pinned_source_slug(raw: &str) -> Result<String, SpaceValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SPACE_SOURCE_SLUG_CHARS
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(SpaceValidationError::InvalidPinnedSource);
    }
    Ok(trimmed.to_owned())
}

/// Validates and deduplicates a list of pinned source slugs (preserving first-seen order).
pub fn validate_pinned_sources(
    sources: impl IntoIterator<Item = String>,
) -> Result<Vec<String>, SpaceValidationError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in sources {
        let slug = validate_pinned_source_slug(&raw)?;
        if seen.insert(slug.clone()) {
            if out.len() >= MAX_SPACE_PINNED_SOURCES {
                return Err(SpaceValidationError::TooManyPinnedSources);
            }
            out.push(slug);
        }
    }
    Ok(out)
}

const fn default_local_only_floor() -> bool {
    true
}

/// A taint-scoped Space (`ADR-072`): groups threads under a domain, optional `LocalOnly` floor,
/// bounded Zone 3 brief, and pinned recall sources.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Space {
    pub id: Uuid,
    pub name: String,
    pub brief: String,
    pub domain: DomainTag,
    pub local_only_floor: bool,
    pub pinned_sources: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Space {
    /// Returns `true` whenever turns inside this Space must stay strictly on this device:
    /// either `local_only_floor` is set OR the Space's `domain` is `LocalOnly` under `policy`.
    #[must_use]
    pub fn is_local_only(&self, policy: &PrivacyPolicy) -> bool {
        self.local_only_floor || policy.policy_for(self.domain) == DomainPolicy::LocalOnly
    }
}

impl fmt::Debug for Space {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Space")
            .field("id", &self.id)
            .field("name", &"[REDACTED]")
            .field("brief", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("local_only_floor", &self.local_only_floor)
            .field("pinned_sources_len", &self.pinned_sources.len())
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Request payload for creating a [`Space`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSpace {
    pub name: String,
    #[serde(default)]
    pub brief: String,
    pub domain: DomainTag,
    #[serde(default = "default_local_only_floor")]
    pub local_only_floor: bool,
    #[serde(default)]
    pub pinned_sources: Vec<String>,
}

impl CreateSpace {
    /// Validates and normalizes all fields.
    pub fn validate(&self) -> Result<Self, SpaceValidationError> {
        Ok(Self {
            name: validate_space_name(&self.name)?,
            brief: validate_space_brief(&self.brief)?,
            domain: self.domain,
            local_only_floor: self.local_only_floor,
            pinned_sources: validate_pinned_sources(self.pinned_sources.iter().cloned())?,
        })
    }
}

impl fmt::Debug for CreateSpace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateSpace")
            .field("name", &"[REDACTED]")
            .field("brief", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("local_only_floor", &self.local_only_floor)
            .field("pinned_sources_len", &self.pinned_sources.len())
            .finish()
    }
}

/// Request payload for updating an existing [`Space`]. Absent fields keep their stored values.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSpace {
    pub name: Option<String>,
    pub brief: Option<String>,
    pub domain: Option<DomainTag>,
    pub local_only_floor: Option<bool>,
    pub pinned_sources: Option<Vec<String>>,
}

impl UpdateSpace {
    /// Returns `true` if no field was supplied.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.brief.is_none()
            && self.domain.is_none()
            && self.local_only_floor.is_none()
            && self.pinned_sources.is_none()
    }

    /// Validates and normalizes every present field.
    pub fn validate(&self) -> Result<Self, SpaceValidationError> {
        Ok(Self {
            name: self.name.as_deref().map(validate_space_name).transpose()?,
            brief: self.brief.as_deref().map(validate_space_brief).transpose()?,
            domain: self.domain,
            local_only_floor: self.local_only_floor,
            pinned_sources: self
                .pinned_sources
                .as_ref()
                .map(|s| validate_pinned_sources(s.iter().cloned()))
                .transpose()?,
        })
    }
}

impl fmt::Debug for UpdateSpace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateSpace")
            .field("has_name", &self.name.is_some())
            .field("has_brief", &self.brief.is_some())
            .field("domain", &self.domain)
            .field("local_only_floor", &self.local_only_floor)
            .field(
                "pinned_sources_len",
                &self.pinned_sources.as_ref().map(Vec::len),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_debug_redacts_pii_fields() {
        let space = Space {
            id: Uuid::new_v4(),
            name: "Tax Return 2026".to_owned(),
            brief: "SSN 123-45-6789 filing notes".to_owned(),
            domain: DomainTag::Finance,
            local_only_floor: true,
            pinned_sources: vec!["drop_folder:secret-taxes".to_owned()],
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let rendered = format!("{space:?}");
        assert!(!rendered.contains("Tax Return"));
        assert!(!rendered.contains("123-45-6789"));
        assert!(!rendered.contains("secret-taxes"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("pinned_sources_len: 1"));
    }

    #[test]
    fn validation_enforces_caps_and_characters() {
        assert_eq!(validate_space_name("   "), Err(SpaceValidationError::EmptyName));
        assert_eq!(
            validate_space_name(&"a".repeat(MAX_SPACE_NAME_CHARS + 1)),
            Err(SpaceValidationError::NameTooLong)
        );
        assert_eq!(
            validate_space_name("Bad\nName"),
            Err(SpaceValidationError::NameControlChars)
        );
        assert_eq!(validate_space_name("  Taxes  ").unwrap(), "Taxes");

        assert_eq!(
            validate_space_brief(&"x".repeat(MAX_SPACE_BRIEF_CHARS + 1)),
            Err(SpaceValidationError::BriefTooLong)
        );
        assert_eq!(
            validate_space_brief("ok\0bad"),
            Err(SpaceValidationError::BriefControlChars)
        );
        assert_eq!(
            validate_space_brief(" line 1\r\nline 2 ").unwrap(),
            "line 1\nline 2"
        );

        assert_eq!(
            validate_pinned_source_slug("drop_folder:taxes/../../etc"),
            Err(SpaceValidationError::InvalidPinnedSource)
        );
        assert_eq!(
            validate_pinned_source_slug("drop_folder:tax-2026_v1.0").unwrap(),
            "drop_folder:tax-2026_v1.0"
        );
        assert_eq!(
            validate_pinned_sources(vec!["a".into(), "a".into(), "b".into()]).unwrap(),
            vec!["a".to_owned(), "b".to_owned()]
        );
        let too_many: Vec<String> = (0..=MAX_SPACE_PINNED_SOURCES)
            .map(|i| format!("drop_folder:s{i}"))
            .collect();
        assert_eq!(
            validate_pinned_sources(too_many),
            Err(SpaceValidationError::TooManyPinnedSources)
        );
    }

    #[test]
    fn local_only_floor_or_local_only_domain_pins_space() {
        let policy = PrivacyPolicy::default();
        let make = |domain, local_only_floor| Space {
            id: Uuid::new_v4(),
            name: "S".to_owned(),
            brief: String::new(),
            domain,
            local_only_floor,
            pinned_sources: Vec::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        assert!(make(DomainTag::Public, true).is_local_only(&policy));
        assert!(!make(DomainTag::Public, false).is_local_only(&policy));
        assert!(make(DomainTag::Finance, false).is_local_only(&policy));
        assert!(make(DomainTag::Health, false).is_local_only(&policy));
        assert!(!make(DomainTag::Notes, false).is_local_only(&policy));
    }
}
