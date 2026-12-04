use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Axis 1: Immutable data domain describing what the data is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainTag {
    Audio,
    Health,
    Finance,
    Email,
    Calendar,
    Notes,
    Tasks,
    SmartHome,
    Activity,
    Public,
    Vision,
}

impl DomainTag {
    /// All supported domain tags in canonical order.
    pub const ALL: [Self; 11] = [
        Self::Audio,
        Self::Health,
        Self::Finance,
        Self::Email,
        Self::Calendar,
        Self::Notes,
        Self::Tasks,
        Self::SmartHome,
        Self::Activity,
        Self::Public,
        Self::Vision,
    ];

    /// Stable snake_case identifier suitable for SQLite storage and audit logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audio => "audio",
            Self::Health => "health",
            Self::Finance => "finance",
            Self::Email => "email",
            Self::Calendar => "calendar",
            Self::Notes => "notes",
            Self::Tasks => "tasks",
            Self::SmartHome => "smart_home",
            Self::Activity => "activity",
            Self::Public => "public",
            Self::Vision => "vision",
        }
    }
}

impl fmt::Display for DomainTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unknown `DomainTag` string.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown domain tag: {0}")]
pub struct ParseDomainTagError(pub String);

impl FromStr for DomainTag {
    type Err = ParseDomainTagError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "audio" => Ok(Self::Audio),
            "health" => Ok(Self::Health),
            "finance" => Ok(Self::Finance),
            "email" => Ok(Self::Email),
            "calendar" => Ok(Self::Calendar),
            "notes" => Ok(Self::Notes),
            "tasks" => Ok(Self::Tasks),
            "smart_home" => Ok(Self::SmartHome),
            "activity" => Ok(Self::Activity),
            "public" => Ok(Self::Public),
            "vision" => Ok(Self::Vision),
            other => Err(ParseDomainTagError(other.to_owned())),
        }
    }
}

/// Axis 2: User-configurable privacy policy describing where a domain may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainPolicy {
    /// Never leaves the device under any circumstance, even with a consent grant.
    LocalOnly,
    /// Local by default; requires an explicit, unexpired user consent grant to leave the device.
    AskBeforeCloud,
    /// May route to configured cloud providers.
    CloudAllowed,
}

/// User-configurable privacy policy map and global cloud budget / background guards.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrivacyPolicy {
    pub domain_policies: BTreeMap<DomainTag, DomainPolicy>,
    pub background_allow_cloud: bool,
    pub monthly_cloud_budget_usd: f64,
}

impl Default for PrivacyPolicy {
    fn default() -> Self {
        let mut domain_policies = BTreeMap::new();
        // LocalOnly by default
        domain_policies.insert(DomainTag::Audio, DomainPolicy::LocalOnly);
        domain_policies.insert(DomainTag::Health, DomainPolicy::LocalOnly);
        domain_policies.insert(DomainTag::Finance, DomainPolicy::LocalOnly);
        domain_policies.insert(DomainTag::Activity, DomainPolicy::LocalOnly);
        domain_policies.insert(DomainTag::Vision, DomainPolicy::LocalOnly);

        // AskBeforeCloud by default
        domain_policies.insert(DomainTag::Email, DomainPolicy::AskBeforeCloud);
        domain_policies.insert(DomainTag::Calendar, DomainPolicy::AskBeforeCloud);
        domain_policies.insert(DomainTag::Notes, DomainPolicy::AskBeforeCloud);
        domain_policies.insert(DomainTag::Tasks, DomainPolicy::AskBeforeCloud);
        domain_policies.insert(DomainTag::SmartHome, DomainPolicy::AskBeforeCloud);

        // CloudAllowed by default
        domain_policies.insert(DomainTag::Public, DomainPolicy::CloudAllowed);

        Self {
            domain_policies,
            background_allow_cloud: false,
            monthly_cloud_budget_usd: 10.0,
        }
    }
}

impl PrivacyPolicy {
    /// Looks up the policy for `domain`. Fails closed to `DomainPolicy::LocalOnly`
    /// if a domain is missing from the map.
    #[must_use]
    pub fn policy_for(&self, domain: DomainTag) -> DomainPolicy {
        self.domain_policies
            .get(&domain)
            .copied()
            .unwrap_or(DomainPolicy::LocalOnly)
    }

    /// Updates the policy for a specific domain.
    pub fn set_policy(&mut self, domain: DomainTag, policy: DomainPolicy) {
        self.domain_policies.insert(domain, policy);
    }

    /// Returns true if any domain in `domains` is configured as `LocalOnly`.
    #[must_use]
    pub fn contains_local_only<'a>(&self, domains: impl IntoIterator<Item = &'a DomainTag>) -> bool {
        domains
            .into_iter()
            .any(|d| self.policy_for(*d) == DomainPolicy::LocalOnly)
    }
}

/// Axis 3: Orthogonal trust level for prompt-injection defense.
///
/// For example, Screen OCR and Android Notifications are simultaneously
/// `DomainPolicy::LocalOnly` AND `TrustTaint::UntrustedExternal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTaint {
    TrustedUser,
    UntrustedExternal,
}

impl TrustTaint {
    /// Monotonic lattice join: combining any `UntrustedExternal` input yields `UntrustedExternal`.
    #[must_use]
    pub const fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::UntrustedExternal, _) | (_, Self::UntrustedExternal) => Self::UntrustedExternal,
            (Self::TrustedUser, Self::TrustedUser) => Self::TrustedUser,
        }
    }

    #[must_use]
    pub const fn is_untrusted(self) -> bool {
        matches!(self, Self::UntrustedExternal)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustedUser => "trusted_user",
            Self::UntrustedExternal => "untrusted_external",
        }
    }
}

impl fmt::Display for TrustTaint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unknown `TrustTaint` string.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown trust taint: {0}")]
pub struct ParseTrustTaintError(pub String);

impl FromStr for TrustTaint {
    type Err = ParseTrustTaintError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "trusted_user" => Ok(Self::TrustedUser),
            "untrusted_external" => Ok(Self::UntrustedExternal),
            other => Err(ParseTrustTaintError(other.to_owned())),
        }
    }
}

/// Explicit, time-bounded user consent grant for `AskBeforeCloud` domains.
///
/// Note: A `CloudConsentGrant` NEVER overrides `DomainPolicy::LocalOnly` or
/// `TaintedContext::force_local_only`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudConsentGrant {
    pub grant_id: Uuid,
    pub allowed_domains: BTreeSet<DomainTag>,
    pub allow_untrusted_context: bool,
    pub granted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub thread_id: Option<Uuid>,
}

impl CloudConsentGrant {
    /// Creates a new consent grant covering the specified domains until `expires_at`.
    #[must_use]
    pub fn new(
        allowed_domains: impl IntoIterator<Item = DomainTag>,
        granted_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            grant_id: Uuid::new_v4(),
            allowed_domains: allowed_domains.into_iter().collect(),
            allow_untrusted_context: true,
            granted_at,
            expires_at,
            thread_id: None,
        }
    }

    /// Returns whether the grant is valid at `now`.
    #[must_use]
    pub fn is_valid_at(&self, now: DateTime<Utc>) -> bool {
        now >= self.granted_at && now <= self.expires_at
    }
}

/// Errors emitted when `TaintedContext<T>` is refused clearance for an outbound cloud sink.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CloudGateError {
    #[error("payload blocked by LocalOnly policy for domains: {domains:?}")]
    BlockedLocalOnly { domains: BTreeSet<DomainTag> },
    #[error("background cloud requests are disabled by privacy policy")]
    BlockedBackgroundPolicy,
    #[error("explicit user consent required for domains {domains:?} (trust: {trust})")]
    ConsentRequired {
        domains: BTreeSet<DomainTag>,
        trust: TrustTaint,
    },
}

/// Compile-time privacy & trust wrapper for any payload that may touch personal data.
///
/// Fields are intentionally private so callers cannot strip domains, downgrade
/// `UntrustedExternal` taint back to `TrustedUser`, or unset `force_local_only`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintedContext<T> {
    payload: T,
    domains: BTreeSet<DomainTag>,
    trust: TrustTaint,
    is_background: bool,
    force_local_only: bool,
}

impl<T> TaintedContext<T> {
    /// Wraps a payload with a single immutable `DomainTag` and `TrustTaint`.
    #[must_use]
    pub fn new(payload: T, domain: DomainTag, trust: TrustTaint) -> Self {
        let mut domains = BTreeSet::new();
        domains.insert(domain);
        Self {
            payload,
            domains,
            trust,
            is_background: false,
            force_local_only: false,
        }
    }

    /// Wraps a payload with multiple `DomainTag`s and a `TrustTaint`.
    ///
    /// If `domains` is empty, `force_local_only` is set to `true` (fail-closed)
    /// so untagged data cannot silently bypass policy checks.
    #[must_use]
    pub fn new_multi(
        payload: T,
        domains: impl IntoIterator<Item = DomainTag>,
        trust: TrustTaint,
    ) -> Self {
        let domains: BTreeSet<DomainTag> = domains.into_iter().collect();
        let force_local_only = domains.is_empty();
        Self {
            payload,
            domains,
            trust,
            is_background: false,
            force_local_only,
        }
    }

    /// Monotonically adds a domain tag.
    #[must_use]
    pub fn with_domain(mut self, domain: DomainTag) -> Self {
        self.domains.insert(domain);
        self
    }

    /// Monotonically adds multiple domain tags.
    #[must_use]
    pub fn with_domains(mut self, domains: impl IntoIterator<Item = DomainTag>) -> Self {
        self.domains.extend(domains);
        self
    }

    /// Monotonically combines trust taint (`UntrustedExternal` is sticky).
    #[must_use]
    pub fn with_trust(mut self, trust: TrustTaint) -> Self {
        self.trust = self.trust.combine(trust);
        self
    }

    /// Marks this context as originating from a background/autonomous loop.
    #[must_use]
    pub fn as_background(mut self) -> Self {
        self.is_background = true;
        self
    }

    /// Permanently locks this context to local-only execution.
    #[must_use]
    pub fn force_local(mut self) -> Self {
        self.force_local_only = true;
        self
    }

    /// Propagates all domains, untrusted taint, background flag, and local lock from `other`.
    pub fn merge_taint_from<U>(&mut self, other: &TaintedContext<U>) {
        self.domains.extend(other.domains.iter().copied());
        self.trust = self.trust.combine(other.trust);
        self.is_background = self.is_background || other.is_background;
        self.force_local_only = self.force_local_only || other.force_local_only;
    }

    /// Transforms the inner payload while preserving all privacy and trust metadata.
    #[must_use]
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> TaintedContext<U> {
        TaintedContext {
            payload: f(self.payload),
            domains: self.domains,
            trust: self.trust,
            is_background: self.is_background,
            force_local_only: self.force_local_only,
        }
    }

    #[must_use]
    pub fn domains(&self) -> &BTreeSet<DomainTag> {
        &self.domains
    }

    #[must_use]
    pub const fn trust(&self) -> TrustTaint {
        self.trust
    }

    #[must_use]
    pub const fn is_background(&self) -> bool {
        self.is_background
    }

    #[must_use]
    pub const fn is_force_local_only(&self) -> bool {
        self.force_local_only
    }

    /// Borrows the inner payload for verified local-only processing.
    #[must_use]
    pub fn as_local_ref(&self) -> &T {
        &self.payload
    }

    /// Unwraps the inner payload for verified local-only sinks.
    ///
    /// Outbound cloud sinks MUST NOT call this; they must accept `CloudCleared<T>`.
    #[must_use]
    pub fn into_local_payload(self) -> T {
        self.payload
    }

    /// Evaluates `PrivacyPolicy` and optional `CloudConsentGrant` at the current UTC time.
    ///
    /// This is the **only** way to construct a `CloudCleared<T>`.
    pub fn try_into_cloud_payload(
        self,
        policy: &PrivacyPolicy,
        consent: Option<&CloudConsentGrant>,
    ) -> Result<CloudCleared<T>, CloudGateError> {
        self.try_into_cloud_payload_at(policy, consent, Utc::now())
    }

    /// Deterministic version of `try_into_cloud_payload` using an explicit clock timestamp.
    pub fn try_into_cloud_payload_at(
        self,
        policy: &PrivacyPolicy,
        consent: Option<&CloudConsentGrant>,
        now: DateTime<Utc>,
    ) -> Result<CloudCleared<T>, CloudGateError> {
        // 1. Fail-closed check: any LocalOnly domain or force_local_only lock blocks unconditionally.
        let local_only_domains: BTreeSet<DomainTag> = self
            .domains
            .iter()
            .copied()
            .filter(|d| policy.policy_for(*d) == DomainPolicy::LocalOnly)
            .collect();

        if self.force_local_only || !local_only_domains.is_empty() {
            let blocked = if local_only_domains.is_empty() {
                self.domains
            } else {
                local_only_domains
            };
            return Err(CloudGateError::BlockedLocalOnly { domains: blocked });
        }

        // 2. Background guard: always-on/background jobs cannot hit cloud unless explicitly enabled.
        if self.is_background && !policy.background_allow_cloud {
            return Err(CloudGateError::BlockedBackgroundPolicy);
        }

        // 3. AskBeforeCloud domains require a valid, unexpired, covering consent grant.
        let ask_domains: BTreeSet<DomainTag> = self
            .domains
            .iter()
            .copied()
            .filter(|d| policy.policy_for(*d) == DomainPolicy::AskBeforeCloud)
            .collect();

        if !ask_domains.is_empty() {
            let consent_ok = consent.is_some_and(|grant| {
                grant.is_valid_at(now)
                    && ask_domains.is_subset(&grant.allowed_domains)
                    && (!self.trust.is_untrusted() || grant.allow_untrusted_context)
            });

            if !consent_ok {
                return Err(CloudGateError::ConsentRequired {
                    domains: ask_domains,
                    trust: self.trust,
                });
            }
        }

        Ok(CloudCleared {
            payload: self.payload,
            domains: self.domains,
            trust: self.trust,
        })
    }
}

/// Proof token guaranteeing that a payload has passed the privacy gate and may
/// be transmitted to an outbound cloud sink (cloud LLM, non-loopback push relay, cloud MCP).
///
/// Cannot be constructed outside `TaintedContext::try_into_cloud_payload*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudCleared<T> {
    payload: T,
    domains: BTreeSet<DomainTag>,
    trust: TrustTaint,
}

impl<T> CloudCleared<T> {
    #[must_use]
    pub fn payload(&self) -> &T {
        &self.payload
    }

    #[must_use]
    pub fn into_inner(self) -> T {
        self.payload
    }

    #[must_use]
    pub fn domains(&self) -> &BTreeSet<DomainTag> {
        &self.domains
    }

    #[must_use]
    pub const fn trust(&self) -> TrustTaint {
        self.trust
    }

    /// Maps the cleared payload while preserving its cleared domain and trust metadata.
    #[must_use]
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> CloudCleared<U> {
        CloudCleared {
            payload: f(self.payload),
            domains: self.domains,
            trust: self.trust,
        }
    }
}

impl<T> AsRef<T> for CloudCleared<T> {
    fn as_ref(&self) -> &T {
        &self.payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn default_policy_matches_architecture_contract() {
        let policy = PrivacyPolicy::default();
        for d in [
            DomainTag::Audio,
            DomainTag::Health,
            DomainTag::Finance,
            DomainTag::Activity,
            DomainTag::Vision,
        ] {
            assert_eq!(policy.policy_for(d), DomainPolicy::LocalOnly);
        }
        for d in [
            DomainTag::Email,
            DomainTag::Calendar,
            DomainTag::Notes,
            DomainTag::Tasks,
            DomainTag::SmartHome,
        ] {
            assert_eq!(policy.policy_for(d), DomainPolicy::AskBeforeCloud);
        }
        assert_eq!(policy.policy_for(DomainTag::Public), DomainPolicy::CloudAllowed);
        assert!(!policy.background_allow_cloud);
    }

    #[test]
    fn missing_domain_in_policy_fails_closed_to_local_only() {
        let empty = PrivacyPolicy {
            domain_policies: BTreeMap::new(),
            background_allow_cloud: true,
            monthly_cloud_budget_usd: 50.0,
        };
        assert_eq!(empty.policy_for(DomainTag::Public), DomainPolicy::LocalOnly);
    }

    #[test]
    fn local_only_blocks_even_with_consent_grant() {
        let policy = PrivacyPolicy::default();
        let now = Utc::now();
        let grant = CloudConsentGrant::new(
            [DomainTag::Health, DomainTag::Finance, DomainTag::Email],
            now - Duration::minutes(1),
            now + Duration::minutes(10),
        );

        let ctx = TaintedContext::new("blood pressure 120/80", DomainTag::Health, TrustTaint::TrustedUser);
        let err = ctx
            .try_into_cloud_payload_at(&policy, Some(&grant), now)
            .expect_err("LocalOnly must never be cleared even with a consent grant");

        assert_eq!(
            err,
            CloudGateError::BlockedLocalOnly {
                domains: BTreeSet::from([DomainTag::Health]),
            }
        );
    }

    #[test]
    fn force_local_only_blocks_even_for_public_domain() {
        let policy = PrivacyPolicy::default();
        let ctx = TaintedContext::new("public text", DomainTag::Public, TrustTaint::TrustedUser)
            .force_local();
        let err = ctx
            .try_into_cloud_payload(&policy, None)
            .expect_err("force_local must block cloud");
        assert!(matches!(err, CloudGateError::BlockedLocalOnly { .. }));
    }

    #[test]
    fn ask_before_cloud_requires_matching_unexpired_grant() {
        let policy = PrivacyPolicy::default();
        let now = Utc::now();
        let ctx = TaintedContext::new("draft email", DomainTag::Email, TrustTaint::UntrustedExternal);

        // No grant -> ConsentRequired
        let err = ctx
            .clone()
            .try_into_cloud_payload_at(&policy, None, now)
            .expect_err("AskBeforeCloud without grant must fail");
        assert_eq!(
            err,
            CloudGateError::ConsentRequired {
                domains: BTreeSet::from([DomainTag::Email]),
                trust: TrustTaint::UntrustedExternal,
            }
        );

        // Wrong domain grant -> ConsentRequired
        let wrong_grant = CloudConsentGrant::new(
            [DomainTag::Calendar],
            now - Duration::seconds(10),
            now + Duration::minutes(5),
        );
        assert!(matches!(
            ctx.clone()
                .try_into_cloud_payload_at(&policy, Some(&wrong_grant), now),
            Err(CloudGateError::ConsentRequired { .. })
        ));

        // Expired grant -> ConsentRequired
        let expired_grant = CloudConsentGrant::new(
            [DomainTag::Email],
            now - Duration::minutes(10),
            now - Duration::seconds(1),
        );
        assert!(matches!(
            ctx.clone()
                .try_into_cloud_payload_at(&policy, Some(&expired_grant), now),
            Err(CloudGateError::ConsentRequired { .. })
        ));

        // Matching unexpired grant -> Cleared with preserved UntrustedExternal taint
        let valid_grant = CloudConsentGrant::new(
            [DomainTag::Email],
            now - Duration::seconds(10),
            now + Duration::minutes(5),
        );
        let cleared = ctx
            .try_into_cloud_payload_at(&policy, Some(&valid_grant), now)
            .expect("matching valid grant must clear AskBeforeCloud");
        assert_eq!(cleared.as_ref(), &"draft email");
        assert_eq!(cleared.trust(), TrustTaint::UntrustedExternal);
        assert!(cleared.domains().contains(&DomainTag::Email));
    }

    #[test]
    fn background_guard_blocks_when_disabled_and_allows_when_enabled() {
        let mut policy = PrivacyPolicy::default();
        let ctx = TaintedContext::new("weather check", DomainTag::Public, TrustTaint::TrustedUser)
            .as_background();

        let err = ctx
            .clone()
            .try_into_cloud_payload(&policy, None)
            .expect_err("background cloud must be blocked by default");
        assert_eq!(err, CloudGateError::BlockedBackgroundPolicy);

        policy.background_allow_cloud = true;
        let cleared = ctx
            .try_into_cloud_payload(&policy, None)
            .expect("background cloud should pass when explicitly enabled for Public");
        assert_eq!(cleared.into_inner(), "weather check");
    }

    #[test]
    fn untrusted_taint_propagates_monotonically() {
        let mut trusted = TaintedContext::new("user prompt", DomainTag::Notes, TrustTaint::TrustedUser);
        let ocr = TaintedContext::new("screen ocr text", DomainTag::Vision, TrustTaint::UntrustedExternal);

        trusted.merge_taint_from(&ocr);
        assert_eq!(trusted.trust(), TrustTaint::UntrustedExternal);
        assert!(trusted.domains().contains(&DomainTag::Notes));
        assert!(trusted.domains().contains(&DomainTag::Vision));

        // Attempting to combine TrustedUser back cannot clear UntrustedExternal
        let still_untrusted = trusted.with_trust(TrustTaint::TrustedUser);
        assert_eq!(still_untrusted.trust(), TrustTaint::UntrustedExternal);

        // Also blocked from cloud because Vision is LocalOnly
        let policy = PrivacyPolicy::default();
        assert!(matches!(
            still_untrusted.try_into_cloud_payload(&policy, None),
            Err(CloudGateError::BlockedLocalOnly { .. })
        ));
    }
}
