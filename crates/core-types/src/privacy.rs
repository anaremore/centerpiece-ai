use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::scrub::{HardPiiScrub, RedactionKind};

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
    /// What the user listens to and the playback devices it plays on (Spotify Connect, Issue
    /// #26a). Personal, but far less sensitive than health or money.
    Media,
}

impl DomainTag {
    /// All supported domain tags in canonical order.
    pub const ALL: [Self; 12] = [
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
        Self::Media,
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
            Self::Media => "media",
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
            "media" => Ok(Self::Media),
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

impl DomainPolicy {
    /// Returns whichever of the two policies lets less data leave the device.
    #[must_use]
    pub const fn stricter(self, other: Self) -> Self {
        match (self, other) {
            (Self::LocalOnly, _) | (_, Self::LocalOnly) => Self::LocalOnly,
            (Self::AskBeforeCloud, _) | (_, Self::AskBeforeCloud) => Self::AskBeforeCloud,
            (Self::CloudAllowed, Self::CloudAllowed) => Self::CloudAllowed,
        }
    }
}

/// Named starting points for a [`PrivacyPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyPreset {
    /// Low friction: everyday domains may use the cloud without asking. Health, finance, vision
    /// and audio stay on the device.
    OpenDefault,
    /// Same as `PrivacyPolicy::default()`: asks before personal data leaves the device.
    BalancedAsk,
    /// Maximum privacy: no personal domain ever leaves the device, and public data only with
    /// consent.
    StrictLocal,
}

impl PrivacyPreset {
    /// All presets, from the most open to the strictest.
    pub const ALL: [Self; 3] = [Self::OpenDefault, Self::BalancedAsk, Self::StrictLocal];

    /// Stable snake_case identifier, equal to the serialized form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenDefault => "open_default",
            Self::BalancedAsk => "balanced_ask",
            Self::StrictLocal => "strict_local",
        }
    }

    /// The policy this preset assigns to `domain`.
    ///
    /// There is no wildcard arm on purpose: a new `DomainTag` must be classified for each preset.
    #[must_use]
    pub const fn policy_for(self, domain: DomainTag) -> DomainPolicy {
        use DomainPolicy::{AskBeforeCloud, CloudAllowed, LocalOnly};
        match domain {
            DomainTag::Audio | DomainTag::Health | DomainTag::Finance | DomainTag::Vision => {
                LocalOnly
            }
            // Smart-home state (who is home, which lights are on) and the tools that change it stay
            // on the device unless the user opened the domain on purpose (Issue #25a).
            DomainTag::Activity | DomainTag::SmartHome => match self {
                Self::OpenDefault => CloudAllowed,
                Self::BalancedAsk | Self::StrictLocal => LocalOnly,
            },
            // Listening history and playback devices (Issue #26a): like the everyday productivity
            // domains, asked about under the balanced preset and kept local under the strict one.
            DomainTag::Email
            | DomainTag::Calendar
            | DomainTag::Notes
            | DomainTag::Tasks
            | DomainTag::Media => {
                match self {
                    Self::OpenDefault => CloudAllowed,
                    Self::BalancedAsk => AskBeforeCloud,
                    Self::StrictLocal => LocalOnly,
                }
            }
            DomainTag::Public => match self {
                Self::OpenDefault | Self::BalancedAsk => CloudAllowed,
                Self::StrictLocal => AskBeforeCloud,
            },
        }
    }
}

impl fmt::Display for PrivacyPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// User-configurable privacy policy map and global cloud budget / background guards.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyPolicy {
    pub domain_policies: BTreeMap<DomainTag, DomainPolicy>,
    pub background_allow_cloud: bool,
    pub monthly_cloud_budget_usd: f64,
    /// Issue #96 (`ADR-058`): lets a subscription CLI run its own server-side web search, only on
    /// a cloud turn whose every carried domain is `Public` (never a personal domain, consented or
    /// not). Off by default and in every preset; [`Self::tightened_to_strict_local`] turns it off.
    /// Changed only on this machine (`PUT /privacy/policy` is loopback-only).
    #[serde(default)]
    pub allow_cloud_web_search: bool,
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
        domain_policies.insert(DomainTag::SmartHome, DomainPolicy::LocalOnly);

        // AskBeforeCloud by default
        domain_policies.insert(DomainTag::Email, DomainPolicy::AskBeforeCloud);
        domain_policies.insert(DomainTag::Calendar, DomainPolicy::AskBeforeCloud);
        domain_policies.insert(DomainTag::Notes, DomainPolicy::AskBeforeCloud);
        domain_policies.insert(DomainTag::Tasks, DomainPolicy::AskBeforeCloud);
        domain_policies.insert(DomainTag::Media, DomainPolicy::AskBeforeCloud);

        // CloudAllowed by default
        domain_policies.insert(DomainTag::Public, DomainPolicy::CloudAllowed);

        Self {
            domain_policies,
            background_allow_cloud: false,
            monthly_cloud_budget_usd: 10.0,
            allow_cloud_web_search: false,
        }
    }
}

impl PrivacyPolicy {
    /// Builds the complete policy of a named preset. No preset allows background cloud use, and
    /// all use the default cloud budget.
    #[must_use]
    pub fn from_preset(preset: PrivacyPreset) -> Self {
        Self {
            domain_policies: DomainTag::ALL
                .into_iter()
                .map(|domain| (domain, preset.policy_for(domain)))
                .collect(),
            background_allow_cloud: false,
            monthly_cloud_budget_usd: Self::default().monthly_cloud_budget_usd,
            allow_cloud_web_search: false,
        }
    }

    /// Whether this policy lets exactly the same data leave the device as `preset`. The budget is
    /// not part of a preset; [`Self::allow_cloud_web_search`] is ignored for `BalancedAsk` and
    /// `OpenDefault`, while `StrictLocal` requires it to be off (Issue #96 Fix R1).
    #[must_use]
    pub fn matches_preset(&self, preset: PrivacyPreset) -> bool {
        !self.background_allow_cloud
            && (preset != PrivacyPreset::StrictLocal || !self.allow_cloud_web_search)
            && DomainTag::ALL
                .into_iter()
                .all(|domain| self.policy_for(domain) == preset.policy_for(domain))
    }

    /// Returns this policy with every setting at least as strict as [`PrivacyPreset::StrictLocal`].
    ///
    /// Only ever tightens: a domain that is already stricter, or missing and therefore
    /// `LocalOnly`, stays so, and the cloud budget is unchanged.
    #[must_use]
    pub fn tightened_to_strict_local(&self) -> Self {
        Self {
            domain_policies: DomainTag::ALL
                .into_iter()
                .map(|domain| {
                    let strict = PrivacyPreset::StrictLocal.policy_for(domain);
                    (domain, self.policy_for(domain).stricter(strict))
                })
                .collect(),
            background_allow_cloud: false,
            monthly_cloud_budget_usd: self.monthly_cloud_budget_usd,
            allow_cloud_web_search: false,
        }
    }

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
/// Server-constructed only (intentionally does not implement `Deserialize`).
/// Note: A `CloudConsentGrant` NEVER overrides `DomainPolicy::LocalOnly` or
/// `TaintedContext::force_local_only`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
    ///
    /// Fails closed: `allow_untrusted_context` defaults to `false`; callers must
    /// explicitly opt in via `.allow_untrusted()` when permitting untrusted external
    /// context (e.g. email bodies, web clips) to be sent to a cloud model.
    #[must_use]
    pub fn new(
        allowed_domains: impl IntoIterator<Item = DomainTag>,
        granted_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            grant_id: Uuid::new_v4(),
            allowed_domains: allowed_domains.into_iter().collect(),
            allow_untrusted_context: false,
            granted_at,
            expires_at,
            thread_id: None,
        }
    }

    /// Explicitly permits untrusted external context under this consent grant.
    #[must_use]
    pub const fn allow_untrusted(mut self) -> Self {
        self.allow_untrusted_context = true;
        self
    }

    /// Scopes this consent grant to a single `ChatThread`.
    #[must_use]
    pub const fn for_thread(mut self, thread_id: Uuid) -> Self {
        self.thread_id = Some(thread_id);
        self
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
#[derive(Clone, PartialEq, Eq)]
pub struct TaintedContext<T> {
    payload: T,
    domains: BTreeSet<DomainTag>,
    trust: TrustTaint,
    is_background: bool,
    force_local_only: bool,
    thread_id: Option<Uuid>,
}

impl<T> fmt::Debug for TaintedContext<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaintedContext")
            .field("payload", &"[REDACTED]")
            .field("domains", &self.domains)
            .field("trust", &self.trust)
            .field("is_background", &self.is_background)
            .field("force_local_only", &self.force_local_only)
            .field("thread_id", &self.thread_id)
            .finish()
    }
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
            thread_id: None,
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
            thread_id: None,
        }
    }

    /// Binds this context to a specific `ChatThread` for consent-grant scoping.
    ///
    /// Fail-closed: if this context is already bound to a different thread ID,
    /// refuses rebinding and permanently sets `force_local_only = true`.
    #[must_use]
    pub const fn with_thread_id(mut self, thread_id: Uuid) -> Self {
        match self.thread_id {
            None => self.thread_id = Some(thread_id),
            Some(existing) if existing.as_u128() == thread_id.as_u128() => {}
            Some(_) => self.force_local_only = true,
        }
        self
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
    ///
    /// If `self` and `other` belong to different threads, fails closed by locking local-only.
    pub fn merge_taint_from<U>(&mut self, other: &TaintedContext<U>) {
        self.domains.extend(other.domains.iter().copied());
        self.trust = self.trust.combine(other.trust);
        self.is_background = self.is_background || other.is_background;
        self.force_local_only = self.force_local_only || other.force_local_only;
        match (self.thread_id, other.thread_id) {
            (None, Some(tid)) => self.thread_id = Some(tid),
            (Some(a), Some(b)) if a != b => self.force_local_only = true,
            _ => {}
        }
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
            thread_id: self.thread_id,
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

    #[must_use]
    pub const fn thread_id(&self) -> Option<Uuid> {
        self.thread_id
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

        // 3. AskBeforeCloud domains require a valid, unexpired, covering, thread-matching consent grant.
        let ask_domains: BTreeSet<DomainTag> = self
            .domains
            .iter()
            .copied()
            .filter(|d| policy.policy_for(*d) == DomainPolicy::AskBeforeCloud)
            .collect();

        if !ask_domains.is_empty() {
            let consent_ok = consent.is_some_and(|grant| {
                let thread_matches = match grant.thread_id {
                    Some(grant_tid) => self.thread_id == Some(grant_tid),
                    None => true,
                };
                grant.is_valid_at(now)
                    && thread_matches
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
#[derive(Clone, PartialEq, Eq)]
pub struct CloudCleared<T> {
    payload: T,
    domains: BTreeSet<DomainTag>,
    trust: TrustTaint,
}

impl<T> fmt::Debug for CloudCleared<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudCleared")
            .field("payload", &"[REDACTED]")
            .field("domains", &self.domains)
            .field("trust", &self.trust)
            .finish()
    }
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
}

impl<T: HardPiiScrub> CloudCleared<T> {
    /// Removes hard secrets and PII from the payload just before it is sent.
    ///
    /// The only way to change a payload after clearance, because it only takes data away. Repeating
    /// it is harmless.
    pub fn scrub_hard_pii(&mut self) -> Vec<RedactionKind> {
        self.payload.scrub_hard_pii()
    }
}

/// A cleared payload that may offer tools to the model, and can have them taken away.
pub trait StripTools {
    /// Removes every tool definition. Must never add or widen anything.
    fn strip_tools(&mut self);
}

impl<T: StripTools> CloudCleared<T> {
    /// The same cleared payload with every tool definition removed, for a fallback sink that must
    /// not get more than the text (a failover never escalates tool access).
    ///
    /// Like [`Self::scrub_hard_pii`] it only takes data away, so the clearance still holds.
    #[must_use]
    pub fn without_tools(mut self) -> Self {
        self.payload.strip_tools();
        self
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
            DomainTag::SmartHome,
        ] {
            assert_eq!(policy.policy_for(d), DomainPolicy::LocalOnly);
        }
        for d in [
            DomainTag::Email,
            DomainTag::Calendar,
            DomainTag::Notes,
            DomainTag::Tasks,
            DomainTag::Media,
        ] {
            assert_eq!(policy.policy_for(d), DomainPolicy::AskBeforeCloud);
        }
        assert_eq!(policy.policy_for(DomainTag::Public), DomainPolicy::CloudAllowed);
        assert!(!policy.background_allow_cloud);
    }

    #[test]
    fn presets_assign_the_documented_policy_to_every_domain() {
        use DomainPolicy::{AskBeforeCloud as Ask, CloudAllowed as Cloud, LocalOnly as Local};
        let matrix = [
            // Domain, OpenDefault, BalancedAsk, StrictLocal
            (DomainTag::Audio, Local, Local, Local),
            (DomainTag::Health, Local, Local, Local),
            (DomainTag::Finance, Local, Local, Local),
            (DomainTag::Vision, Local, Local, Local),
            (DomainTag::Activity, Cloud, Local, Local),
            (DomainTag::Email, Cloud, Ask, Local),
            (DomainTag::Calendar, Cloud, Ask, Local),
            (DomainTag::Notes, Cloud, Ask, Local),
            (DomainTag::Tasks, Cloud, Ask, Local),
            (DomainTag::SmartHome, Cloud, Local, Local),
            (DomainTag::Public, Cloud, Cloud, Ask),
            (DomainTag::Media, Cloud, Ask, Local),
        ];
        assert_eq!(matrix.len(), DomainTag::ALL.len());
        let [open, balanced, strict] = PrivacyPreset::ALL.map(PrivacyPolicy::from_preset);
        for (domain, in_open, in_balanced, in_strict) in matrix {
            assert_eq!(open.policy_for(domain), in_open, "{domain}");
            assert_eq!(balanced.policy_for(domain), in_balanced, "{domain}");
            assert_eq!(strict.policy_for(domain), in_strict, "{domain}");
        }
        assert_eq!(balanced, PrivacyPolicy::default());

        for (preset, policy) in PrivacyPreset::ALL.into_iter().zip([open, balanced, strict]) {
            assert!(!policy.background_allow_cloud);
            assert_eq!(policy.domain_policies.len(), DomainTag::ALL.len());
            for other in PrivacyPreset::ALL {
                assert_eq!(policy.matches_preset(other), other == preset);
            }
            assert_eq!(
                serde_json::to_value(preset).expect("serialize"),
                preset.as_str()
            );
        }
    }

    #[test]
    fn tightening_to_strict_local_never_loosens_anything() {
        use DomainPolicy::{AskBeforeCloud, CloudAllowed, LocalOnly};
        let openness = |policy| match policy {
            LocalOnly => 0,
            AskBeforeCloud => 1,
            CloudAllowed => 2,
        };
        for domain in DomainTag::ALL {
            for setting in [None, Some(LocalOnly), Some(AskBeforeCloud), Some(CloudAllowed)] {
                for background_allow_cloud in [false, true] {
                    let mut before = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
                    before.background_allow_cloud = background_allow_cloud;
                    before.monthly_cloud_budget_usd = 3.5;
                    match setting {
                        Some(policy) => before.set_policy(domain, policy),
                        None => {
                            before.domain_policies.remove(&domain);
                        }
                    }

                    let after = before.tightened_to_strict_local();
                    for d in DomainTag::ALL {
                        let limit = openness(PrivacyPreset::StrictLocal.policy_for(d));
                        assert_eq!(
                            openness(after.policy_for(d)),
                            openness(before.policy_for(d)).min(limit),
                            "{d}"
                        );
                    }
                    assert!(!after.background_allow_cloud);
                    assert_eq!(after.monthly_cloud_budget_usd, 3.5);
                    assert_eq!(after.tightened_to_strict_local(), after);
                }
            }
        }
    }

    /// Issue #96 (`ADR-058`): cloud web search is off unless turned on, a policy saved before it
    /// existed loads with it off, no preset turns it on, and "strict local" turns it off.
    #[test]
    fn cloud_web_search_is_off_by_default_and_strict_local_turns_it_off() {
        assert!(!PrivacyPolicy::default().allow_cloud_web_search);
        for preset in PrivacyPreset::ALL {
            assert!(!PrivacyPolicy::from_preset(preset).allow_cloud_web_search, "{preset}");
        }
        let mut saved = serde_json::to_value(PrivacyPolicy::default()).expect("json");
        saved
            .as_object_mut()
            .expect("object")
            .remove("allow_cloud_web_search");
        let old: PrivacyPolicy = serde_json::from_value(saved).expect("an older policy loads");
        assert!(!old.allow_cloud_web_search);

        let mut on = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
        on.allow_cloud_web_search = true;
        // Not part of what a preset lets leave: the domains still match.
        assert!(on.matches_preset(PrivacyPreset::OpenDefault));
        let round_trip: PrivacyPolicy =
            serde_json::from_value(serde_json::to_value(&on).expect("json")).expect("load");
        assert!(round_trip.allow_cloud_web_search);
        assert!(!on.tightened_to_strict_local().allow_cloud_web_search);
    }

    #[test]
    fn missing_domain_in_policy_fails_closed_to_local_only() {
        let empty = PrivacyPolicy {
            domain_policies: BTreeMap::new(),
            background_allow_cloud: true,
            monthly_cloud_budget_usd: 50.0,
            allow_cloud_web_search: true,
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

        // Default grant has allow_untrusted_context = false -> must block UntrustedExternal
        let default_grant = CloudConsentGrant::new(
            [DomainTag::Email],
            now - Duration::seconds(10),
            now + Duration::minutes(5),
        );
        assert!(!default_grant.allow_untrusted_context);
        assert!(matches!(
            ctx.clone()
                .try_into_cloud_payload_at(&policy, Some(&default_grant), now),
            Err(CloudGateError::ConsentRequired {
                trust: TrustTaint::UntrustedExternal,
                ..
            })
        ));

        // Explicit .allow_untrusted() grant -> Cleared with preserved UntrustedExternal taint
        let valid_grant = default_grant.allow_untrusted();
        let cleared = ctx
            .try_into_cloud_payload_at(&policy, Some(&valid_grant), now)
            .expect("matching valid grant with allow_untrusted must clear AskBeforeCloud");
        assert_eq!(cleared.as_ref(), &"draft email");
        assert_eq!(cleared.trust(), TrustTaint::UntrustedExternal);
        assert!(cleared.domains().contains(&DomainTag::Email));
    }

    #[test]
    fn consent_grant_enforces_thread_id_scope() {
        let policy = PrivacyPolicy::default();
        let now = Utc::now();
        let thread_a = Uuid::new_v4();
        let thread_b = Uuid::new_v4();

        let grant = CloudConsentGrant::new(
            [DomainTag::Notes],
            now - Duration::seconds(5),
            now + Duration::minutes(5),
        )
        .for_thread(thread_a);

        // Missing thread_id on context -> rejected
        let no_tid = TaintedContext::new("note text", DomainTag::Notes, TrustTaint::TrustedUser);
        assert!(matches!(
            no_tid.try_into_cloud_payload_at(&policy, Some(&grant), now),
            Err(CloudGateError::ConsentRequired { .. })
        ));

        // Mismatched thread_id -> rejected
        let wrong_tid = TaintedContext::new("note text", DomainTag::Notes, TrustTaint::TrustedUser)
            .with_thread_id(thread_b);
        assert!(matches!(
            wrong_tid.try_into_cloud_payload_at(&policy, Some(&grant), now),
            Err(CloudGateError::ConsentRequired { .. })
        ));

        // Matching thread_id -> cleared
        let right_tid = TaintedContext::new("note text", DomainTag::Notes, TrustTaint::TrustedUser)
            .with_thread_id(thread_a);
        let cleared = right_tid
            .try_into_cloud_payload_at(&policy, Some(&grant), now)
            .expect("matching thread_id should clear");
        assert_eq!(cleared.payload(), &"note text");

        // Attempting to rebind thread_a -> thread_b locks force_local_only and blocks even with a grant for thread_b
        let grant_b = CloudConsentGrant::new(
            [DomainTag::Notes],
            now - Duration::seconds(5),
            now + Duration::minutes(5),
        )
        .for_thread(thread_b);
        let rebound = TaintedContext::new("note text", DomainTag::Notes, TrustTaint::TrustedUser)
            .with_thread_id(thread_a)
            .with_thread_id(thread_b);
        assert!(rebound.is_force_local_only());
        assert_eq!(rebound.thread_id(), Some(thread_a));
        assert!(matches!(
            rebound.try_into_cloud_payload_at(&policy, Some(&grant_b), now),
            Err(CloudGateError::BlockedLocalOnly { .. })
        ));
    }

    #[test]
    fn debug_redacts_tainted_and_cleared_payloads() {
        let policy = PrivacyPolicy::default();
        let secret = "MY_SUPER_SECRET_PAYLOAD_999";
        let ctx = TaintedContext::new(secret, DomainTag::Public, TrustTaint::TrustedUser);
        let ctx_dbg = format!("{ctx:?}");
        assert!(!ctx_dbg.contains(secret));
        assert!(ctx_dbg.contains("[REDACTED]"));

        let cleared = ctx
            .try_into_cloud_payload(&policy, None)
            .expect("public clears");
        let cleared_dbg = format!("{cleared:?}");
        assert!(!cleared_dbg.contains(secret));
        assert!(cleared_dbg.contains("[REDACTED]"));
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

    /// Issue #26a: `media` round-trips, maps to Cloud / Ask / Local across the three presets, and
    /// fails closed to `LocalOnly` when a stored policy predates it.
    #[test]
    fn media_domain_follows_the_presets_and_fails_closed_when_missing() {
        assert_eq!(DomainTag::Media.as_str(), "media");
        assert_eq!("media".parse::<DomainTag>(), Ok(DomainTag::Media));
        assert_eq!(
            serde_json::to_value(DomainTag::Media).expect("serialize"),
            "media"
        );
        assert!(DomainTag::ALL.contains(&DomainTag::Media));

        assert_eq!(
            PrivacyPreset::OpenDefault.policy_for(DomainTag::Media),
            DomainPolicy::CloudAllowed
        );
        assert_eq!(
            PrivacyPreset::BalancedAsk.policy_for(DomainTag::Media),
            DomainPolicy::AskBeforeCloud
        );
        assert_eq!(
            PrivacyPreset::StrictLocal.policy_for(DomainTag::Media),
            DomainPolicy::LocalOnly
        );

        // A policy saved before `media` existed has no entry for it: local only, never cloud.
        let mut saved = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
        saved.domain_policies.remove(&DomainTag::Media);
        assert_eq!(saved.policy_for(DomainTag::Media), DomainPolicy::LocalOnly);
        let ctx = TaintedContext::new("play jazz", DomainTag::Media, TrustTaint::TrustedUser);
        assert_eq!(
            ctx.try_into_cloud_payload(&saved, None),
            Err(CloudGateError::BlockedLocalOnly {
                domains: BTreeSet::from([DomainTag::Media]),
            })
        );
        // Under the balanced preset, media needs consent like email does.
        let ctx = TaintedContext::new("play jazz", DomainTag::Media, TrustTaint::TrustedUser);
        assert!(matches!(
            ctx.try_into_cloud_payload(&PrivacyPolicy::default(), None),
            Err(CloudGateError::ConsentRequired { .. })
        ));
        // Mixed with a local-only domain, media never clears.
        let open = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
        let ctx = TaintedContext::new("play jazz", DomainTag::Media, TrustTaint::TrustedUser)
            .with_domain(DomainTag::Finance);
        assert!(matches!(
            ctx.try_into_cloud_payload(&open, None),
            Err(CloudGateError::BlockedLocalOnly { .. })
        ));
    }

    /// Issue #96 Fix R1 (SF-2 / S1): `StrictLocal` does not match when `allow_cloud_web_search`
    /// is on, while `BalancedAsk` and `OpenDefault` keep matching.
    #[test]
    fn strict_local_preset_requires_cloud_web_search_off() {
        let mut strict = PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal);
        assert!(strict.matches_preset(PrivacyPreset::StrictLocal));
        strict.allow_cloud_web_search = true;
        assert!(!strict.matches_preset(PrivacyPreset::StrictLocal));

        let mut balanced = PrivacyPolicy::from_preset(PrivacyPreset::BalancedAsk);
        balanced.allow_cloud_web_search = true;
        assert!(balanced.matches_preset(PrivacyPreset::BalancedAsk));

        let mut open = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
        open.allow_cloud_web_search = true;
        assert!(open.matches_preset(PrivacyPreset::OpenDefault));
    }
}
