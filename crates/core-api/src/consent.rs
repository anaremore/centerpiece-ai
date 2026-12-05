use std::{
    collections::{BTreeSet, HashMap},
    sync::{Mutex, PoisonError},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use chrono::{DateTime, Duration, Utc};
use core_router::RouteRequest;
use core_types::{CloudConsentGrant, DomainTag, ReasoningEffort, TrustTaint, TurnSurface};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// How long the user has to answer a consent question.
pub const CONSENT_TTL_SECS: i64 = 120;
/// Unanswered questions kept at once; the oldest is dropped first.
const MAX_PENDING: usize = 32;

/// How long a redeemed consent may take to be used.
const GRANT_TTL_SECS: i64 = 60;

/// Values that can be taken out once, with a random token, until they expire.
struct OneTime<T>(Mutex<Entries<T>>);

/// Expiry and value by the hash of the token.
type Entries<T> = HashMap<[u8; 32], (DateTime<Utc>, T)>;

impl<T> Default for OneTime<T> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<T> OneTime<T> {
    fn put(&self, value: T, now: DateTime<Utc>) -> (String, DateTime<Utc>) {
        let mut secret = zeroize::Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(secret.as_mut());
        let token = Base64UrlUnpadded::encode_string(secret.as_ref());
        let expires_at = now + Duration::seconds(CONSENT_TTL_SECS);

        let mut pending = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        pending.retain(|_, (expires_at, _)| now < *expires_at);
        if pending.len() >= MAX_PENDING {
            let oldest = pending.iter().min_by_key(|(_, (expires_at, _))| *expires_at);
            if let Some(key) = oldest.map(|(key, _)| *key) {
                pending.remove(&key);
            }
        }
        pending.insert(Sha256::digest(&token).into(), (expires_at, value));
        (token, expires_at)
    }

    fn take(&self, token: &str, now: DateTime<Utc>) -> Option<T> {
        let key: [u8; 32] = Sha256::digest(token).into();
        let (expires_at, value) = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key)?;
        (now < expires_at).then_some(value)
    }
}

/// Consent questions waiting for an answer.
///
/// The client gets an opaque single-use token. What it stands for, namely the exact request and the
/// domains and trust level the user was asked about, stays here. Redeeming it yields that request
/// and a grant for nothing beyond it.
#[derive(Default)]
pub struct ConsentStore {
    turns: OneTime<Pending>,
    approvals: OneTime<(Uuid, Scope)>,
}

/// What the user was asked about.
struct Scope {
    domains: BTreeSet<DomainTag>,
    trust: TrustTaint,
}

impl Scope {
    fn grant(self, now: DateTime<Utc>) -> CloudConsentGrant {
        let expires_at = now + Duration::seconds(GRANT_TTL_SECS);
        let grant = CloudConsentGrant::new(self.domains, now, expires_at);
        if self.trust.is_untrusted() {
            // The question said so.
            grant.allow_untrusted()
        } else {
            grant
        }
    }
}

/// What the client asked for, kept with a consent question so the answer has to match it.
pub struct Asked {
    pub use_memory: bool,
    /// The client's explicit domains, or `None` for automatic classification. Compared with the
    /// claim instead of the request's classified domains, which the client never chose.
    pub domain_override: Option<BTreeSet<DomainTag>>,
}

struct Pending {
    request: RouteRequest,
    asked: Asked,
    thread_updated_at: DateTime<Utc>,
    scope: Scope,
}

/// What the client says it is getting consent for. It has to match the question.
pub struct Claim<'a> {
    pub thread_id: Uuid,
    pub message: &'a str,
    /// `None`: automatic, as in the question.
    pub domains: Option<&'a BTreeSet<DomainTag>>,
    pub use_memory: bool,
    pub thread_updated_at: DateTime<Utc>,
    /// Issue #12e: the effort the answer asks for. A token issued for `off` cannot be spent on
    /// `high` (which may cost far more of a subscription's quota than the user agreed to).
    pub effort: ReasoningEffort,
    pub surface: TurnSurface,
}

impl ConsentStore {
    /// Drops every chat turn waiting for consent, with its message text, and returns how many
    /// there were ("Forget the last 15 min", Issue #10b: they are all younger than that).
    pub fn forget_turns(&self) -> usize {
        let mut pending = self.turns.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = pending.len();
        pending.clear();
        count
    }

    /// Drops the chat turns of `thread_id` waiting for consent, with their message text, and
    /// returns how many there were (the thread is being deleted, Issue #21).
    pub fn forget_thread_turns(&self, thread_id: Uuid) -> usize {
        let mut pending = self.turns.0.lock().unwrap_or_else(PoisonError::into_inner);
        let before = pending.len();
        pending.retain(|_, (_, turn)| turn.request.thread_id != thread_id);
        before - pending.len()
    }

    /// Records a question about `request` and returns its token and expiry.
    pub fn ask(
        &self,
        request: RouteRequest,
        asked: Asked,
        thread_updated_at: DateTime<Utc>,
        domains: BTreeSet<DomainTag>,
        trust: TrustTaint,
        now: DateTime<Utc>,
    ) -> (String, DateTime<Utc>) {
        let pending = Pending {
            request,
            asked,
            thread_updated_at,
            scope: Scope { domains, trust },
        };
        self.turns.put(pending, now)
    }

    /// Records a question about sending the approved call `approval_id` to a cloud service.
    pub fn ask_for_approval(
        &self,
        approval_id: Uuid,
        domains: BTreeSet<DomainTag>,
        trust: TrustTaint,
        now: DateTime<Utc>,
    ) -> (String, DateTime<Utc>) {
        self.approvals
            .put((approval_id, Scope { domains, trust }), now)
    }

    /// Spends a token from [`Self::ask_for_approval`]. Any attempt uses it up.
    pub fn redeem_for_approval(
        &self,
        token: &str,
        approval_id: Uuid,
        now: DateTime<Utc>,
    ) -> Option<CloudConsentGrant> {
        let (asked_about, scope) = self.approvals.take(token, now)?;
        (asked_about == approval_id).then(|| scope.grant(now))
    }

    /// Spends a token. Any attempt uses it up, also one whose claim does not match.
    pub fn redeem(
        &self,
        token: &str,
        claim: &Claim<'_>,
        now: DateTime<Utc>,
    ) -> Option<RouteRequest> {
        let Pending {
            mut request,
            asked,
            thread_updated_at,
            scope,
        } = self.turns.take(token, now)?;
        let matches = request.thread_id == claim.thread_id
            && request.user_message == claim.message
            && asked.domain_override.as_ref() == claim.domains
            && asked.use_memory == claim.use_memory
            && thread_updated_at == claim.thread_updated_at
            && request.effort == claim.effort
            && request.surface == claim.surface;
        if !matches {
            return None;
        }
        request.consent_grant = Some(scope.grant(now).for_thread(request.thread_id));
        Some(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> RouteRequest {
        RouteRequest::new(
            Uuid::from_u128(1),
            "hello",
            [DomainTag::Notes],
            TrustTaint::TrustedUser,
        )
    }

    fn redeem(
        store: &ConsentStore,
        token: &str,
        message: &str,
        now: DateTime<Utc>,
    ) -> Option<RouteRequest> {
        let claim = Claim {
            thread_id: Uuid::from_u128(1),
            message,
            domains: Some(&BTreeSet::from([DomainTag::Notes])),
            use_memory: false,
            thread_updated_at: DateTime::UNIX_EPOCH,
            effort: ReasoningEffort::Auto,
            surface: TurnSurface::FullChat,
        };
        store.redeem(token, &claim, now)
    }

    fn ask(store: &ConsentStore, trust: TrustTaint, now: DateTime<Utc>) -> String {
        let domains = BTreeSet::from([DomainTag::Notes]);
        store
            .ask(
                request(),
                Asked {
                    use_memory: false,
                    domain_override: Some(BTreeSet::from([DomainTag::Notes])),
                },
                DateTime::UNIX_EPOCH,
                domains,
                trust,
                now,
            )
            .0
    }

    #[test]
    fn grant_covers_exactly_what_was_asked() {
        let now = Utc::now();
        let store = ConsentStore::default();

        let token = ask(&store, TrustTaint::TrustedUser, now);
        let request = redeem(&store, &token, "hello", now).expect("redeem");
        let grant = request.consent_grant.expect("grant");
        assert_eq!(grant.allowed_domains, BTreeSet::from([DomainTag::Notes]));
        assert_eq!(grant.thread_id, Some(Uuid::from_u128(1)));
        assert!(!grant.allow_untrusted_context);

        let token = ask(&store, TrustTaint::UntrustedExternal, now);
        let request = redeem(&store, &token, "hello", now).expect("redeem");
        assert!(
            request
                .consent_grant
                .expect("grant")
                .allow_untrusted_context
        );
    }

    /// Issue #12a: an automatic turn's request carries classified domains the client never
    /// sent. Its answer (`domains: None`) must match the question, not those domains. Fails if
    /// `redeem` compares the claim with `request.input_domains`.
    #[test]
    fn automatic_domains_match_an_automatic_answer_only() {
        let now = Utc::now();
        let store = ConsentStore::default();
        let ask_auto = || {
            let classified = BTreeSet::from([DomainTag::Notes]);
            let asked = Asked {
                use_memory: true,
                domain_override: None,
            };
            let trust = TrustTaint::TrustedUser;
            store
                .ask(
                    request(),
                    asked,
                    DateTime::UNIX_EPOCH,
                    classified,
                    trust,
                    now,
                )
                .0
        };
        let claim = |domains| Claim {
            thread_id: Uuid::from_u128(1),
            message: "hello",
            domains,
            use_memory: true,
            thread_updated_at: DateTime::UNIX_EPOCH,
            effort: ReasoningEffort::Auto,
            surface: TurnSurface::FullChat,
        };

        let token = ask_auto();
        let request = store
            .redeem(&token, &claim(None), now)
            .expect("first click");
        assert_eq!(request.input_domains, BTreeSet::from([DomainTag::Notes]));
        assert!(request.consent_grant.is_some());

        // Claiming an explicit choice for an automatic question does not match (and burns it).
        let token = ask_auto();
        let explicit = BTreeSet::from([DomainTag::Notes]);
        assert!(store.redeem(&token, &claim(Some(&explicit)), now).is_none());
        assert!(store.redeem(&token, &claim(None), now).is_none());
    }

    /// Issue #12e: a token issued for one effort cannot be replayed with another, and the failed
    /// attempt burns it. Fails if `redeem` ignores `claim.effort`.
    #[test]
    fn consent_is_bound_to_the_effort_asked_about() {
        let now = Utc::now();
        let store = ConsentStore::default();
        let ask_off = || {
            let mut asked_about = request();
            asked_about.effort = ReasoningEffort::Off;
            store
                .ask(
                    asked_about,
                    Asked {
                        use_memory: false,
                        domain_override: Some(BTreeSet::from([DomainTag::Notes])),
                    },
                    DateTime::UNIX_EPOCH,
                    BTreeSet::from([DomainTag::Notes]),
                    TrustTaint::TrustedUser,
                    now,
                )
                .0
        };
        let domains = BTreeSet::from([DomainTag::Notes]);
        let claim = |effort, surface| Claim {
            thread_id: Uuid::from_u128(1),
            message: "hello",
            domains: Some(&domains),
            use_memory: false,
            thread_updated_at: DateTime::UNIX_EPOCH,
            effort,
            surface,
        };

        let token = ask_off();
        assert!(store
            .redeem(&token, &claim(ReasoningEffort::High, TurnSurface::FullChat), now)
            .is_none());
        // Burned: the honest answer no longer works either.
        assert!(store
            .redeem(&token, &claim(ReasoningEffort::Off, TurnSurface::FullChat), now)
            .is_none());

        let token = ask_off();
        assert!(store
            .redeem(&token, &claim(ReasoningEffort::Off, TurnSurface::QuickChat), now)
            .is_none());

        let token = ask_off();
        let granted = store
            .redeem(&token, &claim(ReasoningEffort::Off, TurnSurface::FullChat), now)
            .expect("matching answer");
        assert_eq!(granted.effort, ReasoningEffort::Off);
        assert!(granted.consent_grant.is_some());
    }

    #[test]
    fn tokens_expire_and_burn_on_any_attempt() {
        let now = Utc::now();
        let store = ConsentStore::default();

        let token = ask(&store, TrustTaint::TrustedUser, now);
        let late = now + Duration::seconds(CONSENT_TTL_SECS);
        assert!(redeem(&store, &token, "hello", late).is_none());

        let token = ask(&store, TrustTaint::TrustedUser, now);
        assert!(redeem(&store, &token, "something else", now).is_none());
        assert!(redeem(&store, &token, "hello", now).is_none());

        let token = ask(&store, TrustTaint::TrustedUser, now);
        assert!(redeem(&store, &token, "hello", now).is_some());
        assert!(redeem(&store, &token, "hello", now).is_none());
    }

    #[test]
    fn consent_for_an_approval_is_for_that_one_only() {
        let now = Utc::now();
        let store = ConsentStore::default();
        let (id, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let ask = || {
            let domains = BTreeSet::from([DomainTag::Notes]);
            let trust = TrustTaint::UntrustedExternal;
            store.ask_for_approval(id, domains, trust, now).0
        };

        let token = ask();
        assert!(store.redeem_for_approval(&token, other, now).is_none());
        assert!(store.redeem_for_approval(&token, id, now).is_none());

        let token = ask();
        let grant = store.redeem_for_approval(&token, id, now).expect("grant");
        assert_eq!(grant.allowed_domains, BTreeSet::from([DomainTag::Notes]));
        assert!(grant.allow_untrusted_context);
        assert!(store.redeem_for_approval(&token, id, now).is_none());
        // A token for a chat turn is not one for an approval.
        let token = self::ask(&store, TrustTaint::TrustedUser, now);
        assert!(store.redeem_for_approval(&token, id, now).is_none());
    }

    #[test]
    fn pending_questions_are_bounded() {
        let now = Utc::now();
        let store = ConsentStore::default();
        let first = ask(&store, TrustTaint::TrustedUser, now);
        for i in 1..=MAX_PENDING {
            let later = now + Duration::milliseconds(i as i64);
            ask(&store, TrustTaint::TrustedUser, later);
        }
        assert_eq!(store.turns.0.lock().expect("lock").len(), MAX_PENDING);
        assert!(redeem(&store, &first, "hello", now).is_none());
    }
}
