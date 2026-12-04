use std::{
    collections::{BTreeSet, HashMap},
    sync::{Mutex, PoisonError},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use chrono::{DateTime, Duration, Utc};
use core_router::RouteRequest;
use core_types::{CloudConsentGrant, DomainTag, TrustTaint};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};

/// How long the user has to answer a consent question.
pub const CONSENT_TTL_SECS: i64 = 120;
/// Unanswered questions kept at once; the oldest is dropped first.
const MAX_PENDING: usize = 32;

/// Consent questions waiting for an answer.
///
/// The client gets an opaque single-use token. What it stands for, namely the exact request and the
/// domains and trust level the user was asked about, stays here. Redeeming it yields that request
/// and a grant for nothing beyond it.
#[derive(Default)]
pub struct ConsentStore(Mutex<HashMap<[u8; 32], Pending>>);

struct Pending {
    request: RouteRequest,
    use_memory: bool,
    thread_updated_at: DateTime<Utc>,
    domains: BTreeSet<DomainTag>,
    trust: TrustTaint,
    expires_at: DateTime<Utc>,
}

/// What the client says it is getting consent for. It has to match the question.
pub struct Claim<'a> {
    pub thread_id: uuid::Uuid,
    pub message: &'a str,
    pub domains: &'a BTreeSet<DomainTag>,
    pub use_memory: bool,
    pub thread_updated_at: DateTime<Utc>,
}

impl ConsentStore {
    /// Records a question about `request` and returns its token and expiry.
    pub fn ask(
        &self,
        request: RouteRequest,
        use_memory: bool,
        thread_updated_at: DateTime<Utc>,
        domains: BTreeSet<DomainTag>,
        trust: TrustTaint,
        now: DateTime<Utc>,
    ) -> (String, DateTime<Utc>) {
        let mut secret = zeroize::Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(secret.as_mut());
        let token = Base64UrlUnpadded::encode_string(secret.as_ref());
        let expires_at = now + Duration::seconds(CONSENT_TTL_SECS);

        let mut pending = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        pending.retain(|_, p| now < p.expires_at);
        if pending.len() >= MAX_PENDING {
            let oldest = pending.iter().min_by_key(|(_, p)| p.expires_at);
            if let Some(key) = oldest.map(|(key, _)| *key) {
                pending.remove(&key);
            }
        }
        pending.insert(
            Sha256::digest(&token).into(),
            Pending {
                request,
                use_memory,
                thread_updated_at,
                domains,
                trust,
                expires_at,
            },
        );
        (token, expires_at)
    }

    /// Spends a token. Any attempt uses it up, also one whose claim does not match.
    pub fn redeem(
        &self,
        token: &str,
        claim: &Claim<'_>,
        now: DateTime<Utc>,
    ) -> Option<RouteRequest> {
        let key: [u8; 32] = Sha256::digest(token).into();
        let pending = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key)?;
        let Pending {
            mut request,
            use_memory,
            thread_updated_at,
            domains,
            trust,
            expires_at,
        } = pending;
        let matches = request.thread_id == claim.thread_id
            && request.user_message == claim.message
            && request.input_domains == *claim.domains
            && use_memory == claim.use_memory
            && thread_updated_at == claim.thread_updated_at;
        if now >= expires_at || !matches {
            return None;
        }
        let mut grant = CloudConsentGrant::new(domains, now, now + Duration::seconds(60))
            .for_thread(request.thread_id);
        if trust.is_untrusted() {
            // The question said so.
            grant = grant.allow_untrusted();
        }
        request.consent_grant = Some(grant);
        Some(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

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
            domains: &BTreeSet::from([DomainTag::Notes]),
            use_memory: false,
            thread_updated_at: DateTime::UNIX_EPOCH,
        };
        store.redeem(token, &claim, now)
    }

    fn ask(store: &ConsentStore, trust: TrustTaint, now: DateTime<Utc>) -> String {
        let domains = BTreeSet::from([DomainTag::Notes]);
        store
            .ask(request(), false, DateTime::UNIX_EPOCH, domains, trust, now)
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
        assert!(request.consent_grant.expect("grant").allow_untrusted_context);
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
    fn pending_questions_are_bounded() {
        let now = Utc::now();
        let store = ConsentStore::default();
        let first = ask(&store, TrustTaint::TrustedUser, now);
        for i in 1..=MAX_PENDING {
            let later = now + Duration::milliseconds(i as i64);
            ask(&store, TrustTaint::TrustedUser, later);
        }
        assert_eq!(store.0.lock().expect("lock").len(), MAX_PENDING);
        assert!(redeem(&store, &first, "hello", now).is_none());
    }
}
