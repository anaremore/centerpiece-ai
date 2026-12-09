//! Several cloud profiles used one after another (Issues #9d and #12b).
//!
//! A profile that reports a usage or rate limit, or that is not signed in, before it has shown
//! anything is put aside until a wall-clock time, and the same cleared request goes to the next
//! profile: other subscription CLI accounts of any vendor first, then, only if the owner opted in
//! (`allow_paid_api_fallback`) and the monthly budget allows it, a pay-per-token API without
//! tools. Nothing else causes a failover: a CLI that is missing or broken is reported as it is,
//! and a turn whose answer has started is never restarted elsewhere, because the user would see
//! two different answers.
//!
//! How long a profile is put aside comes from the limit message itself (see
//! [`crate::cooldown`]), reduced to a [`CooldownKind`] and a time; the message is never kept.
//! Active cooldowns are saved through a [`CooldownStore`] (the encrypted vault, in the daemon), so
//! that a restart does not send the next turn to a profile whose weekly cap is still exhausted.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_types::{CloudCleared, EffortSupport};
use futures_util::stream::{self, StreamExt};

use super::{is_reserved_label, SubscriptionCliCloudDispatcher};
use crate::budget::PaidBudgetGate;
use crate::cloud::{CloudBackendInfo, CloudDispatcher, CloudProbe};
use crate::cooldown::{
    cooldown_until, latest_allowed_until, CloudProfileHealth, CooldownHint, CooldownKind,
    CooldownRecord, CooldownStore, ProfileState,
};
use crate::error::{RouterError, RouterResult};
use crate::prompt::PreparedRequest;
use crate::providers::{
    BackendSwitch, CommitCell, CommittedProfile, ProviderStream, StreamChunk,
};
use crate::router::{estimate_cost_usd, Clock, SystemClock};

/// Most CLI profiles one failover dispatcher takes.
pub const MAX_CLI_PROFILES: usize = 8;
/// Label of the opt-in pay-per-token API fallback, in health reports, audit events and the vault.
pub const PAID_FALLBACK_LABEL: &str = "paid-api";

struct Profile {
    label: String,
    dispatcher: Arc<dyn CloudDispatcher>,
    /// Set only for the paid fallback: it is tried only while the budget allows.
    gate: Option<Arc<dyn PaidBudgetGate>>,
    state: Mutex<Standing>,
}

#[derive(Default)]
struct Standing {
    cooldown: Option<(CooldownKind, DateTime<Utc>)>,
    /// Limits in a row without an answer in between, for the fallback backoff.
    strikes: u32,
}

impl Profile {
    fn new(
        label: String,
        dispatcher: Arc<dyn CloudDispatcher>,
        gate: Option<Arc<dyn PaidBudgetGate>>,
    ) -> Self {
        Self {
            label,
            dispatcher,
            gate,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, Standing> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn cooling(&self, now: DateTime<Utc>) -> Option<(CooldownKind, DateTime<Utc>)> {
        self.state().cooldown.filter(|(_, until)| *until > now)
    }

    fn is_cooling(&self, now: DateTime<Utc>) -> bool {
        self.cooling(now).is_some()
    }

    fn switch(&self, est_cost_usd: Option<f64>) -> StreamChunk {
        let info = self.dispatcher.info();
        StreamChunk::BackendSwitched(BackendSwitch {
            provider_kind: info.provider_kind,
            model: info.model,
            profile: self.label.clone(),
            est_cost_micro_usd: est_cost_usd.map(|usd| (usd.max(0.0) * 1_000_000.0).ceil() as u64),
        })
    }

    fn cool_down(&self, hint: CooldownHint, now: DateTime<Utc>, fixed: Option<Duration>) {
        let until = {
            let mut state = self.state();
            let until = cooldown_until(hint, now, state.strikes, fixed);
            state.cooldown = Some((hint.kind, until));
            state.strikes = state.strikes.saturating_add(1);
            until
        };
        // Structure only: the message that caused it is gone by now.
        tracing::warn!(
            profile = %self.label,
            kind = ?hint.kind,
            %until,
            "cloud profile put aside until its limit resets"
        );
    }

    fn answered(&self) {
        self.state().strikes = 0;
    }

    fn committed(&self) -> CommittedProfile {
        let info = self.dispatcher.info();
        CommittedProfile {
            label: self.label.clone(),
            provider_kind: info.provider_kind,
            model: info.model,
        }
    }

    fn record(&self, now: DateTime<Utc>) -> Option<CooldownRecord> {
        self.cooling(now).map(|(kind, until)| CooldownRecord {
            profile_label: self.label.clone(),
            kind,
            until,
        })
    }
}

#[derive(Default)]
struct Persistence {
    store: RwLock<Option<Arc<dyn CooldownStore>>>,
    /// Saves one at a time, each with a fresh snapshot, so an older one never lands last.
    order: tokio::sync::Mutex<()>,
}

/// The profiles of one turn, in the order they are tried, with what they share.
#[derive(Clone)]
struct Chain {
    profiles: Arc<[Arc<Profile>]>,
    clock: Arc<dyn Clock>,
    fixed: Option<Duration>,
    persistence: Arc<Persistence>,
}

impl Chain {
    fn now(&self) -> DateTime<Utc> {
        self.clock.now()
    }

    /// Index of the first profile not cooling down. The budget of a paid one is not checked.
    fn available(&self) -> Option<usize> {
        let now = self.now();
        self.profiles
            .iter()
            .position(|profile| !profile.is_cooling(now))
    }

    fn exhausted(&self) -> RouterError {
        let now = self.now();
        RouterError::CloudExhausted {
            until: self
                .profiles
                .iter()
                .filter_map(|profile| profile.cooling(now).map(|(_, until)| until))
                .min(),
        }
    }

    async fn cool_down(&self, index: usize, hint: CooldownHint) {
        self.profiles[index].cool_down(hint, self.now(), self.fixed);
        self.persist().await;
    }

    /// Saves every active cooldown. A failure is logged: it costs at most one more limit message
    /// after a restart.
    async fn persist(&self) {
        let store = self
            .persistence
            .store
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(store) = store else {
            return;
        };
        let _order = self.persistence.order.lock().await;
        let now = self.now();
        let records: Vec<CooldownRecord> = self
            .profiles
            .iter()
            .filter_map(|profile| profile.record(now))
            .collect();
        if let Err(err) = store.save(&records).await {
            tracing::warn!(error = %err, "cannot save the cloud cooldowns");
        }
    }

    /// Starts the turn with the first profile from `from` on that is not cooling down, that its
    /// budget allows, and that does not refuse it with a limit. Returns the estimated cost when the
    /// profile is a paid one.
    async fn start_from(
        &self,
        from: usize,
        request: &CloudCleared<PreparedRequest>,
    ) -> RouterResult<(usize, ProviderStream, Option<f64>)> {
        for index in from..self.profiles.len() {
            let profile = &self.profiles[index];
            if profile.is_cooling(self.now()) {
                continue;
            }
            let (request, cost) = match &profile.gate {
                None => (request.clone(), None),
                Some(gate) => {
                    let cost = paid_cost(&profile.dispatcher.info(), request.payload());
                    if !gate.allows(cost).await {
                        tracing::info!(
                            profile = %profile.label,
                            "paid API fallback skipped: the monthly cloud budget does not allow it"
                        );
                        continue;
                    }
                    // A fallback never gets more than the text, whatever it supports.
                    (request.clone().without_tools(), Some(cost))
                }
            };
            match profile.dispatcher.dispatch(request).await {
                Ok(stream) => return Ok((index, stream, cost)),
                Err(err) => match err.cooldown_hint() {
                    Some(hint) => self.cool_down(index, hint).await,
                    None => return Err(err),
                },
            }
        }
        Err(self.exhausted())
    }
}

fn paid_cost(info: &CloudBackendInfo, request: &PreparedRequest) -> f64 {
    estimate_cost_usd(
        request.estimated_input_tokens(),
        request.max_tokens.unwrap_or(1024) as usize,
        info.input_cost_per_million_usd,
        info.output_cost_per_million_usd,
    )
}

/// A [`CloudDispatcher`] over an ordered list of cloud profiles.
///
/// Like every cloud sink, it takes only `CloudCleared<PreparedRequest>`:
///
/// ```compile_fail,E0308
/// use core_router::{CloudDispatcher, FailoverCloudDispatcher, PreparedRequest};
/// use core_types::TaintedContext;
///
/// async fn cannot_send_tainted(
///     failover: &FailoverCloudDispatcher,
///     tainted: TaintedContext<PreparedRequest>,
/// ) {
///     let _ = failover.dispatch(tainted).await;
/// }
/// ```
pub struct FailoverCloudDispatcher {
    cli: Arc<[Arc<Profile>]>,
    paid: RwLock<Option<Arc<Profile>>>,
    clock: Arc<dyn Clock>,
    /// Replaces the adaptive wait when a message names no reset time.
    fixed: Option<Duration>,
    persistence: Arc<Persistence>,
}

impl FailoverCloudDispatcher {
    /// Tries the profiles in this order. Needs 1 to [`MAX_CLI_PROFILES`] of them, with distinct
    /// labels.
    pub fn new(profiles: Vec<SubscriptionCliCloudDispatcher>) -> RouterResult<Self> {
        Self::from_dispatchers(
            profiles
                .into_iter()
                .map(|profile| {
                    let label = profile.label().to_owned();
                    (label, Arc::new(profile) as Arc<dyn CloudDispatcher>)
                })
                .collect(),
        )
    }

    /// Like [`Self::new`], over any text-only cloud sinks.
    pub fn from_dispatchers(
        profiles: Vec<(String, Arc<dyn CloudDispatcher>)>,
    ) -> RouterResult<Self> {
        if profiles.is_empty() || profiles.len() > MAX_CLI_PROFILES {
            return Err(RouterError::InvalidCliConfig(format!(
                "between 1 and {MAX_CLI_PROFILES} subscription CLI profiles are needed"
            )));
        }
        if profiles.iter().any(|(label, _)| is_reserved_label(label)) {
            return Err(RouterError::InvalidCliConfig(format!(
                "the label {PAID_FALLBACK_LABEL} is reserved for the paid API fallback"
            )));
        }
        for (index, (label, _)) in profiles.iter().enumerate() {
            if profiles[..index].iter().any(|(other, _)| other == label) {
                return Err(RouterError::InvalidCliConfig(
                    "every subscription CLI profile needs its own label".to_owned(),
                ));
            }
        }
        Ok(Self {
            cli: profiles
                .into_iter()
                .map(|(label, dispatcher)| Arc::new(Profile::new(label, dispatcher, None)))
                .collect(),
            paid: RwLock::new(None),
            clock: Arc::new(SystemClock),
            fixed: None,
            persistence: Arc::default(),
        })
    }

    /// Waits `cooldown` (still clamped to 30 s..14 days) instead of the adaptive backoff when a
    /// limit message names no reset time.
    #[must_use]
    pub fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.fixed = Some(cooldown);
        self
    }

    /// The wall clock cooldowns are measured against.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The CLI profiles' labels, in the order they are tried.
    pub fn labels(&self) -> impl Iterator<Item = &str> {
        self.cli.iter().map(|profile| profile.label.as_str())
    }

    /// Adds the opt-in pay-per-token API as the last resort, after every CLI profile. It is tried
    /// only while `gate` allows the turn's estimated cost, and is never given tools.
    ///
    /// Only for `allow_paid_api_fallback = true`; nothing calls this otherwise.
    pub fn set_paid_api_fallback(
        &self,
        dispatcher: Arc<dyn CloudDispatcher>,
        gate: Arc<dyn PaidBudgetGate>,
    ) -> RouterResult<()> {
        if self.labels().any(|label| label == PAID_FALLBACK_LABEL) {
            return Err(RouterError::InvalidCliConfig(format!(
                "the label {PAID_FALLBACK_LABEL} is reserved for the paid API fallback"
            )));
        }
        *self
            .paid
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(Profile::new(
            PAID_FALLBACK_LABEL.to_owned(),
            dispatcher,
            Some(gate),
        )));
        Ok(())
    }

    /// Restores the cooldowns saved in `store` and saves every change from now on. Records that
    /// ended, or that name no configured profile, are dropped (and the pruned list saved); one
    /// that ends implausibly late is cut to the longest cooldown. Returns how many were restored.
    pub async fn attach_cooldown_store(&self, store: Arc<dyn CooldownStore>) -> usize {
        *self
            .persistence
            .store
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(&store));
        let chain = self.chain();
        let records = match store.load().await {
            Ok(records) => records,
            Err(err) => {
                tracing::warn!(error = %err, "cannot load the cloud cooldowns; starting without them");
                Vec::new()
            }
        };
        let now = chain.now();
        let latest = latest_allowed_until(now);
        let mut restored = 0;
        for record in records {
            if record.until <= now {
                continue;
            }
            let Some(profile) = chain
                .profiles
                .iter()
                .find(|profile| profile.label == record.profile_label)
            else {
                continue;
            };
            let mut state = profile.state();
            let until = record.until.min(latest);
            if state.cooldown.is_none_or(|(_, current)| current < until) {
                state.cooldown = Some((record.kind, until));
                restored += 1;
            }
        }
        chain.persist().await;
        if restored > 0 {
            tracing::info!(restored, "restored cloud profile cooldowns");
        }
        restored
    }

    /// Sanitized state of every profile, in the order they are tried.
    pub fn health(&self) -> Vec<CloudProfileHealth> {
        let chain = self.chain();
        let now = chain.now();
        let active = chain.available();
        chain
            .profiles
            .iter()
            .enumerate()
            .map(|(index, profile)| {
                let info = profile.dispatcher.info();
                let cooling = profile.cooling(now);
                let state = if cooling.is_some() {
                    ProfileState::Cooldown
                } else if active == Some(index) {
                    ProfileState::Active
                } else {
                    ProfileState::Standby
                };
                CloudProfileHealth {
                    label: profile.label.clone(),
                    provider: info.provider_kind,
                    model: info.model,
                    paid: profile.gate.is_some(),
                    state,
                    cooldown_until: cooling.map(|(_, until)| until),
                    kind: cooling.map(|(kind, _)| kind),
                }
            })
            .collect()
    }

    /// Ends the cooldown of the profile labelled `label`, or of every profile, and saves that at
    /// once. Returns how many were cooling down, or `None` for a label no profile has.
    pub async fn clear_cooldowns(&self, label: Option<&str>) -> Option<usize> {
        let chain = self.chain();
        if let Some(label) = label {
            if !chain.profiles.iter().any(|profile| profile.label == label) {
                return None;
            }
        }
        let now = chain.now();
        let mut cleared = 0;
        for profile in chain.profiles.iter() {
            if label.is_some_and(|label| label != profile.label) {
                continue;
            }
            let mut state = profile.state();
            if state.cooldown.is_some_and(|(_, until)| until > now) {
                cleared += 1;
            }
            state.cooldown = None;
            state.strikes = 0;
        }
        chain.persist().await;
        tracing::info!(cleared, "cloud profile cooldowns cleared by the user");
        Some(cleared)
    }

    /// Puts `label` aside until `until`, synchronously (to interleave with a turn in tests).
    #[cfg(test)]
    fn force_cooldown(&self, label: &str, until: DateTime<Utc>) {
        for profile in self.chain().profiles.iter() {
            if profile.label == label {
                profile.state().cooldown = Some((CooldownKind::RateLimited, until));
            }
        }
    }

    /// Issue #63a: `--version` of every subscription CLI profile, in order, at the same time. No
    /// prompt, no model call, no tokens; the paid fallback is never probed. A failure is only
    /// `available: false`, never its message.
    pub async fn probe_profiles(&self) -> Vec<CloudProbe> {
        let probes = self.cli.iter().map(|profile| async move {
            let outcome = profile.dispatcher.probe().await;
            let (available, version) = match outcome {
                Some(Ok(version)) => (true, (!version.is_empty()).then_some(version)),
                Some(Err(_)) | None => (false, None),
            };
            CloudProbe {
                label: profile.label.clone(),
                provider: profile.dispatcher.info().provider_kind,
                available,
                version,
            }
        });
        futures_util::future::join_all(probes).await
    }

    fn chain(&self) -> Chain {
        let paid = self
            .paid
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Chain {
            profiles: self.cli.iter().cloned().chain(paid).collect(),
            clock: Arc::clone(&self.clock),
            fixed: self.fixed,
            persistence: Arc::clone(&self.persistence),
        }
    }
}

#[async_trait]
impl CloudDispatcher for FailoverCloudDispatcher {
    /// Describes the profile the next turn starts with. If that one fails over, the turn's audit
    /// event still names it. Never offers tools: a turn may end up on any profile, and none of
    /// them is given more than the text.
    ///
    /// Always reports zero token rates, even when the paid fallback would start the turn: what
    /// a paid turn costs is recorded by its `BackendSwitched` (`cloud_failover`, with
    /// `est_cost_usd`) once its budget check passed and it is really dispatched, never up front
    /// in `routed_cloud`. Recording it there too would count it twice and leave phantom spend for
    /// a turn the budget then refuses.
    fn info(&self) -> CloudBackendInfo {
        let chain = self.chain();
        let index = chain.available().unwrap_or(0);
        CloudBackendInfo {
            supports_tools: false,
            input_cost_per_million_usd: 0.0,
            output_cost_per_million_usd: 0.0,
            ..chain.profiles[index].dispatcher.info()
        }
    }

    /// The reasoning control of the profile the next turn starts with.
    fn effort_support(&self) -> EffortSupport {
        let chain = self.chain();
        let index = chain.available().unwrap_or(0);
        chain.profiles[index].dispatcher.effort_support()
    }

    fn models(&self) -> Vec<String> {
        let mut models: Vec<String> = Vec::new();
        for profile in self.chain().profiles.iter() {
            let model = profile.dispatcher.info().model;
            if !models.contains(&model) {
                models.push(model);
            }
        }
        models
    }

    /// Refuses when every profile is cooling down, so that the router stores and audits nothing
    /// for a turn that cannot be answered.
    fn preflight(&self) -> RouterResult<()> {
        let chain = self.chain();
        match chain.available() {
            Some(index) => chain.profiles[index].dispatcher.preflight(),
            None => Err(chain.exhausted()),
        }
    }

    /// Like [`Self::preflight`], and a paid fallback counts only while its budget has room for
    /// this request's estimated cost, so an over-budget turn is refused before anything is
    /// stored or audited.
    async fn check_ready(&self, request: &PreparedRequest) -> RouterResult<()> {
        let chain = self.chain();
        let now = chain.now();
        for profile in chain.profiles.iter() {
            if profile.is_cooling(now) {
                continue;
            }
            match &profile.gate {
                Some(gate)
                    if !gate
                        .allows(paid_cost(&profile.dispatcher.info(), request))
                        .await => {}
                _ => return profile.dispatcher.preflight(),
            }
        }
        Err(chain.exhausted())
    }

    fn as_failover(&self) -> Option<&FailoverCloudDispatcher> {
        Some(self)
    }

    async fn dispatch(
        &self,
        mut cleared: CloudCleared<PreparedRequest>,
    ) -> RouterResult<ProviderStream> {
        // The router has done this already; other callers of this public sink may not have.
        let _ = cleared.scrub_hard_pii();
        let chain = self.chain();
        // What `info` named when the router decided, unless it changed since.
        let announced = chain.available();
        let (index, current, cost) = chain.start_from(0, &cleared).await?;
        let mut pending = VecDeque::new();
        // A paid dispatch is always announced, with its cost: `info` reported no rates, and what
        // `info` named may have changed since (another turn may have cooled a profile down), so
        // this is the only record of the spend.
        if announced != Some(index) || cost.is_some() {
            pending.push_back(chain.profiles[index].switch(cost));
        }
        let committed = CommitCell::default();
        let attempt = Attempt {
            chain,
            index,
            current,
            request: Some(cleared),
            held: Vec::new(),
            pending,
            done: false,
            committed: Arc::clone(&committed),
        };
        let initial_paid_micros = cost.map(|usd| (usd.max(0.0) * 1_000_000.0).ceil() as u64);
        Ok(ProviderStream::new(
            Box::pin(stream::unfold(attempt, Attempt::next)),
            None,
        )
        .with_commit_cell(committed)
        .with_initial_paid_cost(initial_paid_micros))
    }
}

/// One turn, possibly moving from profile to profile until something is shown.
struct Attempt {
    chain: Chain,
    index: usize,
    current: ProviderStream,
    /// Kept until the first visible chunk, for the next profile. `None` once committed.
    request: Option<CloudCleared<PreparedRequest>>,
    /// Invisible chunks (usage) of the current profile, held until it commits.
    held: Vec<StreamChunk>,
    /// Chunks to hand out before reading on.
    pending: VecDeque<StreamChunk>,
    done: bool,
    /// Issue #63a: the profile whose answer is kept, set once at [`Self::commit`].
    committed: CommitCell,
}

impl Attempt {
    async fn next(mut self) -> Option<(RouterResult<StreamChunk>, Self)> {
        loop {
            if let Some(chunk) = self.pending.pop_front() {
                return Some((Ok(chunk), self));
            }
            if self.done {
                return None;
            }
            match self.current.next().await {
                Some(Ok(chunk)) if self.request.is_none() => return Some((Ok(chunk), self)),
                Some(Ok(StreamChunk::Usage(usage))) => self.held.push(StreamChunk::Usage(usage)),
                Some(Ok(chunk)) => {
                    self.commit();
                    self.pending.push_back(chunk);
                }
                Some(Err(err)) => {
                    if let Some(hint) = err.cooldown_hint() {
                        self.chain.cool_down(self.index, hint).await;
                        if let Some(request) = &self.request {
                            self.held.clear();
                            match self.chain.start_from(self.index + 1, request).await {
                                Ok((index, stream, cost)) => {
                                    tracing::info!(
                                        profile = %self.chain.profiles[index].label,
                                        "continuing the turn with the next cloud profile"
                                    );
                                    self.index = index;
                                    self.current = stream;
                                    self.pending
                                        .push_back(self.chain.profiles[index].switch(cost));
                                    continue;
                                }
                                Err(err) => {
                                    self.request = None;
                                    self.done = true;
                                    return Some((Err(err), self));
                                }
                            }
                        }
                    }
                    self.request = None;
                    self.done = true;
                    return Some((Err(err), self));
                }
                None => {
                    self.commit();
                    self.done = true;
                }
            }
        }
    }

    /// From here on, this profile's answer is the turn's answer.
    fn commit(&mut self) {
        if self.request.take().is_some() {
            let profile = &self.chain.profiles[self.index];
            profile.answered();
            let _ = self.committed.set(profile.committed());
        }
        self.pending.extend(self.held.drain(..));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use core_types::{ChatRole, DomainTag, PrivacyPolicy, TaintedContext, TrustTaint};

    use super::*;
    use crate::config::{LocalPriority, ResponseFormat, ToolDefinition};
    use crate::cooldown::MemoryCooldownStore;
    use crate::error::CliFailureKind;
    use crate::prompt::PromptMessage;
    use crate::providers::UsageMetrics;

    struct ManualClock(Mutex<DateTime<Utc>>);

    impl ManualClock {
        fn new() -> Arc<Self> {
            Arc::new(Self(Mutex::new(
                DateTime::parse_from_rfc3339("2026-12-03T18:00:00Z")
                    .expect("time")
                    .with_timezone(&Utc),
            )))
        }

        fn advance(&self, by: chrono::Duration) {
            *self.0.lock().expect("clock") += by;
        }
    }

    impl Clock for ManualClock {
        fn now(&self) -> DateTime<Utc> {
            *self.0.lock().expect("clock")
        }
    }

    #[derive(Clone, Copy)]
    enum Script {
        Reply(&'static str),
        ReplyWithUsage(&'static str, u64, u64, u64),
        LimitedBeforeText,
        LimitedAfterText,
        LimitedAtStart,
        LimitedUntil(DateTime<Utc>),
        SignedOut,
        Broken,
        Http429,
    }

    struct Mock {
        script: Script,
        calls: AtomicUsize,
        tools_seen: AtomicUsize,
        model: &'static str,
        kind: &'static str,
        cost: f64,
        input_cost: f64,
        on_preflight: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    }

    impl Mock {
        fn new(script: Script, model: &'static str) -> Arc<Self> {
            Arc::new(Self {
                script,
                calls: AtomicUsize::new(0),
                tools_seen: AtomicUsize::new(0),
                model,
                kind: "claude_cli",
                cost: 0.0,
                input_cost: 0.0,
                on_preflight: Mutex::new(None),
            })
        }

        fn paid(script: Script) -> Arc<Self> {
            Arc::new(Self {
                script,
                calls: AtomicUsize::new(0),
                tools_seen: AtomicUsize::new(0),
                model: "paid-model",
                kind: "anthropic",
                cost: 3.0,
                input_cost: 3.0,
                on_preflight: Mutex::new(None),
            })
        }

        /// A paid API that charges only for output, at `per_million_out` USD.
        fn paid_priced(script: Script, per_million_out: f64) -> Arc<Self> {
            let mock = Arc::into_inner(Self::paid(script)).expect("fresh");
            Arc::new(Self {
                cost: per_million_out,
                input_cost: 0.0,
                ..mock
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    fn limited() -> RouterError {
        RouterError::SubscriptionCliFailed {
            kind: CliFailureKind::RateLimited,
            message: "the CLI reported a failed turn (a usage limit may have been reached)"
                .to_owned(),
            hint: None,
        }
    }

    fn switched(model: &str, profile: &str) -> StreamChunk {
        StreamChunk::BackendSwitched(BackendSwitch {
            provider_kind: "claude_cli",
            model: model.to_owned(),
            profile: profile.to_owned(),
            est_cost_micro_usd: None,
        })
    }

    fn usage(tokens: u64) -> StreamChunk {
        StreamChunk::Usage(UsageMetrics {
            prompt_tokens: Some(tokens),
            ..UsageMetrics::default()
        })
    }

    #[async_trait]
    impl CloudDispatcher for Mock {
        fn info(&self) -> CloudBackendInfo {
            CloudBackendInfo {
                provider_kind: self.kind,
                model: self.model.to_owned(),
                input_cost_per_million_usd: self.input_cost,
                output_cost_per_million_usd: self.cost,
                supports_tools: self.cost > 0.0,
            }
        }

        fn preflight(&self) -> RouterResult<()> {
            if let Some(hook) = self.on_preflight.lock().expect("hook").as_ref() {
                hook();
            }
            Ok(())
        }

        async fn dispatch(
            &self,
            cleared: CloudCleared<PreparedRequest>,
        ) -> RouterResult<ProviderStream> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.tools_seen
                .fetch_add(cleared.payload().tools.len(), Ordering::SeqCst);
            let items: Vec<RouterResult<StreamChunk>> = match self.script {
                Script::Reply(text) => vec![
                    Ok(StreamChunk::TextDelta(text.to_owned())),
                    Ok(usage(2)),
                    Ok(StreamChunk::Done),
                ],
                Script::ReplyWithUsage(text, prompt, cached, completion) => vec![
                    Ok(StreamChunk::TextDelta(text.to_owned())),
                    Ok(StreamChunk::Usage(UsageMetrics {
                        prompt_tokens: Some(prompt),
                        completion_tokens: Some(completion),
                        cache_n: Some(cached),
                        ..UsageMetrics::default()
                    })),
                    Ok(StreamChunk::Done),
                ],
                Script::LimitedBeforeText => vec![Ok(usage(1)), Err(limited())],
                Script::LimitedAfterText => {
                    vec![
                        Ok(StreamChunk::TextDelta("half".to_owned())),
                        Err(limited()),
                    ]
                }
                Script::LimitedAtStart => return Err(limited()),
                Script::LimitedUntil(at) => vec![Err(RouterError::SubscriptionCliFailed {
                    kind: CliFailureKind::RateLimited,
                    message: "limited".to_owned(),
                    hint: Some(CooldownHint {
                        kind: CooldownKind::WeeklyCap,
                        reset_at: Some(at),
                    }),
                })],
                Script::SignedOut => vec![Err(RouterError::SubscriptionCliFailed {
                    kind: CliFailureKind::NotAuthenticated,
                    message: "not signed in".to_owned(),
                    hint: None,
                })],
                Script::Broken => vec![Err(RouterError::SubscriptionCliFailed {
                    kind: CliFailureKind::FailedTurn,
                    message: "broken".to_owned(),
                    hint: None,
                })],
                Script::Http429 => {
                    return Err(RouterError::CloudRateLimited {
                        status: 429,
                        hint: CooldownHint::new(CooldownKind::RateLimited),
                    })
                }
            };
            Ok(ProviderStream::new(Box::pin(stream::iter(items)), None))
        }
    }

    struct Gate {
        allow: bool,
        asked: Mutex<Vec<f64>>,
    }

    impl Gate {
        fn new(allow: bool) -> Arc<Self> {
            Arc::new(Self {
                allow,
                asked: Mutex::default(),
            })
        }
    }

    #[async_trait]
    impl PaidBudgetGate for Gate {
        async fn allows(&self, est_cost_usd: f64) -> bool {
            self.asked.lock().expect("gate").push(est_cost_usd);
            self.allow
        }
    }

    fn failover_with(mocks: &[&Arc<Mock>], clock: &Arc<ManualClock>) -> FailoverCloudDispatcher {
        FailoverCloudDispatcher::from_dispatchers(
            mocks
                .iter()
                .enumerate()
                .map(|(i, mock)| {
                    (
                        format!("p{i}"),
                        Arc::clone(*mock) as Arc<dyn CloudDispatcher>,
                    )
                })
                .collect(),
        )
        .expect("profiles")
        .with_clock(Arc::clone(clock) as Arc<dyn Clock>)
    }

    fn failover(mocks: &[&Arc<Mock>]) -> FailoverCloudDispatcher {
        failover_with(mocks, &ManualClock::new())
    }

    fn cleared_with_tools(tools: usize) -> CloudCleared<PreparedRequest> {
        let request = PreparedRequest {
            model: "m".to_owned(),
            system_prompt: "s".to_owned(),
            messages: vec![PromptMessage {
                role: ChatRole::User,
                content: "hi".to_owned(),
            }],
            tools: (0..tools)
                .map(|i| ToolDefinition {
                    name: format!("tool{i}"),
                    description: "d".to_owned(),
                    parameters: serde_json::json!({"type": "object"}),
                })
                .collect(),
            response_format: ResponseFormat::Text,
            temperature: None,
            max_tokens: None,
            priority: LocalPriority::Interactive,
            effort: None,
            tool_choice: None,
            allow_web_search: false,
        };
        TaintedContext::new_multi(request, [DomainTag::Public], TrustTaint::TrustedUser)
            .try_into_cloud_payload(&PrivacyPolicy::default(), None)
            .expect("public data is cleared")
    }

    fn cleared() -> CloudCleared<PreparedRequest> {
        cleared_with_tools(0)
    }

    async fn run_with(
        dispatcher: &FailoverCloudDispatcher,
        request: CloudCleared<PreparedRequest>,
    ) -> (Vec<StreamChunk>, Option<RouterError>) {
        let mut stream = match dispatcher.dispatch(request).await {
            Ok(stream) => stream,
            Err(err) => return (Vec::new(), Some(err)),
        };
        let mut chunks = Vec::new();
        while let Some(item) = stream.next().await {
            match item {
                Ok(chunk) => chunks.push(chunk),
                Err(err) => return (chunks, Some(err)),
            }
        }
        (chunks, None)
    }

    async fn run(dispatcher: &FailoverCloudDispatcher) -> (Vec<StreamChunk>, Option<RouterError>) {
        run_with(dispatcher, cleared()).await
    }

    #[tokio::test]
    async fn a_limit_before_any_text_moves_the_turn_to_the_next_profile() {
        let first = Mock::new(Script::LimitedBeforeText, "first");
        let second = Mock::new(Script::Reply("from second"), "second");
        let dispatcher = failover(&[&first, &second]);
        assert_eq!(dispatcher.info().model, "first");

        let (chunks, error) = run(&dispatcher).await;
        assert!(error.is_none(), "{error:?}");
        // The first profile's usage is dropped with its attempt, and the switch is announced
        // (for the audit trail) before the answer.
        assert_eq!(
            chunks,
            [
                switched("second", "p1"),
                StreamChunk::TextDelta("from second".to_owned()),
                usage(2),
                StreamChunk::Done
            ]
        );
        assert_eq!((first.calls(), second.calls()), (1, 1));

        // Cooling down: the next turn starts with the second profile and says so up front, so
        // there is no switch to announce.
        assert_eq!(dispatcher.info().model, "second");
        let (chunks, error) = run(&dispatcher).await;
        assert!(error.is_none());
        assert_eq!(chunks[0], StreamChunk::TextDelta("from second".to_owned()));
        assert_eq!((first.calls(), second.calls()), (1, 2));
    }

    #[tokio::test]
    async fn a_limit_when_starting_also_fails_over_across_vendors() {
        let first = Mock::new(Script::LimitedAtStart, "first");
        let second = Arc::new(Mock {
            kind: "gemini_cli",
            ..Arc::into_inner(Mock::new(Script::Reply("ok"), "gemini")).expect("mock")
        });
        let (chunks, error) = run(&failover(&[&first, &second])).await;
        assert!(error.is_none());
        assert_eq!(
            chunks[0],
            StreamChunk::BackendSwitched(BackendSwitch {
                provider_kind: "gemini_cli",
                model: "gemini".to_owned(),
                profile: "p1".to_owned(),
                est_cost_micro_usd: None,
            })
        );
        assert_eq!(chunks[1], StreamChunk::TextDelta("ok".to_owned()));
    }

    #[tokio::test]
    async fn preflight_refuses_while_every_profile_cools_down() {
        let clock = ManualClock::new();
        let first = Mock::new(Script::LimitedAtStart, "first");
        let second = Mock::new(Script::LimitedAtStart, "second");
        let dispatcher =
            failover_with(&[&first, &second], &clock).with_cooldown(Duration::from_secs(60));
        assert!(dispatcher.preflight().is_ok());

        let _ = run(&dispatcher).await;
        let error = dispatcher.preflight().expect_err("nothing can answer");
        assert!(error.is_cloud_exhausted() && error.is_rate_limited());
        let RouterError::CloudExhausted { until } = error else {
            unreachable!()
        };
        assert_eq!(until, Some(clock.now() + chrono::Duration::seconds(60)));
        assert!(dispatcher.check_ready(cleared().payload()).await.is_err());

        clock.advance(chrono::Duration::seconds(61));
        assert!(dispatcher.preflight().is_ok());
        assert!(dispatcher.check_ready(cleared().payload()).await.is_ok());
    }

    #[test]
    fn every_profile_model_is_listed_once() {
        let a = Mock::new(Script::Reply("x"), "sonnet");
        let b = Mock::new(Script::Reply("x"), "gpt-5");
        let c = Mock::new(Script::Reply("x"), "sonnet");
        assert_eq!(failover(&[&a, &b, &c]).models(), ["sonnet", "gpt-5"]);
    }

    #[tokio::test]
    async fn an_answer_that_has_started_is_never_restarted_elsewhere() {
        let first = Mock::new(Script::LimitedAfterText, "first");
        let second = Mock::new(Script::Reply("other answer"), "second");
        let dispatcher = failover(&[&first, &second]);
        let (chunks, error) = run(&dispatcher).await;
        assert_eq!(chunks, [StreamChunk::TextDelta("half".to_owned())]);
        assert!(error.expect("the limit is reported").is_rate_limited());
        assert_eq!(second.calls(), 0);
        // But the profile is still put aside for the next turn.
        assert_eq!(dispatcher.info().model, "second");
    }

    #[tokio::test]
    async fn other_failures_do_not_fail_over() {
        let first = Mock::new(Script::Broken, "first");
        let second = Mock::new(Script::Reply("ok"), "second");
        let dispatcher = failover(&[&first, &second]);
        let (_, error) = run(&dispatcher).await;
        assert!(error.expect("reported").to_string().contains("broken"));
        assert_eq!(second.calls(), 0);
        assert_eq!(dispatcher.info().model, "first");
    }

    #[tokio::test]
    async fn a_signed_out_profile_is_put_aside_and_the_turn_moves_on() {
        let clock = ManualClock::new();
        let first = Mock::new(Script::SignedOut, "first");
        let second = Mock::new(Script::Reply("ok"), "second");
        let dispatcher = failover_with(&[&first, &second], &clock);
        let (chunks, error) = run(&dispatcher).await;
        assert!(error.is_none(), "{error:?}");
        assert_eq!(chunks[0], switched("second", "p1"));
        let health = dispatcher.health();
        assert_eq!(health[0].kind, Some(CooldownKind::AuthError));
        assert_eq!(
            health[0].cooldown_until,
            Some(clock.now() + chrono::Duration::minutes(5))
        );
    }

    #[tokio::test]
    async fn when_every_profile_is_limited_the_error_says_so_until_the_cooldown_ends() {
        let clock = ManualClock::new();
        let first = Mock::new(Script::LimitedBeforeText, "first");
        let second = Mock::new(Script::LimitedAtStart, "second");
        let dispatcher =
            failover_with(&[&first, &second], &clock).with_cooldown(Duration::from_secs(60));

        let (_, error) = run(&dispatcher).await;
        let error = error.expect("all limited");
        assert!(error.is_cloud_exhausted());
        assert_eq!(
            error.to_string(),
            "every configured cloud profile is cooling down (usage limit, rate limit or sign-in)"
        );
        assert_eq!((first.calls(), second.calls()), (1, 1));

        // While both cool down, nothing is started at all.
        clock.advance(chrono::Duration::seconds(59));
        let (_, error) = run(&dispatcher).await;
        assert!(error.expect("still limited").is_cloud_exhausted());
        assert_eq!((first.calls(), second.calls()), (1, 1));

        // Afterwards, both are tried again, in order.
        clock.advance(chrono::Duration::seconds(2));
        let _ = run(&dispatcher).await;
        assert_eq!((first.calls(), second.calls()), (2, 2));
    }

    #[tokio::test]
    async fn the_reset_time_of_the_message_sets_the_cooldown() {
        let clock = ManualClock::new();
        let reset = clock.now() + chrono::Duration::hours(30);
        let first = Mock::new(Script::LimitedUntil(reset), "first");
        let second = Mock::new(Script::Reply("ok"), "second");
        let dispatcher = failover_with(&[&first, &second], &clock);
        let (_, error) = run(&dispatcher).await;
        assert!(error.is_none());
        let health = dispatcher.health();
        assert_eq!(health[0].state, ProfileState::Cooldown);
        assert_eq!(health[0].kind, Some(CooldownKind::WeeklyCap));
        assert_eq!(health[0].cooldown_until, Some(reset));
        assert_eq!(health[1].state, ProfileState::Active);

        clock.advance(chrono::Duration::hours(29));
        assert_eq!(dispatcher.info().model, "second");
        clock.advance(chrono::Duration::hours(2));
        assert_eq!(dispatcher.info().model, "first");
    }

    #[tokio::test]
    async fn without_a_reset_time_the_wait_doubles_until_an_answer() {
        let clock = ManualClock::new();
        let first = Mock::new(Script::LimitedAtStart, "first");
        let second = Mock::new(Script::Reply("ok"), "second");
        let dispatcher = failover_with(&[&first, &second], &clock);
        let mut waits = Vec::new();
        for _ in 0..3 {
            let _ = run(&dispatcher).await;
            let until = dispatcher.health()[0].cooldown_until.expect("cooling");
            waits.push((until - clock.now()).num_seconds());
            clock.advance(until - clock.now() + chrono::Duration::seconds(1));
        }
        assert_eq!(waits, [60, 120, 240]);
    }

    #[test]
    fn profile_count_is_bounded_and_labels_distinct() {
        assert!(FailoverCloudDispatcher::from_dispatchers(Vec::new()).is_err());
        let mock = Mock::new(Script::Reply("x"), "m");
        let many = vec![&mock; MAX_CLI_PROFILES + 1];
        let list = many
            .into_iter()
            .enumerate()
            .map(|(i, m)| (format!("p{i}"), Arc::clone(m) as Arc<dyn CloudDispatcher>))
            .collect();
        assert!(FailoverCloudDispatcher::from_dispatchers(list).is_err());
        let twice = vec![
            (
                "same".to_owned(),
                Arc::clone(&mock) as Arc<dyn CloudDispatcher>,
            ),
            (
                "same".to_owned(),
                Arc::clone(&mock) as Arc<dyn CloudDispatcher>,
            ),
        ];
        assert!(FailoverCloudDispatcher::from_dispatchers(twice).is_err());
    }

    #[tokio::test]
    async fn cooldowns_survive_a_restart_and_stale_ones_are_pruned() {
        let clock = ManualClock::new();
        let store = Arc::new(MemoryCooldownStore::default());
        let first = Mock::new(
            Script::LimitedUntil(clock.now() + chrono::Duration::days(3)),
            "first",
        );
        let second = Mock::new(Script::Reply("ok"), "second");
        let before = failover_with(&[&first, &second], &clock);
        assert_eq!(
            before.attach_cooldown_store(Arc::clone(&store) as _).await,
            0
        );
        let _ = run(&before).await;
        let saved = store.saved();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].profile_label, "p0");
        assert_eq!(saved[0].kind, CooldownKind::WeeklyCap);
        drop(before);

        // A record of a profile that no longer exists, one that ended, and one implausibly late.
        let mut records = store.saved();
        records.push(CooldownRecord {
            profile_label: "gone".to_owned(),
            kind: CooldownKind::RateLimited,
            until: clock.now() + chrono::Duration::hours(1),
        });
        records.push(CooldownRecord {
            profile_label: "p1".to_owned(),
            kind: CooldownKind::RateLimited,
            until: clock.now() - chrono::Duration::hours(1),
        });
        records.push(CooldownRecord {
            profile_label: "p2".to_owned(),
            kind: CooldownKind::WeeklyCap,
            until: clock.now() + chrono::Duration::days(400),
        });
        store.save(&records).await.expect("save");

        // "Restart": new dispatchers, same labels. The limited account is not tried again.
        let first = Mock::new(Script::Reply("should not run"), "first");
        let second = Mock::new(Script::Reply("ok"), "second");
        let third = Mock::new(Script::Reply("x"), "third");
        let after = failover_with(&[&first, &second, &third], &clock);
        assert_eq!(
            after.attach_cooldown_store(Arc::clone(&store) as _).await,
            2
        );
        assert_eq!(after.info().model, "second");
        let (chunks, error) = run(&after).await;
        assert!(error.is_none());
        assert_eq!(chunks[0], StreamChunk::TextDelta("ok".to_owned()));
        assert_eq!(first.calls(), 0);
        let health = after.health();
        assert_eq!(
            health[2].cooldown_until,
            Some(clock.now() + chrono::Duration::days(14)),
            "clamped"
        );
        // Pruned and saved straight away.
        let labels: Vec<String> = store.saved().into_iter().map(|r| r.profile_label).collect();
        assert_eq!(labels, ["p0", "p2"]);

        // Once the cooldown ends, the first account is back.
        clock.advance(chrono::Duration::days(3) + chrono::Duration::seconds(1));
        assert_eq!(after.info().model, "first");
        // Expired records are pruned on the next save.
        assert!(after.clear_cooldowns(Some("p1")).await.is_some());
        let labels: Vec<String> = store.saved().into_iter().map(|r| r.profile_label).collect();
        assert_eq!(labels, ["p2"]);
    }

    #[tokio::test]
    async fn clearing_a_cooldown_takes_effect_and_is_saved_at_once() {
        let clock = ManualClock::new();
        let store = Arc::new(MemoryCooldownStore::default());
        let first = Mock::new(Script::LimitedAtStart, "first");
        let second = Mock::new(Script::LimitedAtStart, "second");
        let dispatcher = failover_with(&[&first, &second], &clock);
        dispatcher
            .attach_cooldown_store(Arc::clone(&store) as _)
            .await;
        let _ = run(&dispatcher).await;
        assert_eq!(store.saved().len(), 2);
        assert!(dispatcher.preflight().is_err());

        assert_eq!(dispatcher.clear_cooldowns(Some("nobody")).await, None);
        assert_eq!(dispatcher.clear_cooldowns(Some("p1")).await, Some(1));
        assert_eq!(store.saved().len(), 1);
        assert_eq!(dispatcher.info().model, "second");
        assert_eq!(dispatcher.clear_cooldowns(None).await, Some(1));
        assert!(store.saved().is_empty());
        assert_eq!(dispatcher.info().model, "first");
        assert!(dispatcher
            .health()
            .iter()
            .all(|profile| profile.state != ProfileState::Cooldown));
    }

    #[tokio::test]
    async fn limit_messages_are_never_echoed() {
        const SECRET: &str = "SECRET_SENTINEL_7f3a";
        struct Leaky;
        #[async_trait]
        impl CloudDispatcher for Leaky {
            fn info(&self) -> CloudBackendInfo {
                CloudBackendInfo {
                    provider_kind: "codex_cli",
                    model: "gpt".to_owned(),
                    input_cost_per_million_usd: 0.0,
                    output_cost_per_million_usd: 0.0,
                    supports_tools: false,
                }
            }
            fn preflight(&self) -> RouterResult<()> {
                Ok(())
            }
            async fn dispatch(
                &self,
                _cleared: CloudCleared<PreparedRequest>,
            ) -> RouterResult<ProviderStream> {
                // What the CLI driver makes of a limit message that quotes the prompt.
                let error = super::super::protocol::turn_failed(&format!(
                    "{SECRET} C:\\Users\\me\\.codex You've hit your usage limit. Try again in 4h 12m."
                ));
                Ok(ProviderStream::new(
                    Box::pin(stream::iter(vec![Err(error)])),
                    None,
                ))
            }
        }
        let clock = ManualClock::new();
        let store = Arc::new(MemoryCooldownStore::default());
        let dispatcher = FailoverCloudDispatcher::from_dispatchers(vec![(
            "work".to_owned(),
            Arc::new(Leaky) as Arc<dyn CloudDispatcher>,
        )])
        .expect("profile")
        .with_clock(Arc::clone(&clock) as _);
        dispatcher
            .attach_cooldown_store(Arc::clone(&store) as _)
            .await;
        let (chunks, error) = run(&dispatcher).await;
        let error = error.expect("exhausted");
        assert!(error.is_cloud_exhausted());

        let saved = serde_json::to_string(&store.saved()).expect("json");
        let health = serde_json::to_string(&dispatcher.health()).expect("json");
        for text in [
            error.to_string(),
            format!("{error:?}"),
            format!("{chunks:?}"),
            saved.clone(),
            health.clone(),
        ] {
            assert!(!text.contains(SECRET), "{text}");
            assert!(!text.contains(".codex"), "{text}");
        }
        // The message did set the kind and a time, and only as structure.
        let records = store.saved();
        assert_eq!(records[0].kind, CooldownKind::SessionWindow);
        assert!(records[0].until > clock.now());
    }

    #[tokio::test]
    async fn the_paid_api_is_tried_only_when_set_within_budget_and_without_tools() {
        let clock = ManualClock::new();

        // Not opted in: nothing is ever sent to it, because it is not part of the chain.
        let cli = Mock::new(Script::LimitedAtStart, "cli");
        let paid = Mock::paid(Script::Reply("paid answer"));
        let dispatcher = failover_with(&[&cli], &clock);
        let (_, error) = run_with(&dispatcher, cleared_with_tools(2)).await;
        assert!(error.expect("exhausted").is_cloud_exhausted());
        assert_eq!(paid.calls(), 0);

        // Opted in, but over budget: skipped, and the turn is exhausted.
        let cli = Mock::new(Script::LimitedAtStart, "cli");
        let dispatcher = failover_with(&[&cli], &clock);
        let denied = Gate::new(false);
        dispatcher
            .set_paid_api_fallback(Arc::clone(&paid) as _, Arc::clone(&denied) as _)
            .expect("set");
        let (_, error) = run_with(&dispatcher, cleared_with_tools(2)).await;
        assert!(error.expect("exhausted").is_cloud_exhausted());
        assert_eq!(paid.calls(), 0);
        assert_eq!(denied.asked.lock().expect("gate").len(), 1);
        assert!(dispatcher.check_ready(cleared().payload()).await.is_err());

        // Opted in and within budget: used last, with its cost announced and no tools.
        let cli = Mock::new(Script::LimitedAtStart, "cli");
        let dispatcher = failover_with(&[&cli], &clock);
        let allowed = Gate::new(true);
        dispatcher
            .set_paid_api_fallback(Arc::clone(&paid) as _, Arc::clone(&allowed) as _)
            .expect("set");
        assert!(!dispatcher.info().supports_tools);
        let (chunks, error) = run_with(&dispatcher, cleared_with_tools(2)).await;
        assert!(error.is_none(), "{error:?}");
        assert_eq!(paid.calls(), 1);
        assert_eq!(paid.tools_seen.load(Ordering::SeqCst), 0, "tools stripped");
        let StreamChunk::BackendSwitched(switch) = &chunks[0] else {
            panic!("switch announced: {chunks:?}");
        };
        assert_eq!(switch.profile, PAID_FALLBACK_LABEL);
        assert!(switch.est_cost_micro_usd.is_some_and(|micros| micros > 0));
        assert!(allowed.asked.lock().expect("gate")[0] > 0.0);
        assert_eq!(chunks[1], StreamChunk::TextDelta("paid answer".to_owned()));
        // While the CLI cools down, the paid one is what the next turn starts with, still
        // without tools.
        assert!(dispatcher.check_ready(cleared().payload()).await.is_ok());
        let info = dispatcher.info();
        assert_eq!(
            (info.model.as_str(), info.supports_tools),
            ("paid-model", false)
        );
        let health = dispatcher.health();
        assert_eq!(health.len(), 2);
        assert!(health[1].paid && health[1].state == ProfileState::Active);

        // A paid API that is itself rate-limited cools down like any profile.
        let cli = Mock::new(Script::LimitedAtStart, "cli");
        let limited_paid = Mock::paid(Script::Http429);
        let dispatcher = failover_with(&[&cli], &clock);
        dispatcher
            .set_paid_api_fallback(limited_paid as _, Gate::new(true) as _)
            .expect("set");
        let (_, error) = run(&dispatcher).await;
        assert!(error.expect("exhausted").is_cloud_exhausted());
        assert_eq!(dispatcher.health()[1].state, ProfileState::Cooldown);

        // The reserved label cannot be taken by a CLI profile, in any case.
        for reserved in [PAID_FALLBACK_LABEL, "Paid-API"] {
            assert!(FailoverCloudDispatcher::from_dispatchers(vec![(
                reserved.to_owned(),
                Arc::clone(&cli) as Arc<dyn CloudDispatcher>,
            )])
            .is_err());
        }
        drop(paid);
    }

    // --- Paid fallback accounting through the router (review B1 / SF1) --------------------

    const BUDGET_TOLERANCE: f64 = 1e-9;

    /// A router over `failover` whose paid fallback charges $0.60 for a turn of
    /// `max_tokens = 1000`, behind the real `AuditBudgetGate` with a `budget` USD month.
    async fn paid_router(
        failover: &Arc<FailoverCloudDispatcher>,
        budget: f64,
    ) -> (Arc<core_store::SqliteStore>, crate::router::ModelRouter) {
        use crate::budget::AuditBudgetGate;
        let store = Arc::new(
            core_store::SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([5; 32]))
                .expect("store"),
        );
        let router = crate::router::ModelRouter::new(
            crate::config::RouterConfig::default(),
            PrivacyPolicy {
                monthly_cloud_budget_usd: budget,
                ..PrivacyPolicy::default()
            },
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router")
        .with_cloud_dispatcher(Arc::clone(failover) as Arc<dyn CloudDispatcher>);
        let gate = AuditBudgetGate::new(
            Arc::clone(&store) as _,
            router.shared_policy(),
            Arc::new(SystemClock),
        );
        failover
            .set_paid_api_fallback(
                Mock::paid_priced(Script::Reply("paid answer"), 600.0) as _,
                Arc::new(gate),
            )
            .expect("paid");
        (store, router)
    }

    async fn paid_turn(
        store: &core_store::SqliteStore,
        router: &crate::router::ModelRouter,
    ) -> (uuid::Uuid, RouterResult<crate::router::CompletedTurn>) {
        use core_store::ThreadStore;
        let now = Utc::now();
        let thread = core_types::ChatThread {
            id: uuid::Uuid::new_v4(),
            title: "t".to_owned(),
            taint_domains: std::collections::BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        };
        store.create_thread(&thread).await.expect("thread");
        let mut request = crate::router::RouteRequest::new(
            thread.id,
            "hello",
            [DomainTag::Public],
            TrustTaint::TrustedUser,
        );
        request.target = crate::config::RouteTarget::ForceCloud;
        request.max_tokens = Some(1000);
        let turn = match router.route_stream(request).await {
            Ok(stream) => stream.collect_and_persist().await,
            Err(err) => Err(err),
        };
        (thread.id, turn)
    }

    async fn spent(store: &core_store::SqliteStore) -> f64 {
        crate::budget::spent_this_month(store, None, Utc::now())
            .await
            .expect("spent")
    }

    #[tokio::test]
    async fn a_paid_dispatch_is_recorded_even_when_a_profile_cools_down_after_info() {
        use core_store::ThreadStore;
        let clock = ManualClock::new();
        let work = Mock::new(Script::Reply("cli answer"), "cli-model");
        let failover = Arc::new(failover_with(&[&work], &clock));
        let (store, router) = paid_router(&failover, 10.0).await;
        // The router has asked `info()` (the CLI) by the time it checks readiness; another turn
        // cools the CLI down right then, before `dispatch()`.
        let weak = Arc::downgrade(&failover);
        let until = clock.now() + chrono::Duration::hours(1);
        *work.on_preflight.lock().expect("hook") = Some(Box::new(move || {
            if let Some(failover) = weak.upgrade() {
                failover.force_cooldown("p0", until);
            }
        }));

        let (thread_id, turn) = paid_turn(&store, &router).await;
        let turn = turn.expect("answered by the paid API");
        assert_eq!(turn.content, "paid answer");
        assert_eq!(turn.decision.model, "paid-model");
        assert_eq!(work.calls(), 0);
        // The paid spend is in the audit trail, once.
        assert!((spent(&store).await - 0.6).abs() < BUDGET_TOLERANCE, "{}", spent(&store).await);
        let stored = store.list_messages(thread_id, None).await.expect("messages");
        assert_eq!(stored.last().and_then(|m| m.model_used.as_deref()), Some("paid-model"));
    }

    #[tokio::test]
    async fn a_turn_starting_on_the_paid_api_is_counted_once_and_refused_cleanly_over_budget() {
        use core_store::ThreadStore;
        let clock = ManualClock::new();
        let work = Mock::new(Script::Reply("cli answer"), "cli-model");
        let failover = Arc::new(failover_with(&[&work], &clock));
        failover.force_cooldown("p0", clock.now() + chrono::Duration::hours(1));
        let (store, router) = paid_router(&failover, 1.0).await;
        assert_eq!(router.cloud_info().expect("cloud").model, "paid-model");

        // $0.60 of a $1.00 budget: allowed, and counted once (not 0.60 up front + 0.60 again).
        let (_, turn) = paid_turn(&store, &router).await;
        let turn = turn.expect("within budget");
        assert_eq!(turn.content, "paid answer");
        assert!((spent(&store).await - 0.6).abs() < BUDGET_TOLERANCE, "{}", spent(&store).await);

        // Another $0.60 would overshoot: refused before anything is stored or audited.
        let (thread_id, turn) = paid_turn(&store, &router).await;
        assert!(turn.expect_err("over budget").is_cloud_exhausted());
        assert!(store.list_messages(thread_id, None).await.expect("messages").is_empty());
        assert!((spent(&store).await - 0.6).abs() < BUDGET_TOLERANCE, "no phantom spend");
        assert_eq!(work.calls(), 0);
    }

    /// Issue #63a: the ledger's rows since yesterday, per profile label.
    async fn ledger_rows(store: &core_store::SqliteStore) -> Vec<core_store::ProfileTotals> {
        use core_store::UsageStore as _;
        store
            .query_usage_summary(Utc::now() - chrono::Duration::days(1), 3600)
            .await
            .expect("summary")
            .by_profile
    }

    /// Issue #63a: the profile that answers is named on the decision and in the ledger even when
    /// it is the first one and nothing failed over (no `BackendSwitched` at all). Fails without
    /// the commit cell: the label stays `None` and the ledger row says `claude_cli`.
    #[tokio::test]
    async fn the_answering_profile_is_committed_even_without_a_failover() {
        let clock = ManualClock::new();
        let work = Mock::new(Script::Reply("work answer"), "cli-model");
        let home = Mock::new(Script::Reply("home answer"), "home-model");
        let failover = Arc::new(failover_with(&[&work, &home], &clock));
        let (store, router) = paid_router(&failover, 0.0).await;
        router.set_usage_store(Arc::clone(&store) as _);

        let (_, turn) = paid_turn(&store, &router).await;
        let turn = turn.expect("answered");
        assert_eq!(turn.content, "work answer");
        assert_eq!(turn.decision.profile_label.as_deref(), Some("p0"));
        let rows = ledger_rows(&store).await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].profile_label, "p0");
        assert_eq!(rows[0].provider_kind, "claude_cli");
        assert_eq!(rows[0].lane, core_store::UsageLane::CloudCli);
        assert_eq!(rows[0].totals.failover_hops, 0);
        assert_eq!(
            rows[0].totals.estimated_turns, 1,
            "this mock emits no completion_tokens, so the router falls back to an estimate"
        );
        assert_eq!(rows[0].totals.cost_micro_usd, 0, "flat rate");

        // After a failover the next profile is named, with the hop counted.
        failover.force_cooldown("p0", clock.now() + chrono::Duration::hours(1));
        let (_, turn) = paid_turn(&store, &router).await;
        let turn = turn.expect("answered");
        assert_eq!(turn.content, "home answer");
        assert_eq!(turn.decision.profile_label.as_deref(), Some("p1"));
        let rows = ledger_rows(&store).await;
        let home_row = rows.iter().find(|r| r.profile_label == "p1").expect("p1 row");
        assert_eq!(home_row.totals.turns, 1);
    }

    /// Issue #63a: with the ledger, a paid fallback turn is counted once (its ledger row, at the
    /// switch's estimated cost) and refused over budget exactly as with the audit trail; nothing
    /// stays pending once it settled.
    #[tokio::test]
    async fn the_ledger_counts_a_paid_turn_once_and_the_budget_holds() {
        let clock = ManualClock::new();
        let work = Mock::new(Script::Reply("cli answer"), "cli-model");
        let failover = Arc::new(failover_with(&[&work], &clock));
        failover.force_cooldown("p0", clock.now() + chrono::Duration::hours(1));
        let (store, router) = paid_router(&failover, 1.0).await;
        router.set_usage_store(Arc::clone(&store) as _);
        // The gate reads the router's ledger, as `install_cloud_dispatcher` wires it.
        let gate = crate::budget::AuditBudgetGate::new(
            Arc::clone(&store) as _,
            router.shared_policy(),
            Arc::new(SystemClock),
        )
        .with_usage_ledger(router.usage_ledger());
        failover
            .set_paid_api_fallback(
                Mock::paid_priced(Script::Reply("paid answer"), 600.0) as _,
                Arc::new(gate),
            )
            .expect("paid");

        let (_, turn) = paid_turn(&store, &router).await;
        assert_eq!(turn.expect("within budget").content, "paid answer");
        let rows = ledger_rows(&store).await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].profile_label, PAID_FALLBACK_LABEL);
        assert_eq!(rows[0].lane, core_store::UsageLane::CloudApi);
        assert_eq!(rows[0].totals.cost_micro_usd, 600_000);
        assert_eq!(router.usage_ledger().pending_micro_usd(), 0);
        let spent = router.spent_this_month().await.expect("spent");
        assert!((spent - 0.6).abs() < BUDGET_TOLERANCE, "{spent}");

        let (_, turn) = paid_turn(&store, &router).await;
        assert!(turn.expect_err("over budget").is_cloud_exhausted());
        assert_eq!(ledger_rows(&store).await[0].totals.turns, 1, "no row for a refused turn");
    }

    /// Review SF-2 / SF-6: when a subscription CLI emits exact `UsageMetrics` (prompt, cached,
    /// completion tokens), `usage_events` records those exact numbers with `tokens_estimated = 0`.
    #[tokio::test]
    async fn real_cli_usage_metrics_are_recorded_as_exact_in_the_ledger() {
        let clock = ManualClock::new();
        let exact = Mock::new(
            Script::ReplyWithUsage("cli reply", 420, 300, 35),
            "claude-sonnet",
        );
        let failover = Arc::new(failover_with(&[&exact], &clock));
        let (store, router) = paid_router(&failover, 0.0).await;
        router.set_usage_store(Arc::clone(&store) as _);

        let (_, turn) = paid_turn(&store, &router).await;
        assert_eq!(turn.expect("answered").content, "cli reply");
        let rows = ledger_rows(&store).await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].lane, core_store::UsageLane::CloudCli);
        assert_eq!(rows[0].totals.prompt_tokens, 420);
        assert_eq!(rows[0].totals.cached_tokens, 300);
        assert_eq!(rows[0].totals.completion_tokens, 35);
        assert_eq!(rows[0].totals.estimated_turns, 0);
    }
}
