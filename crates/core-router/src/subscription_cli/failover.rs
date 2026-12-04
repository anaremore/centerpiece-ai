//! Several signed-in subscription CLI accounts used one after another (Issue #9d).
//!
//! A profile that reports a usage limit before it has shown anything is put aside for a while,
//! and the same cleared request goes to the next profile. Nothing else causes a failover: a CLI
//! that is missing, not signed in or broken is reported as it is, and a turn whose answer has
//! started is never restarted elsewhere, because the user would see two different answers.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use core_types::CloudCleared;
use futures_util::stream::{self, StreamExt};
use tokio::time::Instant;

use super::SubscriptionCliCloudDispatcher;
use crate::cloud::{CloudBackendInfo, CloudDispatcher};
use crate::error::{CliFailureKind, RouterError, RouterResult};
use crate::prompt::PreparedRequest;
use crate::providers::{BackendSwitch, ProviderStream, StreamChunk};

/// How long a profile that hit a usage limit is skipped. Kept in memory only.
pub const DEFAULT_RATE_LIMIT_COOLDOWN: Duration = Duration::from_secs(5 * 60);
/// Most profiles one failover dispatcher takes.
pub const MAX_CLI_PROFILES: usize = 8;

const ALL_RATE_LIMITED: &str = "all configured subscription CLI profiles are rate-limited";

fn all_rate_limited() -> RouterError {
    RouterError::SubscriptionCliFailed {
        kind: CliFailureKind::RateLimited,
        message: ALL_RATE_LIMITED.to_owned(),
    }
}

struct Profile {
    label: String,
    dispatcher: Arc<dyn CloudDispatcher>,
    cooling_until: Mutex<Option<Instant>>,
}

impl Profile {
    fn switch(&self) -> StreamChunk {
        let info = self.dispatcher.info();
        StreamChunk::BackendSwitched(BackendSwitch {
            provider_kind: info.provider_kind,
            model: info.model,
            profile: self.label.clone(),
        })
    }

    fn is_cooling(&self, now: Instant) -> bool {
        self.cooling_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|until| until > now)
    }

    fn cool_down(&self, cooldown: Duration) {
        *self
            .cooling_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now() + cooldown);
        tracing::warn!(
            profile = %self.label,
            cooldown_secs = cooldown.as_secs(),
            "subscription CLI profile reached a usage limit; skipping it for a while"
        );
    }
}

/// A [`CloudDispatcher`] over an ordered list of subscription CLI profiles.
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
    profiles: Arc<[Profile]>,
    cooldown: Duration,
}

impl FailoverCloudDispatcher {
    /// Tries the profiles in this order. Needs 1 to [`MAX_CLI_PROFILES`] of them.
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

    pub(crate) fn from_dispatchers(
        profiles: Vec<(String, Arc<dyn CloudDispatcher>)>,
    ) -> RouterResult<Self> {
        if profiles.is_empty() || profiles.len() > MAX_CLI_PROFILES {
            return Err(RouterError::InvalidCliConfig(format!(
                "between 1 and {MAX_CLI_PROFILES} subscription CLI profiles are needed"
            )));
        }
        Ok(Self {
            profiles: profiles
                .into_iter()
                .map(|(label, dispatcher)| Profile {
                    label,
                    dispatcher,
                    cooling_until: Mutex::new(None),
                })
                .collect(),
            cooldown: DEFAULT_RATE_LIMIT_COOLDOWN,
        })
    }

    /// Overrides [`DEFAULT_RATE_LIMIT_COOLDOWN`].
    #[must_use]
    pub const fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }

    /// The profiles' labels, in the order they are tried.
    pub fn labels(&self) -> impl Iterator<Item = &str> {
        self.profiles.iter().map(|profile| profile.label.as_str())
    }

    /// Index of the profile the next turn starts with: the first one not cooling down.
    fn available(&self) -> Option<usize> {
        let now = Instant::now();
        self.profiles
            .iter()
            .position(|profile| !profile.is_cooling(now))
    }

    /// The profile the next turn starts with, or the first one if all are cooling down.
    fn preferred(&self) -> &Profile {
        &self.profiles[self.available().unwrap_or(0)]
    }
}

#[async_trait]
impl CloudDispatcher for FailoverCloudDispatcher {
    /// Describes the profile the next turn starts with. If that one fails over, the turn's audit
    /// event still names it.
    fn info(&self) -> CloudBackendInfo {
        self.preferred().dispatcher.info()
    }

    fn models(&self) -> Vec<String> {
        let mut models: Vec<String> = Vec::new();
        for profile in self.profiles.iter() {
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
        match self.available() {
            Some(index) => self.profiles[index].dispatcher.preflight(),
            None => Err(all_rate_limited()),
        }
    }

    async fn dispatch(
        &self,
        mut cleared: CloudCleared<PreparedRequest>,
    ) -> RouterResult<ProviderStream> {
        // The router has done this already; other callers of this public sink may not have.
        let _ = cleared.scrub_hard_pii();
        // What `info` named when the router decided, unless it changed since.
        let announced = self.available();
        let (index, current) = start_from(&self.profiles, 0, &cleared, self.cooldown).await?;
        let mut pending = VecDeque::new();
        if announced != Some(index) {
            pending.push_back(self.profiles[index].switch());
        }
        let attempt = Attempt {
            profiles: Arc::clone(&self.profiles),
            cooldown: self.cooldown,
            index,
            current,
            request: Some(cleared),
            held: Vec::new(),
            pending,
            done: false,
        };
        Ok(ProviderStream::new(
            Box::pin(stream::unfold(attempt, Attempt::next)),
            None,
        ))
    }
}

/// Starts the turn with the first profile from `from` on that is not cooling down and does not
/// refuse it with a usage limit.
async fn start_from(
    profiles: &[Profile],
    from: usize,
    request: &CloudCleared<PreparedRequest>,
    cooldown: Duration,
) -> RouterResult<(usize, ProviderStream)> {
    for (index, profile) in profiles.iter().enumerate().skip(from) {
        if profile.is_cooling(Instant::now()) {
            continue;
        }
        match profile.dispatcher.dispatch(request.clone()).await {
            Ok(stream) => return Ok((index, stream)),
            Err(err) if err.is_rate_limited() => profile.cool_down(cooldown),
            Err(err) => return Err(err),
        }
    }
    Err(all_rate_limited())
}

/// One turn, possibly moving from profile to profile until something is shown.
struct Attempt {
    profiles: Arc<[Profile]>,
    cooldown: Duration,
    index: usize,
    current: ProviderStream,
    /// Kept until the first visible chunk, for the next profile. `None` once committed.
    request: Option<CloudCleared<PreparedRequest>>,
    /// Invisible chunks (usage) of the current profile, held until it commits.
    held: Vec<StreamChunk>,
    /// Chunks to hand out before reading on.
    pending: VecDeque<StreamChunk>,
    done: bool,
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
                    if err.is_rate_limited() {
                        self.profiles[self.index].cool_down(self.cooldown);
                        if let Some(request) = &self.request {
                            self.held.clear();
                            let next = self.index + 1;
                            match start_from(&self.profiles, next, request, self.cooldown).await {
                                Ok((index, stream)) => {
                                    tracing::info!(
                                        profile = %self.profiles[index].label,
                                        "continuing the turn with the next subscription CLI profile"
                                    );
                                    self.index = index;
                                    self.current = stream;
                                    self.pending.push_back(self.profiles[index].switch());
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
        self.request = None;
        self.pending.extend(self.held.drain(..));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use core_types::{ChatRole, DomainTag, PrivacyPolicy, TaintedContext, TrustTaint};

    use super::*;
    use crate::config::{LocalPriority, ResponseFormat};
    use crate::prompt::PromptMessage;
    use crate::providers::UsageMetrics;

    #[derive(Clone, Copy)]
    enum Script {
        Reply(&'static str),
        LimitedBeforeText,
        LimitedAfterText,
        LimitedAtStart,
        Broken,
    }

    struct Mock {
        script: Script,
        calls: AtomicUsize,
        model: &'static str,
    }

    impl Mock {
        fn new(script: Script, model: &'static str) -> Arc<Self> {
            Arc::new(Self {
                script,
                calls: AtomicUsize::new(0),
                model,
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
        }
    }

    fn switched(model: &str, profile: &str) -> StreamChunk {
        StreamChunk::BackendSwitched(BackendSwitch {
            provider_kind: "claude_cli",
            model: model.to_owned(),
            profile: profile.to_owned(),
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
                provider_kind: "claude_cli",
                model: self.model.to_owned(),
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
            self.calls.fetch_add(1, Ordering::SeqCst);
            let items: Vec<RouterResult<StreamChunk>> = match self.script {
                Script::Reply(text) => vec![
                    Ok(StreamChunk::TextDelta(text.to_owned())),
                    Ok(usage(2)),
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
                Script::Broken => vec![Err(RouterError::SubscriptionCliFailed {
                    kind: CliFailureKind::NotAuthenticated,
                    message: "not signed in".to_owned(),
                })],
            };
            Ok(ProviderStream::new(Box::pin(stream::iter(items)), None))
        }
    }

    fn failover(mocks: &[&Arc<Mock>]) -> FailoverCloudDispatcher {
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
    }

    fn cleared() -> CloudCleared<PreparedRequest> {
        let request = PreparedRequest {
            model: "m".to_owned(),
            system_prompt: "s".to_owned(),
            messages: vec![PromptMessage {
                role: ChatRole::User,
                content: "hi".to_owned(),
            }],
            tools: Vec::new(),
            response_format: ResponseFormat::Text,
            temperature: None,
            max_tokens: None,
            priority: LocalPriority::Interactive,
        };
        TaintedContext::new_multi(request, [DomainTag::Public], TrustTaint::TrustedUser)
            .try_into_cloud_payload(&PrivacyPolicy::default(), None)
            .expect("public data is cleared")
    }

    async fn run(dispatcher: &FailoverCloudDispatcher) -> (Vec<StreamChunk>, Option<RouterError>) {
        let mut stream = match dispatcher.dispatch(cleared()).await {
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
    async fn a_limit_when_starting_also_fails_over() {
        let first = Mock::new(Script::LimitedAtStart, "first");
        let second = Mock::new(Script::Reply("ok"), "second");
        let (chunks, error) = run(&failover(&[&first, &second])).await;
        assert!(error.is_none());
        assert_eq!(chunks[0], switched("second", "p1"));
        assert_eq!(chunks[1], StreamChunk::TextDelta("ok".to_owned()));
    }

    #[tokio::test(start_paused = true)]
    async fn preflight_refuses_while_every_profile_cools_down() {
        let first = Mock::new(Script::LimitedAtStart, "first");
        let second = Mock::new(Script::LimitedAtStart, "second");
        let dispatcher = failover(&[&first, &second]).with_cooldown(Duration::from_secs(60));
        assert!(dispatcher.preflight().is_ok());

        let _ = run(&dispatcher).await;
        let error = dispatcher.preflight().expect_err("nothing can answer");
        assert!(error.is_rate_limited());
        assert!(error.to_string().contains(ALL_RATE_LIMITED));

        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(dispatcher.preflight().is_ok());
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
        assert!(error
            .expect("reported")
            .to_string()
            .contains("not signed in"));
        assert_eq!(second.calls(), 0);
        assert_eq!(dispatcher.info().model, "first");
    }

    #[tokio::test(start_paused = true)]
    async fn when_every_profile_is_limited_the_error_says_so_until_the_cooldown_ends() {
        let first = Mock::new(Script::LimitedBeforeText, "first");
        let second = Mock::new(Script::LimitedAtStart, "second");
        let dispatcher = failover(&[&first, &second]).with_cooldown(Duration::from_secs(60));

        let (_, error) = run(&dispatcher).await;
        let error = error.expect("all limited");
        assert!(error.is_rate_limited());
        assert_eq!(
            error.to_string(),
            "subscription CLI error: all configured subscription CLI profiles are rate-limited"
        );
        assert_eq!((first.calls(), second.calls()), (1, 1));

        // While both cool down, nothing is started at all.
        tokio::time::advance(Duration::from_secs(59)).await;
        let (_, error) = run(&dispatcher).await;
        assert!(error.expect("still limited").is_rate_limited());
        assert_eq!((first.calls(), second.calls()), (1, 1));

        // Afterwards, both are tried again, in order.
        tokio::time::advance(Duration::from_secs(2)).await;
        let _ = run(&dispatcher).await;
        assert_eq!((first.calls(), second.calls()), (2, 2));
    }

    #[test]
    fn profile_count_is_bounded() {
        assert!(FailoverCloudDispatcher::from_dispatchers(Vec::new()).is_err());
        let mock = Mock::new(Script::Reply("x"), "m");
        let many = vec![&mock; MAX_CLI_PROFILES + 1];
        let list = many
            .into_iter()
            .map(|m| ("p".to_owned(), Arc::clone(m) as Arc<dyn CloudDispatcher>))
            .collect();
        assert!(FailoverCloudDispatcher::from_dispatchers(list).is_err());
    }
}
