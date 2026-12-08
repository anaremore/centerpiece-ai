#![allow(dead_code)] // Each test binary uses a different part of this module.

use std::collections::hash_map::DefaultHasher;
use std::env::consts::EXE_SUFFIX;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use core_router::{
    BackendSwitch, CloudDispatcher, LocalPriority, PreparedRequest, PromptMessage, ProviderStream,
    ResponseFormat, RouterResult, StreamChunk, SubscriptionCliCloudDispatcher,
    SubscriptionCliConfig, SubscriptionCliProvider, UsageMetrics,
};
use core_types::{ChatRole, CloudCleared, DomainTag, PrivacyPolicy, TaintedContext, TrustTaint};
use futures_util::StreamExt;
use serde_json::Value;
use tempfile::TempDir;

pub const ALL_PROVIDERS: [SubscriptionCliProvider; 3] = [
    SubscriptionCliProvider::Claude,
    SubscriptionCliProvider::Codex,
    SubscriptionCliProvider::Gemini,
];

/// Compiles the fake CLI on first use. It is not a Cargo target, because Cargo would then also
/// build it into `target/release` next to the real programs.
fn fake_cli_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let mut hasher = DefaultHasher::new();
        include_str!("fake_cli.rs").hash(&mut hasher);
        let name = format!("fake-cli-{:016x}{EXE_SUFFIX}", hasher.finish());
        let target_dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let binary = target_dir.join(&name);
        if binary.exists() {
            return binary;
        }

        // Built elsewhere and then moved, so that another test process never sees half a file.
        let build_dir = TempDir::new_in(target_dir).expect("build dir");
        let unfinished = build_dir.path().join(&name);
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let output = Command::new(rustc)
            .args([
                "--edition=2021",
                "-Dwarnings",
                "--crate-name=fake_cli",
                "-o",
            ])
            .arg(&unfinished)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/fake_cli.rs"))
            .output()
            .expect("run rustc");
        assert!(
            output.status.success(),
            "could not compile the fake CLI: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let moved = fs::rename(&unfinished, &binary);
        assert!(moved.is_ok() || binary.exists(), "{moved:?}");
        binary
    })
}

/// A private install of the fake CLI under the provider's real name.
pub struct FakeCli {
    dir: TempDir,
    provider: SubscriptionCliProvider,
}

impl FakeCli {
    pub fn new(provider: SubscriptionCliProvider, scenario: &str) -> Self {
        // Next to the build output, so that the hard link below stays on one file system.
        let dir = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("fake CLI dir");
        let fake = Self { dir, provider };
        // Linking instead of copying avoids "text file busy" when tests fork concurrently.
        let source = fake_cli_binary();
        if fs::hard_link(source, fake.executable()).is_err() {
            fs::copy(source, fake.executable()).expect("copy fake CLI");
        }
        fs::write(fake.path("scenario"), scenario).expect("write scenario");
        fake
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn executable(&self) -> PathBuf {
        let name = self.provider.default_executable();
        self.path(&format!("{name}{EXE_SUFFIX}"))
    }

    pub fn config(&self) -> SubscriptionCliConfig {
        SubscriptionCliConfig::new(self.provider)
            .with_executable(self.executable())
            .with_timeout(Duration::from_secs(30))
    }

    pub fn dispatcher(&self) -> SubscriptionCliCloudDispatcher {
        SubscriptionCliCloudDispatcher::new(self.config()).expect("valid config")
    }

    pub async fn send(&self, prompt: &str) -> ProviderStream {
        self.dispatcher()
            .dispatch(cleared(prompt))
            .await
            .expect("start turn")
    }

    pub fn spawn_count(&self) -> usize {
        fs::read(self.path("spawns")).map_or(0, |bytes| bytes.len())
    }

    /// What the CLI saw: `args`, `stdin`, `cwd`, `cwd_entries`, `scratch_files` and `env`.
    pub fn record(&self) -> Value {
        let raw = fs::read(self.path("record.json")).expect("record");
        serde_json::from_slice(&raw).expect("record JSON")
    }

    fn heartbeat(&self) -> u64 {
        fs::metadata(self.path("heartbeat")).map_or(0, |meta| meta.len())
    }

    pub async fn wait_for_grandchild(&self) {
        wait_until("the grandchild to start", || self.heartbeat() > 2).await;
    }

    /// Fails unless the grandchild has stopped, which is only possible if the tree was killed.
    pub async fn assert_tree_dies(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let before = self.heartbeat();
            tokio::time::sleep(Duration::from_millis(400)).await;
            if self.heartbeat() == before {
                return;
            }
            assert!(Instant::now() < deadline, "the grandchild is still running");
        }
    }
}

pub async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub fn prepared(prompt: &str) -> PreparedRequest {
    PreparedRequest {
        model: "ignored".to_owned(),
        system_prompt: "be brief".to_owned(),
        messages: vec![PromptMessage {
            role: ChatRole::User,
            content: prompt.to_owned(),
        }],
        tools: Vec::new(),
        response_format: ResponseFormat::Text,
        temperature: None,
        max_tokens: None,
        priority: LocalPriority::Interactive,
        effort: None,
        tool_choice: None,
        allow_web_search: false,
    }
}

/// Clears `request` for the cloud with `domains`, under a policy that lets all of them go.
pub fn clear_as(
    request: PreparedRequest,
    domains: impl IntoIterator<Item = DomainTag>,
) -> CloudCleared<PreparedRequest> {
    let mut policy = PrivacyPolicy::default();
    for domain in DomainTag::ALL {
        policy.set_policy(domain, core_types::DomainPolicy::CloudAllowed);
    }
    TaintedContext::new_multi(request, domains, TrustTaint::TrustedUser)
        .try_into_cloud_payload(&policy, None)
        .expect("cleared for cloud")
}

pub fn clear(request: PreparedRequest) -> CloudCleared<PreparedRequest> {
    TaintedContext::new_multi(request, [DomainTag::Public], TrustTaint::TrustedUser)
        .try_into_cloud_payload(&PrivacyPolicy::default(), None)
        .expect("public data is cleared for cloud")
}

pub fn cleared(prompt: &str) -> CloudCleared<PreparedRequest> {
    clear(prepared(prompt))
}

/// Everything a stream produced, up to `Done` or the first error.
pub struct Collected {
    pub deltas: Vec<String>,
    /// Issue #96: reasoning (thinking) chunks, in order.
    pub reasoning: Vec<String>,
    /// Issue #96: server-side web searches the CLI announced.
    pub web_searches: usize,
    pub usage: Option<UsageMetrics>,
    /// Failover notices, in order.
    pub switches: Vec<BackendSwitch>,
    pub result: RouterResult<()>,
}

impl Collected {
    pub fn error(&self) -> String {
        self.result
            .as_ref()
            .expect_err("the turn must fail")
            .to_string()
    }
}

pub async fn collect(mut stream: ProviderStream) -> Collected {
    let mut deltas = Vec::new();
    let mut reasoning = Vec::new();
    let mut web_searches = 0;
    let mut usage = None;
    let mut switches = Vec::new();
    let result = loop {
        match stream.next().await {
            Some(Ok(StreamChunk::TextDelta(text))) => deltas.push(text),
            Some(Ok(StreamChunk::ReasoningDelta(text))) => reasoning.push(text),
            Some(Ok(StreamChunk::WebSearch)) => web_searches += 1,
            Some(Ok(StreamChunk::Usage(metrics))) => usage = Some(metrics),
            Some(Ok(StreamChunk::BackendSwitched(switch))) => switches.push(switch),
            Some(Ok(StreamChunk::Done)) => break Ok(()),
            Some(Ok(other)) => panic!("unexpected chunk {other:?}"),
            Some(Err(err)) => break Err(err),
            None => panic!("stream ended without Done or an error"),
        }
    };
    assert!(stream.next().await.is_none(), "nothing may follow the end");
    Collected {
        deltas,
        reasoning,
        web_searches,
        usage,
        switches,
        result,
    }
}

/// The scratch directory is the parent of the CLI's working directory.
pub fn scratch_dir(record: &Value) -> PathBuf {
    let cwd = record["cwd"].as_str().expect("cwd");
    Path::new(cwd).parent().expect("scratch dir").to_path_buf()
}
