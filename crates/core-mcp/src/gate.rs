//! The approval gate: the only way from a tool call to a server.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock, Weak};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use core_store::{ApprovalStore, AuditStore};
use core_types::{
    ApprovalProvenance, ApprovalStatus, AuditEvent, CloudCleared, CloudConsentGrant,
    CloudGateError, DomainTag, PendingApproval, PrivacyPolicy, TaintedContext, TrustTaint, SLUG,
};
use serde_json::json;
use uuid::Uuid;

use crate::call::{reveal_invisible, McpToolCall, McpToolOutput};
use crate::error::{McpError, McpResult};
use crate::registry::{
    EffectClass, McpServerConfig, McpServerLocality, McpServerSnapshot, RegisteredTool,
    ToolDescriptor, ToolRegistry,
};
use crate::transport::{digest, LocalMcpTransport, LocalOutputTaint, RemoteMcpTransport};

/// How long an approval can be granted and executed, unless configured otherwise.
pub const DEFAULT_APPROVAL_TTL: Duration = Duration::from_secs(60 * 60);

/// Circumstances of a call that its `TaintedContext` does not carry.
#[derive(Debug, Clone, Copy)]
pub struct GateContext<'a> {
    pub policy: &'a PrivacyPolicy,
    pub consent: Option<&'a CloudConsentGrant>,
    /// No person is waiting for this call (scheduled job, heartbeat).
    pub is_unattended: bool,
}

/// What became of a tool call.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum McpInvokeOutcome {
    Completed {
        output: TaintedContext<McpToolOutput>,
    },
    /// Nothing was sent. The call waits in `pending_approvals`.
    ApprovalRequired {
        approval_id: Uuid,
        expires_at: DateTime<Utc>,
    },
}

#[derive(Clone)]
enum Transport {
    Local(Arc<dyn LocalMcpTransport>),
    Remote(Arc<dyn RemoteMcpTransport>),
}

impl Transport {
    const fn locality(&self) -> McpServerLocality {
        match self {
            Self::Local(_) => McpServerLocality::LocalStdio,
            Self::Remote(_) => McpServerLocality::RemoteCloud,
        }
    }
}

/// Everything about the tool and server a call is for, read at one moment. A server that is
/// replaced while the call is processed therefore cannot mix with the old one.
struct Target {
    tool: RegisteredTool,
    domain: DomainTag,
    transport: Transport,
}

impl Target {
    fn default_human_diff(&self, call: &McpToolCall) -> McpResult<String> {
        call.human_diff(match self.transport.locality() {
            McpServerLocality::LocalStdio => "this device",
            McpServerLocality::RemoteCloud => "remote service",
        })
    }

    async fn prepare_for_approval(
        &self,
        call: &TaintedContext<McpToolCall>,
    ) -> McpResult<Option<McpToolCall>> {
        if let Transport::Local(transport) = &self.transport {
            if let Some(prepared) = transport.prepare_for_approval(call).await? {
                if prepared.server_id() != call.as_local_ref().server_id()
                    || prepared.tool_name() != call.as_local_ref().tool_name()
                {
                    return Err(McpError::InvalidConfig(
                        "prepare_for_approval may not change server_id or tool_name".to_owned(),
                    ));
                }
                return Ok(Some(prepared));
            }
        }
        Ok(None)
    }

    async fn human_diff_for(&self, call: &TaintedContext<McpToolCall>) -> McpResult<String> {
        if let Transport::Local(transport) = &self.transport {
            if let Some(custom) = transport.format_human_diff(call).await? {
                return Ok(reveal_invisible(&custom));
            }
        }
        self.default_human_diff(call.as_local_ref())
    }

    /// Changes if the server is replaced by another one with the same id.
    fn fingerprint(&self) -> String {
        let transport = match &self.transport {
            Transport::Local(transport) => transport.fingerprint(),
            Transport::Remote(transport) => transport.fingerprint(),
        };
        digest([
            self.tool.server_id.as_bytes(),
            self.transport.locality().as_str().as_bytes(),
            self.domain.as_str().as_bytes(),
            transport.as_bytes(),
        ])
    }
}

/// A call that may be sent now. A remote one can only be built from a `CloudCleared` call.
enum Dispatch {
    Local(Arc<dyn LocalMcpTransport>, TaintedContext<McpToolCall>),
    Remote(Arc<dyn RemoteMcpTransport>, CloudCleared<McpToolCall>),
}

/// Runs tool calls on registered MCP servers, behind the approval queue. Cheap to clone.
#[derive(Clone)]
pub struct McpHost {
    inner: Arc<Inner>,
    approval_ttl: Duration,
}

/// Issue #101: a handle to an [`McpHost`] that does not keep it alive, for an in-process tool
/// server registered on that same host (which would otherwise own itself through its transport).
#[derive(Clone)]
pub struct WeakMcpHost {
    inner: Weak<Inner>,
    approval_ttl: Duration,
}

impl WeakMcpHost {
    /// The host, while it still exists.
    #[must_use]
    pub fn upgrade(&self) -> Option<McpHost> {
        self.inner.upgrade().map(|inner| McpHost {
            inner,
            approval_ttl: self.approval_ttl,
        })
    }
}

#[derive(Default)]
struct Servers {
    registry: ToolRegistry,
    transports: BTreeMap<String, Transport>,
}

struct Inner {
    approvals: Arc<dyn ApprovalStore>,
    audit: Arc<dyn AuditStore>,
    servers: RwLock<Servers>,
}

impl McpHost {
    #[must_use]
    pub fn new<S: ApprovalStore + AuditStore + 'static>(store: Arc<S>) -> Self {
        Self {
            inner: Arc::new(Inner {
                approvals: Arc::clone(&store) as Arc<dyn ApprovalStore>,
                audit: store,
                servers: RwLock::default(),
            }),
            approval_ttl: DEFAULT_APPROVAL_TTL,
        }
    }

    /// Issue #101: see [`WeakMcpHost`].
    #[must_use]
    pub fn downgrade(&self) -> WeakMcpHost {
        WeakMcpHost {
            inner: Arc::downgrade(&self.inner),
            approval_ttl: self.approval_ttl,
        }
    }

    #[must_use]
    pub fn with_approval_ttl(mut self, ttl: Duration) -> Self {
        self.approval_ttl = ttl;
        self
    }

    /// Registers a server that keeps data on this device or the home network. A server that
    /// passes data on to a cloud service must be registered with [`Self::register_remote`], even
    /// if it runs as a local process (see [`crate::CloudBackedStdio`]).
    ///
    /// Its tools are unknown until [`Self::refresh_tools`] was called.
    pub fn register_local(
        &self,
        config: McpServerConfig,
        transport: Arc<dyn LocalMcpTransport>,
    ) -> McpResult<()> {
        self.register(
            config,
            McpServerLocality::LocalStdio,
            Transport::Local(transport),
        )
    }

    /// Registers a server that receives only calls which passed the privacy gate.
    pub fn register_remote(
        &self,
        config: McpServerConfig,
        transport: Arc<dyn RemoteMcpTransport>,
    ) -> McpResult<()> {
        self.register(
            config,
            McpServerLocality::RemoteCloud,
            Transport::Remote(transport),
        )
    }

    fn register(
        &self,
        config: McpServerConfig,
        locality: McpServerLocality,
        transport: Transport,
    ) -> McpResult<()> {
        let id = config.id.clone();
        self.inner.with_servers_mut(|servers| {
            servers.registry.register_server(config, locality)?;
            servers.transports.insert(id, transport);
            Ok(())
        })
    }

    /// Removes a server. Its open approvals cannot be executed, unless exactly the same server is
    /// registered again.
    pub fn remove_server(&self, server_id: &str) -> bool {
        self.inner.with_servers_mut(|servers| {
            servers.transports.remove(server_id);
            servers.registry.remove_server(server_id)
        })
    }

    /// Asks a server for its tools. Returns how many are usable.
    pub async fn refresh_tools(&self, server_id: &str) -> McpResult<usize> {
        let transport = self.inner.with_servers(|servers| {
            servers
                .transports
                .get(server_id)
                .cloned()
                .ok_or(McpError::UnknownServer)
        })?;
        let tools: Vec<ToolDescriptor> = match transport {
            Transport::Local(transport) => transport.list_tools().await?,
            Transport::Remote(transport) => transport.list_tools().await?,
        };
        self.inner
            .with_servers_mut(|servers| servers.registry.set_tools(server_id, tools))
    }

    /// The tools to show a local model for `request`: the most relevant ones, and never more than
    /// [`crate::MAX_TOOLS_PER_LOCAL_TURN`].
    #[must_use]
    pub fn select_tools_for_turn(&self, request: &str, wanted: usize) -> Vec<RegisteredTool> {
        self.inner
            .with_servers(|servers| servers.registry.select_tools_for_turn(request, wanted))
    }

    /// [`Self::select_tools_for_turn`] among the tools `keep` accepts only, so a tool left out
    /// never takes a place in the budget (Issue #59).
    #[must_use]
    pub fn select_tools_for_turn_where(
        &self,
        request: &str,
        wanted: usize,
        keep: impl Fn(&RegisteredTool) -> bool,
    ) -> Vec<RegisteredTool> {
        // `keep` runs after the lock is released: it may itself read this host (`domain`).
        let ranked = self
            .inner
            .with_servers(|servers| servers.registry.ranked_tools_for_turn(request));
        ranked
            .into_iter()
            .filter(|tool| keep(tool))
            .take(wanted.min(crate::MAX_TOOLS_PER_LOCAL_TURN))
            .collect()
    }

    /// All tools of all servers.
    #[must_use]
    pub fn tools(&self) -> Vec<RegisteredTool> {
        self.inner
            .with_servers(|servers| servers.registry.tools().cloned().collect())
    }

    /// Read-only audit snapshot of every registered MCP server and its tool-approval posture.
    #[must_use]
    pub fn server_snapshots(&self) -> Vec<McpServerSnapshot> {
        self.inner
            .with_servers(|servers| servers.registry.server_snapshots())
    }

    /// Domain of everything a server returns.
    #[must_use]
    pub fn domain(&self, server_id: &str) -> Option<DomainTag> {
        self.inner
            .with_servers(|servers| servers.registry.domain(server_id))
    }

    #[must_use]
    pub fn locality(&self, server_id: &str) -> Option<McpServerLocality> {
        self.inner
            .with_servers(|servers| servers.registry.locality(server_id))
    }

    /// Configured [`EffectClass`] of `(server_id, tool_name)`, or `None` if unknown.
    /// Callers deciding concurrency must fail closed and treat `None` as sequential.
    #[must_use]
    pub fn effect_class(&self, server_id: &str, tool_name: &str) -> Option<EffectClass> {
        self.inner.with_servers(|servers| {
            servers
                .registry
                .tool(server_id, tool_name)
                .ok()
                .map(|tool| tool.effect)
        })
    }

    /// Whether `(server_id, tool_name)` refuses unattended invocations (never queued).
    #[must_use]
    pub fn refuses_unattended(&self, server_id: &str, tool_name: &str) -> bool {
        self.inner.with_servers(|servers| {
            servers
                .registry
                .tool(server_id, tool_name)
                .is_ok_and(|tool| tool.refuse_unattended)
        })
    }

    /// The text an approval for `call` must show. Whoever writes a `PendingApproval` without
    /// [`Self::invoke`], such as a scheduled job, has to use it as `human_diff`, because
    /// [`Self::execute_approved`] refuses any other.
    pub fn approval_text(&self, call: &McpToolCall) -> McpResult<String> {
        self.inner.resolve(call)?.default_human_diff(call)
    }

    /// Runs a call that only reads, and queues everything else for approval.
    ///
    /// A `LowRiskLocal` call also runs directly if a person is waiting for it and nothing
    /// untrusted had a part in it. So does a `LowRisk` call (`ADR-022`), on a remote server, but
    /// only if it also clears the privacy gate as it stands (with the server's domain merged in),
    /// without a consent it does not have: a `LocalOnly` taint refuses it outright, and a missing
    /// consent queues it for approval.
    pub async fn invoke(
        &self,
        call: TaintedContext<McpToolCall>,
        gate: GateContext<'_>,
    ) -> McpResult<McpInvokeOutcome> {
        let call = if gate.is_unattended {
            call.as_background()
        } else {
            call
        };
        let target = self.inner.resolve(call.as_local_ref())?;
        let taint = ApprovalProvenance::capture(&call);
        if (gate.is_unattended || call.is_background()) && target.tool.refuse_unattended {
            self.inner
                .record(&target.tool, &taint, None, "blocked", "unattended_refused")
                .await?;
            return Err(McpError::UnattendedRefused);
        }
        match target.tool.effect {
            EffectClass::ReadOnly => {
                let dispatch = match clear(call, &target, &gate) {
                    Ok(dispatch) => dispatch,
                    Err(err) => return Err(self.inner.blocked(&target, &taint, None, err).await),
                };
                let output = self.inner.run(dispatch, target, &taint, None).await?;
                return Ok(McpInvokeOutcome::Completed { output });
            }
            EffectClass::LowRiskLocal
                if matches!(target.transport, Transport::Local(_))
                    && !call.is_background()
                    && call.trust() == TrustTaint::TrustedUser =>
            {
                let dispatch = match clear(call, &target, &gate) {
                    Ok(dispatch) => dispatch,
                    Err(err) => return Err(self.inner.blocked(&target, &taint, None, err).await),
                };
                let output = self.inner.run(dispatch, target, &taint, None).await?;
                return Ok(McpInvokeOutcome::Completed { output });
            }
            EffectClass::LowRisk
                if matches!(target.transport, Transport::Remote(_))
                    && !call.is_background()
                    && call.trust() == TrustTaint::TrustedUser =>
            {
                match clear(call.clone(), &target, &gate) {
                    Ok(dispatch) => {
                        let output = self.inner.run(dispatch, target, &taint, None).await?;
                        return Ok(McpInvokeOutcome::Completed { output });
                    }
                    Err(CloudGateError::ConsentRequired { .. }) => {
                        return self.queue(&call, &target).await;
                    }
                    Err(err) => return Err(self.inner.blocked(&target, &taint, None, err).await),
                }
            }
            EffectClass::LowRiskLocal | EffectClass::LowRisk | EffectClass::Mutating => {}
        }

        // Do not ask the user to approve what the policy forbids anyway. Missing consent is
        // different: it can still be given when the approval is executed.
        match clear(call.clone(), &target, &gate) {
            Ok(_) | Err(CloudGateError::ConsentRequired { .. }) => {}
            Err(err) => {
                return Err(self.inner.blocked(&target, &taint, None, err).await);
            }
        }
        self.queue(&call, &target).await
    }

    /// Issue #101 (`ADR-062`): runs the tool call of a schedule that just fired. Nobody is
    /// waiting, so the call always counts as background (`is_unattended`), and only this decides
    /// whether it runs now:
    ///
    /// - `ReadOnly`: runs, after the privacy gate (a remote server still needs
    ///   `background_allow_cloud`, as for any unattended call).
    /// - `LowRiskLocal` on a **local** server: runs only if the call is `TrustedUser`, i.e. the
    ///   schedule was set up by the owner in person (`ScheduledJob::created_trust`). This is the
    ///   standing authorization a schedule carries; [`Self::invoke`] would queue it, because it
    ///   cannot tell a schedule the owner made from any other background call.
    /// - Anything else (`LowRiskLocal` of an untrusted schedule, `LowRisk` on a remote server,
    ///   `Mutating`): nothing is sent; it becomes a `PendingApproval` bound to the call's taint and
    ///   server, exactly as [`Self::invoke`] would queue it, or is refused outright when the
    ///   privacy policy forbids it anyway.
    ///
    /// Audited like every call (`mcp_tool_call`, with `background: true`, never the arguments).
    pub async fn invoke_scheduled(
        &self,
        call: TaintedContext<McpToolCall>,
        policy: &PrivacyPolicy,
    ) -> McpResult<McpInvokeOutcome> {
        let call = call.as_background();
        let gate = GateContext {
            policy,
            consent: None,
            is_unattended: true,
        };
        let target = self.inner.resolve(call.as_local_ref())?;
        let taint = ApprovalProvenance::capture(&call);
        if target.tool.refuse_unattended {
            self.inner
                .record(&target.tool, &taint, None, "blocked", "unattended_refused")
                .await?;
            return Err(McpError::UnattendedRefused);
        }
        let may_run_unattended = match target.tool.effect {
            EffectClass::ReadOnly => true,
            EffectClass::LowRiskLocal => {
                matches!(target.transport, Transport::Local(_))
                    && call.trust() == TrustTaint::TrustedUser
            }
            EffectClass::LowRisk | EffectClass::Mutating => false,
        };
        if may_run_unattended {
            let dispatch = match clear(call, &target, &gate) {
                Ok(dispatch) => dispatch,
                Err(err) => return Err(self.inner.blocked(&target, &taint, None, err).await),
            };
            let output = self.inner.run(dispatch, target, &taint, None).await?;
            return Ok(McpInvokeOutcome::Completed { output });
        }
        match clear(call.clone(), &target, &gate) {
            Ok(_) | Err(CloudGateError::ConsentRequired { .. }) => {}
            Err(err) => return Err(self.inner.blocked(&target, &taint, None, err).await),
        }
        self.queue(&call, &target).await
    }

    async fn queue(
        &self,
        call: &TaintedContext<McpToolCall>,
        target: &Target,
    ) -> McpResult<McpInvokeOutcome> {
        let base_taint = ApprovalProvenance::capture(call);
        let prepared_call = match target.prepare_for_approval(call).await? {
            Some(pinned) => base_taint.restore(pinned),
            None => call.clone(),
        };
        let request = prepared_call.as_local_ref();
        let taint = ApprovalProvenance {
            server_fingerprint: Some(target.fingerprint()),
            ..base_taint
        };
        let now = Utc::now();
        let expires_at = TimeDelta::from_std(self.approval_ttl)
            .ok()
            .and_then(|ttl| now.checked_add_signed(ttl))
            .ok_or_else(|| McpError::InvalidConfig("approval TTL is too long".to_owned()))?;
        let approval = PendingApproval {
            id: Uuid::new_v4(),
            tool_name: request.tool_name().to_owned(),
            server_name: request.server_id().to_owned(),
            arguments_json: request.arguments_json().to_owned(),
            human_diff: target.human_diff_for(&prepared_call).await?,
            status: ApprovalStatus::Pending,
            requested_at: now,
            decided_at: None,
            expires_at,
            provenance: Some(taint.clone()),
        };
        self.inner.approvals.create_approval(&approval).await?;
        self.inner
            .record(
                &target.tool,
                &taint,
                Some(approval.id),
                "approval_required",
                target.tool.effect.as_str(),
            )
            .await?;
        Ok(McpInvokeOutcome::ApprovalRequired {
            approval_id: approval.id,
            expires_at,
        })
    }

    /// Runs an approved call exactly as it was stored, at most once.
    ///
    /// The approval is used up before anything is sent. If the server then fails or does not
    /// answer, it is unknown whether it acted, and a new approval is needed to try again. The
    /// call runs to its end even if the returned future is dropped.
    ///
    /// Refuses an approval whose `human_diff` is not what the stored call says, or whose server
    /// was replaced since. Calls to remote servers pass the privacy gate again, with the taint stored in the approval and the
    /// policy of now. If that fails, nothing was sent and the approval remains usable.
    pub async fn execute_approved(
        &self,
        approval_id: Uuid,
        policy: &PrivacyPolicy,
        consent: Option<&CloudConsentGrant>,
    ) -> McpResult<TaintedContext<McpToolOutput>> {
        let approval = self
            .inner
            .approvals
            .get_approval(approval_id)
            .await
            .map_err(|err| approval_store_error(approval_id, err))?
            .ok_or(McpError::ApprovalNotFound(approval_id))?;
        ensure_executable(&approval)?;

        let is_bound = approval.provenance.is_some();
        // Written by something that does not know the origin of the arguments: assume the worst.
        let taint = approval.provenance.unwrap_or_else(|| ApprovalProvenance {
            domains: [].into(),
            trust: TrustTaint::UntrustedExternal,
            is_background: true,
            force_local_only: true,
            thread_id: None,
            server_fingerprint: None,
        });
        let call = McpToolCall::from_stored(
            approval.server_name,
            approval.tool_name,
            approval.arguments_json,
        )?;
        let target = self.inner.resolve(&call)?;
        if taint.is_background && target.tool.refuse_unattended {
            self.inner
                .record(
                    &target.tool,
                    &taint,
                    Some(approval_id),
                    "blocked",
                    "unattended_refused",
                )
                .await?;
            return Err(McpError::UnattendedRefused);
        }
        let restored = taint.restore(call);
        let is_same_server =
            !is_bound || taint.server_fingerprint.as_ref() == Some(&target.fingerprint());
        if !is_same_server || target.human_diff_for(&restored).await? != approval.human_diff {
            self.inner
                .record(
                    &target.tool,
                    &taint,
                    Some(approval_id),
                    "blocked",
                    "approval_mismatch",
                )
                .await?;
            return Err(McpError::ApprovalMismatch(approval_id));
        }
        let gate = GateContext {
            policy,
            consent,
            is_unattended: false,
        };
        let dispatch = match clear(restored, &target, &gate) {
            Ok(dispatch) => dispatch,
            Err(err) => {
                let blocked = self
                    .inner
                    .blocked(&target, &taint, Some(approval_id), err)
                    .await;
                return Err(blocked);
            }
        };

        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            let claimed = inner
                .approvals
                .claim_approval_for_execution(approval_id, Utc::now())
                .await
                .map_err(|err| approval_store_error(approval_id, err))?;
            if !claimed {
                let current = inner
                    .approvals
                    .get_approval(approval_id)
                    .await
                    .map_err(|err| approval_store_error(approval_id, err))?
                    .ok_or(McpError::ApprovalNotFound(approval_id))?;
                ensure_executable(&current)?;
                return Err(McpError::ApprovalExpired(approval_id));
            }
            inner.run(dispatch, target, &taint, Some(approval_id)).await
        })
        .await
        .map_err(|_| McpError::Internal("the tool call was aborted".to_owned()))?
    }
}

/// A tampered approval row is its own refusal, not a generic store failure (Issue #10b).
fn approval_store_error(id: Uuid, err: core_store::StoreError) -> McpError {
    match err {
        core_store::StoreError::Integrity(_) => McpError::ApprovalIntegrity(id),
        err => McpError::Store(err),
    }
}

/// For a precise error only. What counts is the atomic claim.
fn ensure_executable(approval: &PendingApproval) -> McpResult<()> {
    if approval.status != ApprovalStatus::Approved {
        return Err(McpError::ApprovalNotExecutable {
            id: approval.id,
            status: approval.status,
        });
    }
    if approval.expires_at <= Utc::now() {
        return Err(McpError::ApprovalExpired(approval.id));
    }
    Ok(())
}

/// Passes a call for a remote server through the privacy gate, monotonically merging the
/// server's configured domain so remote tool calls are always governed by the target server's
/// domain policy (for example `DomainTag::Media` on Spotify even if the chat turn was classified
/// as `Public`).
fn clear(
    call: TaintedContext<McpToolCall>,
    target: &Target,
    gate: &GateContext<'_>,
) -> Result<Dispatch, CloudGateError> {
    Ok(match &target.transport {
        Transport::Local(transport) => Dispatch::Local(Arc::clone(transport), call),
        Transport::Remote(transport) => Dispatch::Remote(
            Arc::clone(transport),
            call.with_domain(target.domain)
                .try_into_cloud_payload(gate.policy, gate.consent)?,
        ),
    })
}

impl Inner {
    fn with_servers<T>(&self, f: impl FnOnce(&Servers) -> T) -> T {
        f(&self.servers.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn with_servers_mut<T>(&self, f: impl FnOnce(&mut Servers) -> T) -> T {
        f(&mut self.servers.write().unwrap_or_else(PoisonError::into_inner))
    }

    fn resolve(&self, call: &McpToolCall) -> McpResult<Target> {
        self.with_servers(|servers| {
            let tool = servers.registry.tool(call.server_id(), call.tool_name())?;
            let domain = servers.registry.domain(call.server_id());
            let transport = servers.transports.get(call.server_id());
            Ok(Target {
                tool: tool.clone(),
                domain: domain.ok_or(McpError::UnknownServer)?,
                transport: transport.ok_or(McpError::UnknownServer)?.clone(),
            })
        })
    }

    /// Audits a call that the privacy gate has refused for good, and returns the error for it.
    async fn blocked(
        &self,
        target: &Target,
        taint: &ApprovalProvenance,
        approval_id: Option<Uuid>,
        err: CloudGateError,
    ) -> McpError {
        let reason = match &err {
            CloudGateError::BlockedLocalOnly { .. } => "local_only",
            CloudGateError::BlockedBackgroundPolicy => "background",
            CloudGateError::ConsentRequired { .. } => "consent_required",
        };
        match self
            .record(&target.tool, taint, approval_id, "blocked", reason)
            .await
        {
            Ok(()) => err.into(),
            Err(store_err) => store_err,
        }
    }

    /// Sends one call. It is recorded before it is sent, and not sent if that fails.
    async fn run(
        &self,
        dispatch: Dispatch,
        target: Target,
        taint: &ApprovalProvenance,
        approval_id: Option<Uuid>,
    ) -> McpResult<TaintedContext<McpToolOutput>> {
        self.record(
            &target.tool,
            taint,
            approval_id,
            "dispatched",
            target.transport.locality().as_str(),
        )
        .await?;

        let result: McpResult<(McpToolOutput, LocalOutputTaint)> = match dispatch {
            Dispatch::Local(transport, call) => transport.call_tool_tainted_with_output(&call).await,
            Dispatch::Remote(transport, call) => transport
                .call_tool(call)
                .await
                .map(|output| (output, LocalOutputTaint::default())),
        };

        let (outcome, detail) = match &result {
            Ok((output, _)) if output.is_error => ("failed", "tool_error"),
            Ok(_) => ("succeeded", ""),
            Err(McpError::Timeout) => ("failed", "timeout"),
            Err(_) => ("failed", "transport_error"),
        };
        if let Err(err) = self
            .record(&target.tool, taint, approval_id, outcome, detail)
            .await
        {
            // The call has already run. Reporting it as failed would invite a second attempt.
            tracing::error!(%err, server_id = target.tool.server_id, "could not record the outcome of an MCP call");
        }

        let (raw_output, extra_taint) = result?;
        // The output may repeat the arguments, so it also inherits where they came from, plus any
        // extra domains and local-only lock observed by an in-process local transport.
        let mut output = TaintedContext::new(raw_output, target.domain, TrustTaint::UntrustedExternal)
            .with_domains(extra_taint.domains);
        if extra_taint.force_local_only {
            output = output.force_local();
        }
        output.merge_taint_from(&taint.restore(()));
        Ok(output)
    }

    async fn record(
        &self,
        tool: &RegisteredTool,
        taint: &ApprovalProvenance,
        approval_id: Option<Uuid>,
        outcome: &str,
        detail: &str,
    ) -> McpResult<()> {
        let event = AuditEvent {
            id: Uuid::new_v4(),
            event_type: "mcp_tool_call".to_owned(),
            actor: format!("{SLUG}-mcp"),
            domains: taint.domains.clone(),
            trust: taint.trust,
            outcome: outcome.to_owned(),
            detail_json: json!({
                "server_id": tool.server_id,
                "tool_name": tool.name,
                "approval_id": approval_id,
                "background": taint.is_background,
                "detail": detail,
            })
            .to_string(),
            created_at: Utc::now(),
        };
        self.audit.append_audit_event(&event).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! Issue #101 (`ADR-062`): the scheduled entry point of the gate.

    use std::sync::Mutex;

    use async_trait::async_trait;
    use core_store::{ApprovalFilter, AuditFilter, SqliteStore, StoreKey};
    use serde_json::{Map, Value};

    use super::*;

    const SECRET: &str = "Bedroom-of-the-owner";

    #[derive(Default)]
    struct Lamp(Mutex<Vec<String>>);

    struct LocalLamp(Arc<Lamp>);
    struct RemoteLamp(Arc<Lamp>);

    impl Lamp {
        fn tools() -> Vec<ToolDescriptor> {
            ["read_it", "dim", "unplug"]
                .map(|name| ToolDescriptor {
                    name: name.to_owned(),
                    description: "A lamp".to_owned(),
                    input_schema: json!({ "type": "object" }),
                })
                .into()
        }

        fn answer(&self, call: &McpToolCall) -> McpToolOutput {
            self.0.lock().expect("calls").push(call.tool_name().to_owned());
            McpToolOutput {
                content: vec![json!({ "type": "text", "text": "ok" })],
                structured_content: None,
                is_error: false,
            }
        }

        fn calls(&self) -> Vec<String> {
            self.0.lock().expect("calls").clone()
        }
    }

    #[async_trait]
    impl LocalMcpTransport for LocalLamp {
        fn fingerprint(&self) -> String {
            "local-lamp".to_owned()
        }
        async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
            Ok(Lamp::tools())
        }
        async fn call_tool(&self, call: &McpToolCall) -> McpResult<McpToolOutput> {
            Ok(self.0.answer(call))
        }
    }

    #[async_trait]
    impl RemoteMcpTransport for RemoteLamp {
        fn fingerprint(&self) -> String {
            "remote-lamp".to_owned()
        }
        async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
            Ok(Lamp::tools())
        }
        async fn call_tool(&self, call: CloudCleared<McpToolCall>) -> McpResult<McpToolOutput> {
            Ok(self.0.answer(call.payload()))
        }
    }

    struct Fixture {
        host: McpHost,
        store: Arc<SqliteStore>,
        local: Arc<Lamp>,
        remote: Arc<Lamp>,
    }

    async fn fixture() -> Fixture {
        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([4; 32])).expect("store"));
        let host = McpHost::new(Arc::clone(&store));
        let (local, remote) = (Arc::new(Lamp::default()), Arc::new(Lamp::default()));
        let effects = |id: &str, domain| {
            McpServerConfig::new(id, domain)
                .with_effect("read_it", EffectClass::ReadOnly)
                .with_effect("dim", EffectClass::LowRiskLocal)
                .with_effect("unplug", EffectClass::Mutating)
        };
        host.register_local(
            effects("home", DomainTag::SmartHome),
            Arc::new(LocalLamp(Arc::clone(&local))),
        )
        .expect("home");
        host.register_remote(
            McpServerConfig::new("cloudlamp", DomainTag::Public)
                .with_effect("read_it", EffectClass::ReadOnly)
                .with_effect("dim", EffectClass::LowRisk),
            Arc::new(RemoteLamp(Arc::clone(&remote))),
        )
        .expect("remote");
        for server in ["home", "cloudlamp"] {
            host.refresh_tools(server).await.expect("tools");
        }
        Fixture {
            host,
            store,
            local,
            remote,
        }
    }

    fn call(server: &str, tool: &str, trust: TrustTaint) -> TaintedContext<McpToolCall> {
        let mut args = Map::new();
        args.insert("room".to_owned(), Value::String(SECRET.to_owned()));
        let call = McpToolCall::new(server, tool, &args).expect("call");
        // A `LocalOnly` domain would be refused outright on the remote server, never queued.
        let domain = if server == "cloudlamp" {
            DomainTag::Public
        } else {
            DomainTag::SmartHome
        };
        TaintedContext::new(call, domain, trust)
    }

    impl Fixture {
        async fn scheduled(
            &self,
            server: &str,
            tool: &str,
            trust: TrustTaint,
        ) -> McpResult<McpInvokeOutcome> {
            let policy = PrivacyPolicy {
                background_allow_cloud: true,
                ..PrivacyPolicy::default()
            };
            self.host
                .invoke_scheduled(call(server, tool, trust), &policy)
                .await
        }

        async fn pending(&self) -> Vec<PendingApproval> {
            self.store
                .list_approvals(&ApprovalFilter::default())
                .await
                .expect("approvals")
        }
    }

    /// Issue #101: a `LowRiskLocal` tool of a schedule the owner made runs on time, through the
    /// gate, and is audited without its arguments. Fails without `invoke_scheduled` (the plain
    /// unattended `invoke` queues it for approval).
    #[tokio::test]
    async fn a_trusted_schedule_runs_low_risk_local_tools_and_audits_metadata_only() {
        let fx = fixture().await;
        let outcome = fx
            .scheduled("home", "dim", TrustTaint::TrustedUser)
            .await
            .expect("scheduled");
        assert!(matches!(outcome, McpInvokeOutcome::Completed { .. }), "{outcome:?}");
        assert_eq!(fx.local.calls(), ["dim"]);
        assert!(fx.pending().await.is_empty());

        let events = fx
            .store
            .query_audit_events(&AuditFilter::default())
            .await
            .expect("audit");
        let outcomes: Vec<&str> = events.iter().map(|e| e.outcome.as_str()).collect();
        assert!(outcomes.contains(&"dispatched") && outcomes.contains(&"succeeded"));
        for event in &events {
            assert!(!event.detail_json.contains(SECRET), "{}", event.detail_json);
            let detail: Value = serde_json::from_str(&event.detail_json).expect("json");
            assert_eq!(detail["background"], true);
        }

        // The same call through the interactive entry point, unattended, would only be queued:
        // that is what `invoke_scheduled` changes, and only for this case.
        let policy = PrivacyPolicy::default();
        let gate = GateContext {
            policy: &policy,
            consent: None,
            is_unattended: true,
        };
        let queued = fx
            .host
            .invoke(call("home", "dim", TrustTaint::TrustedUser), gate)
            .await
            .expect("invoke");
        assert!(matches!(queued, McpInvokeOutcome::ApprovalRequired { .. }));
    }

    /// Issue #101 high-risk gate: a `Mutating` tool, a remote `LowRisk` tool, and a
    /// `LowRiskLocal` tool of an untrusted schedule never run when the schedule fires; each
    /// becomes a pending approval bound to its server, and nothing is sent.
    #[tokio::test]
    async fn high_risk_or_untrusted_scheduled_calls_only_queue_approvals() {
        let fx = fixture().await;
        for (server, tool, trust) in [
            ("home", "unplug", TrustTaint::TrustedUser),
            ("cloudlamp", "dim", TrustTaint::TrustedUser),
            ("home", "dim", TrustTaint::UntrustedExternal),
            ("home", "unplug", TrustTaint::UntrustedExternal),
        ] {
            let outcome = fx.scheduled(server, tool, trust).await.expect("scheduled");
            assert!(
                matches!(outcome, McpInvokeOutcome::ApprovalRequired { .. }),
                "{server}__{tool} {trust:?}: {outcome:?}"
            );
        }
        assert!(fx.local.calls().is_empty(), "{:?}", fx.local.calls());
        assert!(fx.remote.calls().is_empty(), "{:?}", fx.remote.calls());
        let pending = fx.pending().await;
        assert_eq!(pending.len(), 4);
        for approval in pending {
            assert_eq!(approval.status, ApprovalStatus::Pending);
            let provenance = approval.provenance.expect("bound to its call");
            assert!(provenance.is_background);
            assert!(provenance.server_fingerprint.is_some());
        }
    }

    /// Issue #101: a read-only tool runs; on a remote server only if background cloud use is on.
    #[tokio::test]
    async fn scheduled_read_only_calls_keep_the_background_cloud_rule() {
        let fx = fixture().await;
        assert!(matches!(
            fx.scheduled("home", "read_it", TrustTaint::UntrustedExternal)
                .await
                .expect("local read"),
            McpInvokeOutcome::Completed { .. }
        ));
        let strict = PrivacyPolicy::default();
        let refused = fx
            .host
            .invoke_scheduled(call("cloudlamp", "read_it", TrustTaint::TrustedUser), &strict)
            .await;
        assert!(refused.is_err(), "{refused:?}");
        assert!(fx.remote.calls().is_empty());
    }
}
