//! The approval gate: the only way from a tool call to a server.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use core_store::{ApprovalStore, AuditStore};
use core_types::{
    ApprovalProvenance, ApprovalStatus, AuditEvent, CloudCleared, CloudConsentGrant,
    CloudGateError, PendingApproval, PrivacyPolicy, TaintedContext, TrustTaint, SLUG,
};
use serde_json::json;
use uuid::Uuid;

use crate::call::{McpToolCall, McpToolOutput};
use crate::error::{McpError, McpResult};
use crate::registry::{
    EffectClass, McpServerConfig, McpServerLocality, RegisteredTool, ToolDescriptor, ToolRegistry,
};
use crate::transport::{LocalMcpTransport, RemoteMcpTransport};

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

    /// Removes a server. Its open approvals can no longer be executed.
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

    /// Runs a call that only reads, and queues everything else for approval.
    ///
    /// A `LowRiskLocal` call also runs directly if a person is waiting for it and nothing
    /// untrusted had a part in it.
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
        let (tool, transport) = self.inner.resolve(call.as_local_ref())?;
        let runs_directly = match tool.effect {
            EffectClass::ReadOnly => true,
            EffectClass::LowRiskLocal => {
                matches!(transport, Transport::Local(_))
                    && !call.is_background()
                    && call.trust() == TrustTaint::TrustedUser
            }
            EffectClass::Mutating => false,
        };

        if runs_directly {
            let taint = ApprovalProvenance::capture(&call);
            let dispatch = self.inner.clear(call, transport, &gate, None).await?;
            let output = self.inner.run(dispatch, &taint, None).await?;
            return Ok(McpInvokeOutcome::Completed { output });
        }

        if let Transport::Remote(_) = transport {
            // Do not ask the user to approve what the policy forbids anyway. Missing consent is
            // different: it can still be given when the approval is executed.
            match self.inner.clear(call.clone(), transport, &gate, None).await {
                Ok(_) | Err(McpError::CloudGate(CloudGateError::ConsentRequired { .. })) => {}
                Err(err) => return Err(err),
            }
        }
        self.queue(&call, &tool).await
    }

    async fn queue(
        &self,
        call: &TaintedContext<McpToolCall>,
        tool: &RegisteredTool,
    ) -> McpResult<McpInvokeOutcome> {
        let request = call.as_local_ref();
        let locality = self
            .inner
            .with_servers(|servers| servers.registry.locality(request.server_id()))
            .ok_or(McpError::UnknownServer)?;
        let destination = match locality {
            McpServerLocality::LocalStdio => "this device",
            McpServerLocality::RemoteCloud => "remote service",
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
            human_diff: request.human_diff(destination)?,
            status: ApprovalStatus::Pending,
            requested_at: now,
            decided_at: None,
            expires_at,
            provenance: Some(ApprovalProvenance::capture(call)),
        };
        self.inner.approvals.create_approval(&approval).await?;
        self.inner
            .record(
                &approval.server_name,
                &approval.tool_name,
                &ApprovalProvenance::capture(call),
                Some(approval.id),
                "approval_required",
                tool.effect.as_str(),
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
    /// Remote servers pass the privacy gate again, with the taint stored in the approval and the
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
            .await?
            .ok_or(McpError::ApprovalNotFound(approval_id))?;
        ensure_executable(&approval)?;

        // Written by something that does not know the origin of the arguments: assume the worst.
        let taint = approval.provenance.unwrap_or_else(|| ApprovalProvenance {
            domains: [].into(),
            trust: TrustTaint::UntrustedExternal,
            is_background: true,
            force_local_only: true,
            thread_id: None,
        });
        let call = taint.restore(McpToolCall::from_stored(
            approval.server_name,
            approval.tool_name,
            approval.arguments_json,
        )?);
        let (_, transport) = self.inner.resolve(call.as_local_ref())?;
        let gate = GateContext {
            policy,
            consent,
            is_unattended: false,
        };
        let dispatch = self
            .inner
            .clear(call, transport, &gate, Some(approval_id))
            .await?;

        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            let claimed = inner
                .approvals
                .claim_approval_for_execution(approval_id, Utc::now())
                .await?;
            if !claimed {
                let current = inner
                    .approvals
                    .get_approval(approval_id)
                    .await?
                    .ok_or(McpError::ApprovalNotFound(approval_id))?;
                ensure_executable(&current)?;
                return Err(McpError::ApprovalExpired(approval_id));
            }
            inner.run(dispatch, &taint, Some(approval_id)).await
        })
        .await
        .map_err(|_| McpError::Internal("the tool call was aborted".to_owned()))?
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

impl Inner {
    fn with_servers<T>(&self, f: impl FnOnce(&Servers) -> T) -> T {
        f(&self.servers.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn with_servers_mut<T>(&self, f: impl FnOnce(&mut Servers) -> T) -> T {
        f(&mut self.servers.write().unwrap_or_else(PoisonError::into_inner))
    }

    fn resolve(&self, call: &McpToolCall) -> McpResult<(RegisteredTool, Transport)> {
        self.with_servers(|servers| {
            let tool = servers.registry.tool(call.server_id(), call.tool_name())?;
            let transport = servers
                .transports
                .get(call.server_id())
                .ok_or(McpError::UnknownServer)?;
            Ok((tool.clone(), transport.clone()))
        })
    }

    /// Passes a call for a remote server through the privacy gate. Refusals are audited.
    async fn clear(
        &self,
        call: TaintedContext<McpToolCall>,
        transport: Transport,
        gate: &GateContext<'_>,
        approval_id: Option<Uuid>,
    ) -> McpResult<Dispatch> {
        let transport = match transport {
            Transport::Local(transport) => return Ok(Dispatch::Local(transport, call)),
            Transport::Remote(transport) => transport,
        };
        let taint = ApprovalProvenance::capture(&call);
        let server_id = call.as_local_ref().server_id().to_owned();
        let tool_name = call.as_local_ref().tool_name().to_owned();
        match call.try_into_cloud_payload(gate.policy, gate.consent) {
            Ok(cleared) => Ok(Dispatch::Remote(transport, cleared)),
            Err(err) => {
                let reason = match &err {
                    CloudGateError::BlockedLocalOnly { .. } => "local_only",
                    CloudGateError::BlockedBackgroundPolicy => "background",
                    CloudGateError::ConsentRequired { .. } => "consent_required",
                };
                self.record(
                    &server_id,
                    &tool_name,
                    &taint,
                    approval_id,
                    "blocked",
                    reason,
                )
                .await?;
                Err(err.into())
            }
        }
    }

    /// Sends one call. It is recorded before it is sent, and not sent if that fails.
    async fn run(
        &self,
        dispatch: Dispatch,
        taint: &ApprovalProvenance,
        approval_id: Option<Uuid>,
    ) -> McpResult<TaintedContext<McpToolOutput>> {
        let (call, locality) = match &dispatch {
            Dispatch::Local(_, call) => (call.as_local_ref(), McpServerLocality::LocalStdio),
            Dispatch::Remote(_, call) => (call.payload(), McpServerLocality::RemoteCloud),
        };
        let server_id = call.server_id().to_owned();
        let tool_name = call.tool_name().to_owned();
        let domain = self
            .with_servers(|servers| servers.registry.domain(&server_id))
            .ok_or(McpError::UnknownServer)?;
        self.record(
            &server_id,
            &tool_name,
            taint,
            approval_id,
            "dispatched",
            locality.as_str(),
        )
        .await?;

        let result = match dispatch {
            Dispatch::Local(transport, call) => transport.call_tool(call.as_local_ref()).await,
            Dispatch::Remote(transport, call) => transport.call_tool(call).await,
        };

        let (outcome, detail) = match &result {
            Ok(output) if output.is_error => ("failed", "tool_error"),
            Ok(_) => ("succeeded", ""),
            Err(McpError::Timeout) => ("failed", "timeout"),
            Err(_) => ("failed", "transport_error"),
        };
        if let Err(err) = self
            .record(&server_id, &tool_name, taint, approval_id, outcome, detail)
            .await
        {
            // The call has already run. Reporting it as failed would invite a second attempt.
            tracing::error!(%err, server_id, "could not record the outcome of an MCP call");
        }

        // The output may repeat the arguments, so it also inherits where they came from.
        let mut output = TaintedContext::new(result?, domain, TrustTaint::UntrustedExternal);
        output.merge_taint_from(&taint.restore(()));
        Ok(output)
    }

    async fn record(
        &self,
        server_id: &str,
        tool_name: &str,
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
                "server_id": server_id,
                "tool_name": tool_name,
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
