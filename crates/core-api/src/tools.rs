//! Offering MCP tools to a model, and reading the calls it asks for.
//!
//! What a model asks for is only a proposal. It has to go through [`McpHost::invoke`], or into the
//! approval queue.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use core_mcp::{
    McpError, McpHost, McpResult, McpServerLocality, McpToolCall, McpToolOutput, RegisteredTool,
};
use core_router::{
    action_breadcrumb, RetrievedContext, RouteRequest, RouteTarget, ToolCallDelta, ToolDefinition,
    MAX_ACTION_BREADCRUMBS,
};
use core_types::{DomainTag, TaintedContext};
use serde_json::{Map, Value};

/// Most tools offered for one turn. Small models get lost with more.
pub(crate) const MAX_OFFERED: usize = 4;
/// Most calls carried out for one answer of a model.
const MAX_CALLS: usize = 4;
/// Longest tool result given to a model.
const MAX_RESULT_CHARS: usize = 16 * 1024;
/// Longest tool name that all model APIs accept.
const MAX_NAME_LEN: usize = 64;

/// The tools that fit `message` best and are `allowed`. A tool that is not allowed never takes a
/// place in the budget (Issue #59).
pub fn offer(
    mcp: &McpHost,
    message: &str,
    allowed: impl Fn(&RegisteredTool) -> bool,
) -> Vec<ToolDefinition> {
    mcp.select_tools_for_turn_where(message, MAX_OFFERED, allowed)
        .into_iter()
        .map(|tool| ToolDefinition {
            name: tool.qualified_name(),
            description: tool.description,
            parameters: tool.input_schema,
        })
        .filter(|tool| tool.name.len() <= MAX_NAME_LEN && !tool.name.contains('.'))
        .collect()
}

/// Issue #49: the names of the offered `tools` whose server runs on this device
/// (`McpServerLocality::LocalStdio`), for `RouteRequest::on_device_tools`. A remote server, an
/// unknown one or a malformed name is left out, so it counts as remote (fails closed). Only
/// decides which history a locally answered turn may see: every call still goes through the
/// privacy gate of [`McpHost::invoke`], which refuses a remote call from a model that saw
/// local-only data whatever this says.
pub fn on_device_tools(mcp: &McpHost, tools: &[ToolDefinition]) -> BTreeSet<String> {
    tools
        .iter()
        .filter(|tool| {
            tool.name.split_once("__").is_some_and(|(server, _)| {
                mcp.locality(server) == Some(McpServerLocality::LocalStdio)
            })
        })
        .map(|tool| tool.name.clone())
        .collect()
}

/// The domain of the server behind an offered tool, named `server__tool`.
pub fn server_domain(mcp: &McpHost, qualified_name: &str) -> Option<DomainTag> {
    let (server, _) = qualified_name.split_once("__")?;
    mcp.domain(server)
}

/// Puts streamed calls together. Accepts only tools that were offered.
pub fn requested_calls(
    deltas: &[ToolCallDelta],
    offered: &[ToolDefinition],
) -> Vec<McpResult<McpToolCall>> {
    struct Partial {
        index: usize,
        name: String,
        arguments: String,
    }
    let mut calls: Vec<Partial> = Vec::new();
    for delta in deltas {
        let current = calls
            .iter()
            .rposition(|call| call.index == delta.index)
            // Some servers give all calls the same index. A name then starts the next one.
            .filter(|at| delta.name.is_none() || calls[*at].name.is_empty());
        let at = current.unwrap_or_else(|| {
            calls.push(Partial {
                index: delta.index,
                name: String::new(),
                arguments: String::new(),
            });
            calls.len() - 1
        });
        let call = &mut calls[at];
        call.name
            .push_str(delta.name.as_deref().unwrap_or_default());
        call.arguments
            .push_str(delta.arguments_delta.as_deref().unwrap_or_default());
    }
    calls
        .into_iter()
        .take(MAX_CALLS)
        .map(|call| {
            if !offered.iter().any(|tool| tool.name == call.name) {
                return Err(McpError::UnknownTool);
            }
            let (server, tool) = call.name.split_once("__").ok_or(McpError::UnknownTool)?;
            let arguments: Map<String, Value> = if call.arguments.trim().is_empty() {
                Map::new()
            } else {
                serde_json::from_str(&call.arguments)
                    .map_err(|_| McpError::InvalidArguments("not a JSON object"))?
            };
            McpToolCall::new(server, tool, &arguments)
        })
        .collect()
}

/// Built follow-up request plus Issue #105 metadata indicating whether an oversized tool result
/// was stored in [`crate::tabular::TurnBufferPool`] or whether a `data__*` tool ran.
pub(crate) struct FollowUpBuild {
    pub(crate) request: RouteRequest,
    pub(crate) stored_new_buffer: bool,
    pub(crate) used_data_tool: bool,
}

/// The request that lets a model answer with what the tools returned.
///
/// It runs on the local model whatever the first one ran on, because nobody has agreed to send the
/// results anywhere. It is answer-only ([`RouteRequest::answer_only`]), so a turn cannot go on
/// forever: no tool call it makes is ever returned, let alone run.
///
/// Issue #74: it still offers the first round's tools, unchanged, and states the first round's time
/// (`prompt_time`, from that round's [`core_router::RoutingDecision::prompt_time`]): a round without
/// the tool block changed Zone 1, and the local server re-read the whole prompt between the two
/// rounds of every action turn.
///
/// Issue #50: the reply it stores ends with an `[Action run: ...]` breadcrumb for each call that
/// ran (at most [`MAX_ACTION_BREADCRUMBS`]), built from the call alone, so the next turn's model
/// knows what was done to which entity.
pub fn follow_up(
    mcp: &McpHost,
    request: &RouteRequest,
    prompt_time: DateTime<Utc>,
    results: Vec<(McpToolCall, TaintedContext<McpToolOutput>)>,
) -> RouteRequest {
    follow_up_with_buffers(mcp, request, prompt_time, results, None, false).request
}

/// Like [`follow_up`], diverting any oversized non-`data__*` tool output
/// (`> OVERSIZED_TOOL_RESULT_CHARS`) into the turn's RAM-only [`crate::tabular::TurnBufferPool`]
/// when `turn_data` is present and `builtin_data_tools` is enabled (Issue #105, `ADR-071`),
/// returning a bounded preview + `buf_N` handle instead of blowing up the local model's context
/// window.
pub(crate) fn follow_up_with_buffers(
    mcp: &McpHost,
    request: &RouteRequest,
    prompt_time: DateTime<Utc>,
    results: Vec<(McpToolCall, TaintedContext<McpToolOutput>)>,
    turn_data: Option<&crate::tabular::TurnDataContext>,
    builtin_data_tools: bool,
) -> FollowUpBuild {
    let mut next = request.clone();
    next.continues_turn = true;
    next.target = RouteTarget::ForceLocal;
    next.consent_grant = None;
    next.answer_only = true;
    next.prompt_time = Some(prompt_time);
    let mut stored_new_buffer = false;
    let mut used_data_tool = false;
    next.action_breadcrumbs = results
        .iter()
        .take(MAX_ACTION_BREADCRUMBS)
        .map(|(call, _)| {
            // Issue #110 review (N1), Issues #115a/#115b, and Issue #105: never echo PII search
            // queries, SQL query literals, buffer search terms, recipients, subjects, bodies,
            // event titles, locations, or attendees into stored `[Action run: ...]` breadcrumbs.
            let redacted: String;
            let args_json = if call.server_id() == crate::os_tools::PERSONAL_SERVER_ID
                && call.tool_name() == crate::os_tools::SEARCH_CONVERSATIONS
            {
                "{}"
            } else if call.server_id() == crate::mail_calendar_tools::CALENDAR_SERVER_ID
                || call.server_id() == crate::mail_calendar_tools::EMAIL_SERVER_ID
            {
                redacted = crate::mail_calendar_tools::redact_mail_calendar_breadcrumb_args(call);
                &redacted
            } else if builtin_data_tools && crate::tabular::is_data_tool(call) {
                redacted = crate::tabular::redact_data_breadcrumb_args(call);
                &redacted
            } else {
                call.arguments_json()
            };
            action_breadcrumb(
                &format!("{}__{}", call.server_id(), call.tool_name()),
                args_json,
            )
        })
        .collect();
    for (call, output) in results {
        let is_builtin_data = builtin_data_tools && crate::tabular::is_data_tool(&call);
        if is_builtin_data {
            used_data_tool = true;
        }
        next.input_domains.extend(output.domains().iter().copied());
        next.input_trust = next.input_trust.combine(output.trust());
        if output.is_force_local_only() {
            next.force_local_only = true;
        }
        let result = output.as_local_ref();
        let mut text = result.text();
        if text.is_empty() {
            if let Some(structured) = &result.structured_content {
                text = structured.to_string();
            }
        }
        // All domains count for the thread. This one is only the label the model sees.
        let Some(domain) = mcp
            .domain(call.server_id())
            .or_else(|| output.domains().first().copied())
        else {
            continue;
        };
        let source_tool = format!("{}__{}", call.server_id(), call.tool_name());
        // Built-in `data__*` tools (`inspect`, `query`, `read_buffer`) already bound their own
        // outputs cleanly; never divert them into `TurnBufferPool`.
        let content = if builtin_data_tools
            && !is_builtin_data
            && text.chars().count() > crate::tabular::OVERSIZED_TOOL_RESULT_CHARS
        {
            if let Some(ctx) = turn_data {
                let mut buf_domains = output.domains().clone();
                buf_domains.insert(domain);
                let head_snapshot = zeroize::Zeroizing::new(
                    text.chars()
                        .take(crate::tabular::OVERSIZED_TOOL_RESULT_CHARS)
                        .collect::<String>(),
                );
                if let Some(handle) = ctx.store_oversized_output(
                    source_tool.clone(),
                    text,
                    buf_domains,
                    output.trust(),
                    output.is_force_local_only(),
                ) {
                    stored_new_buffer = true;
                    crate::tabular::format_buffered_preview(&head_snapshot, &handle)
                } else {
                    format!(
                        "{}\n\n[Output truncated: turn RAM buffer pool limit reached.]",
                        core_router::sanitize_context_data(head_snapshot.as_str())
                    )
                }
            } else {
                text.chars().take(MAX_RESULT_CHARS).collect()
            }
        } else {
            text.chars().take(MAX_RESULT_CHARS).collect()
        };
        next.retrieved_memories.push(RetrievedContext {
            content,
            domain,
            trust: output.trust(),
            source_ref: Some(source_tool),
        });
    }
    FollowUpBuild {
        request: next,
        stored_new_buffer,
        used_data_tool,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn delta(index: usize, name: Option<&str>, arguments: &str) -> ToolCallDelta {
        ToolCallDelta {
            index,
            id: None,
            name: name.map(str::to_owned),
            arguments_delta: Some(arguments.to_owned()),
        }
    }

    #[test]
    fn streamed_calls_are_put_together_and_checked() {
        let offered = ["home__light", "home__read"].map(|name| ToolDefinition {
            name: name.to_owned(),
            description: String::new(),
            parameters: json!({}),
        });
        let calls = requested_calls(
            &[
                delta(0, Some("home__light"), ""),
                delta(1, Some("home__read"), "{}"),
                delta(0, None, "{\"on\":"),
                delta(0, None, "true}"),
                // The same index again, but another call.
                delta(1, Some("home__read"), ""),
                delta(2, Some("home__wipe"), "{}"),
            ],
            &offered,
        );
        let text = |at: usize| {
            let call = calls[at].as_ref().expect("call");
            (call.tool_name(), call.arguments_json())
        };
        assert_eq!(text(0), ("light", "{\"on\":true}"));
        assert_eq!(text(1), ("read", "{}"));
        assert_eq!(text(2), ("read", "{}"));
        assert!(matches!(calls[3], Err(McpError::UnknownTool)));
        assert_eq!(calls.len(), 4);

        let broken = requested_calls(&[delta(0, Some("home__read"), "[1]")], &offered);
        assert!(matches!(broken[0], Err(McpError::InvalidArguments(_))));
    }
}
