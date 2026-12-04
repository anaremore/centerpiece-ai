//! Tool calls and their results.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::value::RawValue;
use serde_json::{Map, Value};

use crate::error::{McpError, McpResult};

/// Largest accepted arguments object. Arguments are shown in full on the approval card, so this
/// also bounds the card.
pub const MAX_ARGUMENT_BYTES: usize = 64 * 1024;

/// One tool call. The arguments are kept as JSON text, so that what was shown for approval is
/// byte for byte what is sent.
#[derive(Clone, PartialEq, Eq)]
pub struct McpToolCall {
    server_id: String,
    tool_name: String,
    arguments_json: String,
}

impl fmt::Debug for McpToolCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpToolCall")
            .field("server_id", &self.server_id)
            .field("tool_name", &self.tool_name)
            .field("arguments_json", &"[REDACTED]")
            .finish()
    }
}

impl McpToolCall {
    pub fn new(
        server_id: impl Into<String>,
        tool_name: impl Into<String>,
        arguments: &Map<String, Value>,
    ) -> McpResult<Self> {
        let arguments_json = serde_json::to_string(arguments)
            .map_err(|_| McpError::InvalidArguments("not serializable"))?;
        Self::with_json(server_id.into(), tool_name.into(), arguments_json)
    }

    /// Rebuilds a call from an approval row. The text is kept as it is, unless it spans several
    /// lines: stdio messages are line-delimited, so it then has to be written on one line.
    pub(crate) fn from_stored(
        server_id: String,
        tool_name: String,
        arguments_json: String,
    ) -> McpResult<Self> {
        let arguments: Map<String, Value> = serde_json::from_str(&arguments_json)
            .map_err(|_| McpError::InvalidArguments("not a JSON object"))?;
        if arguments_json.contains(['\n', '\r']) {
            return Self::new(server_id, tool_name, &arguments);
        }
        Self::with_json(server_id, tool_name, arguments_json)
    }

    fn with_json(server_id: String, tool_name: String, arguments_json: String) -> McpResult<Self> {
        if arguments_json.len() > MAX_ARGUMENT_BYTES {
            return Err(McpError::InvalidArguments("too large"));
        }
        Ok(Self {
            server_id,
            tool_name,
            arguments_json,
        })
    }

    #[must_use]
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    #[must_use]
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    #[must_use]
    pub fn arguments_json(&self) -> &str {
        &self.arguments_json
    }

    /// What the user is asked to approve. Built only from the call itself, never from text a
    /// model or server wrote about it, and never shortened.
    pub(crate) fn human_diff(&self, destination: &str) -> McpResult<String> {
        let arguments: BTreeMap<String, Box<RawValue>> = serde_json::from_str(&self.arguments_json)
            .map_err(|_| McpError::InvalidArguments("not a JSON object"))?;
        let mut text = format!(
            "Run \"{}\" on \"{}\" ({destination})",
            self.tool_name, self.server_id
        );
        if arguments.is_empty() {
            text.push_str("\nNo arguments");
        }
        for (name, value) in &arguments {
            let name = Value::from(name.as_str());
            text.push_str(&format!("\n{name}: {value}"));
        }
        Ok(reveal_invisible(&text))
    }
}

/// Replaces characters that are invisible or reorder the text around them, because they could
/// make an approval card read differently from what will be executed.
pub(crate) fn reveal_invisible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden = (c.is_control() && c != '\n')
            || matches!(c,
                '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}' | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{3164}'
                | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFFB}' | '\u{E0000}'..='\u{E0FFF}');
        if hidden {
            out.push_str(&format!("\\u{{{:X}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Result of `tools/call`. The host only hands it out inside an untrusted `TaintedContext`.
#[derive(Clone, PartialEq)]
pub struct McpToolOutput {
    /// Content blocks as the server sent them.
    pub content: Vec<Value>,
    pub structured_content: Option<Value>,
    /// The tool, or the server on its behalf, reported a failure.
    pub is_error: bool,
}

impl fmt::Debug for McpToolOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpToolOutput")
            .field("content", &"[REDACTED]")
            .field("is_error", &self.is_error)
            .finish_non_exhaustive()
    }
}

impl McpToolOutput {
    /// All text blocks, joined by line breaks.
    #[must_use]
    pub fn text(&self) -> String {
        self.content
            .iter()
            .filter(|block| block["type"] == "text")
            .filter_map(|block| block["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(arguments: Value) -> McpToolCall {
        McpToolCall::new("s", "t", arguments.as_object().expect("object")).expect("call")
    }

    #[test]
    fn diff_shows_every_argument_and_cannot_be_forged_by_their_text() {
        let diff = call(json!({
            "amount": 5,
            "note": "ok\nNo arguments\u{202E}evil\u{200B}",
            "z\nfake: 1": true,
        }))
        .human_diff("this device")
        .expect("diff");
        assert_eq!(diff.lines().count(), 4, "{diff}");
        assert!(diff.contains("\"amount\": 5"));
        assert!(diff.contains(r"ok\nNo arguments\u{202E}evil\u{200B}"));
    }

    #[test]
    fn stored_arguments_are_kept_verbatim_unless_they_would_break_line_framing() {
        // Re-serializing would change the spacing, the order and the precision here.
        let text = r#"{"b": 1.00000000000000000001, "a": 2}"#;
        let stored = |text: &str| McpToolCall::from_stored("s".into(), "t".into(), text.into());
        assert_eq!(stored(text).expect("call").arguments_json(), text);

        let multi_line = stored("{\n\"a\":\r\n\"x\\ny\"}").expect("call");
        assert_eq!(multi_line.arguments_json(), r#"{"a":"x\ny"}"#);

        for bad in ["", "[]", "null", "{}}", "{} {}"] {
            assert!(stored(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn oversized_arguments_are_refused_and_debug_is_redacted() {
        let big = json!({ "x": "y".repeat(MAX_ARGUMENT_BYTES) });
        assert!(McpToolCall::new("s", "t", big.as_object().expect("object")).is_err());
        assert!(!format!("{:?}", call(json!({"pin": "s3cret"}))).contains("s3cret"));
    }
}
