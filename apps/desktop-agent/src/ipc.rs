//! Tauri IPC command handlers bridging the zero-CORS WebView (`apps/web`) to the loopback daemon.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use futures_util::StreamExt;
use serde::Serialize;
use tauri::{ipc::Channel, AppHandle, Manager, State};
use tokio::sync::oneshot;

use crate::{
    daemon::{DaemonHandle, EphemeralTranscript, TauriApiResponse},
    ptt::{PttRecorder, PTT_CONTENT_TYPE},
};

/// Window label for the single pre-warmed Quick Chat spotlight WebView (`tauri.conf.json`).
pub const QUICK_CHAT_WINDOW: &str = "quick-chat";

/// Shared application state managed by Tauri.
pub struct AgentState {
    pub daemon: Arc<DaemonHandle>,
    pub ptt: Arc<PttRecorder>,
    pub streams: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>,
}

impl AgentState {
    pub fn new(daemon: Arc<DaemonHandle>) -> Self {
        Self {
            daemon,
            ptt: Arc::new(PttRecorder::new()),
            streams: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

/// Stream packet delivered to `apps/web/src/api.ts` over a Tauri IPC [`Channel`].
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TauriStreamPacket {
    Event { event: serde_json::Value },
    End,
    Error { code: String, message: String },
}

/// Parses one SSE block (`event: ...\ndata: ...`) into the `{ type, data }` JSON object
/// expected by `apps/web/src/api.ts`.
pub fn parse_sse_block(block: &str) -> Option<serde_json::Value> {
    let mut event_type = String::new();
    let mut data = String::new();

    for raw_line in block.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("event: ") {
            event_type = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("data: ") {
            data.push_str(rest);
        }
    }

    if event_type.is_empty() || data.is_empty() {
        return None;
    }

    let parsed: serde_json::Value = serde_json::from_str(&data).ok()?;
    Some(serde_json::json!({
        "type": event_type,
        "data": parsed,
    }))
}

/// Finds the earliest SSE frame delimiter (`\n\n` or `\r\n\r\n`) in `buf`, returning
/// `(frame_end, delimiter_len)`.
fn find_sse_delimiter(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

/// Drains all complete SSE frames from a raw byte buffer, decoding UTF-8 only at frame
/// boundaries so split multi-byte characters across TCP chunks are never corrupted.
pub fn drain_sse_frames(buf: &mut Vec<u8>) -> Vec<serde_json::Value> {
    let mut events = Vec::new();
    while let Some((end, delim_len)) = find_sse_delimiter(buf) {
        let frame_bytes: Vec<u8> = buf.drain(..end + delim_len).collect();
        let frame_text = String::from_utf8_lossy(&frame_bytes[..end]);
        if let Some(event) = parse_sse_block(&frame_text) {
            events.push(event);
        }
    }
    events
}

struct StreamGuard {
    streams: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>,
    request_id: String,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.streams.lock() {
            map.remove(&self.request_id);
        }
    }
}

#[tauri::command]
pub async fn api_request(
    state: State<'_, AgentState>,
    method: String,
    path: String,
    body: Option<serde_json::Value>,
) -> Result<TauriApiResponse, String> {
    state.daemon.api_request(&method, &path, body).await
}

#[tauri::command]
pub async fn api_chat_stream(
    state: State<'_, AgentState>,
    request_id: String,
    request: serde_json::Value,
    on_event: Channel<TauriStreamPacket>,
) -> Result<(), String> {
    let token = match state.daemon.settings().read_token() {
        Ok(token) => token,
        Err(message) => {
            let _ = on_event.send(TauriStreamPacket::Error {
                code: "unreachable".to_owned(),
                message,
            });
            return Ok(());
        }
    };

    let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
    {
        let mut map = state
            .streams
            .lock()
            .map_err(|_| "stream registry lock poisoned".to_owned())?;
        map.insert(request_id.clone(), cancel_tx);
    }
    let _guard = StreamGuard {
        streams: Arc::clone(&state.streams),
        request_id,
    };

    let url = format!("{}/api/v1/chat", state.daemon.settings().base_url());
    let response = match state
        .daemon
        .stream_client()
        .post(url)
        .bearer_auth(token.as_str())
        .json(&request)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(_) => {
            let _ = on_event.send(TauriStreamPacket::Error {
                code: "unreachable".to_owned(),
                message: "The daemon is not answering. Check that it is running.".to_owned(),
            });
            return Ok(());
        }
    };

    if !response.status().is_success() {
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        let (code, message) = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .map(|payload| {
                let code = payload["error"]["code"]
                    .as_str()
                    .unwrap_or("http")
                    .to_owned();
                let message = payload["error"]["message"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("The daemon answered with status {status}."));
                (code, message)
            })
            .unwrap_or_else(|| {
                (
                    "http".to_owned(),
                    format!("The daemon answered with status {status}."),
                )
            });
        let _ = on_event.send(TauriStreamPacket::Error { code, message });
        return Ok(());
    }

    let mut stream = response.bytes_stream();
    let mut buffer: Vec<u8> = Vec::new();

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                break;
            }
            next = stream.next() => {
                let Some(chunk) = next else {
                    break;
                };
                match chunk {
                    Ok(bytes) => {
                        buffer.extend_from_slice(&bytes);
                        for event in drain_sse_frames(&mut buffer) {
                            if on_event.send(TauriStreamPacket::Event { event }).is_err() {
                                return Ok(());
                            }
                        }
                    }
                    Err(_) => {
                        let _ = on_event.send(TauriStreamPacket::Error {
                            code: "unreachable".to_owned(),
                            message: "The connection to the daemon was lost.".to_owned(),
                        });
                        return Ok(());
                    }
                }
            }
        }
    }

    let _ = on_event.send(TauriStreamPacket::End);
    Ok(())
}

#[tauri::command]
pub fn api_chat_cancel(state: State<'_, AgentState>, request_id: String) -> Result<(), String> {
    if let Ok(mut map) = state.streams.lock() {
        if let Some(tx) = map.remove(&request_id) {
            let _ = tx.send(());
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn ptt_start(state: State<'_, AgentState>) -> Result<(), String> {
    let ptt = Arc::clone(&state.ptt);
    tokio::task::spawn_blocking(move || ptt.start())
        .await
        .map_err(|_| "push-to-talk start task panicked".to_owned())?
}

#[tauri::command]
pub async fn ptt_stop(state: State<'_, AgentState>) -> Result<EphemeralTranscript, String> {
    let ptt = Arc::clone(&state.ptt);
    let pcm = tokio::task::spawn_blocking(move || ptt.stop())
        .await
        .map_err(|_| "push-to-talk stop task panicked".to_owned())??;
    let Some(pcm) = pcm else {
        return Ok(EphemeralTranscript {
            text: String::new(),
            duration_ms: 0,
            segments: 0,
        });
    };
    state
        .daemon
        .transcribe_pcm16_le(pcm, PTT_CONTENT_TYPE)
        .await
}

#[tauri::command]
pub fn hide_quick_chat(app: AppHandle, state: State<'_, AgentState>) -> Result<(), String> {
    let ptt = Arc::clone(&state.ptt);
    tauri::async_runtime::spawn_blocking(move || ptt.cancel());
    if let Some(window) = app.get_webview_window(QUICK_CHAT_WINDOW) {
        window
            .hide()
            .map_err(|err| format!("failed to hide Quick Chat window: {err}"))?;
    }
    Ok(())
}

#[tauri::command]
pub async fn open_control_plane(state: State<'_, AgentState>) -> Result<(), String> {
    state.daemon.open_control_plane().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sse_block_extracts_event_and_json_payload() {
        let block = "event: delta\ndata: {\"text\":\"hello\"}";
        let parsed = parse_sse_block(block).expect("valid SSE block");
        assert_eq!(parsed["type"], "delta");
        assert_eq!(parsed["data"]["text"], "hello");
    }

    #[test]
    fn parse_sse_block_ignores_comments_and_incomplete_frames() {
        assert!(parse_sse_block(": keep-alive").is_none());
        assert!(parse_sse_block("event: delta").is_none());
        assert!(parse_sse_block("data: {\"text\":\"x\"}").is_none());
        assert!(parse_sse_block("event: delta\ndata: not-json").is_none());
    }

    #[test]
    fn drain_sse_frames_preserves_multibyte_utf8_split_across_chunks() {
        let raw = "event: delta\r\ndata: {\"text\":\"héllo 👋 日本語\"}\r\n\r\n".as_bytes();
        // Split right in the middle of the 4-byte emoji sequence.
        let emoji_start = raw
            .windows(4)
            .position(|w| w == "👋".as_bytes())
            .expect("emoji bytes");
        let split_at = emoji_start + 2;

        let mut buf = Vec::new();
        buf.extend_from_slice(&raw[..split_at]);
        assert!(drain_sse_frames(&mut buf).is_empty());

        buf.extend_from_slice(&raw[split_at..]);
        let events = drain_sse_frames(&mut buf);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["type"], "delta");
        assert_eq!(events[0]["data"]["text"], "héllo 👋 日本語");
        assert!(buf.is_empty());
    }
}
