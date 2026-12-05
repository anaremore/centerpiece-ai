fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new().app_manifest(
            tauri_build::AppManifest::new().commands(&[
                "api_request",
                "api_chat_stream",
                "api_chat_cancel",
                "ptt_start",
                "ptt_preview",
                "ptt_stop",
                "tts_speak",
                "tts_stop",
                "hide_quick_chat",
                "open_control_plane",
                "get_quick_chat_shortcut",
                "set_quick_chat_shortcut",
            ]),
        ),
    )
    .expect("failed to run tauri-build");
}
