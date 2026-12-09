fn main() {
    // Issue #87: the daemon lookup also accepts a Tauri sidecar named `<daemon>-<target-triple>`.
    println!(
        "cargo:rustc-env=DESKTOP_AGENT_TARGET_TRIPLE={}",
        std::env::var("TARGET").expect("cargo sets TARGET for build scripts")
    );
    // Re-embed the frontend bundle whenever `apps/web/dist` is rebuilt.
    println!("cargo:rerun-if-changed=../web/dist/index.html");
    println!("cargo:rerun-if-changed=../web/dist/assets");
    tauri_build::try_build(
        tauri_build::Attributes::new().app_manifest(
            tauri_build::AppManifest::new().commands(&[
                "api_request",
                "api_chat_stream",
                "api_chat_cancel",
                "media_image",
                "media_vault_photo",
                "ptt_start",
                "ptt_preview",
                "ptt_stop",
                "tts_speak",
                "tts_stop",
                "finish_voice_turn",
                "hide_quick_chat",
                "open_control_plane",
                "get_quick_chat_shortcut",
                "set_quick_chat_shortcut",
            ]),
        ),
    )
    .expect("failed to run tauri-build");
}
