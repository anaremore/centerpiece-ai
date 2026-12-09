//! Native Tauri v2 desktop tray companion, Quick Chat spotlight on a rebindable global shortcut, and `cpal`
//! Push-to-Talk microphone capture.
#![forbid(unsafe_code)]

pub mod daemon;
pub mod ducking;
pub mod ipc;
pub mod logging;
pub mod notify;
pub mod ptt;
pub mod shortcut;
pub mod speech;

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use core_types::APP_NAME;
use tauri::{
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, RunEvent, Runtime, WindowEvent,
};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt as AutostartExt};
use tauri_plugin_global_shortcut::ShortcutState as KeyState;
use tauri_plugin_notification::NotificationExt;
use tokio::time::MissedTickBehavior;

use crate::{
    daemon::{DaemonHandle, DaemonSettings},
    ipc::{AgentState, ShortcutState, QUICK_CHAT_WINDOW},
    shortcut::{settings_path, QuickChatShortcut},
};

const MENU_QUICK_CHAT: &str = "quick_chat";
const MENU_OPEN_CONTROL_PLANE: &str = "open_control_plane";
const MENU_OPEN_PULSE: &str = "open_pulse";
const MENU_MUTE: &str = "mute_notifications";
const MENU_STRICT_LOCAL: &str = "strict_local";
const MENU_AUTOSTART: &str = "start_at_login";
const MENU_OPEN_LOGS: &str = "open_logs";
const MENU_QUIT: &str = "quit";

/// Toggles visibility of the single pre-warmed Quick Chat spotlight window.
pub fn toggle_quick_chat(app: &AppHandle) {
    let Some(window) = app.get_webview_window(QUICK_CHAT_WINDOW) else {
        tracing::warn!("quick-chat window not found");
        return;
    };
    let visible = window.is_visible().unwrap_or(false);
    if visible {
        app.state::<AgentState>().interrupt();
        let _ = window.hide();
    } else {
        let _ = window.center();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Opens Pulse in the browser (Issue #69): from a toast click or the tray's "Open Pulse".
fn open_pulse(daemon: &Arc<DaemonHandle>) {
    let daemon = Arc::clone(daemon);
    tauri::async_runtime::spawn(async move {
        if let Err(err) = daemon.open_pulse().await {
            tracing::warn!(error = %err, "failed to open Pulse");
        }
    });
}

/// Issue #69: checks Pulse every [`notify::POLL_INTERVAL`] and shows one metadata-only toast for
/// the insights not shown yet (see [`notify`]); keeps the tray's "Open Pulse (N)" count current.
/// Skips a tick while the daemon does not answer. Issue #72: toasts only insights whose `notify_at`
/// has passed, and none while this computer is `muted`.
async fn watch_pulse<R: Runtime>(
    app: AppHandle<R>,
    daemon: Arc<DaemonHandle>,
    open_pulse_item: MenuItem<R>,
    muted: Arc<AtomicBool>,
) {
    let mut tracker = notify::InsightTracker::default();
    let mut ticker = tokio::time::interval(notify::POLL_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let response = match daemon.api_request("GET", "/pulse", None).await {
            Ok(response) if (200..300).contains(&response.status) => response,
            _ => continue,
        };
        let insights = match notify::parse_pulse(&response.body) {
            Ok(insights) => insights,
            Err(err) => {
                tracing::warn!(error = %err, "could not read Pulse for notifications");
                continue;
            }
        };
        let waiting = insights.iter().filter(|i| !i.acknowledged).count();
        let _ = open_pulse_item.set_text(notify::open_pulse_label(waiting));
        let fresh = tracker.fresh(&insights, chrono::Utc::now(), muted.load(Ordering::Relaxed));
        if let Some(notice) = notify::notice_for(&fresh, APP_NAME) {
            if let Err(err) = app
                .notification()
                .builder()
                .title(notice.title)
                .body(notice.body)
                .show()
            {
                tracing::warn!(error = %err, "could not show a Pulse notification");
            }
        }
    }
}

/// Starts the Tauri v2 desktop tray application.
pub fn run() {
    // The settings name the data directory, which holds the log file, so they are read first.
    let settings = DaemonSettings::load();
    let log_data_dir = settings
        .as_ref()
        .map(|settings| settings.data_dir.clone())
        .unwrap_or_else(|_| core_types::data_dir());
    logging::init(&log_data_dir, logging::verbose_requested(std::env::args()));

    let settings = match settings {
        Ok(settings) => settings,
        Err(err) => {
            tracing::error!(error = %err, "failed to load daemon settings");
            return;
        }
    };
    let daemon = match DaemonHandle::new(settings) {
        Ok(daemon) => Arc::new(daemon),
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize daemon client");
            return;
        }
    };

    let daemon_for_setup = Arc::clone(&daemon);
    let daemon_for_exit = Arc::clone(&daemon);
    let state = AgentState::new(daemon);
    let shortcut_state = ShortcutState::new(QuickChatShortcut::load(settings_path()));
    let active_shortcut = shortcut_state.active_id();

    let app = tauri::Builder::default()
        .manage(state)
        .manage(shortcut_state)
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(move |app, shortcut, event| {
                    if event.state == KeyState::Pressed
                        && shortcut.id() == active_shortcut.load(Ordering::Acquire)
                    {
                        toggle_quick_chat(app);
                    }
                })
                .build(),
        )
        .invoke_handler(tauri::generate_handler![
            ipc::api_request,
            ipc::api_chat_stream,
            ipc::api_chat_cancel,
            ipc::media_image,
            ipc::media_vault_photo,
            ipc::ptt_start,
            ipc::ptt_preview,
            ipc::ptt_stop,
            ipc::tts_speak,
            ipc::tts_stop,
            ipc::finish_voice_turn,
            ipc::hide_quick_chat,
            ipc::open_control_plane,
            ipc::get_quick_chat_shortcut,
            ipc::set_quick_chat_shortcut,
        ])
        .on_window_event(|window, event| {
            // Keep the Quick Chat spotlight window pre-warmed instead of destroying it on close.
            if window.label() == QUICK_CHAT_WINDOW {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    window.app_handle().state::<AgentState>().interrupt();
                    let _ = window.hide();
                }
            }
        })
        .setup(move |app| {
            // Supervise or attach to the local daemon in the background so tray startup is instant.
            let daemon_bg = Arc::clone(&daemon_for_setup);
            tauri::async_runtime::spawn(async move {
                daemon_bg.ensure_running().await;
            });

            // Spoken replies: one worker synthesizes queued sentences in order.
            let agent = app.state::<AgentState>();
            if let Some(jobs) = agent.take_speak_queue() {
                let daemon = Arc::clone(&agent.daemon);
                let player = Arc::clone(&agent.speech);
                let pending = Arc::clone(&agent.speech_pending);
                tauri::async_runtime::spawn(ipc::speech_worker(jobs, daemon, player, pending));
            }

            // Register the saved Quick Chat shortcut; if another app holds it, startup goes on and
            // Quick Chat shows the conflict.
            let shortcuts = app.state::<ShortcutState>();
            let quick_chat_label = shortcuts.register_at_startup(app.handle());

            let autostart_enabled = app.autolaunch().is_enabled().unwrap_or(false);
            let quick_chat_item =
                MenuItem::with_id(app, MENU_QUICK_CHAT, quick_chat_label, true, None::<&str>)?;
            shortcuts.set_menu_item(quick_chat_item.clone());
            let open_cp_item = MenuItem::with_id(
                app,
                MENU_OPEN_CONTROL_PLANE,
                "Open Control Plane",
                true,
                None::<&str>,
            )?;
            let open_pulse_item = MenuItem::with_id(
                app,
                MENU_OPEN_PULSE,
                notify::open_pulse_label(0),
                true,
                None::<&str>,
            )?;
            // Issue #72: this computer's own mute, saved next to the shortcut.
            let muted = Arc::new(AtomicBool::new(notify::load_muted(&settings_path())));
            let mute_item = CheckMenuItem::with_id(
                app,
                MENU_MUTE,
                notify::MUTE_LABEL,
                true,
                muted.load(Ordering::Relaxed),
                None::<&str>,
            )?;
            let strict_local_item =
                MenuItem::with_id(app, MENU_STRICT_LOCAL, "Strict Local", true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let autostart_item = CheckMenuItem::with_id(
                app,
                MENU_AUTOSTART,
                "Start at Login",
                true,
                autostart_enabled,
                None::<&str>,
            )?;
            let open_logs_item =
                MenuItem::with_id(app, MENU_OPEN_LOGS, "Open Logs", true, None::<&str>)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, MENU_QUIT, "Quit", true, None::<&str>)?;

            let menu = Menu::with_items(
                app,
                &[
                    &quick_chat_item,
                    &open_cp_item,
                    &open_pulse_item,
                    &mute_item,
                    &strict_local_item,
                    &sep1,
                    &autostart_item,
                    &open_logs_item,
                    &sep2,
                    &quit_item,
                ],
            )?;

            let autostart_toggle = autostart_item.clone();
            let mute_toggle = mute_item.clone();
            let mute_state = Arc::clone(&muted);
            let mut tray = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip(APP_NAME)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        toggle_quick_chat(tray.app_handle());
                    }
                })
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    MENU_QUICK_CHAT => toggle_quick_chat(app),
                    MENU_OPEN_CONTROL_PLANE => {
                        let daemon = Arc::clone(&app.state::<AgentState>().daemon);
                        tauri::async_runtime::spawn(async move {
                            if let Err(err) = daemon.open_control_plane().await {
                                tracing::warn!(error = %err, "failed to open control plane");
                            }
                        });
                    }
                    MENU_OPEN_PULSE => open_pulse(&app.state::<AgentState>().daemon),
                    MENU_MUTE => {
                        let next = !mute_state.load(Ordering::Relaxed);
                        mute_state.store(next, Ordering::Relaxed);
                        let _ = mute_toggle.set_checked(next);
                        if let Err(err) = notify::save_muted(&settings_path(), next) {
                            tracing::warn!(error = %err, "could not save the notification mute");
                        }
                    }
                    MENU_STRICT_LOCAL => {
                        let daemon = Arc::clone(&app.state::<AgentState>().daemon);
                        tauri::async_runtime::spawn(async move {
                            if let Err(err) = daemon.tighten_strict_local().await {
                                tracing::warn!(error = %err, "failed to enable Strict Local");
                            }
                        });
                    }
                    MENU_AUTOSTART => {
                        let manager = app.autolaunch();
                        let currently_enabled = manager.is_enabled().unwrap_or(false);
                        let result = if currently_enabled {
                            manager.disable()
                        } else {
                            manager.enable()
                        };
                        match result {
                            Ok(()) => {
                                let _ = autostart_toggle.set_checked(!currently_enabled);
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "failed to toggle Start at Login");
                            }
                        }
                    }
                    MENU_OPEN_LOGS => {
                        let data_dir = app.state::<AgentState>().daemon.settings().data_dir.clone();
                        // `open_logs` logs only the error kind; the menu has nowhere to show it.
                        let _ = logging::open_logs(&data_dir);
                    }
                    MENU_QUIT => {
                        app.state::<AgentState>().daemon.shutdown_managed();
                        app.exit(0);
                    }
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray = tray.icon(icon);
            }
            tray.build(app)?;

            // Issue #69: a click on a Pulse toast opens Pulse. Registered before the first toast,
            // since toasts shown earlier report nothing.
            let toast_daemon = Arc::clone(&app.state::<AgentState>().daemon);
            let _ = app.notification().on_action(move |action| {
                if action.action_id() == "tap" {
                    open_pulse(&toast_daemon);
                }
            });
            tauri::async_runtime::spawn(watch_pulse(
                app.handle().clone(),
                Arc::clone(&app.state::<AgentState>().daemon),
                open_pulse_item,
                muted,
            ));

            Ok(())
        })
        .build(tauri::generate_context!());

    match app {
        Ok(app) => {
            app.run(move |_handle, event| {
                if let RunEvent::Exit = event {
                    daemon_for_exit.shutdown_managed();
                }
            });
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to start desktop companion");
            daemon_for_exit.shutdown_managed();
        }
    }
}

#[cfg(test)]
mod tests {
    /// The sources of one directive in the WebView's CSP in `tauri.conf.json`.
    fn csp_sources(directive_name: &str) -> Vec<String> {
        let config: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json"))
            .expect("tauri.conf.json parses");
        let csp = config["app"]["security"]["csp"]
            .as_str()
            .expect("app.security.csp is a string");
        let prefix = format!("{directive_name} ");
        let directive = csp
            .split(';')
            .map(str::trim)
            .find(|directive| directive.starts_with(&prefix))
            .unwrap_or_else(|| panic!("the CSP has a {directive_name} directive"));
        directive
            .split_whitespace()
            .skip(1)
            .map(str::to_owned)
            .collect()
    }

    /// Issue #39b: web images reach the Quick Chat only as `blob:` URLs of bytes read from the
    /// daemon, so `img-src` allows `blob:` and never a network scheme or host: the WebView itself
    /// can never request a third-party image.
    #[test]
    fn csp_img_src_allows_blob_but_no_network_images() {
        let sources = csp_sources("img-src");
        for wanted in ["'self'", "data:", "blob:"] {
            assert!(
                sources.iter().any(|s| s == wanted),
                "img-src lacks {wanted}: {sources:?}"
            );
        }
        for source in &sources {
            assert!(
                ["'self'", "data:", "blob:"].contains(&source.as_str()),
                "img-src allows {source}: {sources:?}"
            );
            let lower = source.to_ascii_lowercase();
            assert!(
                !lower.starts_with("http") && !lower.contains('*') && !lower.contains('.'),
                "img-src allows a network source {source}"
            );
        }
    }

    /// Spoken replies and speaker tests play local WAV bytes via `URL.createObjectURL`, so
    /// `media-src` allows `blob:` and `'self'` only — never a network scheme or host.
    #[test]
    fn csp_media_src_allows_blob_but_no_network_media() {
        let sources = csp_sources("media-src");
        for wanted in ["'self'", "blob:"] {
            assert!(
                sources.iter().any(|s| s == wanted),
                "media-src lacks {wanted}: {sources:?}"
            );
        }
        for source in &sources {
            assert!(
                ["'self'", "blob:"].contains(&source.as_str()),
                "media-src allows {source}: {sources:?}"
            );
            let lower = source.to_ascii_lowercase();
            assert!(
                !lower.starts_with("http") && !lower.contains('*') && !lower.contains('.'),
                "media-src allows a network source {source}"
            );
        }
    }

    /// Issue #33: the Quick Chat header and composer are laid out for a window at least 420x360
    /// (every header control on one row). A config without those floors lets the user shrink the
    /// window until controls clip or collide.
    #[test]
    fn quick_chat_window_bounds_hold_the_responsive_floor() {
        let config: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json"))
            .expect("tauri.conf.json parses");
        let windows = config["app"]["windows"]
            .as_array()
            .expect("app.windows is an array");
        let quick = windows
            .iter()
            .find(|window| window["label"] == "quick-chat")
            .expect("a quick-chat window is configured");
        let number = |key: &str| {
            quick[key]
                .as_f64()
                .unwrap_or_else(|| panic!("quick-chat window has a numeric `{key}`"))
        };
        let (min_width, min_height) = (number("minWidth"), number("minHeight"));
        assert!(min_width >= 420.0, "minWidth {min_width} is below 420");
        assert!(min_height >= 360.0, "minHeight {min_height} is below 360");
        assert!(
            number("width") >= min_width,
            "default width is below minWidth"
        );
        assert!(
            number("height") >= min_height,
            "default height is below minHeight"
        );
    }

    /// Issue #69: toasts are shown from Rust only; the Quick Chat WebView is granted no
    /// notification permission, so a page there can never put text in an OS notification.
    #[test]
    fn quick_chat_capability_grants_no_notifications() {
        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json"))
                .expect("capabilities/default.json parses");
        let permissions = capability["permissions"]
            .as_array()
            .expect("permissions is an array");
        for permission in permissions {
            let name = permission
                .as_str()
                .or_else(|| permission["identifier"].as_str())
                .unwrap_or_default();
            assert!(
                !name.starts_with("notification:"),
                "the WebView may not send notifications: {name}"
            );
        }
    }

    /// Issue #51: Tauri v2 handles OS file drops natively by default and the WebView never sees
    /// them, so Quick Chat's HTML5 drop zone (images, text files, `.wav` memos) would be dead.
    /// `dragDropEnabled: false` hands the drop to WebView2's `dragover` / `drop` events.
    #[test]
    fn quick_chat_window_passes_file_drops_to_the_webview() {
        let config: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json"))
            .expect("tauri.conf.json parses");
        let quick = config["app"]["windows"]
            .as_array()
            .expect("app.windows is an array")
            .iter()
            .find(|window| window["label"] == crate::ipc::QUICK_CHAT_WINDOW)
            .expect("a quick-chat window is configured");
        assert_eq!(
            quick.get("dragDropEnabled"),
            Some(&serde_json::Value::Bool(false)),
            "the quick-chat window must set \"dragDropEnabled\": false"
        );
    }

    fn tauri_config() -> serde_json::Value {
        serde_json::from_str(include_str!("../tauri.conf.json")).expect("tauri.conf.json parses")
    }

    /// Issue #87: names in the bundle come from `brand.toml` (via `core-types`), so an installer
    /// can never ship a stale product name or identifier after `scripts/rename.sh`.
    #[test]
    fn bundle_identity_matches_brand_toml() {
        let config = tauri_config();
        assert_eq!(config["productName"], core_types::APP_NAME);
        assert_eq!(config["identifier"], core_types::BUNDLE_ID);
        assert_eq!(
            config["version"],
            env!("CARGO_PKG_VERSION"),
            "tauri.conf.json and Cargo.toml versions differ"
        );
    }

    /// Issue #87: the base config bundles on every platform, its icons exist, and it never names
    /// the daemon sidecar or turns on signed updater artifacts. `tauri-build` copies every
    /// `externalBin` at compile time and fails if it is missing, so the sidecar lives only in
    /// `tauri.bundle.conf.json` (passed to `tauri build --config`) and `cargo test` needs no staged
    /// daemon; updater signing needs a key only release CI holds.
    #[test]
    fn base_bundle_config_builds_without_a_staged_sidecar_or_signing_key() {
        let config = tauri_config();
        let bundle = &config["bundle"];
        assert_eq!(bundle["active"], true);
        assert_eq!(bundle["targets"], "all");
        assert!(bundle.get("externalBin").is_none(), "externalBin belongs in tauri.bundle.conf.json");
        assert!(
            bundle.get("createUpdaterArtifacts").is_none_or(|v| v == false),
            "updater artifacts are enabled only by release CI"
        );
        assert!(config["plugins"].get("updater").is_none());
        let icons = bundle["icon"].as_array().expect("bundle.icon is an array");
        assert!(icons.iter().any(|icon| icon.as_str().is_some_and(|i| i.ends_with(".ico"))));
        for icon in icons {
            let icon = icon.as_str().expect("icon path is a string");
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(icon);
            assert!(path.is_file(), "missing bundle icon {}", path.display());
        }
        let text = include_str!("../tauri.conf.json").to_ascii_lowercase();
        for secret in ["private", "password", "signing", "pubkey", "certificate"] {
            assert!(!text.contains(secret), "tauri.conf.json mentions {secret:?}");
        }
    }

    /// Issue #87: the bundle overlay adds exactly the daemon sidecar, named after `brand.toml`'s
    /// `daemon_name`, and nothing that could loosen the WebView (CSP, windows, capabilities).
    #[test]
    fn bundle_overlay_adds_only_the_daemon_sidecar() {
        let overlay: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.bundle.conf.json"))
                .expect("tauri.bundle.conf.json parses");
        let keys: Vec<&str> = overlay
            .as_object()
            .expect("overlay is an object")
            .keys()
            .map(String::as_str)
            .filter(|key| *key != "$schema")
            .collect();
        assert_eq!(keys, ["bundle"]);
        let bundle = overlay["bundle"].as_object().expect("bundle is an object");
        assert_eq!(bundle.keys().collect::<Vec<_>>(), ["externalBin"]);
        assert_eq!(
            overlay["bundle"]["externalBin"],
            serde_json::json!([format!("binaries/{}", core_types::DAEMON_NAME)])
        );
    }

    /// Issue #87: packaging must not loosen the WebView: the CSP still pins scripts to `'self'`
    /// with no `eval`/inline script, and the capability grants no wildcard or default permission set.
    #[test]
    fn packaging_keeps_the_csp_and_least_privilege_capability() {
        assert_eq!(csp_sources("default-src"), ["'self'"]);
        assert_eq!(csp_sources("script-src"), ["'self'"]);
        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json"))
                .expect("capabilities/default.json parses");
        assert_eq!(capability["windows"], serde_json::json!(["quick-chat"]));
        for permission in capability["permissions"].as_array().expect("permissions array") {
            let name = permission
                .as_str()
                .or_else(|| permission["identifier"].as_str())
                .unwrap_or_default();
            assert!(
                !name.contains('*') && !name.ends_with(":default") && name != "default",
                "broad permission {name}"
            );
        }
    }

    /// Issue #114 (B1): every Tauri command declared in `build.rs` must have a matching
    /// `"allow-<kebab-name>"` permission in `capabilities/default.json`, so Quick Chat can never
    /// ship a registered IPC command that Tauri v2's capability ACL silently blocks at runtime.
    #[test]
    fn every_build_rs_command_is_allowed_in_default_capability() {
        let build_rs = include_str!("../build.rs");
        let after_commands = build_rs
            .split_once(".commands(&[")
            .expect("build.rs declares AppManifest::commands")
            .1;
        let block = after_commands
            .split_once("])")
            .expect("build.rs closes commands array")
            .0;
        let commands: Vec<&str> = block
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim().trim_end_matches(',');
                trimmed.strip_prefix('"')?.strip_suffix('"')
            })
            .collect();
        assert!(
            !commands.is_empty(),
            "parsed zero commands from build.rs"
        );

        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json"))
                .expect("capabilities/default.json parses");
        let permissions: Vec<&str> = capability["permissions"]
            .as_array()
            .expect("permissions array")
            .iter()
            .filter_map(|p| p.as_str().or_else(|| p["identifier"].as_str()))
            .collect();

        for cmd in commands {
            let expected = format!("allow-{}", cmd.replace('_', "-"));
            assert!(
                permissions.contains(&expected.as_str()),
                "command `{cmd}` in build.rs is missing `{expected}` in capabilities/default.json"
            );
        }
    }
}
