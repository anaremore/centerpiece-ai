//! The managed voice sidecar in the voice precedence of Issue #16b (ADR-014, ADR-024).
//!
//! 1. `[daemon.audio]` in `config.toml` wins unconditionally: the sidecar is never started.
//! 2. The web app's settings: an explicit URL per role, or else the managed sidecar when it is
//!    installed (`manifest.json` valid) and not turned off (`voice_managed_enabled != false`).
//! 3. Loopback auto-detection, for whatever is still unset.
//!
//! The daemon owns the process ([`ManagedVoiceControl`], `VoiceSidecarSupervisor`); this module
//! decides when it runs and takes its ephemeral loopback URL into use, again after each restart.

use std::sync::{atomic::Ordering, Arc};

use async_trait::async_trait;
use core_audio::{LocalHttpTtsConfig, LocalHttpTtsEngine};
use tracing::{info, warn};

use crate::{
    audio::TtsService,
    discovery::{ActiveVoice, VoiceEndpoint, VoiceSource},
    AppState,
};

/// Called with the sidecar's base URL after every (re)start, and with `None` once it has stopped
/// for good (turned off, or given up after repeated crashes).
pub type VoiceReadyCallback = Arc<dyn Fn(Option<String>) + Send + Sync>;

/// The sidecar process, as the daemon runs it.
#[async_trait]
pub trait ManagedVoiceControl: Send + Sync {
    /// Starts the sidecar unless it runs and waits until it is ready. Returns its loopback base URL.
    async fn start(&self, on_ready: VoiceReadyCallback) -> Result<String, String>;
    /// Stops it: standard input closed first, killed if it is not gone in time.
    async fn stop(&self);
    /// Its base URL while it runs.
    fn running_url(&self) -> Option<String>;
}

pub(crate) fn enabled(state: &AppState) -> bool {
    state.setup.voice_enabled.load(Ordering::SeqCst)
}

pub(crate) fn running_url(state: &AppState) -> Option<String> {
    state
        .setup
        .voice_sidecar
        .as_ref()
        .and_then(|sidecar| sidecar.running_url())
}

/// A slot the managed voice may fill: empty, or taken by auto-detection (layer 3) or by itself.
fn replaceable(slot: &Option<VoiceEndpoint>, turned_off: bool) -> bool {
    !turned_off
        && slot.as_ref().is_none_or(|endpoint| {
            matches!(
                endpoint.source,
                VoiceSource::AutoDetected | VoiceSource::Managed
            )
        })
}

/// Whether the sidecar would serve anything now: installed, allowed, and a role left to fill.
fn wanted(state: &AppState) -> bool {
    if state.setup.managed.audio || !enabled(state) || state.setup.voice_sidecar.is_none() {
        return false;
    }
    let installed = state.setup.voice_install.installed();
    if !installed.any() {
        return false;
    }
    let voice = crate::setup::lock_voice(state);
    (installed.stt && replaceable(&voice.stt, voice.stt_turned_off))
        || (installed.tts && replaceable(&voice.tts, voice.tts_turned_off))
}

/// Takes the sidecar at `url` into use for every installed role it may fill, or, with `None`,
/// drops it from every role it held.
pub(crate) fn adopt_managed_url(state: &AppState, url: Option<&str>) {
    let installed = state.setup.voice_install.installed();
    let mut voice = crate::setup::lock_voice(state);
    let Some(url) = url.filter(|_| enabled(state) && !state.setup.managed.audio) else {
        clear_managed(state, &mut voice);
        return;
    };
    let endpoint = || VoiceEndpoint {
        base_url: url.to_owned(),
        source: VoiceSource::Managed,
        server: Some("managed"),
    };
    if installed.stt && replaceable(&voice.stt, voice.stt_turned_off) {
        match state
            .setup
            .audio_factory
            .as_ref()
            .map(|factory| factory(url))
        {
            Some(Ok(service)) => {
                state.set_audio_service(Some(service));
                voice.stt = Some(endpoint());
                info!(endpoint = %url, "voice memos use the managed local speech-to-text");
            }
            Some(Err(err)) => warn!(%err, "the managed speech-to-text is not usable"),
            None => {}
        }
    }
    if installed.tts && replaceable(&voice.tts, voice.tts_turned_off) {
        let mut config = LocalHttpTtsConfig::new(url);
        let prefs = state.setup.tts_prefs();
        if let Some(voice) = prefs.voice {
            config.voice = voice;
        }
        if let Some(speed) = prefs.speed {
            config.speed = speed;
        }
        match LocalHttpTtsEngine::new(&config) {
            Ok(engine) => {
                state.set_tts_service(Some(TtsService::new(engine)));
                voice.tts = Some(endpoint());
                info!(endpoint = %url, "spoken replies use the managed local text-to-speech");
                state.satellites.prewarm_pcm_if_ready(state);
            }
            Err(err) => warn!(%err, "the managed text-to-speech is not usable"),
        }
    }
}

fn clear_managed(state: &AppState, voice: &mut ActiveVoice) {
    if voice
        .stt
        .as_ref()
        .is_some_and(|e| e.source == VoiceSource::Managed)
    {
        voice.stt = None;
        state.set_audio_service(None);
    }
    if voice
        .tts
        .as_ref()
        .is_some_and(|e| e.source == VoiceSource::Managed)
    {
        voice.tts = None;
        state.set_tts_service(None);
    }
}

/// Starts the managed voice in the background if it is installed, allowed and has a role to fill.
/// Returns at once; the roles are taken into use when the sidecar reports ready.
pub async fn start_managed_voice(state: &AppState) {
    if !wanted(state) {
        return;
    }
    let Some(sidecar) = state.setup.voice_sidecar.clone() else {
        return;
    };
    let callback_state = state.clone();
    let on_ready: VoiceReadyCallback =
        Arc::new(move |url| adopt_managed_url(&callback_state, url.as_deref()));
    tokio::spawn(async move {
        if let Err(err) = sidecar.start(on_ready).await {
            warn!(%err, "the managed local voice did not start");
        }
    });
}

/// Stops the sidecar and drops it from every role. At shutdown and when it is turned off.
pub async fn stop_managed_voice(state: &AppState) {
    if let Some(sidecar) = &state.setup.voice_sidecar {
        sidecar.stop().await;
    }
    adopt_managed_url(state, None);
}

/// Before an install replaces files, the running sidecar lets go of them.
pub(crate) async fn stop_for_install(state: &AppState) {
    if running_url(state).is_some() {
        stop_managed_voice(state).await;
    }
}

/// After an install, the sidecar starts again with what is now installed.
pub(crate) async fn restart_after_install(state: &AppState) {
    stop_for_install(state).await;
    start_managed_voice(state).await;
}

/// Turning the managed voice on or off in the web app. Off stops the sidecar at once to free its
/// memory.
pub(crate) async fn set_enabled(state: &AppState, on: bool) {
    state.setup.voice_enabled.store(on, Ordering::SeqCst);
    if on {
        start_managed_voice(state).await;
    } else {
        stop_managed_voice(state).await;
    }
}
