//! Voice satellites (Issue #92, ADR-057): the daemon starts one supervisor per satellite paired
//! in the web app and stops them all on shutdown.
//!
//! The supervisors, the voice turns and the pairing routes live in `core_api::satellites`; this
//! module is only the daemon's start and stop. With nothing paired it reads the vault once and
//! spawns nothing: no task, no socket, no mDNS browse.

use std::sync::Arc;

use anyhow::Context;
use core_api::AppState;
use tracing::info;

use crate::config::SatellitesSection;
use crate::spotify_bridge::LibrespotSupervisor;

/// Configures the local `librespot` Spotify Connect bridge (embedded pure-Rust by default, or
/// explicit `[daemon.satellites] librespot_path` override; never auto-downloaded) and LAN audio
/// port, then starts a supervisor for every satellite sealed in the vault. A damaged entry, or one
/// whose inner id does not match its key, is skipped (and logged by `core_api`), never followed.
pub(crate) async fn start(
    state: &AppState,
    settings: &SatellitesSection,
) -> anyhow::Result<usize> {
    state.satellites().set_audio_port(settings.audio_port);
    let bridge = Arc::new(LibrespotSupervisor::detect(
        settings.librespot_path.as_deref(),
    ));
    state.satellites().set_librespot(bridge);
    let count = core_api::start_satellites(state)
        .await
        .context("cannot read the paired voice satellites")?;
    if count > 0 {
        info!(count, "following the paired voice satellites");
    }
    Ok(count)
}

/// Stops every supervisor: each ends its voice turn, says goodbye and closes its socket.
pub(crate) async fn stop(state: &AppState) {
    state.satellites().shutdown().await;
}

#[cfg(test)]
mod tests {
    use std::{net::IpAddr, sync::Arc};

    use core_api::{AccessPolicy, DeviceService, PairingConfig};
    use core_router::{ModelRouter, RouterConfig};
    use core_satellites::{registry::vault_key, SatelliteConfig, SatellitePsk};
    use core_store::{SecretVaultStore, SqliteStore, StoreKey};
    use core_types::PrivacyPolicy;
    use zeroize::Zeroizing;

    use super::*;

    async fn state() -> (AppState, Arc<SqliteStore>) {
        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([5; 32])).expect("store"));
        let router = ModelRouter::new(
            RouterConfig::default(),
            PrivacyPolicy::default(),
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        let pairing = PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: None,
        };
        let devices = DeviceService::load(Arc::clone(&store), pairing)
            .await
            .expect("devices");
        let access = AccessPolicy::new(
            "0123456789abcdef0123456789abcdef",
            "127.0.0.1:8420".parse().expect("address"),
        )
        .expect("policy");
        let state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access);
        (state, store)
    }

    #[tokio::test]
    async fn nothing_paired_starts_nothing() {
        let (state, _store) = state().await;
        assert_eq!(
            start(&state, &SatellitesSection::default())
                .await
                .expect("start"),
            0
        );
        assert!(state.satellites().running_ids().is_empty());
        stop(&state).await;
    }

    /// Damaged entries and an entry sealed under another satellite's key are skipped, and the
    /// daemon still starts. (No valid entry here: it would dial a real LAN address.)
    #[tokio::test]
    async fn damaged_or_moved_vault_entries_are_skipped() {
        let (state, store) = state().await;
        let psk = SatellitePsk::from_bytes(Zeroizing::new([0x42; 32])).expect("psk");
        let kitchen = SatelliteConfig::new(
            "kitchen",
            "Kitchen",
            Some("Kitchen"),
            IpAddr::from([192, 168, 1, 50]),
            6053,
            "AA:BB:CC:DD:EE:FF",
            psk,
        )
        .expect("config");
        let sealed = kitchen.to_vault_bytes().expect("seal");
        store.put_secret(&vault_key("den"), &sealed).await.expect("put");
        store.put_secret(&vault_key("broken"), b"{not json").await.expect("put");
        store.put_secret(&vault_key("empty"), b"").await.expect("put");
        assert_eq!(
            start(&state, &SatellitesSection::default())
                .await
                .expect("start"),
            0
        );
        assert!(state.satellites().running_ids().is_empty());
        stop(&state).await;
    }
}
