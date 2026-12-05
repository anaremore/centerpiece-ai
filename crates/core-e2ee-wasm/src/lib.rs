//! `wasm-bindgen` boundary for the device side of `core-e2ee`, used by the web app.
//!
//! The logic lives in [`client`], plain Rust that is tested natively. This file only converts types:
//! times arrive as JavaScript numbers, byte strings as `Uint8Array`, and errors leave as `Error`s whose
//! message is a stable code from [`client::WrapError::code`], never data.
//!
//! No exported method takes `self` by value. wasm-bindgen would turn it into one that detaches the
//! JavaScript object, whose `free()` then throws; one-shot objects track their use inside instead.
//!
//! Secrets stay inside the wasm instance wherever the protocol allows it. Two have to cross: the
//! exported device record, which the key store encrypts at once, and nothing else. Every wrapper wipes
//! its keys when JavaScript calls `free()` on it, and `importDevice` wipes the array it was given.
//!
//! The browser supplies randomness through `crypto.getRandomValues` (getrandom's `js` feature) and the
//! time through the `now` argument (`Date.now() / 1000`).

pub mod client;

use client::{unix_time, WrapError};
use js_sys::Uint8Array;
use rand_core::OsRng;
use wasm_bindgen::prelude::*;

fn js(error: WrapError) -> JsError {
    JsError::new(error.code())
}

fn now(seconds: f64) -> Result<u64, JsError> {
    unix_time(seconds).map_err(js)
}

/// Copies straight from wasm memory into a new JavaScript array, so no unwiped copy is left behind
/// in the wasm heap.
fn bytes(data: &[u8]) -> Uint8Array {
    Uint8Array::from(data)
}

/// A scanned pairing URL.
#[wasm_bindgen]
pub struct QrPairing(client::QrPairing);

#[wasm_bindgen]
impl QrPairing {
    /// Validates `https://<app>/pair#relay=…&room=…&daemon_pk=…&psk=…&exp=…`.
    pub fn parse(url: &str, now_secs: f64) -> Result<QrPairing, JsError> {
        client::QrPairing::parse(url, now(now_secs)?)
            .map(Self)
            .map_err(js)
    }

    #[wasm_bindgen(getter, js_name = relayUrl)]
    pub fn relay_url(&self) -> Result<String, JsError> {
        self.0.relay_url().map(str::to_owned).map_err(js)
    }

    #[wasm_bindgen(getter)]
    pub fn room(&self) -> Result<String, JsError> {
        self.0.room().map_err(js)
    }

    /// Spends the pairing and starts its handshake. The object stays valid (and must still be
    /// freed); a second `start` fails with `invalid_state`.
    pub fn start(&mut self, now_secs: f64) -> Result<Handshake, JsError> {
        self.0
            .start(now(now_secs)?, &mut OsRng)
            .map(Handshake)
            .map_err(js)
    }
}

/// A typed `<nameplate>-<pin>` code, good for one attempt.
#[wasm_bindgen]
pub struct PinPairing(client::PinPairing);

#[wasm_bindgen]
impl PinPairing {
    pub fn parse(code: &str) -> Result<PinPairing, JsError> {
        client::PinPairing::parse(code).map(Self).map_err(js)
    }

    pub fn rooms(&self, now_secs: f64) -> Result<Vec<String>, JsError> {
        Ok(self.0.rooms(now(now_secs)?).map_err(js)?.to_vec())
    }

    /// Spends the PIN, whatever the outcome.
    pub fn start(&mut self, room: &str, now_secs: f64) -> Result<Handshake, JsError> {
        let now = now(now_secs);
        // Spent even if `now` is unusable, so that no caller mistake leaves a second attempt open.
        let started = self
            .0
            .start(room, now.as_ref().copied().unwrap_or(0), &mut OsRng);
        now?;
        started.map(Handshake).map_err(js)
    }
}

/// A paired device: its identity and the daemon it trusts.
#[wasm_bindgen]
pub struct PairedDevice(client::PairedDevice);

#[wasm_bindgen]
impl PairedDevice {
    /// Restores a device from `export()`. Wipes `record`, including the caller's array.
    #[wasm_bindgen(js_name = importRecord)]
    pub fn import_record(record: &mut [u8]) -> Result<PairedDevice, JsError> {
        client::PairedDevice::import(record).map(Self).map_err(js)
    }

    /// The secret record for the key store. The caller must `fill(0)` it once stored.
    #[wasm_bindgen(js_name = exportRecord)]
    pub fn export_record(&self) -> Uint8Array {
        bytes(self.0.export().as_slice())
    }

    #[wasm_bindgen(getter, js_name = deviceId)]
    pub fn device_id(&self) -> String {
        self.0.device_id()
    }

    #[wasm_bindgen(getter, js_name = daemonPk)]
    pub fn daemon_pk(&self) -> String {
        self.0.daemon_pk()
    }

    pub fn rooms(&self, now_secs: f64) -> Result<Vec<String>, JsError> {
        Ok(self.0.rooms(now(now_secs)?).to_vec())
    }

    pub fn reconnect(&self, room: &str, now_secs: f64) -> Result<Handshake, JsError> {
        self.0
            .reconnect(room, now(now_secs)?, &mut OsRng)
            .map(Handshake)
            .map_err(js)
    }
}

/// One handshake in progress.
#[wasm_bindgen]
pub struct Handshake(client::Handshake);

#[wasm_bindgen]
impl Handshake {
    #[wasm_bindgen(getter)]
    pub fn hello(&self) -> Uint8Array {
        bytes(self.0.hello())
    }

    pub fn respond(&mut self, daemon_hello: &[u8]) -> Result<Uint8Array, JsError> {
        self.0.respond(daemon_hello).map(|m| bytes(&m)).map_err(js)
    }

    pub fn finish(&mut self, accept: &[u8], now_secs: f64) -> Result<E2eeSession, JsError> {
        self.0
            .finish(accept, now(now_secs)?)
            .map(E2eeSession)
            .map_err(js)
    }

    /// After a pairing's `finish`: the device to store. `undefined` otherwise, or the second time.
    #[wasm_bindgen(js_name = takePaired)]
    pub fn take_paired(&mut self) -> Option<PairedDevice> {
        self.0.take_paired().map(PairedDevice)
    }
}

/// An established session.
#[wasm_bindgen]
pub struct E2eeSession(client::E2eeSession);

#[wasm_bindgen]
impl E2eeSession {
    pub fn seal(&mut self, plaintext: &[u8], now_secs: f64) -> Result<Uint8Array, JsError> {
        let now = now(now_secs)?;
        self.0.seal(plaintext, now).map(|f| bytes(&f)).map_err(js)
    }

    /// The decrypted message, or `undefined` for the peer's authenticated close.
    pub fn open(&mut self, frame: &[u8]) -> Result<Option<Uint8Array>, JsError> {
        let opened = self.0.open(frame).map_err(js)?;
        Ok(opened.map(|data| bytes(&data)))
    }

    pub fn close(&mut self, now_secs: f64) -> Result<Uint8Array, JsError> {
        let now = now(now_secs)?;
        self.0.close(now).map(|f| bytes(&f)).map_err(js)
    }

    #[wasm_bindgen(js_name = transportEof)]
    pub fn transport_eof(&mut self) -> Result<(), JsError> {
        self.0.transport_eof().map_err(js)
    }
}
