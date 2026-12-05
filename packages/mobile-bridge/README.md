# mobile-bridge

Pure TypeScript (WebCrypto only, no runtime dependencies) glue between the phone companion's native
shims and the daemon's ingest routes. Native Swift/Kotlin plugins hand plain JSON records to these
functions; everything they emit matches `crates/core-api/src/companion.rs` (`POST
/api/v1/companion/ingest`) and `crates/core-api/src/audio.rs` (`POST /api/v1/audio/memo`) exactly.

| Module | Does |
|---|---|
| `wire.ts` | The wire contract: limits, item types, text/URL/id helpers, `splitIntoBatches` (≤ 50 items, ≤ 64 KiB UTF-8), and `validateCompanionBatch`, a mirror of the daemon's checks. `wire.test.ts` reads the Rust sources and fails on drift. |
| `outbox.ts` | `EncryptedOfflineOutbox`: AES-GCM-256 (non-extractable key, fresh 96-bit IV, AAD `mobile-outbox/v1:<id>:<kind>`), ≤ 100 entries / 16 MiB, 7-day TTL, oldest-first drain with exponential backoff, `wipeRecent` / `wipeForgetWindow` / `wipeAll`. Storage is pluggable (`OutboxStorage`). |
| `healthBridge.ts` | HealthKit and Health Connect records → `health_metric` items (`hk:<type>:<id>` / `hc:<type>:<id>`), range filtering, per-source delta watermarks. |
| `shareBridge.ts` | Share Sheet / `ACTION_SEND` → `share` or `note`; `http`/`https` only. |
| `notificationBridge.ts` | `NotificationListenerService` → `notification`; default-deny allowlist, password-manager/authenticator, category, secret and OTP/2FA filters. |
| `durableState.ts` | `KeyValueFileStorage` (bytes under names; `InMemoryKeyValueFileStorage` for tests), `PersistentOutboxStorage` (outbox entries survive restarts, unparseable records deleted), `EncryptedHealthStateStore` (health watermarks + forget cutoff sealed under the outbox key, AAD `mobile-state/v1:health`, fails closed). |
| `voiceMemoBridge.ts` | Action Button / lock-screen memos: validated (`audio/ogg`/`audio/opus`/`audio/wav`, ≤ 2 MiB, container magic), uploaded or sealed into the outbox. |

## Notes for the native shell

- **Keys.** Create the outbox key with `generateOutboxKey()` (or import one unwrapped from the
  Keychain / Keystore) as non-extractable. The outbox refuses any other key.
- **Wiping.** Call `outbox.wipeForgetWindow(window, now)` whenever `POST /api/v1/privacy/forget-recent`
  is sent (`"15m"` or `"1h"`), and `outbox.wipeAll()` on unpairing or panic forget.
  An enqueue still sealing when a matching wipe runs is dropped, not stored (`EnqueueResult.wiped`).
- **`X-Audio-Source`.** The daemon accepts only `user_mic` and `meeting_feed`, so phone memos are
  sent as `user_mic`. The capture origin (`mobile_action_button` / `mobile_voice_note`) stays on the
  phone with the queued memo.
- **Logging.** Drop reasons and outbox events are codes, ids and status numbers only. Never log
  record content.

```sh
npm install && npx tsc --noEmit && npm test
```
