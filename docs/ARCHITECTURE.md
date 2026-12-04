# Architecture — Centerpiece (Working Title)

> **Status:** Locked baseline (`v0.1`–`v0.4` blueprint)  
> **Repository:** `https://github.com/anaremore/centerpiece-ai`  
> **Rebranding:** Single-source-of-truth in [`brand.toml`](../brand.toml) + [`scripts/rename.sh`](../scripts/rename.sh)

---

## 1. Product North Star

Centerpiece is an open-source, headless, always-on **Personal AI Operating System** designed to run 24/7 on user-owned hardware (Linux server, home mini-PC, or workstation) and interact through a fast, minimalist Web PWA and multi-platform Mobile & PC companions.

Core design invariants:
1. **Local-First & Privacy-by-Construction:** Sensitive personal context stays on-device by default. Privacy boundaries are enforced in Rust's type system — never by prompt wording.
2. **Flexible, Cost-Protected Hybrid Cloud:** Users can open individual domains to cloud frontier models (Claude, OpenAI, Gemini) via explicit policy or one-time inline consent, while background/always-on pipelines remain `LocalOnly` by default so cloud AI is never silently listening or burning tokens.
3. **Zero-VPS Remote Access:** Boot the box, scan a QR code, and connect from anywhere in 10 seconds — no VPS, no port forwarding, and no VPN required.
4. **Prior-Art & Proven Primitives First:** Reuse audited cryptography, battle-tested open-source protocols (Noise/PAKE/ML-KEM, MCP, SQLCipher, Silero VAD, Parakeet TDT, IMAP/JMAP, CalDAV), and proven local-first UX patterns instead of reinventing wheels.
5. **1 Daemon = 1 Principal (`v1`):** Single-user self-hosting with embedded SQLite keeps the core tiny, fast, and auditable. Multi-user/business deployments scale later by running isolated per-user or per-role daemon instances.

---

## 2. System Topology & Workspace Layout

```text
.
├── brand.toml                  # Single source of truth for display name, slug, binary, env prefix, bundle ID
├── Cargo.toml                  # Rust workspace
├── AGENTS.md                   # Software factory operating contract & risk-tier review rules
├── docs/
│   ├── ARCHITECTURE.md         # This document
│   └── DECISIONS.md            # Numbered Architecture Decision Records (ADRs)
├── factory/
│   ├── queue.md                # Issue queue & merge order
│   └── reviews.md              # Reviewer scoreboard & findings log
├── scripts/
│   └── rename.sh               # One-command rebrand script
├── crates/
│   ├── core-e2ee/              # Zero-IO Hybrid PQ E2EE + SPAKE2 + framing (compiles to native + wasm32)
│   ├── relayd/                 # Stateless zero-knowledge WSS relay (hosted default + local test harness)
│   ├── core-types/             # Brand constants, DomainTag, DomainPolicy, TrustTaint, TaintedContext<T>
│   ├── core-store/             # Async repository traits + encrypted SQLite (SQLCipher + FTS5 + sqlite-vec)
│   ├── core-router/            # Privacy-enforcing direct SSE LLM router (Ollama/llama-server + Cloud)
│   ├── core-audio/             # CPU ONNX Silero VAD + Parakeet TDT/Nemotron, <=10s pause cuts, rule tidying
│   ├── core-connectors/        # Tier 1 native Rust sync & webhooks (IMAP/CalDAV/SimpleFIN/Markdown/Health)
│   ├── core-mcp/               # Tier 2 gated MCP client (<=4 tools/turn + Approval Queue for mutations)
│   ├── core-heartbeat/         # Deterministic-first proactive engine + redacted push notifications
│   ├── core-api/               # Axum HTTP/SSE/WS routes, Origin/auth guards, rust-embed static PWA
│   └── daemon/                 # Single static binary (`centerpieced`)
├── apps/
│   ├── web/                    # Vite + React + TypeScript + Tailwind PWA (also wrapped by Capacitor)
│   └── desktop-agent/          # Optional lightweight PC tray companion (v0.2+)
└── deploy/
    ├── systemd/                # Daemon + llama-server unit templates
    └── docker/                 # Optional sidecar compose
```

---

## 3. Pillar 1 — Zero-VPS E2EE Remote Connect (`core-e2ee` + `relayd`)

### 3.1 Delivery & Origin Model
- **Default Zero-VPS Relay:** Out of the box, `centerpieced` establishes an outbound WSS connection (port 443) to a lightweight, stateless, zero-knowledge hosted relay (`relay.<domain>`). Users never need a VPS, port forwarding, or VPN. Power users can override `relay_url` or set `connect.mode = "lan_only"` / `"tailscale"`.
- **Immutable Remote PWA Origin (Anti-JS-MITM):** `relayd` **never** serves HTML or JavaScript. Remote web clients load from an immutable, SRI-pinned static origin (or packaged Capacitor/desktop bundle) with strict CSP.
- **LAN Fast-Path:** When on the same network, direct connections use WebRTC DataChannels (signaled over the E2EE relay so `https://` PWAs avoid browser Mixed Content / `crypto.subtle` Secure Context errors) or Tailscale/pinned TLS — always carrying the `core-e2ee` envelope inside.
- **Loopback (`127.0.0.1`) Protection:** Even local browser access on `127.0.0.1` enforces strict `Origin` and `Sec-Fetch-Site` validation plus a local bootstrap token / loopback pairing session to prevent localhost drive-by and DNS-rebinding hijacks. `core-api` implements this as (`crates/core-api/src/auth.rs`):
  1. `Host` must be a loopback name with the listener's port, on every request (DNS rebinding).
  2. On `/api/*`, `Origin` and `Sec-Fetch-Site` must say same-origin where present. Other ports on the same machine are refused too, and there are no CORS headers.
  3. On `/api/*` except `/health`, `/brand` and the two sign-in exchanges below, **either** a bearer token of at least 32 characters, compared in constant time by digest (CLI, scripts, tests; never accepted in a URL), **or** the web app's session cookie (ADR-014). A request with an `Authorization` header is judged by it alone.
  4. The daemon refuses to bind a non-loopback address. Other machines use the E2EE relay path.
  - **Canonical origin & dual-stack (ADR-014):** On the default `127.0.0.1:<port>` the daemon also listens on `[::1]:<port>` (IPv4-only only if the machine has no IPv6 loopback: `AddrNotAvailable`/`Unsupported`/`EAFNOSUPPORT`/`EPROTONOSUPPORT`; if `[::1]:<port>` is taken or forbidden the daemon refuses to start, because browsers would hand `http://localhost:<port>` and its launch ticket to whoever holds it), so `localhost` resolves without fallback stalls. Page loads (`GET`/`HEAD` outside `/api/*`) on `127.0.0.1` or `[::1]` get `302` to `http://localhost:<port>` + the same path and query, so the web app, its cookie and future passkeys live on one secure-context origin. `/api/*` and webhooks answer on every loopback name.
  - **Browser sessions (`crates/core-api/src/session.rs`, `local_sessions`, `MIGRATION_V5`):** The web app never holds the bootstrap token. It holds an `HttpOnly; SameSite=Strict; Path=/api; Max-Age=2592000` cookie `__<slug>_session_<port>` whose value is 32 CSPRNG bytes; SQLite keeps only its SHA-256. Expiry rolls forward (at most every 10 minutes, refreshing the cookie) and ends 30 days after last use; logout revokes at once. The daemon keeps the SHA-256 of the bootstrap token in the vault (`bootstrap_token_digest`) and revokes every browser session at start whenever the token differs from the last start's, whether it was rotated, changed in `bootstrap_token_file` or `<PREFIX>_BOOTSTRAP_TOKEN`, or its file deleted.
    - **Launch tickets:** `POST /api/v1/auth/launch-ticket` (bearer token only, never a cookie, absent from the relay API) mints a 32-byte base64url ticket kept only in RAM as a SHA-256 digest, single-use, 60 s, at most 16 waiting (oldest dropped). `serve` (interactive desktop, unless `--no-open`) and `<daemon> open` open `http://localhost:<port>/#launch=<ticket>`; `<daemon> open --print-url` prints it for an SSH port forward. The page removes the fragment with `history.replaceState` before anything else runs and redeems it at `POST /api/v1/auth/claim-ticket`, which burns the ticket before creating the session.
    - **Pasted token fallback:** `POST /api/v1/auth/token-session` trades the pasted bootstrap token for the same cookie. Tokens left in web storage by earlier versions are traded once and erased.
    - **Cross-port cookie loophole (RFC 6265):** cookies are not port-isolated and `localhost:3000` is same-*site* with `localhost:<port>`, so a page on another local port gets the cookie attached. A cookie therefore counts only with `Host: localhost:<port>`, `Sec-Fetch-Site: same-origin`, `X-CP-CSRF: 1` and, except on `GET`/`HEAD` where browsers omit it, `Origin: http://localhost:<port>`. The custom header forces a CORS preflight that the daemon never grants. Claim and token-session require all of these including `Origin`. A doubled cookie (cookie tossing) is refused.
    - `GET /api/v1/auth/session` tells the web app at start whether its cookie still works; `POST /api/v1/auth/logout` revokes the session and clears the cookie. None of `/auth/*` exists in the relay API, which reads no cookies (`rpc` forwards only `Content-Type` and the audio source header).
    - *Limits:* a local process running as the user can forge all browser headers; it can also read `bootstrap.token`, so this is not a boundary against it. Another local web page can log the browser out by planting a second cookie of the same name (denial of service only); if it plants one with a different `Path`, the browser keeps sending both until the user clears the site's cookies for `localhost`. Cookie headers are parsed as bytes, so another site's non-UTF-8 cookie neither hides a duplicate nor locks the user out. The auto-opened `#launch=` URL is a command-line argument of the browser opener (`xdg-open`, `open`, `ShellExecute`) for a moment: other local users can read it from `/proc/<pid>/cmdline` on Linux unless `/proc` is mounted with `hidepid`; it is single-use and expires in 60 s. Opener errors are reduced to a fixed message so the URL never reaches logs or stderr. The Vite dev server must proxy to `http://localhost:<port>` for cookies to work.
  - **Webhooks (`POST /api/v1/ingest/:source_slug`)** are the exception to 2 and 3: their senders are programs, not browsers. `Host` is checked as everywhere. Each source has its own token (SHA-256 digest, constant-time), which is good for adding data to that source and nothing else, and the web app's token is not accepted. The token is checked before the body is read. An unknown slug, a disabled source and a wrong token get the same `401`. The body limit is 8 MiB instead of 256 KiB. Everything delivered is `UntrustedExternal`. The route does not exist inside device sessions. *Limit:* it listens on loopback like the rest, so a phone's Share Sheet reaches it only through something on this machine that forwards to it.
- **First-run setup & 3-layer live settings (Issue #9e, ADR-014):** all of these exist only on the loopback app (`require_known_host` + `require_same_origin` + `require_auth`), never in the relay API.
  - **Precedence:** `config.toml`/env (read-only) > `VaultSettings` JSON in `SecretVaultStore` key `vault_settings_v1` > discovery (suggestions only; nothing is used until saved). `Config::managed` (`ManagedByConfig { local_model, cloud, privacy, audio }`) marks a group pinned when the file sets `local_llm_model`/`local_llm_base_url`/`[daemon] local_llm_backend`, `[daemon] cloud`/`cloud_cli_provider`/`cloud_cli_profiles`, `preset`/`[privacy]`, or `[daemon.audio]`. `serve` applies the vault to every unpinned group before building the router (`Config::apply_vault`); an unusable saved value is skipped with a warning, never a failed start. The vault never sets `allow_non_loopback`.
  - `GET /api/v1/setup/status` → `{ completed, active_preset, managed_by_config, settings, effective, relay_configured }`. `active_preset` is the preset the policy in force matches, or `custom`; the wizard starts from it and sends `privacy_preset` only if the user picks one, so clicking through never loosens a strict or custom policy. A chosen preset replaces the domain rules and keeps the current `monthly_cloud_budget_usd`. The wizard saves every time step 2 is left forward, so edits after *Back* are kept. *Privacy & Devices → Run setup wizard* opens it again. `POST /api/v1/setup/complete` (also the wizard's *Skip* with `{}`) and `PUT /api/v1/setup/settings` take `#[serde(deny_unknown_fields)]` partial settings: loopback-only URLs, local model tags only (`validate_local_model_tag`, plus Ollama's own `remote_host`/`remote_model` marks when reachable), absolute `config_dir` without `.`/`..`, at most `MAX_CLI_PROFILES` (8) CLI profiles with unique labels (the wizard labels each by its folder name). A pinned field answers `409 managed_by_config`. Everything fallible (validation, dispatcher and STT construction) runs before the single vault write; then `ModelRouter::update_local_config`, `set_cloud_dispatcher`, the audio slot and the privacy policy change live, under the policy write lock. Audit: `setup_settings` with field names only (no URLs or paths).
  - `GET /api/v1/setup/discovery`: bounded parallel probes, each with `.no_proxy()`, no redirects, 400 ms: Ollama `:11434/api/tags`, LM Studio `:1234/v1/models`, `llama-server` `:8080/v1/models` (cloud tags and remote entries dropped), `GET /v1/models` on audio ports `8000/8080/8880/5000` (no audio sent); `claude`/`codex`/`gemini --version` (2.5 s each, no model call); home-directory folders `.claude[-x]`, `.codex[-x]`, `.gemini[-x]` (real directories only, symbolic links are not followed; the scan gives up after 400 ms) where only the *existence* of `.credentials.json`/`auth.json`/`oauth_creds.json` is checked (never opened; for `~/.gemini-x`, which is a `GEMINI_CLI_HOME`, `.gemini/oauth_creds.json` inside it); an audio port where a local LLM server answers is reported as `role_hint: "llm"` and never offered as speech-to-text; best-effort GPU probe (`nvidia-smi`, or `sysctl` on Apple Silicon counting 75% of unified memory; 300 ms) → recommended Ollama tags (`>= 20 GiB` `qwen2.5:14b`, `8..20` `qwen2.5:7b`/`qwen3:8b`, `< 8` `qwen2.5:3b`) and an installed preselection.
  - `POST /api/v1/setup/ollama/pull` (`GET` for progress): only when the user clicks, one at a time (the audit event is written before the slot is taken, and nothing awaits between taking it and starting the download, so an audit error or a vanished client cannot leave it `running`), loopback Ollama `/api/pull` with a `validate_local_model_tag`-checked tag, NDJSON lines capped at 4 KiB; audited `ollama_pull`.
  - `POST /api/v1/connectors/simplefin/claim`: a slug that `config.toml` or an earlier claim uses is refused with `409 slug_taken` before the one-time token is spent. Base64 Setup Token → `https` claim URL (no userinfo/fragment, public host: `localhost`, `*.localhost` and loopback, RFC 1918, shared, link-local, unique-local, documentation, NAT64/6to4/IPv4-mapped forms of those, multicast and unspecified literals are refused) → one `POST` (`https_only`, no redirects, 20 s, 2 KiB `Zeroizing` answer, a DNS resolver that drops every non-public address so a name cannot point it inward) → Access URL held to the same public-host rule stored in `SecretVaultStore` as `connector:simplefin:<slug>:access_url`; the response is `{ stored, slug }` only, the audit detail only `{ slug }`. `serve` polls such sources from the next start on (a slug the file already uses is skipped). *Limits:* a claimed source starts syncing only after a restart; the poller later resolves the Access URL's name without the public-only resolver (as for `[[daemon.simplefin]]`); with an HTTP(S) proxy from the environment the proxy resolves the claim host, so only the literal-address checks apply to it, and a proxy addressed by a name that resolves inward (`localhost`) cannot be used; the STT URL chosen in the wizard uses `whisper-1` and default VAD; `audio_tts_base_url` is stored for Issue #11b and not used yet.
- **Bootstrap token:** Read from `<PREFIX>_BOOTSTRAP_TOKEN` or `daemon.bootstrap_token_file`. Otherwise a random 32-byte token is created once in the owner-only file `<data_dir>/bootstrap.token` and reused across restarts (replaced if shorter than 32 printable characters). `serve --rotate-token` replaces it and revokes every browser session. It is never printed or logged. `<daemon> open [--print-url]` and `<daemon> pair [--qr | --pin]` read it and call the running daemon on loopback (no proxy, no redirects) for headless machines.
- **Push notifications (`[daemon.push]`):** optional `base_url`, `topic`, `token_file`, `trusted_local_sink` (default `false`, loopback only). `AppState::with_push` gives `PushDispatcher` the router's own `Arc<RwLock<PrivacyPolicy>>` (`ModelRouter::shared_policy`), so `PUT /privacy/policy` and `POST /privacy/strict-local` reach the router and the push gate in one write, without a restart. `check-config` reports push without the topic, which is the only secret of a public `ntfy` topic.
- **Remote access (`core-api::RelayClient`, `core-api::rpc`):** If a relay is configured, the daemon keeps one outbound connection per room it is wanted in: the QR offer's room, both rooms of a PIN offer, and the rooms of hours `t` and `t - 1` for every active device.
  - Requests travel as `kind || request id || payload` messages inside the encrypted session, in chunks of at most 48 KiB, interleaved and streamed. The format is specified in `crates/core-api/src/rpc.rs`.
  - They reach the same handlers as local requests, without the loopback checks, because the session itself proves which paired device is asking. Only `GET`, `POST` and `PUT` on literal `/api/v1/*` paths are passed on.
  - **Starting a pairing, changing the privacy policy, and creating or deleting schedules work only over loopback.** A stolen phone could otherwise admit a second device, open local data to the cloud, or leave a job behind, and each would outlast the phone's revocation. Reading the policy, the schedules and their runs works remotely.
  - `POST /api/v1/privacy/strict-local` works remotely, because it can only tighten (`tightened_to_strict_local()`). Undoing it needs the machine itself.
  - Deciding and executing approvals works remotely, so that a phone can answer. A stolen, unlocked phone can therefore approve what is already waiting until it is revoked.
  - Changes made by a paired device appear in the audit log with the actor `device:<uuid>`, local ones with `local-user`.
  - **Voice memos (`POST /api/v1/audio/memo`, Issue #7b)** are the one request with a body over 256 KiB: up to 2 MiB (`MAX_AUDIO_MEMO_BYTES`), and not JSON. Over RPC the head carries the optional `content_type` and `audio_source` fields, which are refused on every other path; at most `MAX_CONCURRENT_MEMOS = 2` memo uploads may be open per connection (each reserves its 2 MiB buffer up front, zeroized on drop). Every other RPC request and every other loopback route keeps the 256 KiB cap. See §8.1.
  - `core-api` itself refuses a relay URL that is not `wss://`, except `ws://` to this machine.
  - A new device is saved (secret first, then the record) before it is told that it is paired. Saving and revoking are serialised, so a device revoked while it pairs does not come back after a restart.
  - A pairing request returns once the daemon is in the offer's rooms, or fails with `relay_unavailable`. If another daemon occupies the nameplate, a new code is drawn before the user sees one, but never after someone has tried the old one.
  - *Limits:* `relayd` allows 32 rooms per address by default, so about 14 devices per daemon with room left for pairing. A device can have two connections at once (its two rooms). One that vanishes without closing holds its room until the relay notices, after up to 90 s.

### 3.2 Cryptographic Protocol (`core-e2ee`)

The exact wire format, key schedule, caller obligations and known limits are specified in [`crates/core-e2ee/PROTOCOL.md`](../crates/core-e2ee/PROTOCOL.md).

- **Zero Cipher-Suite Negotiation:** Hardcode `protocol_version = 1` with a single audited suite compiled into a zero-IO Rust crate targeting both native (`centerpieced`, CLI test client) and `wasm32-unknown-unknown` (PWA/Capacitor) for byte-identical framing:
  - **Hybrid Post-Quantum Key Exchange:** `X25519 + ML-KEM-768` (FIPS 203) combined via HKDF-SHA256 so session confidentiality holds even if either classical curves or lattice math weakens.
  - **AEAD & Signatures:** `ChaCha20-Poly1305` (256-bit key, quantum-resistant), `Ed25519` device/daemon identity keys, `SPAKE2` for manual code pairing, `zeroize` on all secret memory.
  - **Crypto-Agility:** Explicit `suite_id` in frame headers allows clean future upgrades without negotiation downgrades.
- **Two MITM-Proof Pairing Modes:**
  1. **QR Code Pairing (256-bit Entropy):** QR encodes `https://<app>/pair#relay=<wss>&room=<id>&daemon_pk=<b64url>&psk=<32B_b64url>&exp=<ts>`. All secrets live in the **URL fragment (`#`)**, never query parameters (`?`), so HTTP servers, CDNs, and `Referer` headers never see them. Single-use `psk` (`TTL <= 120s`) binds `daemon_pk` and newly generated `device_pk`.
  2. **Manual Code Pairing (`SPAKE2` Mandatory):** The user types `<nameplate>-<pin>`, e.g. `4821-739204`. The 4-digit nameplate is public and only locates the relay room; the 6-digit PIN is drawn independently of it, so `relayd` learns nothing about the PIN. Runs `SPAKE2` keyed by `<room_id> + <6-digit-pin>` with **strict single-attempt burn** and `90s` TTL. `centerpieced` burns the PIN **when the first attempt starts**, before it sends anything derived from it, capping online guessing at $10^{-6}$ and giving a malicious `relayd` zero offline brute-force oracle.
- **Per-Connection Forward Secrecy & Replay Protection:**
  - Every reconnect executes a fresh ephemeral hybrid handshake authenticated by pinned static keys (`daemon_pk`, `device_pk`). Rekey symmetric keys every $2^{16}$ frames or `60 min`.
  - Distinct directional keys (`k_c2d`, `k_d2c`) derived from the handshake transcript prevent relay reflection attacks.
  - Strictly monotonic 64-bit sequence counter (`seq = 0, 1, 2...`); any out-of-order or replayed `seq` on ordered WSS immediately aborts the session.
  - AEAD Associated Data authenticates `version || suite_id || session_id || direction || seq || frame_type`. Clean EOF requires an encrypted `CLOSE` frame so `relayd` cannot silently truncate streams.
- **Relay Blindness, Abuse Caps & Instant Revocation:**
  - `relayd` routes on rotating HKDF blinded room IDs (`HKDF-SHA256(routing_secret, "relay-room" || utc_hour_bucket)`, accepting `t` and `t - 1`) — never raw `daemon_pk`. Every device has its **own** `routing_secret`: it is accepted only in its own rooms, and the secret also keys its reconnect handshakes, so `daemon_pk` alone cannot be used to probe for a daemon.
  - `relayd` enforces `64 KiB` max frame size, per-IP connection/room/bandwidth limits, idle eviction, and zero payload persistence.
  - Revoking a device in `paired_devices` drops live sessions in `<100ms`, rejects `device_pk` during handshake, deletes that device's routing secret (other devices are unaffected), and exposes a one-click **"Revoke All / Disconnect Remote"** panic control that also cancels outstanding and in-flight pairings.
- **Local Adversarial Test Harness (`EvilRelay` — `v0.1` Merge Gate):**
  - Runs 100% locally on `127.0.0.1:0` with deterministic clock/RNG (zero internet or physical phone needed). Must deterministically verify failure on: (1) pubkey-swap MITM on QR & SPAKE2, (2) 2nd PIN guess after single-attempt burn, (3) frame replay, reflection, reorder, bit-flip, and unauthenticated EOF truncation, (4) `<100ms` mid-stream revocation, and (5) zero plaintext in `relayd` buffers/logs.

---

## 4. Pillar 2 — On-Device Encryption at Rest

- **Encrypted SQLite (SQLCipher AES-256):** All persistent state (memories, transcripts, health, finance, chat threads, audit log) is encrypted at rest using 256-bit symmetric encryption (quantum-resistant).
- **Local Secrets Vault:** Cloud API keys, IMAP credentials, SimpleFIN tokens, and daemon static keys are stored encrypted — never plaintext in `config.toml`.
- **Key Management:** Master key unlocked automatically via OS-native hardware/keychain (**Linux TPM2 / `systemd-creds`**, macOS Keychain, Windows DPAPI) with an optional **Argon2id** recovery passphrase. *Current state:* the daemon reads the key from an owner-only file (`daemon.master_key_file`, by default `master.key` in the configuration directory, apart from the database), which can be a `systemd-creds` credential. Keychain, DPAPI and passphrase unlocking are still to come; until then the key file protects copies of the database, not a stolen unlocked disk. On mobile (iOS/Android), client E2EE keys and the offline encrypted outbox live in **native iOS Keychain / Android Keystore** (never solely in WebView IndexedDB).

---

## 5. Pillar 3 — Decoupled Privacy & Trust Engine (`core-types`)

Data classification is strictly **two-axis** and decoupled from user policy:

1. **Axis 1 — Immutable `DomainTag` (what the data is):**
   `Audio | Health | Finance | Email | Calendar | Notes | Tasks | SmartHome | Activity | Public | Vision`
2. **Axis 2 — User-Configurable `DomainPolicy` (where it may go):**
   - `LocalOnly` — Never leaves the device. Defaults: **Audio, Health, Finance, Activity, Vision**.
   - `AskBeforeCloud` — Local by default; if cloud is requested, returns `ConsentRequired` so the UI displays an inline **`[Keep Local]` / `[Allow Cloud Once (~$X.XXX)]`** card. `core-api` keeps the pending request and hands the client only a single-use token, valid for 120 s and for that exact message; redeeming it is the only way a `CloudConsentGrant` comes into being (ADR-011). Defaults: **Email, Calendar, Notes, Tasks, SmartHome**.
   - `CloudAllowed` — May route to configured cloud subscriptions. Default: **Public**.
   - **Background Guard:** `background_allow_cloud = false` by default (always-on audio, heartbeat briefings, and consolidation never spend cloud tokens unless explicitly enabled per job with a `monthly_cloud_budget_usd` cap).
   - **Presets (`PrivacyPreset`):** `open_default` (everyday domains including Activity are `CloudAllowed`; Audio, Health, Finance and Vision stay `LocalOnly`), `balanced_ask` (the defaults above) and `strict_local` (everything `LocalOnly`, Public `AskBeforeCloud`). None allows background cloud use. `preset = "..."` or a `[privacy]` section in `config.toml` *pins* the policy (ADR-014, Issue #9e): the file wins at every start, `PUT /api/v1/privacy/policy` and the wizard's `privacy_preset` answer `409 managed_by_config`, and only `POST /api/v1/privacy/strict-local` still works, because it can only tighten. While pinned, that panic button also saves a latch (`privacy_strict_latch_v1`, the file's policy at that moment): at the next start a latch equal to the file's current policy keeps it tightened, and any edit of the file's privacy settings clears it, so a reboot never undoes strict-local but the owner's file edit does. Without a pin, a policy saved through the API wins. Either way `strict_local` in the file also tightens the saved policy at startup; that is saved, logged, and audited as `config-file`, and removing the line does not undo it. A file whose `privacy` section contradicts its `preset` is refused. `PrivacyPolicy::tightened_to_strict_local()` can only tighten, never loosen.
3. **Axis 3 — Orthogonal `TrustTaint` (prompt-injection defense):**
   - `TrustedUser` — Direct typed chat, explicit voice commands, user-created tasks.
   - `UntrustedExternal` — Emails, calendar invites, web pages, **Screen OCR**, **Android Notifications**, Share Sheet web clips, webhooks.
   - *Rule:* Screen OCR and Phone Notifications are simultaneously **`LocalOnly`** AND **`UntrustedExternal`**. Consolidation either separates trusted vs. untrusted streams or propagates `UntrustedExternal` taint to derived summaries.
4. **Compile-Time Outbound Gate (`TaintedContext<T>` -> `CloudCleared<T>`):**
   - Every outbound network sink — cloud LLM dispatchers, non-loopback push relays (`ntfy`/APNs/FCM), and cloud-backed MCP servers — accepts **only** `CloudCleared<T>`.
   - **Hard-PII scrubber (`core-types::scrub`):** after clearance and before dispatch, `ModelRouter` (and again each public cloud dispatcher, for callers that bypass the router) removes API keys, bearer credentials, private key blocks, US SSNs and payment card numbers from the outbound copy of the prompt, for HTTP and subscription-CLI backends alike. It is deterministic and linear-time, never touches local prompts or stored messages, and the turn's `AuditEvent` records only counts per kind (`redactions`). *Limits:* it does not recognise secrets without a fixed format (passwords, AWS secret keys, bare JWTs) or secrets that were broken up, SSNs without dashes only count close behind an `SSN` / `social security` label, and it does not cover model *replies* or push payloads. An unrelated 13/16/19-digit number that has both a card issuer's prefix and a valid check digit is redacted too.
   - Non-loopback push notifications for `LocalOnly` insights automatically redact payloads (e.g., *"New Finance Alert — open app to view"*).
5. **Automatic Domain Classification (Issue #12a, ADR-015):** a chat turn's `domains` are optional. Left out (`Auto`), the daemon decides in two layers whose results the router merges monotonically with the thread, its history and every retrieved record; `TaintedContext<T> -> CloudCleared<T>` stays the only gate.
   - **Layer A — `core_types::classify_prompt` (`classify.rs`):** deterministic, linear-time, no dependencies (measured ~5 µs for a 138-byte prompt in a release build). Hard PII (`Ssn`/`CardNumber`) → `Finance`; known technical compounds (`health check`, `memory bank`, `tokio task`, `mail server`, `CalVer`, …) are removed before scoring; clinical / financial / email / calendar / task / smart-home / audio / activity / vision lexicons add their domain. With no domain, first-person life cues (`I`, `my`, `boss`, `wife`, …) give `Notes` (so `balanced_ask` asks), otherwise `Public` (so technical and world questions need no consent). Technical disambiguation is strictly local: only a `my`/`our` directly followed by a software-only noun (`my code`, `our repo`) or a technical compound is ignored, and `I` only in how-to forms (`how do I`, `tell me`); no word elsewhere in the text can switch an anchor off. Nothing in the text can ask for a less private result: no cue maps to `Public`. An explicit client choice replaces Layer A, but hard PII still adds `Finance`; an empty choice (`"domains": []`) is refused with `400`, and the router itself keeps any request with empty `input_domains` local and locks the thread, even if the thread already carries `Public`.
   - **Layer B — turn-context retrieval (`core-api/src/chat.rs`, `use_memory`, on by default):** the salient words of the message (`core_store::salient_tokens`: ≥3 chars, no stopwords, ≤32 — the first and last 16 of a longer message, so a long preamble cannot push the question out) are matched against `memories` (`search_memories_salient`: FTS5 `OR` under SQLCipher, bounded decrypt-and-score scan of the newest 2,000 without it; a record needs 1 shared word for queries of ≤3 words, 2 otherwise — capped so padding cannot push a record out), `ledger_transactions` (whole-word merchant/category match over the newest 2,000 rows), `health_metrics` (metric type names and a few synonyms), open `tasks` (title words) and unconsolidated `raw_captures` of the last 72 h. Every record keeps its stored `DomainTag` and `TrustTaint`, so *"Costco totals?"* (`Public` to Layer A) becomes `Finance` (`LocalOnly`) once the matching ledger row is retrieved, and the thread locks. Memory text is cut to 1,500 characters per record. An explicit `["public"]` choice retrieves only records stored as `Public`: the ledger and health stores are not read at all, and memories, tasks and captures are filtered by domain in SQL. `event: start` and `consent_required` carry `retrieved_count`.
   - *Known limits:* both layers are lexical. A personal topic without any listed cue or first-person word, and a record that shares no whole word with the question, are missed; a missed classification sends the text as `Public`, but never a record that was not retrieved. Without SQLCipher the memory and ledger legs decrypt up to 2,000 rows per turn. The SQLCipher FTS5 `OR` path is not built or tested on Windows dev machines (vendored OpenSSL needs a full Perl). The web composer's `<TopicPill />` uses a TypeScript mirror of Layer A only as a preview; the daemon's answer is authoritative.

---

## 6. Pillar 4 — Hybrid Model Router (`core-router`)

Applying real-world local-inference lessons from Chord:
- **Direct Model Calls:** Talk directly to local Ollama / `llama-server` and cloud OpenAI/Anthropic/Gemini SSE endpoints (~900 token overhead instead of 3,000–7,700 token coding-agent harnesses).
- **Cloud Backends (`CloudDispatcher`, ADR-012):** One trait whose only input is `CloudCleared<PreparedRequest>`. `SubscriptionCliCloudDispatcher` runs the user's signed-in `claude` / `codex` / `gemini` as a text-only child process (no shell, prompt over stdin, allowlisted environment, empty working directory, tools off, whole process tree killed on timeout or drop). `HttpCloudDispatcher` is the API-key fallback. The daemon uses a CLI only if `daemon.cloud_cli_provider` says so. `claude`, `codex` or `gemini` is used even if it does not answer at startup, and never replaced by the API key. `auto` takes the first of the three that answers `--version`, or else `[daemon.cloud]`. Known limits of the CLI backends:
  - They are text-only: router tools are not offered, and `temperature` / `max_tokens` are ignored. Codex streams whole messages, not tokens.
  - A CLI version that does not know a lockdown flag fails instead of running without it.
  - Codex always gets an explicit model, `gpt-6.1-sol` unless one is configured. If the account has no access to it, the turn fails until another model is configured.
  - Gemini does not read any `.env` file, including `~/.env` and `~/.gemini/.env`. Its stored sign-in is used instead.
  - Codex still sends the user's own `~/.codex/AGENTS.md`, and Gemini its `~/.gemini/GEMINI.md`, to that same provider. Gemini also still runs hooks the user configured in `~/.gemini/settings.json`, which can see the prompt. We found no flag that turns these off.
  - Gemini writes each session to `~/.gemini/tmp` in plain text. The driver deletes it after the turn, but not if the daemon itself is killed or the machine loses power mid-turn.
  - Proxy variables are not passed on, so the CLIs need direct internet access.
- **Several CLI accounts (`FailoverCloudDispatcher`, Issue #9d):** Instead of `cloud_cli_provider`, `config.toml` may list accounts in the order they are tried (setting both is refused):
  ```toml
  [[daemon.cloud_cli_profiles]]
  provider = "claude"            # claude | codex | gemini
  label = "personal"             # optional; default "<provider>-<position>"
  [[daemon.cloud_cli_profiles]]
  provider = "claude"
  label = "work"
  config_dir = "/home/me/.claude-work"   # absolute; becomes CLAUDE_CONFIG_DIR / CODEX_HOME / GEMINI_CLI_HOME
  model = "opus"                 # optional, as cloud_cli_model
  path = "/usr/local/bin/claude" # optional, as cloud_cli_path
  ```
  - Each profile is a normal `SubscriptionCliCloudDispatcher`, with the same lockdown. `config_dir` replaces any inherited value of the profile variable; without it, a relocation in the daemon's own environment is passed on, as before. For Gemini, the transcript cleanup follows `GEMINI_CLI_HOME`.
  - CLI failures are classified from fixed markers into `RateLimited` (`429` only right after "status", "http", "error", "code" or "api" and not inside a longer number, word or hex id; "usage limit", "quota", "rate limit", "limit reached", `RESOURCE_EXHAUSTED`, ...), `NotAuthenticated` and `FailedTurn` (`RouterError::SubscriptionCliFailed { kind, .. }`). The CLI's own words are never kept; the chat gets `rate_limited`, `cli_not_signed_in` or `model_unavailable`.
  - A turn moves to the next profile only on `RateLimited` before anything visible (text, reasoning, tool call) arrived; usage counted by the abandoned attempt is dropped. A limited profile is skipped for 5 minutes (in memory). If every profile is limited or cooling down, nothing is started and the error is "all configured subscription CLI profiles are rate-limited"; while all cool down, `preflight` already refuses, so the router stores no user message and writes no `routed_cloud` event for that turn.
  - *Audit after a failover:* the `routed_cloud` event names the profile the turn was routed to. When another profile receives the prompt instead, the dispatcher emits an internal `StreamChunk::BackendSwitched` that `RoutedStream` turns into a second `router_decision` event with outcome `cloud_failover` (`provider_kind`, `model`, profile label, `previous_model`, `request_id`, `thread_id`; no prompt text) before any text is passed on, and the stored `model_used` and the SSE `done` event (`model`) name the model that really answered. If that event cannot be written, the turn fails. `GET /api/v1/pulse` and `consent_required` read the cloud model from the router on every request (it changes while profiles cool down), and `pulse.cloud_models` lists every profile's model so the web app labels any of them as Cloud.
  - *Limits:* the SSE `start` event names the model the turn was routed to; only `done` names the one that answered. A hostile prompt that the CLI echoes in an error could contain a limit marker and trigger a failover; the same cleared prompt then goes to another of the owner's own profiles, nowhere else. `check-config` lists profiles and labels; at start each is probed with `--version` only.
- **Verified Local Endpoints:** Refuse non-loopback `local.base_url` (unless explicitly opted in) and block cloud-passthrough model tags (e.g. `:cloud` / `-cloud`).
- **Local model discovery and choice (Issue #9d):** `list_local_models` asks Ollama's `GET /api/tags` or the OpenAI-compatible `GET /v1/models` of `llama-server`, on the verified local endpoint only, through a client with `.no_proxy()`, no redirects, a 3 s deadline and a 256 KiB answer cap. Cloud-passthrough tags and Ollama entries with `remote_host` / `remote_model` are never listed.
  - `GET /api/v1/models/local` (token required, also over the relay) returns `{ reachable, default_model, models: [{ name, size_bytes }] }`, and `reachable: false` with an empty list when the server is offline, never an error.
  - `POST /api/v1/chat` takes an optional `local_model` for that turn. It is refused with `400` if empty, longer than 256 bytes, has anything other than printable non-space ASCII (so no control, bidi or zero-width characters), or is a cloud-passthrough tag, before anything is stored or sent. With Ollama it must also be in that moment's `/api/tags` list as a local model: a model marked `remote_host` / `remote_model` (whatever its name), one not installed, or any choice while `/api/tags` cannot be asked is refused with `400` (`CloudPassthroughModelRejected`), and the router checks the same again before storing the turn (audited as `guardrail_rejected`, reason `unverified_local_model`). The configured default model is refused only if `/api/tags` answers and marks it remote, so an unreachable list does not stop ordinary turns. This costs one local `/api/tags` request per Ollama turn. It only matters if the turn stays local; it is recorded as the turn's model.
  - Without `local_llm_model` in `config.toml`, the daemon asks the local server at start; if the default is not installed, it uses an installed chat model (same family first, embedding models skipped) and logs which. Nothing is downloaded. `check-config` reports the same and warns, listing installed models, when a model named in the file is missing. An offline server never fails either.
  - Ollama's `404` for a chat turn becomes `RouterError::LocalModelNotFound` ("local model '<model>' was not found on the local server (check installed models)", chat code `model_not_found`). The answer body is not read.
- **Reasoning progress (Issue #9d):** `delta.reasoning` (Ollama) and `delta.reasoning_content` (`llama-server`, vLLM) become `StreamChunk::ReasoningDelta`, sent to the chat as SSE `event: reasoning` (`{ text }`). It is never added to the stored answer. The web app shows a live "Thinking..." line with the latest words, collapsible to the text so far; it keeps only the last 4,000 characters of it (`.slice(-4000)`).
- **Server-Authoritative Thread Locking:** `chat_threads` in SQLite records `taint_tags` and `locked_local`. A conversation that touched `LocalOnly` data never silently continues in a cloud provider; switching to Cloud starts a fresh clean thread unless the user explicitly grants consent.
- **Prompt Ordering & Injection Boundary:** Retrieved context is wrapped in `<context_data trust="...">` inside a `User` block (never `ChatRole::System`), and the critical behavioral/anti-injection instruction is placed **last** so 4B–32B local models follow it reliably.

---

### 6.1 Background Work (`crates/daemon/src/background.rs`)

- Independent loops run due jobs and the heartbeat rules (`daemon.tick_secs`, 30 s), consolidate captures (15 min), scan each drop folder (`daemon.drop_folder_scan_secs`, 300 s) and list the tools of MCP servers (hourly, every minute while a server is unavailable). They log counts and ids, never content.
- On shutdown they get 5 s to finish. A job cut off then is not repeated for that time slot, because it may already have acted.
- `core-api::jobs` carries out the jobs. Model turns have `Background` priority and a thread of their own. They stay local unless the job has `allow_cloud`, the policy has `background_allow_cloud`, and this month's audited cost estimates are below `monthly_cloud_budget_usd`. If consent would be needed, the job runs locally.
- Jobs can use only tools of local MCP servers, and none if they may use the cloud. Reading tools run; every other call becomes a pending approval.
- *Limits:* the budget is an estimate, and only jobs are held to it, not chats the user starts. "Idle" means no chat message for 10 minutes; the daemon does not watch keyboard or CPU. The `.ics`, SimpleFIN and JMAP pollers are not started by the daemon yet.

---

## 7. Pillar 5 — Two-Tier Plugin Boundary (`core-connectors` + `core-mcp`)

- **Tier 1 — Native Rust Sync & Webhooks (`core-connectors`):**
  - Stateful, cursor-driven background ingestion stays native in Rust: CPU ONNX Audio (Silero VAD + Parakeet TDT / Nemotron via `parakeet-rs`/`transcribe-rs`), Markdown/Obsidian watcher, IMAP/JMAP + CalDAV incremental sync (`UIDNEXT` / `sync-token`), SimpleFIN / CSV finance, and `/api/v1/ingest/{health,activity,sensor}` webhooks.
  - Zero LLM tokens spent syncing; deterministic provenance & `DomainTag`/`TrustTaint` applied at ingestion.
- **Tier 2 — Gated MCP Host (`core-mcp`):**
  - External community MCP servers (`actual-budget-mcp`, `ha-mcp`, custom FastMCP modules) run **only** for on-demand chat queries and user-approved actions.
  - **Local Tool Budget:** Route intent first and expose **<= 4 relevant tools** per local 4B–32B model turn.
  - **Effect Classes:** `EffectClass { ReadOnly | LowRiskLocal | Mutating }` comes only from the owner's configuration. Tools it does not name are `Mutating`. What a server says about itself (`readOnlyHint`) is ignored. `LowRiskLocal` exists only on local servers, and runs without approval only if a person is waiting for it and no untrusted content was involved.
  - **Approval Queue:** All other calls are intercepted in Rust, persisted to `pending_approvals` with a diff built from the actual arguments, and require explicit 1-tap approval in the Web/Mobile UI before execution.
    - `execute_approved` takes only the approval's id and runs the stored call. It refuses an approval whose `human_diff` is not exactly what the stored call says (`McpHost::approval_text`), or whose server was replaced by another one under the same id (fingerprint of locality, domain, command or URL, and credentials). Changing a server's token therefore ends its open approvals. An atomic `approved -> executed` claim comes before the call, so it runs at most once. A call that fails after that needs a new approval, because the server may have acted on it.
    - The approval also stores where its arguments came from (domains, trust, background, thread). A remote call passes the cloud gate at execution, under the policy of that moment. Approval does not replace cloud consent. Approvals without stored origin, such as those of the scheduler, run only on local servers, and are not bound to one by fingerprint. A job must take their `human_diff` from `McpHost::approval_text`.
  - **Servers:** Local servers are child processes over stdio (absolute program path, no shell, allowlisted environment, 1 MiB per message, whole process tree killed on timeout). Remote servers use Streamable HTTP and accept only `CloudCleared<McpToolCall>`. A local process that forwards data to a cloud service must be registered as remote (`CloudBackedStdio`).
    - In `config.toml` (`[[daemon.mcp_servers]]`), a `program` counts as cloud-backed unless `keeps_data_local = true`. Tokens come from files.
  - **In a chat (`core-api::tools`):** Tools are offered only to backends with `supports_tools`. If a cloud model could get the turn, only tools of `CloudAllowed` domains are offered, because descriptions come from the server. Only offered tools can be called, at most 4 per answer, and only if the answer arrived completely and the client is still there. What they return goes to the local model in one follow-up without tools, even if a cloud model asked for it. Calls that need approval show up as the SSE event `approval_required`.
  - **API:** `GET /approvals`, `POST /approvals/:id/decide` (`approved` / `rejected`, final), `POST /approvals/:id/execute`, `GET /mcp/tools`. If an approved call goes to a cloud service and the policy says ask, `execute` answers `409 consent_required` with a single-use token for that approval (ADR-011).
  - **Output:** Everything a server returns, including its error messages, is `UntrustedExternal` and carries the server's domain plus the domains of the arguments.
  - *Limits:*
    - The host cannot tell whether a local server secretly uses the network, or whether a tool the owner classified as `ReadOnly` really only reads.
    - A server can change what a tool does, or its description, after the owner classified it. Descriptions are shortened but still reach the model.
    - A tool of a cloud-backed server that only reads, and whose domains need consent, cannot be used from a chat. The chat says so.
    - Tools are chosen by words they share with the request, so a request in other words needs `keywords` in the server's configuration.
    - On Windows, `.cmd` launchers such as `npx.cmd` are refused, because they run through `cmd.exe`. Configure `node.exe` with the script instead.
    - Without the `sqlcipher` build, the status column of an approval is not authenticated. Whoever can write to the database file can approve.

---

## 8. Pillar 6 — SQLite Data Model & 3-Stage Anti-Noise Memory

- **Concurrency & Search:** Embedded SQLite (SQLCipher) in WAL mode with a pooled writer + concurrent readers (`r2d2`/`deadpool`), **all filters pushed into SQL `WHERE` clauses**, real **FTS5 (`BM25`)** + **`sqlite-vec`** hybrid RRF search.
- **Structured Tables:** `paired_devices`, `chat_threads`, `chat_messages`, `tasks`, `pending_approvals`, `sync_cursors`, `health_metrics`, `ledger_transactions`, `proactive_insights`, `insight_fingerprints` (heartbeat deduplication/cooldowns), `audit_events`.
- **3-Stage Anti-Noise Lifecycle (Audio & Passive Capture):**
  1. **Edge Gate:** Silero VAD (<=10s pause cuts, ephemeral RAM audio, rule-based tidying) for audio; perceptual hash (`dHash`) delta + idle pause for screen OCR.
  2. **Ephemeral Staging (`raw_captures` / `utterances_ephemeral`, `LocalOnly`, 24–72h TTL):** Deterministic non-LLM sessionizer & dedup; excluded from direct chat retrieval by default.
  3. **Consolidated Memory (`memories` + `tasks`):** Periodic local pass distills sessionized spans into concise provenance-linked episodic memories and actionable tasks, then expires raw noise.

### 8.1 Two-Lane Voice Memos (Issue #7b)

- **Lane 1 — quick dictation (< ~30 s):** zero daemon compute. The phone's OS keyboard dictation types into the normal chat, capture and webhook routes.
- **Lane 2 — long brain-dumps or strict privacy:** the phone or desktop uploads the memo to `POST /api/v1/audio/memo` (loopback: bearer + same-origin like every private route; remote: inside the E2EE session, audit actor `device:<uuid>`).
  - `Content-Type` is required: `audio/wav` (16-bit PCM, mono/stereo downmixed, 8–48 kHz resampled to 16 kHz), `audio/l16; rate=16000` (big-endian per RFC 2586, or `; endianness=little-endian`), or `audio/ogg` (Opus). Anything else is `415`.
  - `X-Audio-Source: user_mic | meeting_feed` (default `user_mic`, anything else `400`) sets the captures' trust: `TrustedUser` or `UntrustedExternal`.
  - `core-audio::memo` decodes entirely in RAM from the borrowed upload into `<= 10 s` `EphemeralPcmBuffer` chunks (no disk writes, intermediate buffers `Zeroizing`). Caps: 2 MiB in, 10 minutes (`MAX_DECODED_DURATION_SECS`) out. The duration a header declares is checked before anything is decoded, and the samples actually produced are capped again, so a lying WAV header or a stream of tiny Opus packets cannot balloon (decompression bomb). Declared sizes never size an allocation.
  - Admission is bounded daemon-wide: at most `MAX_ADMITTED_MEMOS = 2` memos (one transcribing, one waiting) from all clients together; the next gets `429` before its body is read. A memo waits for its turn outside `to_completion`, so one cancelled while it waits (device `Reset`, hang-up) is dropped there: its buffer is wiped, its place freed, and it is never transcribed. Once transcription starts it runs to the end.
  - Ogg/Opus memos must end with an end-of-stream page whose granule declares the length, and the reader must actually reach that page; truncated streams and streams with no audio after the pre-skip are `400 invalid_audio`. Output past the declared end is trimmed and not decoded. RPC request bodies are wiped if dropped unread, and decrypted session messages are wiped after use.
  - Each memo runs through its own `AudioPipeline` (segmenter → ASR → tidy → `raw_captures`, `DomainTag::Audio`), one memo at a time, on a blocking thread. The response returns the capture IDs and the tidied transcript; the `audio_memo` audit event holds counts only, never transcript text.
  - **Local STT (Issue #9b):** the daemon links no ASR model. With `[daemon.audio]` in `config.toml`, `LocalHttpAsrEngine` sends each `<= 10 s` segment to an OpenAI-compatible `POST <stt_base_url>/v1/audio/transcriptions` server that the owner runs on the same machine (`whisper-server`, `speaches`, `parakeet-mlx`, `LocalAI`), with weights the owner downloaded (`ADR-006`). Without `[daemon.audio]` the route answers `503 audio_unavailable`, and `check-config` prints `audio STT off`.
    ```toml
    [daemon.audio]
    stt_base_url = "http://127.0.0.1:8080"   # http:// on 127.0.0.1, [::1] or localhost only
    model = "whisper-1"                       # default; sent as the form's `model` field
    # vad_rms_threshold = 0.02                # EnergyVad level, (0, 1]
    # capture_ttl_hours = 48                  # defaults to raw_capture_ttl_hours
    ```
    - Each segment is encoded in RAM as 16 kHz mono 16-bit WAV (at most 320,044 bytes, checked when the code compiles) inside a `multipart/form-data` body held in `Zeroizing` memory. Nothing is written to disk. After the request, the body bytes are wiped if no other handle to them is left.
    - The URL is checked when the config loads and again when the engine is built. Allowed: `http` only; host `127.0.0.1`, `[::1]` or `localhost`; no userinfo, query or fragment. The client uses `.no_proxy()` and `redirect::Policy::none()`, so a redirect fails the segment. Timeout: 30 s per segment. Answers are capped at 64 KiB and must be `{"text": ...}`. Error strings carry the HTTP status or failure class, never the answer body or transcript. The segment's error is isolated (`asr_errors` is counted) and the memo continues.
    - The ASR trait is synchronous and is called inside `spawn_blocking` + `Handle::block_on`. So the engine owns one thread with a current-thread Tokio runtime that makes the requests, and `transcribe` blocks on a reply channel (request timeout + 5 s). `core-audio` adds `reqwest` without TLS features and `bytes`: no C, CMake or LLVM build step. (The existing `core-store` → `rusqlite` dependency still builds bundled SQLite with `cc`.)
  - *Limits:* Ogg framing is parsed in pure Rust (`ogg` crate), but there is no pure-Rust Opus codec mature enough to trust, so Opus decoding is a pluggable `OpusPacketDecoder`; without one, `audio/ogg` is `415` and Windows MSVC builds need no `cmake`/`libopus`. WAV downsampling uses a box filter, not a polyphase anti-alias filter. Copies of the upload inside the HTTP stack (hyper/axum buffers) are outside our zeroization; ours are wiped. If an Opus memo fails to decode part-way, captures already persisted stay and the request reports the error.

---

## 9. Pillar 7 — Permissioned PC & Phone Companions

All passive capture sensors are **OFF by default**, per-device opt-in, with visible status (`Off | Capturing | Paused`), **"Pause 1h"**, and **"Forget Last 15m / 1h"** panic controls:
- **PC Companion (`v0.2+`):** Active app/window timeline (ActivityWatch-style), opt-in browser page context (Chord-style, `UntrustedExternal`), global quick-capture hotkey, and optional RAM-only screen-change OCR with **TOCTOU-safe before-and-after blocklist checks** (hard non-disableable blocklist for password managers, private windows, OS credential prompts, 2FA, honoring `WDA_EXCLUDEFROMCAPTURE` / `kCGWindowSharingNone`) + deterministic secret/OTP/PAN scrubber before storage.
- **Phone Companion (`v0.4`, Capacitor iOS & Android):** Action-Button / lock-screen voice notes (on-device VAD + Opus offline-queued upload — never 24/7 phone WebSocket PCM streaming), OS Share Sheet, HealthKit / Health Connect, native Geofence place transitions, and **Android-only** Notification Ingest (filtering OTP/2FA & `VISIBILITY_SECRET` on-device; iOS blocks third-party notification mirroring).

---

## 10. Release Roadmap

| Release | Theme | Key Capabilities (Locally Testable First) |
|---|---|---|
| **v0.1** | **Private Brain + E2EE Remote Connect** | `core-e2ee` (Hybrid PQ + SPAKE2 + QR) + `relayd` + `EvilRelay` local test gate, encrypted SQLite FTS5 store, decoupled Privacy Engine, direct local/cloud Router with inline `AskBeforeCloud` consent, embedded PWA (`Pulse`, `Chat`, `Tasks & Memory`, `Privacy & Devices`). **100% locally testable without a phone or VPS.** |
| **v0.2** | **Always-On Ears, Pulse & PC Context** | CPU ONNX Silero VAD + Parakeet TDT/Nemotron audio, ephemeral -> consolidated memory, deduplicated Heartbeat + redacted push, PC Companion activity & quick-capture. |
| **v0.3** | **Life Context & Approval-Gated Actions** | Native IMAP/JMAP + CalDAV + SimpleFIN/CSV + Health webhook, Gated MCP Host (`<= 4` tools/turn + 1-tap Approval Queue), First-Run Web Setup Wizard. |
| **v0.4** | **Mobile Companion (iOS & Android)** | Capacitor app with native Keychain/Keystore E2EE outbox, Share Sheet, HealthKit/Health Connect, Geofencing, Action-Button Voice Notes, Android Notification Ingest. |
