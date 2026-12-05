# Architecture Decision Records (ADRs)

Short, durable records of *why* core bets were made so future agents and contributors do not accidentally undo them.

---

## ADR-001: Single-Binary Rust Daemon + Embedded SQLite (`1 Daemon = 1 Principal`)
- **Decision:** Build the core control plane as a single static Rust binary (`centerpieced`) with embedded SQLite (SQLCipher + WAL + FTS5 + `sqlite-vec`) and embedded static PWA assets (`rust-embed`).
- **Why:** Eliminates Docker-compose sprawl (Postgres + Redis + Qdrant + Python GIL), keeps idle RAM tiny, simplifies backups to one encrypted folder, and avoids 5x multi-tenant RAG taint complexity in `v1`. Business/team scale later uses isolated per-user or per-role daemon instances.

## ADR-002: Zero-VPS E2EE Remote Connect First (`core-e2ee` + `relayd`)
- **Decision:** Ship zero-VPS remote access in `v0.1` via a stateless zero-knowledge WSS relay (`relayd`, hosted by default, swappable via `relay_url` or disableable for `lan_only`/`tailscale`), with a shared zero-IO Rust/WASM `core-e2ee` crate using Hybrid `X25519 + ML-KEM-768` + `ChaCha20-Poly1305` + `Ed25519` + `SPAKE2`.
- **Why:** Requiring a VPS or Tailscale blocks non-technical users and corporate-VPN laptops. Standard WSS on port 443 works in every browser and behind every NAT. Hybrid PQ protects against "harvest-now, decrypt-later" while staying resilient to theoretical lattice advances. Remote PWAs load from an immutable, SRI-pinned origin (never served by `relayd`).

## ADR-003: On-Device Encryption at Rest (SQLCipher + OS Keyring)
- **Decision:** Encrypt SQLite at rest with SQLCipher (AES-256, quantum-resistant) and store all API keys/connector secrets in an encrypted local vault unlocked via OS keyring / Linux TPM2 / `systemd-creds` (+ Argon2id recovery passphrase).
- **Why:** Always-on personal OS data (transcripts, finance, health, notes) is a high-value target if hardware or backups are stolen.

## ADR-004: Decoupled `DomainTag` × `DomainPolicy` × `TrustTaint`
- **Decision:** Separate immutable `DomainTag` (what data is) from user-configurable `DomainPolicy` (`LocalOnly | AskBeforeCloud | CloudAllowed`) and orthogonal `TrustTaint` (`TrustedUser | UntrustedExternal`), enforced at compile time via `TaintedContext<T>` -> `CloudCleared<T>` across all outbound sinks (cloud LLMs, push relays, cloud MCPs).
- **Why:** Users need sane, cost-protected defaults (`LocalOnly` for Audio/Health/Finance/Activity/Vision and all background loops) *and* the ability to intentionally ask a cloud model for help (`AskBeforeCloud` inline consent). Orthogonal `TrustTaint` prevents prompt injection from Screen OCR, Email, and Notifications.

## ADR-005: Direct Local Model Calls + Chord Local-Inference Guardrails
- **Decision:** Call Ollama / `llama-server` and cloud SSE endpoints directly (no multi-thousand-token coding-agent harness), verify loopback-only local URLs, reject `:cloud` passthrough tags, lock local sessions server-side in SQLite, wrap retrieved context in `<context_data>` inside `User` blocks, and place critical instructions **last**.
- **Why:** Validated empirically in Chord (Dec 2026): avoids prompt bloat, prevents silent cloud leaks, and dramatically improves 4B–32B instruction following and prompt-injection resistance.

## ADR-006: CPU ONNX Speech (Silero VAD + Parakeet TDT / Nemotron)
- **Decision:** Default local speech pipeline to CPU ONNX (`parakeet-rs` / `transcribe-rs` + Silero VAD), pause-cut at `<= 10s`, ephemeral RAM audio (never written to disk), and deterministic rule-based tidying (no LLM rewriting).
- **Why:** Runs ~6x faster than CPU Whisper, keeps GPU VRAM 100% free for the local LLM, cuts WER from 17% to ~5.4% via 10s pause segmentation, and eliminates disk-forensics liability and rewrite hallucinations.

## ADR-007: Two-Tier Plugin Boundary (Native Rust Ingest + Gated MCP)
- **Decision:** Keep cursor-driven background ingestion native in Rust (`core-connectors`) and use MCP (`core-mcp`) strictly for on-demand chat queries and Approval-Gated actions, capped at `<= 4` tools per local model turn.
- **Why:** Community MCP servers are great for long-tail integrations (`actual-budget-mcp`, `ha-mcp`), but MCP is not a stateful sync protocol and dumping 40+ tool schemas into a 9B–27B model destroys accuracy.
- **Implementation note (Issue #6b):** `core-mcp` has its own small client for `initialize`, `tools/list` and `tools/call` instead of using `rmcp`. It needs no other part of the protocol, announces no capabilities to servers, and has to bound every read, send stored arguments unchanged and never repeat a call.

## ADR-008: PWA + Capacitor Mobile Companion (Over Tauri v2 Mobile)
- **Decision:** Serve the Vite/React PWA directly for web/desktop and use Capacitor for the `v0.4` iOS/Android companion, storing device E2EE keys and offline queues in native Keychain/Keystore.
- **Why:** Capacitor provides mature, battle-tested native bridges for HealthKit, Health Connect, Share Sheet, Geofencing, and Action Button voice upload without maintaining custom Swift/Kotlin bridges *plus* mobile Rust cross-compilation. Notification Ingest is explicitly Android-only due to iOS platform restrictions.

## ADR-009: 3-Stage Anti-Noise Memory Lifecycle
- **Decision:** Route raw voice utterances and passive PC/phone captures through an Edge Gate -> short-TTL `raw_captures` / `utterances_ephemeral` staging table -> periodic local consolidation into `memories` and `tasks`.
- **Why:** Prevents raw chitchat, TV noise, and window switches from turning SQLite FTS5 / vector search into unusable transcript sludge.

## ADR-010: Centralized One-Command Rebranding (`brand.toml`)
- **Decision:** Drive all product display names, slugs, binary names, env prefixes, and bundle IDs from root `brand.toml` via `core-types/build.rs`, `/api/v1/brand`, and `scripts/rename.sh`, using neutral internal crate names (`core-*`).
- **Why:** Allows effortless renaming from the working title "Centerpiece" at any time without refactoring business logic.

## ADR-011: Consent Is a Server-Held Request, Not a Client-Held Grant
- **Decision:** When the router asks for consent, `core-api` stores the complete request (message, retrieved memories, domains, trust level) and gives the client an opaque 256-bit token. Redeeming the token runs the stored request with a grant for exactly the domains and trust level the user was asked about, in that thread. Any attempt uses the token up. `CloudConsentGrant` stays non-`Deserialize`, which `core-api` checks at compile time.
- **Why:** If the client sent the grant or the context back, a bug or injected script could widen it. Keeping the request also means that memories retrieved after the question cannot slip into what the user approved. Approved MCP calls that go to a cloud service use the same mechanism, with tokens bound to the approval. The router still applies the live policy, so a domain that became `LocalOnly` in the meantime stays local.

## ADR-012: Local Authenticated Subscription CLIs First for Cloud Models
- **Decision:** Prefer invoking the user's already-authenticated local subscription CLIs (`claude`, `codex`, `gemini`) behind `CloudCleared<T>` in locked-down, no-tools, stdin-to-stdout mode (argv-only spawn, no shell, empty scratch working directory, bounded timeout/output) as the default cloud backend in `core-router`, keeping raw API-key HTTP dispatchers as an optional advanced fallback.
- **Why:** Eliminates per-token API billing and tedious API-key provisioning for everyday users who already hold Claude/ChatGPT/Gemini subscriptions, while preserving the exact same compile-time `TaintedContext<T>` → `CloudCleared<T>` privacy gate and zero-tool isolation.
- **Implementation notes (Issue #3b, measured against Claude Code 2.1.336, Codex 0.160.1 and Gemini CLI 0.72.0 with a local mock API):**
  - Disabling tools is not enough. `claude -p --tools ""` still expands `@path` in the prompt and uploads that file, and Codex still injects `~/.codex/skills` files for `$name`. The prompt is therefore JSON-encoded with `@` and `$` written as `\u0040` and `\u0024`.
  - `codex --sandbox read-only` still lets the model run commands that can read the user's files, so its shell and other tool features are disabled one by one. That is still not enough: the metadata Codex ships for each model adds `exec`, `apply_patch` and sub-agents back, so every turn also passes its own one-model `model_catalog_json` without tools. Codex therefore always runs a named model.
  - There is no setting for extra CLI arguments or environment variables, because either could undo the lockdown.
  - A CLI failure is reported, never retried over the API-key provider, because that would spend money the user did not agree to.
  - *(Issue #7)* Using a CLI is opt-in (`daemon.cloud_cli_provider`), because merely having one installed is not a decision to send it anything. `auto` falls back to the API key only at startup, and only if one was configured.
  - *(Issue #9d)* Several accounts can be configured as `[[daemon.cloud_cli_profiles]]`, each with its own CLI directory (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`). `FailoverCloudDispatcher` moves a turn to the next profile only when the CLI reports a usage limit *before* it has shown anything, and only to another subscription profile, never to the API key. Any other failure (missing, signed out, broken) is reported as before. A turn whose answer has started is never restarted elsewhere, so the user never sees two answers. A limited profile is skipped for 5 minutes, in memory only.

## ADR-013: Hub-of-Hubs Ingestion & Local-First Recurring Scheduler
- **Decision:** Cover >90% of personal devices and services via 6 open-protocol/aggregator hubs (Scoped Webhooks/Share Sheet, Local Drop-Folder/Markdown Watcher compatible with Dropbox/iCloud/OneDrive/Syncthing, CalDAV/`.ics`, SimpleFIN, JMAP/IMAP, plus Home Assistant + OS Health buses + Gated MCP) rather than per-vendor cloud OAuth silos. Pair ingestion with a timezone/DST-safe SQLite recurring scheduler (`core-heartbeat`) supporting interval, wall-clock, one-shot, and idle triggers with laptop sleep/wake misfire policies (`coalesce_once`, `skip_if_stale`, `catch_up`) and approval-only unattended mutations.
- **Why:** Maximizes real-world device coverage with `<3,500 LoC` of maintainable Rust, avoids vendor API churn and ToS-violating scrapers, and ensures background automation behaves predictably on personal machines that sleep and run unattended.
- **Implementation note (Issue #7):** Paired devices can read schedules but not change them, because a job outlives the revocation of the device that created it. There is no API field that lets a job change something without approval.

## ADR-014: Zero-Friction Onboarding, Canonical `localhost` Passkeys & 3-Layer Vault Config
- **Decision:**
  1. **Zero-Paste Local Launch (`#launch=` + Canonical `localhost`):** Bind dual-stack `127.0.0.1` + `[::1]` on default loopback, redirect browser `GET /` to `http://localhost:<port>` (required for W3C WebAuthn / Secure Context), and auto-open `http://localhost:<port>/#launch=<60s-single-use-ticket>` on interactive boot or `<daemon> open`. The frontend scrubs `location.hash` immediately and exchanges the ticket for a 30-day `HttpOnly; SameSite=Strict; Path=/api` cookie (`__<slug>_session_<port>`) guarded by `Sec-Fetch-Site: same-origin` + `X-CP-CSRF: 1` (closing the RFC 6265 `localhost` cross-port cookie loophole). Persist `bootstrap.token` across restarts for CLI/scripts (`--rotate-token` to rotate).
  2. **3-Layer Config Precedence:** `config.toml` / env (read-only override) → Encrypted SQLite `SecretVaultStore` (live UI Wizard & Settings with zero restarts and zero loose `*_file` sprawl) → Read-only loopback auto-discovery (Ollama/LM Studio/STT + `~/.claude*`/`~/.codex*`/`~/.gemini*` profiles).
  3. **Surface-Appropriate Day-2 Auth & Recovery:** Local desktop uses `HttpOnly` session + 1-tap `webauthn-rs` `0.6` Passkeys (Windows Hello / Touch ID / YubiKey on `rp.id = "localhost"`). Remote web & `v0.4` Capacitor mobile use `core-e2ee` paired keys (wrapped in WebCrypto `AES-GCM-256` or `AfterFirstUnlockThisDeviceOnly` Keychain/Keystore so background voice/health sync works while foreground UI & approvals require biometrics). `master.key` unlocks unattended via OS Keyring / `systemd-creds` for 24/7 availability, backed by a 24-character Argon2id **Emergency Recovery Code** (`master.key.recovery`). TOTP (`totp-rs`) is optional Phase 3 step-up 2FA.
- **Implementation note (Issue #9e):** Layer 2 is one `vault_settings_v1` JSON record (settings + `completed` written together). A field pinned in `config.toml` is refused by the API (`409 managed_by_config`) rather than silently stored and ignored, so the UI and the daemon cannot disagree. Discovery never picks for the user, and model downloads happen only on an explicit click. The SimpleFIN claimer is a trait so tests need no HTTPS server; production is HTTPS-only.
- **Why:** Eliminates manual `config.toml` editing and raw token pasting while closing the `localStorage` bearer-token risk, keeping unattended 24/7 operation intact, and ensuring zero data loss if a TPM/Keychain is reset.

## ADR-015: Automatic Domain Classification Adds Taint, Never Removes It
- **Decision:** `ChatRequest.domains` is optional (Issue #12a). Without it, a deterministic lexical classifier (Layer A) and retrieval of matching stored records (Layer B, `use_memory` now on by default) decide the turn's domains. A consent question for such a turn stores the client's choice (`None`) and is answered with `domains` left out; it is compared with that choice, never with the classified domains, and any attempt still burns the token.
- **Why:** Asking the user to pick one of 11 domains per message made personal text default to `Notes` and technical questions ask for consent needlessly. Classification only ever adds domains; the router's monotonic merge and the compile-time `CloudCleared<T>` gate are unchanged, so a classifier miss can at worst send what the user typed, never a stored record, and prompt text cannot lower anything (no cue maps to `Public`). A lexical classifier was chosen over a local model for being deterministic, testable, and ~5 µs per prompt.

## ADR-016: Living System Prompts Learn Only From the User, Never Widen a Turn
- **Decision:** The OS keeps an encrypted, user-owned profile (communication style, goals per domain, pending proposals, a 50-entry undo ring; `MIGRATION_V6`). Zone 1 is compiled deterministically from `APP_NAME`, the privacy preset, coarse topology and approved style, and is byte-stable across turns. Zone 3 adds `<active_goals>` only for domains the turn already has, never for `Public`. New profile text can only be created with a non-`Deserialize`, non-`Clone` `TrustedProposalSource`, minted solely from a loopback `TrustedUser` chat or a consolidation batch that is entirely `TrustedUser`; consolidation is partitioned by `(DomainTag, TrustTaint)` for that reason. Explicit instructions in a loopback chat apply at once with an inline `[Undo]`; background inferences only ever become proposals the user answers with one tap. Profile routes are loopback-only.
- **Why:** A system prompt that learns is a persistent injection target: one poisoned email would otherwise steer every future answer. Tying creation to a compile-time witness enforces the trust rule in code, not in a prompt. Keeping goals out of the taint merge means personalization can never make a public question private (or vice versa) and never changes where a turn goes. A byte-stable Zone 1 keeps local KV-cache reuse intact. Conversation as the only input surface (no CRUD forms) matches the zero-knob product direction.
- **Undo is scoped, not blind:** an inline `[Undo]` names its `revision_id` and gets `409 revision_stale` if a newer change exists; chat "undo that" only reaches changes from the last 10 minutes. Both are checked inside the undo transaction, so a stale confirmation or a stray phrase can never roll back a change the user did not mean (review S2/S3).
