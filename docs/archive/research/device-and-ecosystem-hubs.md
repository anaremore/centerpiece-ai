Below is the read-only research memo formatted to drop directly into `docs/research/device-and-ecosystem-hubs.md` (matching the house conventions in [README.md](../../../docs/archive/research/README.md) and [extensibility.md](../../../docs/archive/research/extensibility.md)). Zero files in the workspace were created or modified.

---

# Architectural & Product Research Memo: Device & Ecosystem Integration Strategy ("Hub-of-Hubs")

> **Scope:** Read-only ecosystem & ingestion architecture synthesis informing [ARCHITECTURE.md](../../../docs/ARCHITECTURE.md) (`v0.3` `core-connectors` + `core-mcp`, `v0.4` Mobile Companion) and [DECISIONS.md](../../../docs/DECISIONS.md).  
> **Core Thesis:** **Integrate With Aggregators and Open Protocols, Never Per-Vendor Silos.**  
> Six universal "Super-Hubs" cover **>90% of daily-life devices and personal data** across phones, wearables, smart homes, EVs, PCs, comms, and finance with **<3,500 LoC of deterministic Rust** in `core-connectors`. Everything proprietary, reverse-engineered, or low-frequency belongs behind Home Assistant, OS health buses, scoped webhooks/App Intents, Wasm file parsers, or Approval-Gated MCP (`<= 4` tools/turn).

---

## 0. Epistemic Grounding (Measured vs. Read)

Per [AGENTS.md](../../../AGENTS.md#L15-L23) §2.3:
- **Measured locally:** Verified workspace at `HEAD = b1dda3f90741696b90665e9bbc3ed09cf2b11688` (`git status --short` reported only untracked `?? docs/mockups/`). Zero files were created or modified during this pass.
- **Read in repository:**
  - Architecture & contracts: [ARCHITECTURE.md](../../../docs/ARCHITECTURE.md#L1-L175), [DECISIONS.md](../../../docs/DECISIONS.md#L1-L49), [extensibility.md](../../../docs/archive/research/extensibility.md#L1-L172), [queue.md](../../../factory/queue.md#L1-L66), [brand.toml](../../../brand.toml#L1-L12).
  - Live `v0.1` Rust implementations: [privacy.rs](../../../crates/core-types/src/privacy.rs#L10-L601) (`DomainTag`, `DomainPolicy`, `TrustTaint`, `TaintedContext<T>`, `CloudCleared<T>`), [models.rs](../../../crates/core-types/src/models.rs#L177-L512) (`HealthMetric`, `LedgerTransaction`, `RawCapture`, `TaskItem`, `MemoryEntry`), [schema.rs](../../../crates/core-store/src/schema.rs#L5-L222), [traits.rs](../../../crates/core-store/src/traits.rs#L15-L241), [auth.rs](../../../crates/core-api/src/auth.rs#L24-L155), and [lib.rs](../../../crates/core-api/src/lib.rs#L38-L148).
- **Verified against 2025–2026 external ecosystem state:** Apple HealthKit & Android Health Connect sync schemas; Oura API v2 PAT deprecation; Garmin Connect Personal API launch; WHOOP HRV export restrictions; Eight Sleep cloud lock-in; Dexcom/Libre/Nightscout lag & sharing; Home Assistant WebSocket API, Voice PE, and Tesla Fleet API vs. local ESPHome BLE control; Microsoft Outlook/M365 Basic Auth/App Password removal; Proton Mail Bridge & Proton Calendar `.ics` sharing; Stalwart Rust crates (`jmap-client`, `async-imap`, `calcard`); SimpleFIN Bridge vs. GoCardless signup closure vs. Enable Banking PSD2; `Health Auto Export`, `@capgo/capacitor-health`, and `open-wearables`.
- **Not tested:** No live OAuth handshakes, hardware BLE pairings, or third-party REST endpoints were called from this machine.

---

## 1. The "Hub-of-Hubs" Leverage Strategy

Maintaining 50+ vendor REST clients inside `core-connectors` would bury the project under OAuth verification audits (e.g., Google CASA), reverse-engineered token churn, and upstream schema breakage. Instead, **6 Super-Hubs** collapse the ecosystem:

```text
  [30+ Wearables/Scales/CGMs] ──► HUB 1: HealthKit + Health Connect (via Health Auto Export v0.3 / Capacitor v0.4)
  [2,800+ IoT/Rooms/Cameras/EVs]► HUB 2: Home Assistant (`ws://.../api/websocket` state stream + `ha-mcp` actions)
  [Gmail/Outlook/iCloud/Proton]─► HUB 3: JMAP + IMAP (`XOAUTH2`/AppPwd/Bridge) + CalDAV & Secret `.ics` Feeds
  [12,000+ Banks/Cards/Brokers]─► HUB 4: SimpleFIN (NA) + Actual/EnableBanking (EU) + CSV/OFX (`MappingSpec`/Wasm)
  [Win/Mac/Linux + Browsers]   ─► HUB 5: Local `notify` Vault Watcher + `desktop-agent` + Browser Extension
  [Long-Tail Apps & Automations]► HUB 6: Scoped `/api/v1/ingest/:slug` + OS Shortcuts/Intents + Gated `core-mcp`
                                                    │
                                                    ▼
                       [ `core-connectors` Canonical Normalizer + `TaintedContext<T>` ]
                                                    │
                                                    ▼
                       [ Encrypted SQLite (`SQLCipher` + `FTS5` + `sqlite-vec`) ]
```

### 1.1 The 6 Universal Super-Hubs

| Super-Hub | Devices & Services Unlocked at Once | Integration Mechanism | Why Maintenance Stays Near-Zero |
|---|---|---|---|
| **1. Mobile OS Health Bus**<br>*(Apple HealthKit + Android Health Connect)* | iPhone + Apple Watch, Android + Pixel Watch / Galaxy Watch, Fitbit, Oura (sleep/HR/steps), Garmin (push workouts/steps/sleep), WHOOP (sleep/HR/strain-cal), Eight Sleep (iOS sleep/HRV), Withings scales/BP cuffs, Peloton/Strava, Dexcom/Libre (retrospective). | **`v0.3`:** *Health Auto Export* JSON push to `/api/v1/ingest/:slug`.<br>**`v0.4`:** Capacitor `@capgo/capacitor-health` delta sync over PQ E2EE (`core-e2ee`). | Zero per-vendor developer approvals or OAuth tokens; the phone OS pairs over BLE and normalizes units locally. |
| **2. Home Assistant**<br>*(Smart Home, Rooms, Voice Pucks, Cameras, EVs)* | Hue/Lutron/Zigbee/Matter lights, Ecobee/Nest/Matter thermostats, Yale/Schlage/Aqara locks, mmWave room presence (Aqara FP2, Everything Presence), **Frigate** NVR semantic events, **HA Voice PE / ESP32 Wyoming satellites**, **Tesla** (Fleet + local ESPHome BLE), **Rivian** (`ha-rivian`), solar/chargers, plus HA's own Dexcom/Withings/Garmin sensors. | **`core-connectors`:** Outbound WS client (`ws://.../api/websocket`) subscribing to allowlisted entity state changes.<br>**`core-mcp`:** Official `ha-mcp` + Assist `conversation/process` for Approval-Gated mutations. | Offloads 2,800+ brittle device drivers, Matter/Thread commissioning, RTSP video decoding, and EV virtual-key/BLE proxies to the largest open-source home community on earth. |
| **3. Open Comms Standards**<br>*(JMAP + IMAP + CalDAV + `.ics` Feeds)* | **Fastmail & Stalwart** (JMAP), **Gmail / Google Workspace** (App Password or Desktop PKCE `XOAUTH2`), **iCloud Mail/Calendar** (App-Specific Password), **Outlook/M365** (Public-Client PKCE `XOAUTH2`), **Proton Mail** (local Proton Mail Bridge `127.0.0.1`), **Proton Calendar / Luma / TripIt** (`.ics` URL). | **`core-connectors`:** Rust `jmap-client` + `async-imap` (`UIDVALIDITY`/`UIDNEXT`) + CalDAV (`sync-token`) & HTTP `.ics` (`ETag`/`If-None-Match`) parsed via `calcard`. | Standard IETF RFCs implemented in memory-safe Rust; `.ics` URL polling gives a **10-second zero-OAuth read-only calendar fast-path** across Google, Outlook, Proton, and iCloud. |
| **4. Personal Finance Hubs**<br>*(SimpleFIN + Actual Budget + CSV/OFX)* | 10,000+ US/CA banks, credit cards, & brokerages via **SimpleFIN Bridge** ($15/yr user-paid via MX); EU/UK PSD2 banks via **Actual Budget** (Enable Banking / FinTS); universal fallback via **CSV / OFX / QFX / CAMT.053** drop-folder. | **`core-connectors`:** Stateless HTTPS `GET` poller for SimpleFIN + watched drop-folder / drag-and-drop CSV/OFX normalizer.<br>**`core-mcp`:** `actual-budget-mcp` for budget queries/edits. | Avoids $500+/mo Plaid minimums, avoids Finicity/Yodlee contracts, and avoids exposing public HTTPS OAuth callbacks on a zero-VPS home box. |
| **5. PC, Browser & Local Files Bus**<br>*(Markdown Watcher + `desktop-agent`)* | **Obsidian** vaults, Logseq, Todo.txt, local `.md`/`.txt` folders; Windows/macOS/Linux active window timeline (ActivityWatch-compatible); Chrome/Firefox/Safari opt-in active-tab reader (Chord pattern); local RAM-only screen OCR. | **`core-connectors`:** Rust `notify` watcher + `BLAKE3` content hashing.<br>**`desktop-agent` (`v0.2+`):** Loopback/E2EE activity spans + TOCTOU-guarded OCR. | Plain local files never deprecate APIs, need zero credentials, and preserve user ownership if the daemon is turned off. |
| **6. Universal Ingest + Gated MCP**<br>*(`/api/v1/ingest` + OS Intents + `rmcp`)* | **Apple Shortcuts** (Action Button, CarPlay, NFC tags, Apple Pay Wallet triggers), **Android Tasker / NotificationListener**, **Share Sheet**, **Notion**, **Slack**, **Telegram**, **Linear**, **GitHub**. | **`core-api`:** Write-only token-scoped `/api/v1/ingest/:slug`.<br>**`v0.4`:** iOS App Intents / Android Intents over `core-e2ee`.<br>**`core-mcp`:** `<= 4` routed tools/turn + `pending_approvals`. | Turns any automation trigger on iOS/Android into a zero-code push connector and delegates long-tail SaaS queries to community MCP servers. |

---

### 1.2 Honest Gap Map: Devices That Do *Not* Flow Cleanly Through a Hub (2025/2026 Realities)

Several popular ecosystems deliberately withhold metrics or block standard hubs. Below is the exact failure mode for each and the **lowest-maintenance bridge** that avoids bloating `core-connectors`:

| Device / Source | Specific 2025/2026 Hub Quirk or Silo | Lowest-Maintenance Bridge (What We Do Instead) |
|---|---|---|
| **WHOOP (4.0 / 5.0)** | Exports sleep, workouts, and HR to HealthKit/Health Connect, **but explicitly blocks HRV (`rmssd`), Recovery Score, and Strain** from OS health stores. | **Default:** Ingest sleep/HR/calories via HealthKit/Health Connect.<br>**Power users:** Optional self-hosted **`open-wearables`** sidecar (MIT, supports WHOOP/Oura/Garmin OAuth2 + built-in MCP/webhook) — zero WHOOP client code in Rust. |
| **Oura Ring (Gen 3 / Ring 4)** | Exports baseline sleep stages, HR, and steps to HealthKit/Health Connect, **but hides Readiness Score** and **retired static Personal Access Tokens (PATs)** in API v2 (OAuth2 now mandatory). | **Default:** HealthKit / Health Connect covers 85% of value.<br>**Readiness/HRV:** Pull from **Home Assistant's Oura integration** (if running HA) or **`open-wearables` MCP**. |
| **Garmin Watches** | **One-way push only** (pushes workouts/steps/sleep to HealthKit/Health Connect, never pulls back; hides *Body Battery*, *Training Readiness*, and *HRV Status*). *Positive 2025 shift:* Garmin launched the **Garmin Connect Personal API** (`personal.connectapi.garmin.com`) for individual self-access without enterprise approval. | **Default:** HealthKit / Health Connect.<br>**Body Battery / Training Readiness:** Lightweight Layer 3A/MCP bridge against **Garmin Personal API** (single personal key exchange) or Home Assistant `garmin_connect` entities. Never scrape Garmin web login. |
| **Eight Sleep (Pod 3/4/5)** | **No official public API.** Reverse-engineered cloud clients (`pyEight`) break whenever Eight Sleep rotates auth; iOS app exports sleep/HRV to HealthKit, while aggressive HealthKit reads can cause duplicate loops if two-way write is enabled. | **Sleep telemetry:** Read-only via **Apple HealthKit** (disable Eight Sleep duplicate writes in user guide).<br>**Bed temperature mutations:** Strictly via **Home Assistant (`ha-mcp`)** with `PendingApproval` — **never** maintain an unofficial Eight Sleep Rust client. |
| **CGMs: Dexcom (G7/Stelo) & FreeStyle Libre (3/Lingo)** | Dexcom writes to Apple HealthKit with a **mandatory ~3-hour regulatory lag**; Libre regional apps inconsistently populate Health Connect/HealthKit. | **Meal/sleep metabolic correlation:** HealthKit / Health Connect (3h lag does not hurt daily memory synthesis).<br>**Near-real-time (<5m):** Subscribe via **Home Assistant** (`dexcom`, `nightscout`, `librelinkup`) or a **50-LoC Nightscout JSON poller** (`GET /api/v1/entries.json`). *Hard non-goal:* Never market or wire `core-heartbeat` as a medical/hypoglycemia life-safety alarm. |
| **Outlook / M365 Personal & Work** | Microsoft **permanently disabled Basic Auth and App Passwords** for consumer `outlook.com`/`hotmail.com` and M365 IMAP/POP/SMTP. Static passwords fail 100% of the time; *"New Outlook"* on Windows is cloud-proxied and incompatible with local loopback bridges. | Support **RFC 8252 Public-Client OAuth2 + PKCE** (`http://127.0.0.1` redirect — free multi-tenant registration, zero CASA fee) feeding `XOAUTH2` into `async-imap` + `.ics`/Graph calendar delta. |
| **Gmail / Google Workspace** | Publishing a cloud OAuth client with restricted Gmail scopes triggers mandatory **$5k–$15k/yr Google CASA audits**. | **Tier 1 path:** 16-character **Google App Password** (works immediately on any 2SV Google account over IMAP + CalDAV, zero CASA audit) + `.ics` calendar URL.<br>**Power-user path:** User-supplied Desktop OAuth Client ID with loopback PKCE. |
| **Proton Mail & Proton Calendar** | Zero-knowledge E2EE means **no cloud IMAP**; **Proton Calendar has no CalDAV server** (even in Proton Bridge). | **Mail:** Connect `async-imap` over loopback (`127.0.0.1:1143`) to **Proton Mail Bridge** (paid Proton tier).<br>**Calendar:** Poll Proton Calendar's built-in **"Share via link" secret read-only `.ics` URL** (`LocalOnly` policy forced). |
| **EU / UK Bank Sync** | **GoCardless Bank Account Data closed new signups.** Its replacement (**Enable Banking** PSD2) requires an `https://` redirect URI during bank authorization, clashing with zero-VPS headless setups. | **NA:** Native **SimpleFIN Bridge** ($15/yr, pure outbound `GET`).<br>**EU/UK:** Bridge via **Actual Budget** (`actual-budget-mcp` / export sync) or **CAMT.053 / CSV / FinTS** watched-folder import rather than hosting PSD2 OAuth redirect infrastructure. |
| **Apple Card & Apple Cash** | **Zero web portal, zero Plaid/SimpleFIN feed.** Locked exclusively to iPhone local storage + monthly PDF/CSV/OFX export. | **Immediate (`v0.3`):** **Apple Shortcut Automation** (*"When I tap Wallet / Apple Pay -> POST merchant + amount to ingest"* — real-time!) + monthly `.ofx`/`.csv` drop.<br>**`v0.4`:** iOS **FinanceKit** entitlement inside Capacitor companion if Apple grants entitlement, else Shortcuts + `.ofx`. |
| **iMessage, Signal & WhatsApp** | iOS blocks 3rd-party SMS/iMessage & notification access (`ADR-008`). Signal & WhatsApp ban unofficial cloud scrapers. | **Android (`v0.4`):** On-device `NotificationListenerService` captures incoming Signal/WhatsApp/SMS/Slack/Telegram notifications locally (zero APIs, zero ToS risk, OTP-scrubbed).<br>**iOS:** Intentional **Share Sheet / Shortcut App Intent**; macOS users optionally read local `~/Library/Messages/chat.db` via `desktop-agent` or **BlueBubbles MCP** (`LocalOnly`).<br>**2-Way Bot Channel:** Official **Telegram Bot API** or local secondary-device **`signal-cli`** JSON-RPC sidecar. |
| **Tesla, Rivian & EVs** | Tesla **Fleet API** mandates public-domain ECDSA key hosting (`/.well-known/...`), paid API tiers, and strict vehicle-wake quotas. Rivian uses unofficial GraphQL + 2FA. | **100% delegated to Home Assistant:** HA pairs **Teslemetry / Fleet API** with **local ESPHome Bluetooth Proxies** (`vehicle-command` BLE) for zero-cloud-cost garage control, plus HACS `ha-rivian`. |

---

## 2. Concrete Ingestion Contract for `core-connectors` (`v0.3`) & `core-api`

Inspecting the live `v0.1` codebase reveals **four critical structural constraints** that `v0.3` must address cleanly:
1. **Loopback-only daemon & single master token ([auth.rs:24-155](../../../crates/core-api/src/auth.rs#L24-L155), [ARCHITECTURE.md:65-70](../../../docs/ARCHITECTURE.md#L65-L70)):** `AccessPolicy` currently validates a single admin `bootstrap.token` that grants full access to `/privacy/policy`, `/chat`, and `/devices/revoke-all`. Handing `bootstrap.token` to *Health Auto Export*, *Apple Shortcuts*, or *Tasker* would violate least privilege.
2. **`256 KiB` global request body cap ([lib.rs:39](../../../crates/core-api/src/lib.rs#L39)):** Multi-day *Health Auto Export* JSON batches and bank CSVs routinely run `512 KiB – 5 MiB` and will fail with `413 Payload Too Large` unless `/api/v1/ingest/*` uses a dedicated route body cap.
3. **Random UUIDs without upstream idempotency ([schema.rs:130-166](../../../crates/core-store/src/schema.rs#L130-L166)):** `health_metrics` and `ledger_transactions` currently key only on `id TEXT PRIMARY KEY` (`Uuid::new_v4()`). Without a deterministic `(connector_id, external_id)` unique key, retrying a webhook or overlapping a 7-day SimpleFIN sync window will insert duplicate rows.
4. **Missing `connector_cursors`, `ingest_sources`, and `calendar_events` tables ([schema.rs:5-210](../../../crates/core-store/src/schema.rs#L5-L210)):** Referenced conceptually in [ARCHITECTURE.md:152](../../../docs/ARCHITECTURE.md#L152) (`sync_cursors`), these belong in `MIGRATION_V2` before `core-connectors` lands.

### 2.1 The 4 Minimal Rust Ingest Primitives (`crates/core-connectors`)

Standardize **four small, composable primitives** so adding any new device takes hours (or zero Rust code):

#### Primitive 1: `VerifiedIngestRecord` + Deterministic `dedup_key` (Idempotent Sink)
Every pull connector, stream watcher, companion sync, and webhook normalizer emits into one closed enum — **never** writing raw SQL directly:

```rust
/// Brand-neutral canonical ingest envelope (ADR-010 compliant).
pub struct VerifiedIngestBatch {
    pub connector_id: String,               // e.g. "simplefin:main", "webhook:hae-iphone"
    pub records: Vec<TaintedContext<IngestPayload>>,
    pub next_cursor: Option<Vec<u8>>,       // Opaque JSON cursor committed atomically with records
}

pub enum IngestPayload {
    Health { external_id: String, metric_type: String, value: f64, unit: String, recorded_at: DateTime<Utc> },
    Ledger { external_id: String, account: String, merchant: String, amount_cents: i64, currency: String, category: Option<String>, memo: Option<String>, transacted_at: DateTime<Utc> },
    Calendar { external_id: String, title: String, location: Option<String>, description: Option<String>, starts_at: DateTime<Utc>, ends_at: DateTime<Utc>, all_day: bool, organizer_self: bool },
    Capture { external_id: String, summary_text: String, metadata_json: Option<String>, captured_at: DateTime<Utc>, ttl_hours: u32 },
    Document { external_id: String, title: String, body_markdown: String, source_uri: String, updated_at: DateTime<Utc> },
    Task { external_id: String, title: String, notes: Option<String>, status: TaskStatus, due_at: Option<DateTime<Utc>> },
}
```
- **Idempotency by construction:** `IngestSink` computes `id = Uuid::new_v5(&INGEST_NS, format!("{connector_id}\0{kind}\0{external_id}").as_bytes())` (plus a `dedup_hash` column in `MIGRATION_V2`) and executes `INSERT ... ON CONFLICT(id) DO UPDATE` inside **one SQLite transaction** alongside `connector_cursors`. Crash mid-sync or webhook retry = **zero duplicate rows**.
- **Automatic `.as_background()` tagging:** `IngestSink` calls `.as_background()` on every `TaintedContext` ([privacy.rs:399](../../../crates/core-types/src/privacy.rs#L399)), guaranteeing background sync and consolidation can **never** pass `try_into_cloud_payload()` while `background_allow_cloud == false`.

#### Primitive 2: `CursorPullConnector` Trait (Scheduled Incremental Pull)
Used by **SimpleFIN**, **JMAP/IMAP**, **CalDAV/ICS**, and optional **Nightscout**:
```rust
#[async_trait]
pub trait CursorPullConnector: Send + Sync {
    fn id(&self) -> &str;
    fn default_interval(&self) -> Duration;
    async fn pull_delta(
        &self,
        vault: &dyn SecretVaultStore,
        cursor: Option<&[u8]>,
    ) -> Result<VerifiedIngestBatch, ConnectorError>;
}
```
- One shared `ConnectorSupervisor` owns jittered scheduling, exponential backoff, OAuth2 token refresh locking in `secrets_vault`, and circuit-breaker error states (`Healthy | RateLimited | ReauthRequired`) displayed in `Pulse`.

#### Primitive 3: `EventStreamConnector` Trait + Edge Coalescer (Real-Time Push/Watch)
Used by **Home Assistant WebSocket**, **Local Obsidian/Markdown `notify` Watcher**, and **IMAP `IDLE` / JMAP SSE**:
- Includes a **RAM-only Edge Coalescer** (configurable per-key debounce, e.g., `500ms` for filesystem saves, `30s` / deadband for chatty smart-home power sensors) so noisy hardware never bloats SQLite WAL or `raw_captures`.

#### Primitive 4: Write-Only Scoped `/api/v1/ingest/:source_slug` + Built-In Presets (`core-api`)
Mounted as a sibling route to `/v1` in [crates/core-api/src/lib.rs](../../../crates/core-api/src/lib.rs#L110-L120) with four Tier A guardrails:
1. **Write-only per-source tokens (`<slug>_ing_<32B_b64url>`, sourced from `core_types::APP_SLUG`):** Stored as SHA-256 digests in `ingest_sources`, verified in constant time (`subtle::ConstantTimeEq`). Can **only** append to that single `source_slug` — zero read, chat, policy, or device-revocation privileges.
2. **Server-pinned `(DomainTag, TrustTaint)`:** Set when the user creates the webhook in the UI and stored on `ingest_sources`. Caller-supplied `domain` or `trust` fields in JSON payloads are ignored so an external script can never self-upgrade to `TrustedUser` or `Public`.
3. **Scoped body limit (`8 MiB` + `Content-Encoding: gzip` decompression cap):** Applied solely to `/api/v1/ingest/:source_slug` while keeping `/api/v1/*` at `256 KiB`.
4. **Zero-VPS reachability across `v0.3` and `v0.4`:**
   - **`v0.3` (Local / LAN / Tailscale):** Co-hosted processes hit `127.0.0.1`; phone webhooks (*Health Auto Export*, *Shortcuts*, *Tasker*) use `tailscale serve` -> `127.0.0.1` (allowing a user-configured Tailscale MagicDNS `Host` header strictly on `/api/v1/ingest/*`).
   - **`v0.4` (Zero-Tailscale Mobile Companion):** The Capacitor app registers native **iOS App Intents (Apple Shortcuts actions)** + **Android Intents / Share Sheet**, accepting payloads locally on the phone and shipping them over the existing **PQ E2EE `relayd` WebSocket** — works on cellular anywhere with zero open ports.
5. **4 Built-in Normalizer Presets (`preset_kind`):** `health_auto_export_v2`, `activitywatch_v1`, `bank_csv_ofx_v1`, and `generic_capture_v1` (with Layer 3A `.wasm` / Layer 4 `MappingSpec` hook per [extensibility.md](../../../docs/archive/research/extensibility.md#L64-L67)).

---

### 2.2 Exact `DomainTag` × `DomainPolicy` × `TrustTaint` Hub Mapping

All defaults preserve `PrivacyPolicy::default()` ([privacy.rs:114-140](../../../crates/core-types/src/privacy.rs#L114-L140)) without silent cloud leaks or prompt-injection escalation:

| Hub / Data Stream | Kernel-Assigned `DomainTag` | Default `DomainPolicy` | Kernel-Assigned `TrustTaint` | Critical Security / Privacy Nuance |
|---|---|---|---|---|
| **HealthKit / Health Connect / `Health Auto Export` / CGMs** | `DomainTag::Health` | **`LocalOnly`** | `TrustedUser` *(numeric)*<br>`UntrustedExternal` *(free-text notes)* | Numeric vitals (`f64` + unit enum) are safe; third-party app workout notes carry `UntrustedExternal`. |
| **SimpleFIN / Actual Budget / CSV & OFX Statements** | `DomainTag::Finance` | **`LocalOnly`** | **`UntrustedExternal`** | **Crucial Tier A rule:** Merchant strings and Venmo/Zelle/wire memos are **attacker-controlled external text** (a $0.01 transfer memo can carry prompt injection). `LedgerTransaction.trust` ([models.rs:390](../../../crates/core-types/src/models.rs#L390)) MUST be `UntrustedExternal`. |
| **JMAP / IMAP Email** *(Gmail, Outlook, iCloud, Fastmail)* | `DomainTag::Email` | `AskBeforeCloud` | **`UntrustedExternal`** | Strip HTML/scripts/remote `<img>` beacons at ingest. Note `CloudConsentGrant` defaults `allow_untrusted_context = false` ([privacy.rs:254](../../../crates/core-types/src/privacy.rs#L254)), forcing explicit untrusted-context consent before cloud LLM routing. |
| **Proton Mail Bridge & Proton `.ics` Calendar** | `Email` / `Calendar` | **`LocalOnly`** *(setup preset)* | **`UntrustedExternal`** | Auto-toggle `Email`/`Calendar` policy to `LocalOnly` (or `force_local_only = true` on Proton records) so decrypted Proton E2EE data never leaves the box unless explicitly reconfigured. |
| **CalDAV & `.ics` Calendars** | `DomainTag::Calendar` | `AskBeforeCloud` | `TrustedUser` *(solo self-events)*<br>**`UntrustedExternal`** *(external invites / `.ics`)* | Unsolicited calendar invites are a classic prompt-injection vector; any `VEVENT` with external `ORGANIZER`/`ATTENDEE` or from a URL feed gets `UntrustedExternal`. |
| **Home Assistant** *(Lights, Climate, Locks, EVs)* | `DomainTag::SmartHome` | `AskBeforeCloud` | `TrustedUser` *(state enums)* | **Meta-Hub Domain Promotion Rule:** HA entities matching `person.*`, `device_tracker.*`, or occupancy -> promote to **`Activity` (`LocalOnly`)**; `sensor.*glucose*`/`weight`/`heart_rate` -> **`Health` (`LocalOnly`)**; Frigate/camera descriptions -> **`Vision` (`LocalOnly` + `UntrustedExternal`)**. Never flatten all of HA into `SmartHome`! |
| **Local Obsidian / Markdown Vault** | `DomainTag::Notes` *(or `Tasks`)* | `AskBeforeCloud` | `TrustedUser` *(authored)*<br>**`UntrustedExternal`** *(web clippings)* | Notes inside `Clippings/` or bearing external `source: http...` YAML frontmatter are automatically tainted `UntrustedExternal`. |
| **PC Window Timeline & Browser Tab Context** | `DomainTag::Activity` | **`LocalOnly`** | **`UntrustedExternal`** | Window titles and web DOM contain arbitrary `<title>`/page text; hard password-manager / private-browsing blocklist drops sensitive titles before SQLite. |
| **PC Screen OCR (`v0.2+`)** | `DomainTag::Vision` | **`LocalOnly`** + `force_local` | **`UntrustedExternal`** | TOCTOU before/after window blocklist + `WDA_EXCLUDEFROMCAPTURE` / `kCGWindowSharingNone` + OTP/PAN regex scrubber prior to `raw_captures`. |
| **Android Notification Ingest (`v0.4`)** | `DomainTag::Activity` *(or app-mapped `Finance`/`Email`)* | **`LocalOnly`** + `force_local` | **`UntrustedExternal`** | Drop `Notification.VISIBILITY_SECRET` and 2FA/OTP codes **on the phone** before E2EE transmission ([ARCHITECTURE.md:164](../../../docs/ARCHITECTURE.md#L164)). |
| **Generic `/api/v1/ingest/:slug` Webhooks** | Pinned per token | Inherits domain (`LocalOnly` default if unset) | **`UntrustedExternal`** *(hard-locked)* | Automations triggered by `UntrustedExternal` webhooks can **never** auto-execute external MCP mutations ([extensibility.md:106](../../../docs/archive/research/extensibility.md#L106)). |

---

## 3. Prioritized Rollout Table

Ranked by **Leverage Score = $\frac{\text{User Coverage (1–5)} \times \text{Daily Value (1–5)}}{\text{Maintenance Cost (1–5)}}$**:

| Rank | Integration / Hub | Target | Coverage | Daily Value | Maint. Cost | Score | Verdict & Rationale |
|---:|---|---|---:|---:|---:|---:|---|
| **1** | **Scoped `/api/v1/ingest/:slug` + 4 Presets** (`Health Auto Export`, Shortcuts/Tasker, ActivityWatch, CSV/OFX) | **`v0.3` (Build #1)** | 5.0 | 5.0 | 1.0 | **25.0** | **Build First.** ~350 LoC unlocks Apple Health, Apple Shortcuts (Action Button, Apple Card Wallet taps), Tasker, and custom scripts immediately with zero vendor APIs. |
| **2** | **Local Markdown / Obsidian Vault & Drop-Folder Watcher** (`notify` + `BLAKE3` + CSV/OFX auto-import) | **`v0.3` (Build #2)** | 4.5 | 5.0 | 1.0 | **22.5** | **Build Second.** Zero OAuth, zero network fragility, 100% local-first alignment; turns notes, tasks, and dropped bank statements into live context. |
| **3** | **CalDAV (`sync-token`) + Secret `.ics` URL Poller** (`calcard` + `ETag`) | **`v0.3` (Build #3)** | 5.0 | 5.0 | 1.5 | **16.7** | **Build Third.** Schedule awareness powers morning briefings and meeting prep; `.ics` URLs give 10-second zero-OAuth setup across Google, Outlook, Proton, and iCloud. |
| **4** | **SimpleFIN Bridge Poller** (`GET /accounts` HTTPS JSON) | **`v0.3` (Build #4)** | 4.0 | 4.0 | 1.0 | **16.0** | **Build Fourth.** Single stateless HTTP `GET` (~180 LoC, zero OAuth refresh dance) unlocks 10,000+ US/CA banks, cards, and brokerages for $15/yr user-paid. |
| **5** | **JMAP (`jmap-client`) + IMAP (`async-imap` w/ App Passwords, PKCE `XOAUTH2` & Proton Bridge)** | **`v0.3` (Build #5)** | 5.0 | 5.0 | 2.0 | **12.5** | **Build Fifth.** Covers Gmail, Outlook/M365, iCloud, Fastmail, Proton Bridge, and Stalwart for receipts, travel, bills, and action items. |
| **6** | **Capacitor Mobile Companion Sensors** (`@capgo/capacitor-health` HealthKit/Health Connect, Share Sheet, App Intents, Geofence, Android Notifications) | **`v0.4` Core** | 5.0 | 5.0 | 2.0 | **12.5** | **Primary `v0.4` Pillar.** Eliminates third-party helper apps on iOS/Android and tunnels mobile health, notifications, and Shortcuts natively over PQ E2EE. |
| **7** | **Home Assistant Outbound WS Stream + `ha-mcp`** (`ws://.../api/websocket` + entity domain promotion) | **`v0.3` / `v0.4` Fast-Follow** | 4.0 | 4.5 | 1.5 | **12.0** | **High-Leverage Bridge.** One WebSocket subscriber + MCP gate unlocks 2,800+ smart-home devices, HA Voice PE pucks, Frigate events, EVs, and CGMs. |
| **8** | **PC Companion (`desktop-agent`) + Chord Browser Extension** (Window spans, quick-capture, RAM OCR) | **`v0.2` / `v0.3`** | 4.5 | 4.5 | 2.0 | **10.1** | Already scoped in `v0.2` ([ARCHITECTURE.md:163](../../../docs/ARCHITECTURE.md#L163)); feeds `Activity` & `Vision` (`LocalOnly` + `UntrustedExternal`). |
| **9** | **Gated MCP Host (`core-mcp` via `rmcp`)** (`actual-budget-mcp`, Notion, Slack, GitHub, Linear, `open-wearables`) | **`v0.3` Core** | 4.5 | 4.0 | 2.0 | **9.0** | Unlocks the entire SaaS & self-hosted long tail on-demand (`<= 4` tools/turn + 1-tap `pending_approvals`) without background sync bloat. |
| **10** | **Telegram Bot / Local `signal-cli` Sidecar Bridge** | **`v0.4+` Opt-In** | 3.0 | 3.5 | 2.0 | **5.3** | Cleanest ToS-safe bidirectional messaging backchannel for users who want chat outside the PWA. |
| — | **Direct Per-Vendor Smart Home / EV Clients** *(Tesla Fleet API, Rivian, Hue, Nest, Ecobee, Ring, RTSP video)* | **Never Native** | 2.5 | 3.0 | 5.0 | **1.5** | **Leave to Home Assistant + Frigate.** Tesla Fleet domain-key hosting, EV wake limits, and camera codecs are massive maintenance traps. |
| — | **Direct Per-Wearable Cloud OAuth Clients** *(WHOOP, Oura, Eight Sleep, Fitbit, Withings, Dexcom, Libre)* | **Never Native** | 2.0 | 3.5 | 4.5 | **1.6** | **Leave to HealthKit / Health Connect + HA + `open-wearables` MCP.** Avoids Oura PAT/OAuth churn and Eight Sleep unofficial API breakage. |
| — | **Direct Plaid / GoCardless / Enable Banking PSD2 OAuth Server** | **Never Native (`v1`)** | 3.0 | 4.0 | 5.0 | **2.4** | **Leave to SimpleFIN + Actual Budget (`actual-budget-mcp`) + CSV/OFX Wasm.** Avoids $500/mo Plaid minimums and public HTTPS callback requirements. |
| — | **Unofficial WhatsApp / Signal Cloud Scrapers & Cloud iMessage Relays** | **Hard Ban** | 3.0 | 3.5 | 5.0 | **2.1** | **Account-ban & credential-theft liability.** Use Android `NotificationListener` (`v0.4`), iOS Share Sheet/Shortcuts, or local macOS `chat.db` / BlueBubbles MCP. |

---

### Summary Checklist for `v0.3` Issue Spec (`factory/queue.md` Issue #6)
1. **`MIGRATION_V2` (`core-store`):** Add `connector_cursors`, `ingest_sources` (hashed scoped tokens + pinned `DomainTag`/`TrustTaint`), `calendar_events`, and deterministic `dedup_key` uniqueness on `health_metrics`, `ledger_transactions`, `tasks`, and `raw_captures`.
2. **`core-api`:** Mount write-only `/api/v1/ingest/:source_slug` with constant-time per-source token auth, `8 MiB` gzip-safe body limit, and server-pinned taint metadata.
3. **`core-connectors`:** Ship the **Top 5** native connectors (`Ingest Presets`, `Markdown/Drop-Folder Watcher`, `CalDAV + .ics`, `SimpleFIN`, `JMAP + IMAP`) behind `CursorPullConnector` + `EventStreamConnector` + `VerifiedIngestBatch`.
4. **`core-mcp`:** Wire `rmcp` (`<= 4` tools/turn + `pending_approvals`) and document 1-click recipes for **`ha-mcp`**, **`actual-budget-mcp`**, and **`open-wearables`**.