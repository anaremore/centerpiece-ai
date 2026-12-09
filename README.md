# Centerpiece

**Your private AI assistant — running on your own computer, paired to your phone in seconds, and built to keep your personal life off someone else's servers.**

Most AI assistants ask you to hand over your emails, calendar, health, finances, and home to the cloud. Self-hosted alternatives too often ask you to spend your weekend babysitting Docker containers, VPNs, and YAML files. **Centerpiece** gives you a single, calm, fast app that runs 24/7 on your own hardware — with real, code-enforced guarantees over what stays home and what can reach the open web.

![Centerpiece desktop app controlling smart home lighting locally with an expandable privacy summary pill](docs/screenshots/01-chat-smart-home-activity.png)
*Every turn shows exactly where it ran and why — with interactive controls for your home, media, tasks, and notes right inside the conversation.*

---

## Why Centerpiece Feels Different

### 1. Private by Default — Enforced in Code, Not Promises
Your personal life — health, finances, emails, calendar, notes, smart home, photos, and PDFs — stays **100% on your machine**. When you ask a general world question, Centerpiece can seamlessly use your existing **Claude, Codex, or Gemini** subscription CLI or API key — even in the *same* conversation — with **zero bytes** of your private history attached.

### 2. Your Whole Life, Instantly Recallable
Connect your email, calendar, tasks, local bank/CSV statements, Android Health Connect data, notes and project folders, Philips Hue lights, and Spotify. Centerpiece searches across your vault by both **exact keywords and meaning** (asking about a *"Colorado trip"* finds your *"flight to Denver"*), while keeping everything encrypted on your own hardware.

### 3. Talk to It Anywhere — Desktop, Phone & Room Satellites
- **10-Second Phone Pairing:** Scan a QR code to pair the mobile app with end-to-end encryption. It talks directly over your home Wi-Fi when you're local and stays seamlessly connected away from home — no VPN or port forwarding required.
- **Desktop Spotlight (`Ctrl+Shift+Space`):** Summon Quick Chat or push-to-talk over any window, then get right back to work.
- **Built-In Local Voice & Room Mics:** Enable 1-click local speech-to-text and natural read-aloud on your CPU, or place optional **ESP32-S3** voice satellites around your home for `< 30 ms` lights and music control.

### 4. Calm & Always Under Your Control
- **Quiet Proactive Pulse:** Helpful daily insights — upcoming renewals, sleep trends, or overdue home maintenance — that you can complete or snooze in one click, without noisy notifications.
- **1-Tap Approvals & Panic Controls:** Sensitive actions always wait for your explicit approval before running, and 1-tap **Pause** and **Forget** controls are always within reach.
- **Clean-Room Web Search:** Live web citations and image collages (via Brave Search or self-hosted SearXNG) run strictly on public questions — never on your personal data.

---

## How Your Privacy Stays Protected

You never have to micromanage separate "private" and "cloud" chat windows. Every message passes through a fast, one-way local privacy pipeline on your computer before any external network socket is allowed to open:

![How Every Message Stays Private — Centerpiece Routing Flow](docs/screenshots/00-privacy-routing-flow.png)

- **Instant Local Reflexes (`< 30 ms`):** Everyday room commands like dimming lights or skipping a track happen straight over your local network without waiting on AI at all.
- **One-Way Privacy Lock:** Three local checks — an unbypassable personal-data scan, your own contacts/projects/merchants list, and a local Ollama intent check — can each lock a turn to your machine. Later steps can *add* protection, never remove it, and offline mode always fails safe to local.
- **Best of Both Worlds in One Thread:** Personal turns run locally with your encrypted vault and local tools; purely public follow-ups can tap frontier cloud models and live web search from a clean slate.

---

## See It in Action

### Private Notes & Live Web Research — Side by Side
Ask about your private travel notes on one turn (answered locally), then research museum architecture with live web sources and photos on the very next turn — without leaking your notes to the cloud.

![Hybrid local and clean-room cloud conversation with web sources and image collage](docs/screenshots/02-chat-hybrid-web-search.png)

### Calm Daily Pulse & 1-Tap Action Approvals
Review pending calendar or tool actions before they happen, and catch quiet cross-life insights across your health, finances, and tasks without notification fatigue.

![Pulse view showing a 1-tap calendar event approval alongside calm health, finance, and task insights](docs/screenshots/03-pulse-and-approvals.png)

### Self-Organizing Memory That Stays Accurate
Browse, edit, archive, or delete anything Centerpiece remembers. When preferences change over time, Centerpiece quietly flags possible contradictions side by side so you stay in charge of what's current.

![Tasks and Memory view showing side-by-side conflict resolution and Active, Outdated, and Archived filters](docs/screenshots/04-tasks-memory-conflicts.png)

### Transparent Usage & Savings — With Zero Tracking
See how much work stayed on your own GPU and instant local reflexes versus cloud subscriptions or API calls, tracked locally on your machine with zero external telemetry.

![Settings Usage view showing local token breakdown across local GPU, reflex actions, and cloud lanes](docs/screenshots/05-settings-usage.png)

### Native Mobile Companion, End-to-End Encrypted
Carry your assistant in your pocket with biometric lock, tap-to-speak voice, and rich interactive cards synced straight to your home machine.

<p align="center">
  <img src="docs/screenshots/06-mobile-chat-cards.png" alt="Mobile companion app showing local smart home dimmers and tap-to-speak composer" width="340" />
</p>

---

## Get Started

Make sure you have **Rust**, **Node.js 22+**, and [**Ollama**](https://ollama.com) running locally, then build and launch in two steps:

```sh
# 1. Build the web & pairing app
(cd apps/web && npm ci && npm run build)

# 2. Launch Centerpiece (opens http://localhost:8420 automatically, already signed in)
cargo run --release -p daemon -- serve --local-relay
```

**On Windows**, you can also build and launch the native desktop app (`Ctrl+Shift+Space` Quick Chat + background tray service) in one command:

```powershell
pwsh -File scripts/build-desktop.ps1 -Launch
```

> **Everything else lives in Settings:** Once the app opens, you can connect your accounts, download 1-click local voice, pick your privacy preset, enable Brave or SearXNG web search, connect your signed-in `claude` / `codex` / `gemini` CLI, and pair your phone via QR code directly in **Settings** — no config files required. *(For encrypted SQLCipher production builds, pass `--features sqlcipher`; run `serve --help` for headless server and SSH options.)*

---

## For Developers & Security Auditors

Centerpiece *(working title)* is open-source Rust + TypeScript software engineered around strict compile-time privacy boundaries, hybrid post-quantum end-to-end encryption, and adversarial test suites:

- **[Architecture Blueprint](docs/ARCHITECTURE.md)** — End-to-end system design, cryptography, threat boundaries, and storage layout.
- **[Architecture Decision Records](docs/DECISIONS.md)** — Detailed engineering rationale behind every subsystem.
- **[One-Command Rebranding (`brand.toml`)](brand.toml)** — Single source of truth for product name, CLI slug, bundle IDs, and domains.
- **[Software Factory Contract](AGENTS.md)** — Engineering principles, risk tiers, and cross-provider security review gates.
- **[Active Engineering Queue](factory/queue.md)** — Live roadmap, completed milestones, and active implementation specs.
