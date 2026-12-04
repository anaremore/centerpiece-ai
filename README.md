# Centerpiece *(Working Title)*

> A fast, local-first, privacy-by-construction **Personal AI Operating System** — single-binary Rust daemon, zero-VPS end-to-end encrypted remote access, and flexible local/cloud boundaries.

## Key Pillars
- **Zero-VPS E2EE Remote Connect:** Boot your home box, scan a QR code, and connect from web or mobile in 10 seconds via a zero-knowledge relay — using Hybrid Post-Quantum (`X25519 + ML-KEM-768`) + `ChaCha20-Poly1305` + `SPAKE2` pairing. No VPS, port forwarding, or VPN required (LAN/Tailscale fast-path supported too).
- **Encrypted On-Device Storage:** SQLCipher AES-256 encrypted SQLite + OS keyring/TPM2 key management + local secrets vault.
- **Compile-Time Privacy Boundaries:** Immutable `DomainTag` decoupled from user-configurable `DomainPolicy` (`LocalOnly | AskBeforeCloud | CloudAllowed`) and orthogonal `TrustTaint` (`TrustedUser | UntrustedExternal`), enforced via Rust's type system (`TaintedContext<T>` -> `CloudCleared<T>`) across all outbound sinks.
- **Local-First, Cloud When You Ask:** Direct Ollama / `llama-server` streaming with loopback & `:cloud` guardrails, CPU ONNX speech (Silero VAD + Parakeet TDT/Nemotron keeping GPU VRAM free for the LLM), and inline `[Keep Local]` / `[Allow Cloud Once]` consent cards.
- **Two-Tier Extensibility:** Native Rust background sync/webhooks + Gated MCP Host (`<= 4` tools/turn for local models + 1-Tap Approval Queue for write actions).
- **One-Command Rebranding:** Change the working title across the entire monorepo via [`brand.toml`](brand.toml) and [`scripts/rename.sh`](scripts/rename.sh).

## Documentation
- [Architecture Blueprint](docs/ARCHITECTURE.md)
- [Architecture Decision Records (ADRs)](docs/DECISIONS.md)
- [Software Factory Contract](AGENTS.md)
- [Active Issue Queue](factory/queue.md)
