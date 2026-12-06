# Research Memos — Index & Maintenance Rules

Durable, deep-dive design memos that inform `docs/ARCHITECTURE.md` and `docs/DECISIONS.md`.

## When to Reference & Update

| Memo | Must Be Read Before Working On | When to Update |
|---|---|---|
| [extensibility.md](extensibility.md) | `core-store` (`v1_*` views & hooks), `core-router` (structured `JsonSchema` output), `core-mcp` (tool gatekeeper & approvals), `apps/web` (reusable UI primitives & CSP), `v0.5` generative views & Wasm sandboxes | Whenever we change the 4-layer plugin/extension boundary, add a new declarative spec version (`surface.v1`, `blueprint.v1`), or change MCP/Wasm sandboxing rules |
| [local-inference-and-post-training.md](local-inference-and-post-training.md) | `core-router` (3-Zone Prefix-Stable Sandwich, `id_slot`, `cache_prompt`), `core-store` (`pending_approvals` proposed vs. final args, CPU ONNX embeddings), `deploy/systemd/llama-server.service`, `cpctl eval`, and future LoRA/post-training | Whenever local inference flags, hardware-tier presets (8/12/24 GB / Apple Silicon), eval suites, or base model recommendations change |
| [ui-ux-and-performance.md](ui-ux-and-performance.md) | `apps/web` (design tokens, SSE `StreamStore`, SWR/optimistic hooks, virtualized `DataTable`/`Timeline`, `Cmd+K` palette, mobile bottom sheets) and `docs/mockups/` | Whenever we update the visual design system, privacy visual language, mobile navigation shell, or frontend bundle/frame-time budgets |
| [device-and-ecosystem-hubs.md](device-and-ecosystem-hubs.md) | `core-connectors` (`v0.3`), `core-api` (`/api/v1/ingest/:source_slug`), `core-store` (`MIGRATION_V2` cursors/dedup), `core-mcp` recipes, and `v0.4` Capacitor mobile sensors | Whenever we add a new Hub-of-Hubs connector, ingest preset, or update wearable/smart-home/comms/finance ecosystem guidance |

## Operating Rule
- **Before implementing** a feature in a mapped crate/milestone, read the relevant memo so you don't violate a downstream invariant.
- **When reality changes** (measured benchmark contradicts an assumption, or a decision is superseded), update the memo's status/tables and record the final decision in [docs/DECISIONS.md](../../DECISIONS.md).
