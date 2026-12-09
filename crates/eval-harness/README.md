# Local AI Eval Harness & `models.json` Promotion Guide

`eval-harness` provides deterministic offline replay gates and an on-demand loopback benchmark for evaluating local models before promoting them into the bundled hardware-tier catalog ([`models.json`](../../models.json)).

## Running `eval-harness`

### 1. Deterministic Replay Gate (offline, $0)

Verifies zero privacy canary leaks, exact routing decisions, tool offers, and Zone 1+2 KV-cache prefix stability:

```bash
cargo run -p eval-harness -- replay
```

### 2. Live Local Model Benchmark (loopback only, $0)

Pull the candidate model locally yourself (the harness never downloads models automatically), then run:

```bash
cargo run -p eval-harness -- live \
  --backend ollama \
  --models <candidate-tag> \
  --reps 3
```

Reports are written to `target/eval/<timestamp>/report.{json,md}` and measure:
- Tool-call AST accuracy (`tool_ast_accuracy`)
- Promise-without-acting rate
- `pass^k` consistency across repetitions
- User-visible TTFT and server `prompt_eval` / `eval` timings

## Promoting a New Open-Weight Model into `models.json`

Hardware-tier chat models (`< 8`, `8`, `12`, `14`, `24`, `48+` GiB usable memory), vision models (`vision_tiers`), and local embedding models (`embed_models`) are defined in repo-root [`models.json`](../../models.json) and compiled into `core-router` via `include_str!` (zero runtime network calls).

To propose promoting a new open-weight release (e.g., `qwen4`, `gemma4`, `llama4`):

1. Run both `eval-harness replay` and `eval-harness live` against the candidate model on matching hardware (VRAM, or 75% of unified memory on Apple Silicon).
2. Edit only [`models.json`](../../models.json):
   - Update `updated_at` (`YYYY-MM-DD`).
   - Update the target tier's `tag`, `fallbacks`, `num_ctx`, `family`, `notes`, and `eval_verified` (`replay_cases`, `tool_ast_accuracy`, `date`).
   - Keep `tiers` and `vision_tiers` strictly ascending by `min_memory_gib` starting at `0.0`.
   - Use strictly local model tags only (any `:cloud` / `-cloud` or remote-proxy tag is rejected by `validate_local_model_tag`).
3. Verify catalog validation and resolution tests pass:
   ```bash
   cargo test -p core-router catalog
   cargo test -p core-api discovery
   ```
4. Open a small PR attaching the `eval-harness` markdown summary (`report.md`) and hardware details.
