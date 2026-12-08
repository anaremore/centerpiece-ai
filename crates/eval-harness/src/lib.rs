//! Local AI evals (Issue #73).
//!
//! - [`replay`]: deterministic, offline, $0 — synthetic turns through the whole daemon with
//!   scripted models. A **canary privacy sink** (the recording cloud model) fails the run on any
//!   `LocalOnly` / tainted leak; exact routing and tool-offer scorers; and a Zone 1+2 prompt
//!   prefix-stability ratio that catches KV-cache busters. Runs in `cargo test -p eval-harness`.
//! - [`live`]: on demand — the product's real first-round prompts replayed against a local
//!   Ollama or `llama-server` on loopback, scored for tool-call AST match, promise-without-acting,
//!   `pass^k`, user-visible TTFT and server prompt-eval / eval timings. The cloud side stays a
//!   recording fake, so a live run costs $0.
#![forbid(unsafe_code)]

mod intent_cases;
pub mod live;
pub mod replay;
pub mod report;
pub mod score;
