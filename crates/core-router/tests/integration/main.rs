//! Every integration test of this crate in one binary, so that it is linked once instead of
//! once per file (Issue #36). Each module is one former `tests/*.rs` file, unchanged apart
//! from its imports. Tests that change the process environment keep their own binaries.

#[path = "../support/mod.rs"]
mod support;

mod attachments;
mod hybrid_routing;
mod living_prompts;
mod local_models;
mod ollama_native;
mod reasoning_effort;
mod router_integration;
mod spaces;
mod subscription_cli;
mod tool_promise;
mod usage_ledger;
