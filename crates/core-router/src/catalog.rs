//! Bundled, `eval-harness`-gated local hardware-tier model catalog (`models.json`, Issue #111).
//!
//! Single source of truth for hardware-sized local chat recommendations, Ollama `num_ctx` sizing,
//! vision model tiers, and preferred local embedding models. Embedded at compile time via
//! `include_str!` and parsed once into a [`OnceLock`] singleton — zero runtime network calls and
//! zero automatic downloads.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{validate_local_model_tag, DEFAULT_OLLAMA_NUM_CTX, OLLAMA_NUM_CTX_RANGE};

/// Supported `models.json` schema version.
pub const CATALOG_VERSION: u32 = 1;

const BUNDLED_MODELS_JSON: &str = include_str!("../../../models.json");

static BUNDLED_CATALOG: OnceLock<ModelCatalog> = OnceLock::new();

/// Errors returned when parsing or validating a `models.json` catalog.
#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("failed to parse model catalog JSON: {0}")]
    Parse(#[from] serde_json::Error),

    #[error("unsupported model catalog version {found} (expected {expected})")]
    UnsupportedVersion { found: u32, expected: u32 },

    #[error("invalid model catalog field '{field}': {reason}")]
    InvalidField { field: String, reason: String },

    #[error("rejected non-local or malformed model tag in '{field}': {model}")]
    InvalidModelTag { field: String, model: String },
}

/// Verification metadata recorded from `eval-harness` runs for a catalog entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalVerified {
    /// Number of `eval-harness` replay/live cases verified for this entry (`0` = initial baseline).
    pub replay_cases: u32,
    /// Measured tool-call AST accuracy in `0.0..=1.0`, or `None` when not applicable / baseline.
    pub tool_ast_accuracy: Option<f64>,
    /// ISO-8601 calendar date (`YYYY-MM-DD`) of verification or baseline migration.
    pub date: String,
}

/// One hardware-memory tier for local chat models.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatTierEntry {
    /// Primary recommended local Ollama tag for this tier.
    pub tag: String,
    /// Ordered fallback local Ollama tags for this tier (best first).
    #[serde(default)]
    pub fallbacks: Vec<String>,
    /// Minimum usable model memory in GiB (dedicated VRAM, or 75% of unified memory).
    pub min_memory_gib: f64,
    /// Recommended constant Ollama `options.num_ctx` for this tier.
    pub num_ctx: u32,
    /// Model family identifier (e.g. `"qwen3"`, `"qwen2.5"`).
    pub family: String,
    /// Human-readable hardware & footprint notes.
    pub notes: String,
    /// `eval-harness` verification record.
    pub eval_verified: EvalVerified,
}

/// One catalog entry for a local vision tier or preferred embedding model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogModelEntry {
    /// Local Ollama model tag (e.g. `"qwen2.5vl:7b"`, `"gemma3:4b"`, `"nomic-embed-text"`).
    pub tag: String,
    /// Minimum usable model memory in GiB (`0.0` for default / CPU-pinned models).
    pub min_memory_gib: f64,
    /// Model family identifier.
    pub family: String,
    /// Human-readable hardware & usage notes.
    pub notes: String,
    /// `eval-harness` verification record.
    pub eval_verified: EvalVerified,
}

/// Versioned, validated catalog of local chat, vision, and embedding models (`models.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCatalog {
    pub catalog_version: u32,
    pub updated_at: String,
    /// Ordered chat tags recommended when hardware memory could not be probed.
    pub unknown_hardware_tags: Vec<String>,
    /// Chat hardware tiers sorted strictly ascending by `min_memory_gib` (starting at `0.0`).
    pub tiers: Vec<ChatTierEntry>,
    /// Vision hardware tiers sorted strictly ascending by `min_memory_gib` (starting at `0.0`).
    pub vision_tiers: Vec<CatalogModelEntry>,
    /// Preferred local embedding models in priority order (best first).
    pub embed_models: Vec<CatalogModelEntry>,
}

/// Returns the bundled, validated hardware-tier model catalog (`models.json`), parsed once on
/// first access. Makes zero network calls and triggers zero downloads.
#[must_use]
pub fn model_catalog() -> &'static ModelCatalog {
    BUNDLED_CATALOG.get_or_init(|| {
        ModelCatalog::from_json_str(BUNDLED_MODELS_JSON)
            .expect("bundled models.json must satisfy catalog schema and validation invariants")
    })
}

/// Default VRAM-safe local vision model tag from the bundled catalog (used when hardware memory is
/// unknown or below the first vision upgrade threshold).
#[must_use]
pub fn default_recommended_vision_model() -> &'static str {
    model_catalog().default_vision_model()
}

impl ModelCatalog {
    /// Parses and strictly validates a `models.json` document.
    ///
    /// Enforces:
    /// - `catalog_version == CATALOG_VERSION` and `#[serde(deny_unknown_fields)]`;
    /// - valid ISO-8601 `YYYY-MM-DD` dates;
    /// - every tag (chat, fallback, unknown-hardware, vision, embed) passes
    ///   [`validate_local_model_tag`] with no surrounding whitespace (zero `:cloud` tags);
    /// - strictly monotonic `min_memory_gib` starting at `0.0` for `tiers` and `vision_tiers`,
    ///   and non-decreasing `>= 0.0` for `embed_models`;
    /// - non-empty `family`, `notes`, and lists, valid `num_ctx`, and `tool_ast_accuracy` in
    ///   `0.0..=1.0` when present.
    pub fn from_json_str(raw: &str) -> Result<Self, CatalogError> {
        let catalog: Self = serde_json::from_str(raw)?;
        catalog.validate()?;
        Ok(catalog)
    }

    /// Validates all structural, monotonicity, and local-only tag invariants.
    pub fn validate(&self) -> Result<(), CatalogError> {
        if self.catalog_version != CATALOG_VERSION {
            return Err(CatalogError::UnsupportedVersion {
                found: self.catalog_version,
                expected: CATALOG_VERSION,
            });
        }
        validate_iso_date("updated_at", &self.updated_at)?;

        if self.unknown_hardware_tags.is_empty() {
            return Err(invalid("unknown_hardware_tags", "must contain at least one tag"));
        }
        let mut seen_unknown = BTreeSet::new();
        for (idx, tag) in self.unknown_hardware_tags.iter().enumerate() {
            let field = format!("unknown_hardware_tags[{idx}]");
            validate_exact_local_tag(&field, tag)?;
            if !seen_unknown.insert(tag.as_str()) {
                return Err(invalid(&field, "duplicate model tag"));
            }
        }

        if self.tiers.is_empty() {
            return Err(invalid("tiers", "must contain at least one hardware tier"));
        }
        let mut prev_chat_gib: Option<f64> = None;
        for (idx, tier) in self.tiers.iter().enumerate() {
            let prefix = format!("tiers[{idx}]");
            validate_exact_local_tag(&format!("{prefix}.tag"), &tier.tag)?;
            let mut seen_tier_tags = BTreeSet::from([tier.tag.as_str()]);
            for (fb_idx, fb) in tier.fallbacks.iter().enumerate() {
                let fb_field = format!("{prefix}.fallbacks[{fb_idx}]");
                validate_exact_local_tag(&fb_field, fb)?;
                if !seen_tier_tags.insert(fb.as_str()) {
                    return Err(invalid(&fb_field, "duplicate tag within tier"));
                }
            }
            validate_strict_monotonic_gib(
                &format!("{prefix}.min_memory_gib"),
                tier.min_memory_gib,
                prev_chat_gib,
            )?;
            prev_chat_gib = Some(tier.min_memory_gib);
            if !OLLAMA_NUM_CTX_RANGE.contains(&tier.num_ctx) {
                return Err(invalid(
                    &format!("{prefix}.num_ctx"),
                    format!(
                        "must be within {}..={}",
                        OLLAMA_NUM_CTX_RANGE.start(),
                        OLLAMA_NUM_CTX_RANGE.end()
                    ),
                ));
            }
            validate_non_empty_text(&format!("{prefix}.family"), &tier.family)?;
            validate_non_empty_text(&format!("{prefix}.notes"), &tier.notes)?;
            validate_eval_verified(&format!("{prefix}.eval_verified"), &tier.eval_verified)?;
        }

        if self.vision_tiers.is_empty() {
            return Err(invalid(
                "vision_tiers",
                "must contain at least one vision tier",
            ));
        }
        let mut prev_vision_gib: Option<f64> = None;
        for (idx, entry) in self.vision_tiers.iter().enumerate() {
            let prefix = format!("vision_tiers[{idx}]");
            validate_exact_local_tag(&format!("{prefix}.tag"), &entry.tag)?;
            validate_strict_monotonic_gib(
                &format!("{prefix}.min_memory_gib"),
                entry.min_memory_gib,
                prev_vision_gib,
            )?;
            prev_vision_gib = Some(entry.min_memory_gib);
            validate_non_empty_text(&format!("{prefix}.family"), &entry.family)?;
            validate_non_empty_text(&format!("{prefix}.notes"), &entry.notes)?;
            validate_eval_verified(&format!("{prefix}.eval_verified"), &entry.eval_verified)?;
        }

        if self.embed_models.is_empty() {
            return Err(invalid(
                "embed_models",
                "must contain at least one embedding model",
            ));
        }
        let mut prev_embed_gib: Option<f64> = None;
        let mut seen_embed = BTreeSet::new();
        for (idx, entry) in self.embed_models.iter().enumerate() {
            let prefix = format!("embed_models[{idx}]");
            validate_exact_local_tag(&format!("{prefix}.tag"), &entry.tag)?;
            if !seen_embed.insert(entry.tag.as_str()) {
                return Err(invalid(&format!("{prefix}.tag"), "duplicate embedding tag"));
            }
            validate_non_decreasing_gib(
                &format!("{prefix}.min_memory_gib"),
                entry.min_memory_gib,
                prev_embed_gib,
            )?;
            prev_embed_gib = Some(entry.min_memory_gib);
            validate_non_empty_text(&format!("{prefix}.family"), &entry.family)?;
            validate_non_empty_text(&format!("{prefix}.notes"), &entry.notes)?;
            validate_eval_verified(&format!("{prefix}.eval_verified"), &entry.eval_verified)?;
        }

        Ok(())
    }

    /// Resolves the highest chat tier whose `min_memory_gib <= usable_gib` (falling back to the
    /// baseline tier when `usable_gib` is below `0.0` or non-finite).
    #[must_use]
    pub fn chat_tier_for_memory(&self, usable_gib: f64) -> &ChatTierEntry {
        if !usable_gib.is_finite() {
            return &self.tiers[0];
        }
        self.tiers
            .iter()
            .rev()
            .find(|tier| usable_gib >= tier.min_memory_gib)
            .unwrap_or(&self.tiers[0])
    }

    /// Ordered Ollama chat tags sized for `usable_gib`, best first, or `unknown_hardware_tags`
    /// when hardware memory is unknown.
    #[must_use]
    pub fn recommended_chat_models(&self, usable_gib: Option<f64>) -> Vec<String> {
        match usable_gib {
            Some(gib) => {
                let tier = self.chat_tier_for_memory(gib);
                let mut out = Vec::with_capacity(1 + tier.fallbacks.len());
                out.push(tier.tag.clone());
                out.extend(tier.fallbacks.iter().cloned());
                out
            }
            None => self.unknown_hardware_tags.clone(),
        }
    }

    /// Constant Ollama `options.num_ctx` sized for `usable_gib`, or [`DEFAULT_OLLAMA_NUM_CTX`]
    /// when hardware memory is unknown.
    #[must_use]
    pub fn ollama_num_ctx_for_memory(&self, usable_gib: Option<f64>) -> u32 {
        match usable_gib {
            Some(gib) => self.chat_tier_for_memory(gib).num_ctx,
            None => DEFAULT_OLLAMA_NUM_CTX,
        }
    }

    /// Resolves the highest vision tier whose `min_memory_gib <= usable_gib`, or the baseline
    /// vision tier when hardware memory is unknown or non-finite.
    #[must_use]
    pub fn vision_tier_for_memory(&self, usable_gib: Option<f64>) -> &CatalogModelEntry {
        match usable_gib {
            Some(gib) if gib.is_finite() => self
                .vision_tiers
                .iter()
                .rev()
                .find(|tier| gib >= tier.min_memory_gib)
                .unwrap_or(&self.vision_tiers[0]),
            _ => &self.vision_tiers[0],
        }
    }

    /// Recommended local vision model tag for `usable_gib`.
    #[must_use]
    pub fn recommended_vision_model(&self, usable_gib: Option<f64>) -> &str {
        &self.vision_tier_for_memory(usable_gib).tag
    }

    /// Baseline VRAM-safe local vision model tag (used when hardware memory is unknown or low).
    #[must_use]
    pub fn default_vision_model(&self) -> &str {
        &self.vision_tiers[0].tag
    }

    /// Preferred local embedding model tags in priority order (best first).
    pub fn preferred_embedding_tags(&self) -> impl Iterator<Item = &str> {
        self.embed_models.iter().map(|entry| entry.tag.as_str())
    }
}

fn invalid(field: &str, reason: impl Into<String>) -> CatalogError {
    CatalogError::InvalidField {
        field: field.to_owned(),
        reason: reason.into(),
    }
}

fn validate_exact_local_tag(field: &str, tag: &str) -> Result<(), CatalogError> {
    if tag.trim() != tag {
        return Err(CatalogError::InvalidModelTag {
            field: field.to_owned(),
            model: "<invalid>".to_owned(),
        });
    }
    validate_local_model_tag(tag).map_err(|_| CatalogError::InvalidModelTag {
        field: field.to_owned(),
        model: if tag.chars().all(|c| c.is_ascii_graphic()) && !tag.is_empty() {
            tag.to_owned()
        } else {
            "<invalid>".to_owned()
        },
    })
}

fn validate_strict_monotonic_gib(
    field: &str,
    value: f64,
    prev: Option<f64>,
) -> Result<(), CatalogError> {
    if !value.is_finite() || value < 0.0 {
        return Err(invalid(field, "must be a finite number >= 0.0"));
    }
    match prev {
        None => {
            if value > 0.0 {
                return Err(invalid(field, "first tier must start at 0.0 GiB"));
            }
        }
        Some(prev_gib) => {
            if value <= prev_gib {
                return Err(invalid(
                    field,
                    format!("must be strictly greater than previous tier ({prev_gib} GiB)"),
                ));
            }
        }
    }
    Ok(())
}

fn validate_non_decreasing_gib(
    field: &str,
    value: f64,
    prev: Option<f64>,
) -> Result<(), CatalogError> {
    if !value.is_finite() || value < 0.0 {
        return Err(invalid(field, "must be a finite number >= 0.0"));
    }
    if let Some(prev_gib) = prev {
        if value < prev_gib {
            return Err(invalid(
                field,
                format!("must be >= previous entry ({prev_gib} GiB)"),
            ));
        }
    }
    Ok(())
}

fn validate_non_empty_text(field: &str, value: &str) -> Result<(), CatalogError> {
    if value.is_empty() || value.trim() != value {
        return Err(invalid(
            field,
            "must be non-empty without leading or trailing whitespace",
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(invalid(field, "must not contain control characters"));
    }
    Ok(())
}

fn validate_iso_date(field: &str, value: &str) -> Result<(), CatalogError> {
    if value.len() != 10
        || !value.is_ascii()
        || NaiveDate::parse_from_str(value, "%Y-%m-%d").is_err()
    {
        return Err(invalid(field, "must be a valid YYYY-MM-DD date"));
    }
    Ok(())
}

fn validate_eval_verified(field: &str, meta: &EvalVerified) -> Result<(), CatalogError> {
    validate_iso_date(&format!("{field}.date"), &meta.date)?;
    if let Some(acc) = meta.tool_ast_accuracy {
        if !acc.is_finite() || !(0.0..=1.0).contains(&acc) {
            return Err(invalid(
                &format!("{field}.tool_ast_accuracy"),
                "must be within 0.0..=1.0 when present",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn valid_catalog_json() -> Value {
        serde_json::from_str(BUNDLED_MODELS_JSON).expect("bundled models.json must be valid JSON")
    }

    #[test]
    fn bundled_catalog_parses_and_passes_all_invariants() {
        let catalog = model_catalog();
        assert_eq!(catalog.catalog_version, CATALOG_VERSION);
        assert!(catalog.validate().is_ok());

        for tag in &catalog.unknown_hardware_tags {
            validate_local_model_tag(tag).expect("unknown hardware tag must be local");
        }
        for pair in catalog.tiers.windows(2) {
            assert!(pair[0].min_memory_gib < pair[1].min_memory_gib);
        }
        for tier in &catalog.tiers {
            validate_local_model_tag(&tier.tag).expect("chat tier tag must be local");
            for fb in &tier.fallbacks {
                validate_local_model_tag(fb).expect("chat fallback tag must be local");
            }
            assert!(OLLAMA_NUM_CTX_RANGE.contains(&tier.num_ctx));
        }
        for pair in catalog.vision_tiers.windows(2) {
            assert!(pair[0].min_memory_gib < pair[1].min_memory_gib);
        }
        for entry in &catalog.vision_tiers {
            validate_local_model_tag(&entry.tag).expect("vision tag must be local");
        }
        for entry in &catalog.embed_models {
            validate_local_model_tag(&entry.tag).expect("embed tag must be local");
        }
    }

    #[test]
    fn bundled_catalog_resolves_exact_vram_vision_and_embed_tiers() {
        let catalog = model_catalog();

        let top = ["qwen3:30b-a3b", "qwen3:14b", "qwen3:8b"];
        let mid = ["qwen3:14b", "qwen3:8b"];
        let base = ["qwen3:8b", "qwen2.5:7b"];

        // Dedicated & unified usable-memory tiers: < 8, 8, 12, 14, 24, 48+ GiB.
        assert_eq!(catalog.recommended_chat_models(Some(48.0)), top);
        assert_eq!(catalog.recommended_chat_models(Some(24.0)), top);
        assert_eq!(catalog.recommended_chat_models(Some(23.9)), mid);
        assert_eq!(catalog.recommended_chat_models(Some(14.0)), mid);
        assert_eq!(catalog.recommended_chat_models(Some(13.9)), base);
        assert_eq!(catalog.recommended_chat_models(Some(12.0)), base);
        assert_eq!(catalog.recommended_chat_models(Some(8.0)), base);
        assert_eq!(catalog.recommended_chat_models(Some(7.9)), ["qwen2.5:3b"]);
        assert_eq!(catalog.recommended_chat_models(Some(6.0)), ["qwen2.5:3b"]);
        assert_eq!(catalog.recommended_chat_models(Some(0.0)), ["qwen2.5:3b"]);
        assert_eq!(
            catalog.recommended_chat_models(None),
            ["qwen2.5:3b", "qwen2.5:7b"]
        );
        // Defensive non-finite / negative memory falls back to baseline tier.
        assert_eq!(catalog.recommended_chat_models(Some(-1.0)), ["qwen2.5:3b"]);
        assert_eq!(
            catalog.recommended_chat_models(Some(f64::NAN)),
            ["qwen2.5:3b"]
        );

        // `num_ctx` sizing matches Issue #74 tiers exactly.
        assert_eq!(catalog.ollama_num_ctx_for_memory(None), DEFAULT_OLLAMA_NUM_CTX);
        assert_eq!(catalog.ollama_num_ctx_for_memory(Some(4.0)), 12_288);
        assert_eq!(catalog.ollama_num_ctx_for_memory(Some(8.0)), 12_288);
        assert_eq!(catalog.ollama_num_ctx_for_memory(Some(11.9)), 12_288);
        assert_eq!(catalog.ollama_num_ctx_for_memory(Some(12.0)), 16_384);
        assert_eq!(catalog.ollama_num_ctx_for_memory(Some(14.0)), 16_384);
        assert_eq!(catalog.ollama_num_ctx_for_memory(Some(23.9)), 16_384);
        assert_eq!(catalog.ollama_num_ctx_for_memory(Some(24.0)), 32_768);
        assert_eq!(catalog.ollama_num_ctx_for_memory(Some(48.0)), 32_768);
        assert_eq!(catalog.ollama_num_ctx_for_memory(Some(80.0)), 32_768);

        // Vision tiers match Issue #95 exactly.
        assert_eq!(catalog.default_vision_model(), "gemma3:4b");
        assert_eq!(default_recommended_vision_model(), "gemma3:4b");
        assert_eq!(catalog.recommended_vision_model(None), "gemma3:4b");
        assert_eq!(catalog.recommended_vision_model(Some(6.0)), "gemma3:4b");
        assert_eq!(catalog.recommended_vision_model(Some(7.9)), "gemma3:4b");
        assert_eq!(catalog.recommended_vision_model(Some(8.0)), "qwen2.5vl:7b");
        assert_eq!(catalog.recommended_vision_model(Some(12.0)), "qwen2.5vl:7b");
        assert_eq!(catalog.recommended_vision_model(Some(24.0)), "qwen2.5vl:7b");
        assert_eq!(catalog.recommended_vision_model(Some(48.0)), "qwen2.5vl:7b");

        // Embedding preference order matches ADR-027 / Issue #41 exactly.
        let embeds: Vec<&str> = catalog.preferred_embedding_tags().collect();
        assert_eq!(
            embeds,
            [
                "nomic-embed-text",
                "mxbai-embed-large",
                "snowflake-arctic-embed2",
                "snowflake-arctic-embed",
                "bge-m3",
                "qwen3-embedding",
                "embeddinggemma",
                "all-minilm",
            ]
        );
    }

    #[test]
    fn malformed_and_cloud_tagged_catalogs_are_rejected() {
        assert!(ModelCatalog::from_json_str("{not json").is_err());

        // Unknown field is rejected (`deny_unknown_fields`).
        let mut with_unknown = valid_catalog_json();
        with_unknown["unexpected"] = json!(true);
        assert!(ModelCatalog::from_json_str(&with_unknown.to_string()).is_err());

        let mut with_nested_unknown = valid_catalog_json();
        with_nested_unknown["tiers"][0]["eval_verified"]["extra"] = json!(1);
        assert!(ModelCatalog::from_json_str(&with_nested_unknown.to_string()).is_err());

        // Wrong schema version is rejected.
        let mut bad_ver = valid_catalog_json();
        bad_ver["catalog_version"] = json!(2);
        assert!(matches!(
            ModelCatalog::from_json_str(&bad_ver.to_string()),
            Err(CatalogError::UnsupportedVersion {
                found: 2,
                expected: 1
            })
        ));

        // Cloud-passthrough tags in any section are rejected.
        for mutate in [
            Box::new(|v: &mut Value| v["tiers"][1]["tag"] = json!("qwen3:8b-cloud"))
                as Box<dyn Fn(&mut Value)>,
            Box::new(|v: &mut Value| v["tiers"][1]["fallbacks"][0] = json!("qwen3:cloud")),
            Box::new(|v: &mut Value| v["unknown_hardware_tags"][0] = json!("cloud/qwen3")),
            Box::new(|v: &mut Value| v["vision_tiers"][1]["tag"] = json!("qwen2.5vl:7b-cloud")),
            Box::new(|v: &mut Value| v["embed_models"][0]["tag"] = json!("nomic-embed-text:cloud")),
            Box::new(|v: &mut Value| v["tiers"][0]["tag"] = json!(" qwen2.5:3b ")),
        ] {
            let mut doc = valid_catalog_json();
            mutate(&mut doc);
            assert!(
                matches!(
                    ModelCatalog::from_json_str(&doc.to_string()),
                    Err(CatalogError::InvalidModelTag { .. })
                ),
                "expected cloud/malformed tag rejection for {doc}"
            );
        }

        // Non-monotonic memory tiers, missing 0.0 base, negative memory, empty sections, bad dates,
        // bad accuracy, bad num_ctx, empty family/notes, and duplicates are all rejected.
        for (label, mutate) in [
            (
                "chat tiers equal min_memory_gib",
                Box::new(|v: &mut Value| v["tiers"][2]["min_memory_gib"] = json!(8.0))
                    as Box<dyn Fn(&mut Value)>,
            ),
            (
                "chat tiers decreasing min_memory_gib",
                Box::new(|v: &mut Value| v["tiers"][3]["min_memory_gib"] = json!(10.0)),
            ),
            (
                "chat first tier above 0.0",
                Box::new(|v: &mut Value| v["tiers"][0]["min_memory_gib"] = json!(4.0)),
            ),
            (
                "negative memory",
                Box::new(|v: &mut Value| v["tiers"][0]["min_memory_gib"] = json!(-1.0)),
            ),
            (
                "vision tiers non-monotonic",
                Box::new(|v: &mut Value| v["vision_tiers"][1]["min_memory_gib"] = json!(0.0)),
            ),
            (
                "embed models decreasing min_memory_gib",
                Box::new(|v: &mut Value| {
                    v["embed_models"][0]["min_memory_gib"] = json!(4.0);
                    v["embed_models"][1]["min_memory_gib"] = json!(2.0);
                }),
            ),
            (
                "empty tiers",
                Box::new(|v: &mut Value| v["tiers"] = json!([])),
            ),
            (
                "empty vision_tiers",
                Box::new(|v: &mut Value| v["vision_tiers"] = json!([])),
            ),
            (
                "empty embed_models",
                Box::new(|v: &mut Value| v["embed_models"] = json!([])),
            ),
            (
                "empty unknown_hardware_tags",
                Box::new(|v: &mut Value| v["unknown_hardware_tags"] = json!([])),
            ),
            (
                "empty family",
                Box::new(|v: &mut Value| v["tiers"][0]["family"] = json!("")),
            ),
            (
                "empty notes",
                Box::new(|v: &mut Value| v["vision_tiers"][0]["notes"] = json!("   ")),
            ),
            (
                "bad updated_at date",
                Box::new(|v: &mut Value| v["updated_at"] = json!("2026-13-45")),
            ),
            (
                "bad eval_verified date",
                Box::new(|v: &mut Value| v["tiers"][0]["eval_verified"]["date"] = json!("not-a-date")),
            ),
            (
                "tool_ast_accuracy > 1.0",
                Box::new(|v: &mut Value| v["tiers"][0]["eval_verified"]["tool_ast_accuracy"] = json!(1.05)),
            ),
            (
                "tool_ast_accuracy < 0.0",
                Box::new(|v: &mut Value| v["tiers"][0]["eval_verified"]["tool_ast_accuracy"] = json!(-0.1)),
            ),
            (
                "num_ctx below range",
                Box::new(|v: &mut Value| v["tiers"][0]["num_ctx"] = json!(512)),
            ),
            (
                "duplicate fallback in tier",
                Box::new(|v: &mut Value| v["tiers"][1]["fallbacks"] = json!(["qwen3:8b"])),
            ),
            (
                "duplicate embed tag",
                Box::new(|v: &mut Value| v["embed_models"][1]["tag"] = json!("nomic-embed-text")),
            ),
        ] {
            let mut doc = valid_catalog_json();
            mutate(&mut doc);
            assert!(
                ModelCatalog::from_json_str(&doc.to_string()).is_err(),
                "expected catalog rejection for case: {label}"
            );
        }

        // Valid measured `tool_ast_accuracy` passes.
        let mut measured = valid_catalog_json();
        measured["tiers"][1]["eval_verified"]["replay_cases"] = json!(85);
        measured["tiers"][1]["eval_verified"]["tool_ast_accuracy"] = json!(0.94);
        let parsed = ModelCatalog::from_json_str(&measured.to_string()).expect("measured valid");
        assert_eq!(parsed.tiers[1].eval_verified.replay_cases, 85);
        assert_eq!(parsed.tiers[1].eval_verified.tool_ast_accuracy, Some(0.94));
    }
}
