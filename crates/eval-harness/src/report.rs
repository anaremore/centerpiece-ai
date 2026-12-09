//! `report.json` + `report.md` under `target/eval/<timestamp>/` (gitignored with `/target`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::live::LiveReport;
use crate::replay::ReplayReport;

/// `<workspace>/target/eval/<UTC timestamp>`.
#[must_use]
pub fn default_out_dir() -> PathBuf {
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    // `crates/eval-harness` -> the workspace root.
    let root = crate_dir.ancestors().nth(2).unwrap_or(crate_dir);
    root.join("target")
        .join("eval")
        .join(stamp)
}

/// Writes `report.json` and `report.md` into `dir`. Returns the two paths.
///
/// # Errors
/// If the directory or a file cannot be written.
pub fn write(dir: &Path, json: &impl Serialize, markdown: &str) -> Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let (json_path, md_path) = (dir.join("report.json"), dir.join("report.md"));
    std::fs::write(&json_path, serde_json::to_string_pretty(json)?)?;
    std::fs::write(&md_path, markdown)?;
    Ok((json_path, md_path))
}

fn opt(value: Option<f64>, digits: usize) -> String {
    value.map_or_else(|| "–".to_owned(), |v| format!("{v:.digits$}"))
}

/// The Markdown of a replay run.
#[must_use]
pub fn replay_markdown(report: &ReplayReport) -> String {
    let s = &report.summary;
    let mut md = String::new();
    let _ = writeln!(md, "# Eval replay report\n");
    let _ = writeln!(
        md,
        "**{}** — {}/{} cases passed · canary leaks **{}** · routes {}/{} exact · offers {}/{} exact · gated prefix-stability min {}\n",
        if s.ok { "PASS" } else { "FAIL" },
        s.passed,
        s.cases,
        s.canary_leaks,
        s.routes_exact,
        s.routes_total,
        s.offers_exact,
        s.offers_total,
        opt(s.gated_prefix_min_ratio, 4),
    );
    let _ = writeln!(md, "| Case | Kind | Routes (actual) | Cloud reqs | Prefix min | Result |");
    let _ = writeln!(md, "|---|---|---|---|---|---|");
    for case in &report.cases {
        let routes: Vec<String> = case.routes.iter().map(|r| r.actual.to_string()).collect();
        let prefix = case.prefix.as_ref().and_then(|p| p.min_turn_ratio);
        let _ = writeln!(
            md,
            "| `{}` | {:?} | {} | {} | {} | {} |",
            case.id,
            case.kind,
            routes.join(" → "),
            case.cloud_requests,
            opt(prefix, 4),
            if case.passed { "pass" } else { "**FAIL**" },
        );
    }
    let measured: Vec<_> = report
        .cases
        .iter()
        .filter_map(|c| c.prefix.as_ref().map(|p| (c, p)))
        .collect();
    if !measured.is_empty() {
        let _ = writeln!(md, "\n## Prefix stability (KV-cache reuse)\n");
        let _ = writeln!(
            md,
            "| Case | Gate | Turn→turn ratios | Mean | Busts | Tool follow-up ratios |"
        );
        let _ = writeln!(md, "|---|---|---|---|---|---|");
        for (case, prefix) in measured {
            let ratios = |list: &[crate::score::PrefixStability]| {
                list.iter()
                    .map(|s| format!("{:.3}{}", s.ratio, if s.zone1_identical { "" } else { "ᶻ¹" }))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let mut gates = Vec::new();
            if let Some(r) = prefix.required_min_ratio {
                gates.push(format!("≥ {r:.3}"));
            }
            if let Some(max) = prefix.max_busts {
                gates.push(format!("busts ≤ {max}"));
            }
            if prefix.follow_ups_keep_zone12 {
                gates.push("follow-ups reuse Zone 1+2".to_owned());
            }
            let gate = if gates.is_empty() {
                "measure only".to_owned()
            } else {
                gates.join("; ")
            };
            let _ = writeln!(
                md,
                "| `{}` | {gate} | {} | {} | {} | {} |",
                case.id,
                ratios(&prefix.turns),
                opt(prefix.mean_turn_ratio, 3),
                prefix.busts,
                prefix
                    .follow_ups
                    .iter()
                    .zip(&prefix.follow_ups_zone12_kept)
                    .map(|(s, kept)| format!(
                        "{:.3}{}{}",
                        s.ratio,
                        if s.zone1_identical { "" } else { "ᶻ¹" },
                        if *kept { " (Zone 1+2 kept)" } else { "" }
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        let _ = writeln!(md, "\nᶻ¹ = Zone 1 (tool block + system prompt) changed.");
    }
    let failures: Vec<_> = report.cases.iter().filter(|c| !c.passed).collect();
    if !failures.is_empty() {
        let _ = writeln!(md, "\n## Failures\n");
        for case in failures {
            for failure in &case.failures {
                let _ = writeln!(md, "- `{}`: {failure}", case.id);
            }
        }
    }
    md
}

/// The Markdown of a live run.
#[must_use]
pub fn live_markdown(report: &LiveReport) -> String {
    let o = &report.options;
    let mut md = String::new();
    let _ = writeln!(md, "# Eval live report\n");
    let _ = writeln!(
        md,
        "Backend `{:?}` at `{}` · reps {} · `num_ctx` {} · `keep_alive` `{}` · think {:?} · cloud requests during capture: **{}** ($0)\n",
        o.backend, o.base_url, o.reps, o.num_ctx, o.keep_alive, o.think, report.cloud_requests
    );
    let _ = writeln!(
        md,
        "| Model | Trials | Errors | AST acc. | Promise w/o acting | Cap. bluff | pass^k (k=1..n) | TTFT p50 / p90 ms | prompt_eval p50 ms | eval p50 ms | tok/s p50 | warm-up load ms |"
    );
    let _ = writeln!(md, "|---|---|---|---|---|---|---|---|---|---|---|---|");
    for run in &report.models {
        let s = &run.summary;
        let pass: Vec<String> = s.pass_hat_k.iter().map(|p| format!("{p:.2}")).collect();
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {:.2} | {:.2} | {:.2} | {} | {} / {} | {} | {} | {} | {} |",
            s.model,
            s.trials,
            s.errors,
            s.ast_accuracy,
            s.promise_without_acting_rate,
            s.capability_bluff_rate,
            pass.join(" / "),
            opt(s.ttft_ms_median, 0),
            opt(s.ttft_ms_p90, 0),
            opt(s.prompt_eval_ms_median, 0),
            opt(s.eval_ms_median, 0),
            opt(s.eval_tokens_per_s_median, 1),
            opt(s.warmup_load_ms, 0),
        );
    }
    for run in &report.models {
        let _ = writeln!(md, "\n## `{}`\n", run.summary.model);
        if let Some(loaded) = &run.summary.loaded {
            let _ = writeln!(md, "Loaded after the run (`/api/ps`): `{loaded}`\n");
        }
        let _ = writeln!(md, "| Case | Expected | Offered? | Prompt chars | Verdicts | TTFT ms | prompt_eval ms (tokens) |");
        let _ = writeln!(md, "|---|---|---|---|---|---|---|");
        for case in &run.cases {
            let expected = case.expected.as_ref().map_or("(no tool)", |e| e.name.as_str());
            let verdicts: Vec<String> = case
                .samples
                .iter()
                .map(|s| match (&s.error, s.promise_without_acting, s.capability_bluff) {
                    (Some(_), _, _) => "error".to_owned(),
                    (None, true, _) => "promise".to_owned(),
                    (None, false, true) => "bluff".to_owned(),
                    (None, false, false) => serde_json::to_value(&s.verdict)
                        .ok()
                        .and_then(|v| v["verdict"].as_str().map(str::to_owned))
                        .unwrap_or_default(),
                })
                .collect();
            let ttft: Vec<String> = case.samples.iter().map(|s| opt(s.ttft_ms, 0)).collect();
            let prompt: Vec<String> = case
                .samples
                .iter()
                .map(|s| {
                    format!(
                        "{} ({})",
                        opt(s.timings.prompt_eval_ms, 0),
                        s.timings.prompt_eval_count.map_or("–".to_owned(), |n| n.to_string())
                    )
                })
                .collect();
            let _ = writeln!(
                md,
                "| `{}` | `{expected}` | {} | {} | {} | {} | {} |",
                case.id,
                if case.expected_offered { "yes" } else { "**no**" },
                case.prompt_chars,
                verdicts.join(", "),
                ttft.join(", "),
                prompt.join(", "),
            );
        }
    }
    md
}
