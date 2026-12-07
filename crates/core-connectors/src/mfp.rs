//! MyFitnessPal CSV exports (Issue #76): `Nutrition-Summary` (one row per meal per day) and
//! `Measurement-Summary` (weight and body fat per day), read into `DomainTag::Health` +
//! `TrustTaint::UntrustedExternal` [`HealthMetric`]s.
//!
//! The metric names and units are those of the Health Connect sync (Issue #75), so a day imported
//! from an export and a day synced from the phone read the same: `calories_eaten` (kcal),
//! `protein_eaten`, `carbs_eaten`, `fat_eaten` (g), each meal's calories as `breakfast`, `lunch`,
//! `dinner`, `snacks` (kcal), `weight` (kg) and `body_fat` (%). Nutrition is a day total stamped
//! at the last second of its (UTC) date; a measurement at noon of its date.
//!
//! The export does not say in which unit weights are; a header such as `Weight (kg)` or
//! `Weight (lbs)` does, otherwise the folder's configured unit is used, and without one the
//! weights are reported as an error, never guessed.
//!
//! Dedup keys are namespaced by [`MFP_DEDUP_NAMESPACE`], not the source slug, so the same export
//! dropped in two folders is stored once. A corrected day (a different value) is a new reading.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use core_types::{DomainTag, HealthMetric, TrustTaint};
use serde::{Deserialize, Serialize};

use crate::drop_folder::{
    normalize_csv_header, parse_csv_records, push_csv_row_error, CsvParseOutput,
    BANK_AMOUNT_HEADERS, BANK_CREDIT_HEADERS, BANK_DATE_HEADERS, BANK_DEBIT_HEADERS,
    BANK_DESCRIPTION_HEADERS, MAX_ERRORS_PER_FILE,
};
use crate::error::ConnectorError;
use crate::ingest::{compute_dedup_key, deterministic_uuid, IngestItem, IngestRecord};
use crate::webhook::validate_timestamp_bounds;

/// The namespace of MyFitnessPal dedup keys.
pub const MFP_DEDUP_NAMESPACE: &str = "mfp";

/// Most calories one diary row (a meal) may carry.
const MAX_ROW_KCAL: f64 = 20_000.0;
/// Most grams of one macro one diary row may carry.
const MAX_ROW_MACRO_G: f64 = 2_000.0;
/// Most calories a day may total.
const MAX_DAY_KCAL: f64 = 30_000.0;
/// Most grams of one macro a day may total.
const MAX_DAY_MACRO_G: f64 = 5_000.0;
/// Plausible body weight, kilograms (the Health Connect sync uses the same range).
const WEIGHT_KG_RANGE: (f64, f64) = (20.0, 500.0);
/// Plausible body fat, percent.
const BODY_FAT_RANGE: (f64, f64) = (1.0, 75.0);
const KG_PER_LB: f64 = 0.453_592_37;

/// The unit of a weight column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WeightUnit {
    Kg,
    Lb,
}

/// What a CSV export is, from its header row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvDialect {
    /// A bank or card statement (`date`, `description`, and `amount` or `debit` + `credit`).
    Bank,
    /// MyFitnessPal `Nutrition-Summary`: `Date`, `Meal`, `Calories`, macros.
    MfpNutrition,
    /// MyFitnessPal `Measurement-Summary`: `Date` and `Weight` and/or body fat.
    MfpMeasurement,
    Unknown,
}

/// Reads the header row of `text` (only the first record is tokenized) and names its dialect.
#[must_use]
pub fn detect_csv_dialect(text: &str) -> CsvDialect {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // The header is the first line; quoted newlines in a header are not a thing in these exports.
    let first_line = text.lines().next().unwrap_or("");
    let Ok(records) = parse_csv_records(first_line) else {
        return CsvDialect::Unknown;
    };
    let Some(header) = records.first() else {
        return CsvDialect::Unknown;
    };
    let headers: Vec<String> = header.iter().map(|h| normalize_csv_header(h)).collect();
    let has = |names: &[&str]| headers.iter().any(|h| names.contains(&h.as_str()));
    if has(&["date"]) && has(&["meal"]) && has(&["calories"]) {
        return CsvDialect::MfpNutrition;
    }
    let bank = has(BANK_DATE_HEADERS)
        && has(BANK_DESCRIPTION_HEADERS)
        && (has(BANK_AMOUNT_HEADERS) || (has(BANK_DEBIT_HEADERS) && has(BANK_CREDIT_HEADERS)));
    if bank {
        return CsvDialect::Bank;
    }
    if has(&["date"]) && has(&["weight", "body_fat", "body_fat_percent"]) {
        return CsvDialect::MfpMeasurement;
    }
    CsvDialect::Unknown
}

#[derive(Default)]
struct DayTotals {
    calories: f64,
    protein: f64,
    carbs: f64,
    fat: f64,
    meals: BTreeMap<&'static str, f64>,
}

/// Parses a MyFitnessPal `Nutrition-Summary` CSV into per-day totals and per-meal calories.
pub fn parse_mfp_nutrition_csv(
    source_slug: &str,
    csv_text: &str,
) -> Result<CsvParseOutput, ConnectorError> {
    let text = csv_text.strip_prefix('\u{feff}').unwrap_or(csv_text);
    let records = parse_csv_records(text)?;
    let mut iter = records.into_iter();
    let Some(header_row) = iter.next() else {
        return Ok(CsvParseOutput::default());
    };
    let headers: Vec<String> = header_row.iter().map(|h| normalize_csv_header(h)).collect();
    let find = |names: &[&str]| headers.iter().position(|h| names.contains(&h.as_str()));
    let missing = |what: &str| ConnectorError::ParseError(format!("nutrition CSV missing '{what}' column"));
    let date_idx = find(&["date"]).ok_or_else(|| missing("Date"))?;
    let meal_idx = find(&["meal"]).ok_or_else(|| missing("Meal"))?;
    let calories_idx = find(&["calories"]).ok_or_else(|| missing("Calories"))?;
    let protein_idx = find(&["protein"]);
    let carbs_idx = find(&["carbohydrates", "carbs"]);
    let fat_idx = find(&["fat", "total_fat"]);

    let mut out = CsvParseOutput::default();
    let mut suppressed = 0usize;
    let mut days: BTreeMap<NaiveDate, DayTotals> = BTreeMap::new();

    for (row_num, cols) in iter.enumerate() {
        let line_no = row_num + 2;
        let col = |idx: usize| cols.get(idx).map(String::as_str).unwrap_or("").trim();
        if cols.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        let Some(date) = parse_export_date(col(date_idx)) else {
            push_csv_row_error(&mut out.errors, &mut suppressed, format!("nutrition CSV row {line_no}: invalid date"));
            continue;
        };
        let number = |idx: Option<usize>, max: f64| -> Result<f64, ()> {
            idx.map_or(Ok(0.0), |idx| parse_quantity(col(idx), max))
        };
        let (Ok(calories), Ok(protein), Ok(carbs), Ok(fat)) = (
            number(Some(calories_idx), MAX_ROW_KCAL),
            number(protein_idx, MAX_ROW_MACRO_G),
            number(carbs_idx, MAX_ROW_MACRO_G),
            number(fat_idx, MAX_ROW_MACRO_G),
        ) else {
            push_csv_row_error(&mut out.errors, &mut suppressed, format!("nutrition CSV row {line_no}: invalid or implausible quantity"));
            continue;
        };
        let day = days.entry(date).or_default();
        day.calories += calories;
        day.protein += protein;
        day.carbs += carbs;
        day.fat += fat;
        if let Some(meal) = meal_metric(col(meal_idx)) {
            *day.meals.entry(meal).or_insert(0.0) += calories;
        }
    }

    for (date, day) in days {
        let at = day_end(date);
        let Ok(at) = at else {
            push_csv_row_error(&mut out.errors, &mut suppressed, format!("nutrition CSV day {date}: out of range"));
            continue;
        };
        let macros_ok = [day.protein, day.carbs, day.fat].iter().all(|g| *g <= MAX_DAY_MACRO_G);
        if day.calories > MAX_DAY_KCAL || !macros_ok {
            push_csv_row_error(&mut out.errors, &mut suppressed, format!("nutrition CSV day {date}: implausible totals"));
            continue;
        }
        let mut metrics: Vec<(&str, f64, &str)> = vec![("calories_eaten", day.calories, "kcal")];
        if protein_idx.is_some() {
            metrics.push(("protein_eaten", day.protein, "g"));
        }
        if carbs_idx.is_some() {
            metrics.push(("carbs_eaten", day.carbs, "g"));
        }
        if fat_idx.is_some() {
            metrics.push(("fat_eaten", day.fat, "g"));
        }
        for (meal, kcal) in &day.meals {
            metrics.push((meal, *kcal, "kcal"));
        }
        for (metric_type, value, unit) in metrics {
            out.items.push(metric(source_slug, "nutrition", date, metric_type, value, unit, at));
        }
    }

    finish(&mut out, suppressed);
    Ok(out)
}

/// Parses a MyFitnessPal `Measurement-Summary` CSV into `weight` (kg) and `body_fat` (%) readings.
pub fn parse_mfp_measurement_csv(
    source_slug: &str,
    csv_text: &str,
    default_weight_unit: Option<WeightUnit>,
) -> Result<CsvParseOutput, ConnectorError> {
    let text = csv_text.strip_prefix('\u{feff}').unwrap_or(csv_text);
    let records = parse_csv_records(text)?;
    let mut iter = records.into_iter();
    let Some(header_row) = iter.next() else {
        return Ok(CsvParseOutput::default());
    };
    let headers: Vec<String> = header_row.iter().map(|h| normalize_csv_header(h)).collect();
    let date_idx = headers
        .iter()
        .position(|h| h == "date")
        .ok_or_else(|| ConnectorError::ParseError("measurement CSV missing 'Date' column".to_owned()))?;
    let weight_idx = headers.iter().position(|h| h == "weight");
    let body_fat_idx = headers.iter().position(|h| h == "body_fat" || h == "body_fat_percent");
    if weight_idx.is_none() && body_fat_idx.is_none() {
        return Err(ConnectorError::ParseError(
            "measurement CSV has neither a 'Weight' nor a 'Body Fat' column".to_owned(),
        ));
    }

    let mut out = CsvParseOutput::default();
    let mut suppressed = 0usize;
    let weight_unit = weight_idx.and_then(|idx| header_unit(&header_row[idx]).or(default_weight_unit));
    if weight_idx.is_some() && weight_unit.is_none() {
        out.errors.push(
            "measurement CSV weight unit unknown: name it in the header (\"Weight (kg)\") or set the \
             folder's mfp_weight_unit; weights were skipped"
                .to_owned(),
        );
    }

    for (row_num, cols) in iter.enumerate() {
        let line_no = row_num + 2;
        let col = |idx: usize| cols.get(idx).map(String::as_str).unwrap_or("").trim();
        if cols.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        let Some(date) = parse_export_date(col(date_idx)) else {
            push_csv_row_error(&mut out.errors, &mut suppressed, format!("measurement CSV row {line_no}: invalid date"));
            continue;
        };
        let Ok(at) = day_noon(date) else {
            push_csv_row_error(&mut out.errors, &mut suppressed, format!("measurement CSV row {line_no}: date out of range"));
            continue;
        };
        if let (Some(idx), Some(unit)) = (weight_idx, weight_unit) {
            if !col(idx).is_empty() {
                let kg = parse_quantity(col(idx), f64::MAX).map(|v| match unit {
                    WeightUnit::Kg => v,
                    WeightUnit::Lb => v * KG_PER_LB,
                });
                match kg {
                    Ok(kg) if (WEIGHT_KG_RANGE.0..=WEIGHT_KG_RANGE.1).contains(&kg) => {
                        out.items.push(metric(source_slug, "measurement", date, "weight", kg, "kg", at));
                    }
                    _ => push_csv_row_error(&mut out.errors, &mut suppressed, format!("measurement CSV row {line_no}: invalid or implausible weight")),
                }
            }
        }
        if let Some(idx) = body_fat_idx {
            if !col(idx).is_empty() {
                match parse_quantity(col(idx).trim_end_matches('%'), f64::MAX) {
                    Ok(pct) if (BODY_FAT_RANGE.0..=BODY_FAT_RANGE.1).contains(&pct) => {
                        out.items.push(metric(source_slug, "measurement", date, "body_fat", pct, "%", at));
                    }
                    _ => push_csv_row_error(&mut out.errors, &mut suppressed, format!("measurement CSV row {line_no}: invalid or implausible body fat")),
                }
            }
        }
    }

    finish(&mut out, suppressed);
    Ok(out)
}

fn finish(out: &mut CsvParseOutput, suppressed: usize) {
    if suppressed > 0 {
        out.errors.push(format!(
            "CSV suppressed {suppressed} additional row error(s) after reaching cap of {MAX_ERRORS_PER_FILE}"
        ));
    }
}

/// `kg` or `lb` from a header such as `Weight (kg)` or `Weight (lbs)`.
fn header_unit(raw: &str) -> Option<WeightUnit> {
    let lower = raw.to_ascii_lowercase();
    let (_, unit) = lower.split_once('(')?;
    let unit = unit.trim_end_matches(')').trim();
    match unit {
        "kg" | "kgs" | "kilograms" => Some(WeightUnit::Kg),
        "lb" | "lbs" | "pounds" => Some(WeightUnit::Lb),
        _ => None,
    }
}

fn meal_metric(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "breakfast" => Some("breakfast"),
        "lunch" => Some("lunch"),
        "dinner" => Some("dinner"),
        "snack" | "snacks" => Some("snacks"),
        _ => None,
    }
}

fn parse_export_date(raw: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(raw, "%Y-%m-%d")
        .or_else(|_| NaiveDate::parse_from_str(raw, "%m/%d/%Y"))
        .ok()
}

fn day_end(date: NaiveDate) -> Result<DateTime<Utc>, ConnectorError> {
    let at = date
        .and_hms_opt(23, 59, 59)
        .ok_or_else(|| ConnectorError::ParseError("invalid date".to_owned()))?;
    validate_timestamp_bounds(at.and_utc())
}

fn day_noon(date: NaiveDate) -> Result<DateTime<Utc>, ConnectorError> {
    let at = date
        .and_hms_opt(12, 0, 0)
        .ok_or_else(|| ConnectorError::ParseError("invalid date".to_owned()))?;
    validate_timestamp_bounds(at.and_utc())
}

/// A non-negative finite quantity at most `max`; blank is `0`. Thousands commas are allowed.
fn parse_quantity(raw: &str, max: f64) -> Result<f64, ()> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(0.0);
    }
    let cleaned: String = raw.chars().filter(|c| *c != ',').collect();
    if !cleaned.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(());
    }
    let value: f64 = cleaned.parse().map_err(|_| ())?;
    if value.is_finite() && (0.0..=max).contains(&value) {
        Ok(value)
    } else {
        Err(())
    }
}

fn metric(
    source_slug: &str,
    kind: &str,
    date: NaiveDate,
    metric_type: &str,
    value: f64,
    unit: &str,
    at: DateTime<Utc>,
) -> IngestItem {
    let value = (value * 10.0).round() / 10.0;
    let canonical = format!("{kind}\0{date}\0{metric_type}\0{}", (value * 10.0).round() as i64);
    let dedup_key = compute_dedup_key(MFP_DEDUP_NAMESPACE, "mfp:health", canonical.as_bytes());
    IngestItem::new(
        dedup_key.clone(),
        IngestRecord::HealthMetric(HealthMetric {
            id: deterministic_uuid(&dedup_key),
            metric_type: metric_type.to_owned(),
            value,
            unit: unit.to_owned(),
            source: source_slug.to_owned(),
            recorded_at: at,
            domain: DomainTag::Health,
            trust: TrustTaint::UntrustedExternal,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn metrics(out: &CsvParseOutput) -> Vec<HealthMetric> {
        out.items
            .iter()
            .filter_map(|i| match i.record.clone().into_local_payload() {
                IngestRecord::HealthMetric(m) => Some(m),
                _ => None,
            })
            .collect()
    }

    fn value(ms: &[HealthMetric], metric_type: &str) -> Option<f64> {
        ms.iter().find(|m| m.metric_type == metric_type).map(|m| m.value)
    }

    const NUTRITION: &str = "Date,Meal,Calories,Fat (g),Saturated Fat,Polyunsaturated Fat,Monounsaturated Fat,Trans Fat,Cholesterol,Sodium (mg),Potassium,Carbohydrates (g),Fiber,Sugar,Protein (g),Vitamin A,Vitamin C,Calcium,Iron,Note\n\
2026-11-30,Breakfast,412.0,12.5,4,0,0,0,210,480,0,50.2,6,12,22.1,0,0,0,0,\n\
2026-11-30,Lunch,650,20,0,0,0,0,0,900,0,70,8,5,40,0,0,0,0,\"Salad, extra dressing\"\n\
2026-11-30,Snacks,1\"\"00,1,0,0,0,0,0,0,0,10,0,0,1,0,0,0,0,\n\
2026-11-30,Dinner,800,30,0,0,0,0,0,0,0,60,0,0,55,0,0,0,0,\n\
2026-12-01,Breakfast,300,10,0,0,0,0,0,0,0,30,0,0,20,0,0,0,0,\n";

    /// Issue #76: a MyFitnessPal nutrition export becomes Health (never Finance), untrusted day
    /// totals and per-meal calories under the Health Connect metric names.
    #[test]
    fn nutrition_export_becomes_health_day_totals() {
        // The third data row has a stray quote: the whole file is rejected by the RFC 4180
        // tokenizer, as for bank CSVs.
        assert!(parse_mfp_nutrition_csv("mfp", NUTRITION).is_err());
        let text = NUTRITION.replace("1\"\"00", "100");
        assert_eq!(detect_csv_dialect(&text), CsvDialect::MfpNutrition);
        let out = parse_mfp_nutrition_csv("mfp", &text).expect("parsed");
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        let ms = metrics(&out);
        for m in &ms {
            assert_eq!(m.domain, DomainTag::Health);
            assert_eq!(m.trust, TrustTaint::UntrustedExternal);
        }
        let day1: Vec<HealthMetric> = ms
            .iter()
            .filter(|m| m.recorded_at == Utc.with_ymd_and_hms(2026, 11, 30, 23, 59, 59).unwrap())
            .cloned()
            .collect();
        assert_eq!(value(&day1, "calories_eaten"), Some(1962.0));
        assert_eq!(value(&day1, "protein_eaten"), Some(118.1));
        assert_eq!(value(&day1, "carbs_eaten"), Some(190.2));
        assert_eq!(value(&day1, "fat_eaten"), Some(63.5));
        assert_eq!(value(&day1, "breakfast"), Some(412.0));
        assert_eq!(value(&day1, "snacks"), Some(100.0));
        assert_eq!(day1.iter().find(|m| m.metric_type == "calories_eaten").unwrap().unit, "kcal");
        // 2 days: 8 metrics on the first, 5 on the second.
        assert_eq!(ms.len(), 13);

        // Re-importing the same export yields the same keys.
        let again = parse_mfp_nutrition_csv("other-folder", &text).expect("parsed");
        let keys = |o: &CsvParseOutput| o.items.iter().map(|i| i.dedup_key.clone()).collect::<Vec<_>>();
        assert_eq!(keys(&out), keys(&again));
    }

    #[test]
    fn nutrition_rejects_negative_and_implausible_rows() {
        let text = "Date,Meal,Calories,Protein (g)\n2026-11-30,Lunch,-5,1\n2026-11-30,Lunch,99999,1\nbad,Lunch,5,1\n2026-11-30,Dinner,500,30\n";
        let out = parse_mfp_nutrition_csv("mfp", text).expect("parsed");
        assert_eq!(out.errors.len(), 3, "{:?}", out.errors);
        assert_eq!(value(&metrics(&out), "calories_eaten"), Some(500.0));
    }

    /// Weights in pounds become kilograms; a unitless weight column with no configured unit is an
    /// error, never a guess; body fat is read on its own.
    #[test]
    fn measurement_export_converts_units_and_never_guesses() {
        let text = "Date,Weight\n2026-11-30,180\n2026-12-01,179.4\n";
        assert_eq!(detect_csv_dialect(text), CsvDialect::MfpMeasurement);
        let unknown = parse_mfp_measurement_csv("mfp", text, None).expect("parsed");
        assert!(unknown.items.is_empty());
        assert_eq!(unknown.errors.len(), 1);

        let lb = parse_mfp_measurement_csv("mfp", text, Some(WeightUnit::Lb)).expect("parsed");
        let ms = metrics(&lb);
        assert_eq!(ms.len(), 2);
        assert_eq!(ms[0].metric_type, "weight");
        assert_eq!(ms[0].unit, "kg");
        assert_eq!(ms[0].value, 81.6);
        assert_eq!(ms[0].domain, DomainTag::Health);

        let header_kg = "Date,Weight (kg),Body Fat %\n2026-11-30,81.6,22.5\n2026-12-01,,101\n";
        let out = parse_mfp_measurement_csv("mfp", header_kg, Some(WeightUnit::Lb)).expect("parsed");
        let ms = metrics(&out);
        assert_eq!(value(&ms, "weight"), Some(81.6));
        assert_eq!(value(&ms, "body_fat"), Some(22.5));
        assert_eq!(out.errors.len(), 1, "{:?}", out.errors);
    }

    #[test]
    fn dialects_are_told_apart() {
        assert_eq!(detect_csv_dialect("date,description,amount\n"), CsvDialect::Bank);
        assert_eq!(
            detect_csv_dialect("Transaction Date,Posted Date,Card No.,Description,Category,Debit,Credit\n"),
            CsvDialect::Bank
        );
        assert_eq!(detect_csv_dialect("\u{feff}Date,Meal,Calories\n"), CsvDialect::MfpNutrition);
        assert_eq!(detect_csv_dialect("Date,Body Fat %\n"), CsvDialect::MfpMeasurement);
        assert_eq!(detect_csv_dialect("foo,bar\n"), CsvDialect::Unknown);
    }
}
