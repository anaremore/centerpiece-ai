//! One-drop finance import (Issue #76): an OFX/QFX statement or a bank CSV handed over in one
//! request (`POST /api/v1/finance/import`), parsed by the same code as the drop folder.
//!
//! Only `DomainTag::Finance` + `TrustTaint::UntrustedExternal` records leave this function; any
//! other record (none of the parsers makes one) is dropped and reported, so the route cannot be
//! used to write into another domain. MyFitnessPal exports are health data and are refused here
//! with a pointer to the drop folder, which routes them to `DomainTag::Health`.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use core_types::{DomainTag, TrustTaint};
use serde::Serialize;

use crate::drop_folder::{parse_bank_csv, CsvParseOutput};
use crate::error::ConnectorError;
use crate::mfp::{detect_csv_dialect, CsvDialect};
use crate::ofx::{looks_like_ofx, parse_ofx};

/// The source slug of imported bank CSVs (OFX keys are slug-independent).
pub const FINANCE_IMPORT_SLUG: &str = "finance-import";
/// The account name of an imported bank CSV row without an `account` column.
pub const FINANCE_IMPORT_DEFAULT_ACCOUNT: &str = "import";
/// Largest statement accepted in one import (4 MiB).
pub const MAX_FINANCE_IMPORT_BYTES: usize = 4 * 1024 * 1024;

/// What an imported file was read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FinanceImportFormat {
    Ofx,
    BankCsv,
}

/// A parsed import: only Finance + untrusted items.
#[derive(Debug)]
pub struct FinanceImport {
    pub format: FinanceImportFormat,
    pub output: CsvParseOutput,
}

/// Parses an imported statement. `filename` only helps tell OFX from CSV; the content decides.
pub fn parse_finance_import(
    filename: Option<&str>,
    bytes: &[u8],
    default_account: &str,
    now: DateTime<Utc>,
) -> Result<FinanceImport, ConnectorError> {
    if bytes.len() > MAX_FINANCE_IMPORT_BYTES {
        return Err(ConnectorError::PayloadTooLarge {
            size: bytes.len(),
            max_bytes: MAX_FINANCE_IMPORT_BYTES,
        });
    }
    let ext = filename
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ext)| ext.to_ascii_lowercase());
    let is_ofx = matches!(ext.as_deref(), Some("ofx" | "qfx")) || looks_like_ofx(bytes);
    let (format, mut output) = if is_ofx {
        (FinanceImportFormat::Ofx, parse_ofx(bytes, now)?)
    } else {
        let text = std::str::from_utf8(bytes).map_err(|_| {
            ConnectorError::ParseError("the CSV is not UTF-8 text".to_owned())
        })?;
        match detect_csv_dialect(text) {
            CsvDialect::Bank => (
                FinanceImportFormat::BankCsv,
                parse_bank_csv(FINANCE_IMPORT_SLUG, default_account, text)?,
            ),
            CsvDialect::MfpNutrition | CsvDialect::MfpMeasurement => {
                return Err(ConnectorError::ParseError(
                    "this is a MyFitnessPal export (health data, not a bank statement); put it in a \
                     watched drop folder instead"
                        .to_owned(),
                ))
            }
            CsvDialect::Unknown => {
                return Err(ConnectorError::ParseError(
                    "not a bank statement: expected an OFX/QFX file, or a CSV with date, \
                     description and amount (or debit and credit) columns"
                        .to_owned(),
                ))
            }
        }
    };
    let before = output.items.len();
    output.items.retain(|item| {
        item.record.trust() == TrustTaint::UntrustedExternal
            && item.record.domains().iter().all(|d| *d == DomainTag::Finance)
    });
    if output.items.len() != before {
        output.errors.push(format!(
            "{} record(s) outside the Finance domain were dropped",
            before - output.items.len()
        ));
    }
    Ok(FinanceImport { format, output })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_by_content_and_refuses_health_exports() {
        let now = Utc::now();
        let csv = "Date,Description,Debit,Credit\n2026-11-02,Coffee,4.50,\n";
        let import = parse_finance_import(Some("export.csv"), csv.as_bytes(), "import", now).expect("csv");
        assert_eq!(import.format, FinanceImportFormat::BankCsv);
        assert_eq!(import.output.items.len(), 1);

        let ofx = b"OFXHEADER:100\n\n<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>USD<BANKACCTFROM><ACCTID>1</BANKACCTFROM><BANKTRANLIST><STMTTRN><DTPOSTED>20261101<TRNAMT>-1<FITID>a</STMTTRN></BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>";
        // The file name does not matter: the content is OFX.
        let import = parse_finance_import(Some("statement.txt"), ofx, "import", now).expect("ofx");
        assert_eq!(import.format, FinanceImportFormat::Ofx);
        assert_eq!(import.output.items.len(), 1);

        let mfp = "Date,Meal,Calories\n2026-11-02,Lunch,500\n";
        assert!(parse_finance_import(Some("Nutrition-Summary.csv"), mfp.as_bytes(), "import", now).is_err());
        assert!(parse_finance_import(None, b"just,some\ntext,here\n", "import", now).is_err());
        let big = vec![b'a'; MAX_FINANCE_IMPORT_BYTES + 1];
        assert!(matches!(
            parse_finance_import(None, &big, "import", now),
            Err(ConnectorError::PayloadTooLarge { .. })
        ));
    }
}
