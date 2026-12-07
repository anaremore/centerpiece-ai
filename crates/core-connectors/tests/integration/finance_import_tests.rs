//! Issue #76: OFX/QFX statements, split Debit/Credit bank CSVs and MyFitnessPal exports dropped
//! in a watched folder are routed by content: bank data to `Finance`, MyFitnessPal to `Health`,
//! always `UntrustedExternal`, whatever the folder's own rules say.

use std::fs;
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use core_connectors::{
    parse_bank_csv, parse_finance_import, DropFolderConfig, DropFolderWatcher, FinanceImportFormat,
    IngestSink, IngestSourceConfig, WeightUnit,
};
use core_store::{
    HealthMetricFilter, LedgerFilter, LedgerStore, MemoryFilter, MemoryStore, SqliteStore,
    StoreKey, TimeSeriesStore,
};
use core_types::{DomainTag, TrustTaint};

fn open_test_store() -> Arc<SqliteStore> {
    Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([0x76; 32])).expect("store"))
}

const QFX: &str = "OFXHEADER:100\r\nDATA:OFXSGML\r\nVERSION:102\r\n\r\n\
<OFX><SIGNONMSGSRSV1><SONRS><STATUS><CODE>0<SEVERITY>INFO</STATUS><FI><ORG>Test Bank<FID>1</FI><INTU.BID>3000</SONRS></SIGNONMSGSRSV1>\r\n\
<BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>USD<BANKACCTFROM><BANKID>011000015<ACCTID>5550001234<ACCTTYPE>CHECKING</BANKACCTFROM>\r\n\
<BANKTRANLIST><DTSTART>20261101<DTEND>20261130\r\n\
<STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20261103<TRNAMT>-64.20<FITID>2026110301<NAME>HARDWARE STORE</STMTTRN>\r\n\
<STMTTRN><TRNTYPE>CREDIT<DTPOSTED>20261115<TRNAMT>2100.00<FITID>2026111501<NAME>PAYROLL</STMTTRN>\r\n\
</BANKTRANLIST><LEDGERBAL><BALAMT>5012.33<DTASOF>20261130</LEDGERBAL></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>\r\n";

const SPLIT_CSV: &str = "Transaction Date,Posted Date,Card No.,Description,Category,Debit,Credit\n\
2026-11-04,2026-11-05,1234,COFFEE ROASTERS,Dining,4.75,\n\
2026-11-06,2026-11-07,1234,CARD PAYMENT - THANK YOU,Payment,,250.00\n\
2026-11-08,2026-11-08,1234,REFUND MINUS FEE,Shopping,1.00,10.00\n";

const NUTRITION: &str = "Date,Meal,Calories,Fat (g),Carbohydrates (g),Protein (g),Note\n\
2026-11-30,Breakfast,400,10,50,20,\n\
2026-11-30,Dinner,700,25,60,45,\n";

const MEASUREMENTS: &str = "Date,Weight\n2026-11-30,200\n";

/// Fails without Issue #76: `.qfx` files were not read at all, the split `Debit`/`Credit` header
/// had no `amount` column (a parse error), and a MyFitnessPal export was read as a malformed bank
/// CSV. A `Finance` subfolder rule marked `trusted_user` must not make any of it trusted, nor pull
/// the nutrition export into `Finance`.
#[tokio::test]
async fn drop_folder_routes_ofx_split_csv_and_mfp_exports_by_content() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("drop");
    fs::create_dir_all(root.join("Finance")).unwrap();
    fs::write(root.join("Finance").join("checking.qfx"), QFX).unwrap();
    fs::write(root.join("Finance").join("card.csv"), SPLIT_CSV).unwrap();
    fs::write(root.join("Finance").join("Nutrition-Summary-2026.csv"), NUTRITION).unwrap();
    fs::write(root.join("Measurement-Summary-2026.csv"), MEASUREMENTS).unwrap();

    let config = DropFolderConfig::new(
        IngestSourceConfig {
            slug: "drop".to_owned(),
            display_name: "Drop".to_owned(),
            domain: DomainTag::Notes,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        },
        &root,
    )
    .unwrap()
    .with_subfolder_rule("Finance", DomainTag::Finance, TrustTaint::TrustedUser)
    .unwrap()
    .with_default_account("visa")
    .with_mfp_weight_unit(WeightUnit::Lb);
    let watcher = DropFolderWatcher::new(config, Arc::clone(&sink)).unwrap();

    let first = watcher.scan_once().await.expect("scan");
    assert!(first.errors.is_empty(), "{:?}", first.errors);

    let txs = store.query_transactions(&LedgerFilter::default()).await.expect("ledger");
    assert_eq!(txs.len(), 5, "2 OFX + 3 CSV transactions");
    for tx in &txs {
        assert_eq!(tx.domain, DomainTag::Finance);
        assert_eq!(tx.trust, TrustTaint::UntrustedExternal);
    }
    let amount = |merchant: &str| txs.iter().find(|t| t.merchant == merchant).map(|t| t.amount_cents);
    assert_eq!(amount("HARDWARE STORE"), Some(-6420));
    assert_eq!(amount("PAYROLL"), Some(210_000));
    assert_eq!(amount("COFFEE ROASTERS"), Some(-475), "a debit is money out");
    assert_eq!(amount("CARD PAYMENT - THANK YOU"), Some(25_000), "a credit is money in");
    assert_eq!(amount("REFUND MINUS FEE"), Some(900));
    let ofx_tx = txs.iter().find(|t| t.merchant == "PAYROLL").unwrap();
    assert_eq!(ofx_tx.account, "Test Bank checking \u{2022}\u{2022}1234");
    assert_eq!(ofx_tx.transacted_at, Utc.with_ymd_and_hms(2026, 11, 15, 0, 0, 0).unwrap());

    let balances = store.list_memories(&MemoryFilter::default()).await.expect("memories");
    let balance = balances.iter().find(|m| m.title.starts_with("Account balance")).expect("balance");
    assert_eq!(balance.domain, DomainTag::Finance);
    assert_eq!(balance.trust, TrustTaint::UntrustedExternal);
    assert!(balance.content.contains("Balance: 5012.33"));
    assert!(!balance.content.contains("5550001234"), "the account number is never stored");

    let metrics = store
        .query_health_metrics(&HealthMetricFilter::default())
        .await
        .expect("health");
    for m in &metrics {
        assert_eq!(m.domain, DomainTag::Health, "{}", m.metric_type);
        assert_eq!(m.trust, TrustTaint::UntrustedExternal);
    }
    let value = |t: &str| metrics.iter().find(|m| m.metric_type == t).map(|m| m.value);
    assert_eq!(value("calories_eaten"), Some(1100.0));
    assert_eq!(value("protein_eaten"), Some(65.0));
    assert_eq!(value("dinner"), Some(700.0));
    assert_eq!(value("weight"), Some(90.7), "200 lb in kg");
    // Nothing from the nutrition export landed in Finance.
    assert!(txs.iter().all(|t| !t.merchant.contains("Breakfast")));

    // A rescan stores nothing new.
    let again = watcher.scan_once().await.expect("rescan");
    assert_eq!(again.items_ingested, 0);
    assert!(again.items_skipped_duplicate > 0);
}

/// The one-drop import and the drop folder agree on OFX identity (account + FITID), so the same
/// statement arriving both ways is stored once.
#[tokio::test]
async fn one_drop_import_and_drop_folder_share_ofx_identity() {
    let store = open_test_store();
    let sink = IngestSink::new(Arc::clone(&store));
    let now = Utc::now();
    let import = parse_finance_import(Some("checking.qfx"), QFX.as_bytes(), "import", now).expect("import");
    assert_eq!(import.format, FinanceImportFormat::Ofx);
    let mut stored = 0;
    for item in import.output.items {
        if sink.persist_item(item).await.expect("persist") {
            stored += 1;
        }
    }
    assert_eq!(stored, 3, "2 transactions and 1 balance");

    let temp = tempfile::tempdir().expect("tempdir");
    fs::write(temp.path().join("same.ofx"), QFX).unwrap();
    let config = DropFolderConfig::new(
        IngestSourceConfig {
            slug: "other".to_owned(),
            display_name: "Other".to_owned(),
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        },
        temp.path(),
    )
    .unwrap();
    let watcher = DropFolderWatcher::new(config, Arc::new(IngestSink::new(Arc::clone(&store)))).unwrap();
    let scan = watcher.scan_once().await.expect("scan");
    assert_eq!(scan.items_ingested, 0, "{scan:?}");
    assert_eq!(scan.items_skipped_duplicate, 3);
}

/// A signed `amount` CSV keeps its dedup keys: the header normalization of Issue #76 only adds
/// spellings (`Transaction Date`), it does not change what earlier imports stored.
#[test]
fn signed_amount_csv_keys_are_unchanged_by_header_normalization() {
    let lower = parse_bank_csv("bank", "acct", "date,description,amount\n2026-03-02,Coffee,-5.00\n").unwrap();
    let spaced = parse_bank_csv("bank", "acct", "Date , Description,Amount\n2026-03-02,Coffee,-5.00\n").unwrap();
    assert_eq!(lower.items.len(), 1);
    assert_eq!(lower.items[0].dedup_key, spaced.items[0].dedup_key);
    let missing = parse_bank_csv("bank", "acct", "date,description,debit\n2026-03-02,Coffee,5\n");
    assert!(missing.is_err(), "a debit column without a credit column is not a split dialect");
    let both_empty = parse_bank_csv("bank", "acct", "date,description,debit,credit\n2026-03-02,Coffee,,\n").unwrap();
    assert!(both_empty.items.is_empty());
    assert_eq!(both_empty.errors.len(), 1);
}
