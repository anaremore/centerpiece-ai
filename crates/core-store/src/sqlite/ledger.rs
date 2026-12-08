use async_trait::async_trait;
use chrono::Utc;
use core_types::LedgerTransaction;
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Row, TransactionBehavior};

use crate::crypto::VaultCipher;
use crate::error::StoreResult;
use crate::salient;
use crate::traits::{LedgerFilter, LedgerStore};

use super::{fmt_ts, limit_to_i64, parse_domain, parse_ts, parse_trust, parse_uuid, SqliteStore};

#[cfg(feature = "sqlcipher")]
fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

fn read_ledger_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<LedgerTransaction> {
    let id_str: String = row.get(0)?;
    let account_enc: Vec<u8> = row.get(1)?;
    let merchant_enc: Vec<u8> = row.get(2)?;
    let amount_cents: i64 = row.get(3)?;
    let currency: String = row.get(4)?;
    let category: Option<String> = row.get(5)?;
    let memo_enc: Option<Vec<u8>> = row.get(6)?;
    let transacted_at_str: String = row.get(7)?;
    let domain_str: String = row.get(8)?;
    let trust_str: String = row.get(9)?;

    let account = cipher.decrypt_str(
        &format!("ledger_transactions:account:{id_str}:{domain_str}:{trust_str}"),
        &account_enc,
    )?;
    let merchant = cipher.decrypt_str(
        &format!("ledger_transactions:merchant:{id_str}:{account}:{domain_str}:{trust_str}"),
        &merchant_enc,
    )?;
    let memo = match memo_enc {
        Some(blob) => Some(cipher.decrypt_str(
            &format!("ledger_transactions:memo:{id_str}:{account}:{domain_str}:{trust_str}"),
            &blob,
        )?),
        None => None,
    };
    Ok(LedgerTransaction {
        id: parse_uuid(&id_str)?,
        account,
        merchant,
        amount_cents,
        currency,
        category,
        memo,
        transacted_at: parse_ts(&transacted_at_str)?,
        domain: parse_domain(&domain_str)?,
        trust: parse_trust(&trust_str)?,
    })
}

#[async_trait]
impl LedgerStore for SqliteStore {
    async fn insert_transaction(&self, tx_item: &LedgerTransaction) -> StoreResult<()> {
        let tx_item = tx_item.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = tx_item.id.to_string();
            let domain_s = tx_item.domain.as_str();
            let trust_s = tx_item.trust.as_str();
            let account_hash = cipher.blind_index("ledger_transactions:account", &tx_item.account);
            let account_enc = cipher.encrypt_str(
                &format!("ledger_transactions:account:{id_str}:{domain_s}:{trust_s}"),
                &tx_item.account,
            )?;
            let merchant_enc = cipher.encrypt_str(
                &format!(
                    "ledger_transactions:merchant:{id_str}:{}:{domain_s}:{trust_s}",
                    tx_item.account
                ),
                &tx_item.merchant,
            )?;
            let memo_enc = match &tx_item.memo {
                Some(memo) => Some(cipher.encrypt_str(
                    &format!(
                        "ledger_transactions:memo:{id_str}:{}:{domain_s}:{trust_s}",
                        tx_item.account
                    ),
                    memo,
                )?),
                None => None,
            };

            #[cfg(feature = "sqlcipher")]
            let merchant_plain = tx_item.merchant.as_str();
            #[cfg(not(feature = "sqlcipher"))]
            let merchant_plain = "";

            conn.execute(
                "INSERT INTO ledger_transactions
                    (id, account_hash, account_enc, merchant_plain, merchant_enc, amount_cents, currency, category, memo_enc, transacted_at, domain, trust, ingested_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    id_str,
                    account_hash,
                    account_enc,
                    merchant_plain,
                    merchant_enc,
                    tx_item.amount_cents,
                    tx_item.currency,
                    tx_item.category,
                    memo_enc,
                    fmt_ts(tx_item.transacted_at),
                    domain_s,
                    trust_s,
                    fmt_ts(Utc::now()),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn insert_transactions_batch(&self, txs: &[LedgerTransaction]) -> StoreResult<usize> {
        let txs = txs.to_vec();
        self.with_writer(move |conn, cipher| {
            let db_tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let count = txs.len();
            {
                let mut stmt = db_tx.prepare(
                    "INSERT INTO ledger_transactions
                        (id, account_hash, account_enc, merchant_plain, merchant_enc, amount_cents, currency, category, memo_enc, transacted_at, domain, trust, ingested_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                )?;
                for item in txs {
                    let id_str = item.id.to_string();
                    let domain_s = item.domain.as_str();
                    let trust_s = item.trust.as_str();
                    let account_hash =
                        cipher.blind_index("ledger_transactions:account", &item.account);
                    let account_enc = cipher.encrypt_str(
                        &format!("ledger_transactions:account:{id_str}:{domain_s}:{trust_s}"),
                        &item.account,
                    )?;
                    let merchant_enc = cipher.encrypt_str(
                        &format!(
                            "ledger_transactions:merchant:{id_str}:{}:{domain_s}:{trust_s}",
                            item.account
                        ),
                        &item.merchant,
                    )?;
                    let memo_enc = match &item.memo {
                        Some(memo) => Some(cipher.encrypt_str(
                            &format!(
                                "ledger_transactions:memo:{id_str}:{}:{domain_s}:{trust_s}",
                                item.account
                            ),
                            memo,
                        )?),
                        None => None,
                    };

                    #[cfg(feature = "sqlcipher")]
                    let merchant_plain = item.merchant.as_str();
                    #[cfg(not(feature = "sqlcipher"))]
                    let merchant_plain = "";

                    stmt.execute(params![
                        id_str,
                        account_hash,
                        account_enc,
                        merchant_plain,
                        merchant_enc,
                        item.amount_cents,
                        item.currency,
                        item.category,
                        memo_enc,
                        fmt_ts(item.transacted_at),
                        domain_s,
                        trust_s,
                        fmt_ts(Utc::now()),
                    ])?;
                }
            }
            db_tx.commit()?;
            Ok(count)
        })
        .await
    }

    async fn query_transactions(&self, filter: &LedgerFilter) -> StoreResult<Vec<LedgerTransaction>> {
        if filter.limit == Some(0) {
            return Ok(Vec::new());
        }
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, account_enc, merchant_enc, amount_cents, currency, category, memo_enc, transacted_at, domain, trust
                 FROM ledger_transactions",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(account) = filter.account {
                clauses.push("account_hash = ?");
                p.push(Value::Text(
                    cipher.blind_index("ledger_transactions:account", &account),
                ));
            }
            if let Some(category) = filter.category {
                clauses.push("category = ?");
                p.push(Value::Text(category));
            }

            #[cfg(feature = "sqlcipher")]
            let post_filter_merchant: Option<String> = None;
            #[cfg(feature = "sqlcipher")]
            if let Some(merchant_sub) = filter.merchant_contains {
                clauses.push("merchant_plain LIKE ? ESCAPE '\\'");
                p.push(Value::Text(format!("%{}%", escape_like(&merchant_sub))));
            }

            #[cfg(not(feature = "sqlcipher"))]
            let post_filter_merchant: Option<String> = filter
                .merchant_contains
                .as_ref()
                .map(|s| s.to_lowercase());

            if let Some(domain) = filter.domain {
                clauses.push("domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                clauses.push("trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if let Some(since) = filter.since {
                clauses.push("transacted_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                clauses.push("transacted_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY transacted_at DESC");
            if post_filter_merchant.is_none() {
                if let Some(limit) = filter.limit {
                    sql.push_str(" LIMIT ?");
                    p.push(Value::Integer(limit_to_i64(limit)));
                }
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let tx = read_ledger_row(row, cipher)?;
                if let Some(needle) = &post_filter_merchant {
                    if !tx.merchant.to_lowercase().contains(needle) {
                        continue;
                    }
                }
                out.push(tx);
                if post_filter_merchant.is_some() {
                    if let Some(limit) = filter.limit {
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
            }
            Ok(out)
        })
        .await
    }

    async fn search_transactions_salient(
        &self,
        tokens: &[String],
        limit: usize,
    ) -> StoreResult<Vec<LedgerTransaction>> {
        if tokens.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let tokens = tokens.to_vec();
        self.with_reader(move |conn, cipher| {
            // Only the newest rows are looked at, so the cost stays bounded per turn. Without
            // SQLCipher the merchant is only stored encrypted and is matched after decryption.
            let mut stmt = conn.prepare(
                "SELECT id, account_enc, merchant_enc, amount_cents, currency, category, memo_enc, transacted_at, domain, trust
                 FROM ledger_transactions ORDER BY transacted_at DESC LIMIT ?1",
            )?;
            let mut rows = stmt.query(params![limit_to_i64(salient::LEDGER_SCAN_LIMIT)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let tx = read_ledger_row(row, cipher)?;
                let mut words = salient::tokenize(&tx.merchant);
                if let Some(category) = &tx.category {
                    words.extend(salient::tokenize(category));
                }
                if salient::overlap(&tokens, &words) > 0 {
                    out.push(tx);
                    if out.len() >= limit {
                        break;
                    }
                }
            }
            Ok(out)
        })
        .await
    }
}

