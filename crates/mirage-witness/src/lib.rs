//! External monotonic witness ledger and checkpoint signing logic.
//!
//! Unlike the decoy `/mcp` endpoint (which hides bypass existence), this is a
//! defender-operated service on a separate machine: rejecting bad push tokens
//! with HTTP 401 here is intentional and does not leak any decoy behavior.
//! Signing keys live only in `OnlineSigningKeys` inside this process.

use mirage_core::checkpoint::{
    canonical_checkpoint_bytes, validate_checkpoint_fields, validate_checkpoint_transition,
    CheckpointHead,
};
use mirage_pq::{verify_root_cert, OnlineSigningKeys, SignedRootCert};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use subtle::ConstantTimeEq;

pub mod liveness;
pub mod policy;
pub mod server;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_BODY_BYTES: usize = 16 * 1024;
pub const DEFAULT_PAGE_LIMIT: usize = 100;
pub const MAX_PAGE_LIMIT: usize = 1_000;

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub status: u16,
    pub body: String,
}

fn json_reply(status: u16, value: serde_json::Value) -> HttpReply {
    HttpReply {
        status,
        body: value.to_string(),
    }
}

fn error_reply(status: u16, code: &str) -> HttpReply {
    json_reply(status, json!({"error": code}))
}

struct Inner {
    conn: Connection,
    keys: OnlineSigningKeys,
    root_cert: SignedRootCert,
    root_key_id: String,
    active: policy::KeyBinding,
    min_epoch: u64,
}

pub struct WitnessState {
    inner: Mutex<Inner>,
    push_digest: [u8; 32],
}

impl WitnessState {
    /// Open the witness ledger and validate startup invariants before serving:
    /// the supplied root certificate must verify against the operator-pinned
    /// root public key AND bind exactly the online keys loaded from disk.
    pub fn open(
        db_path: &Path,
        keys: OnlineSigningKeys,
        root_cert: SignedRootCert,
        push_token: &str,
        pinned_root_pub_hex: &str,
        min_epoch: u64,
    ) -> Result<Self, String> {
        if push_token.len() < 32 || !push_token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(
                "witness push token must be at least 32 ASCII graphic non-whitespace characters"
                    .to_string(),
            );
        }
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "witness system clock is before the Unix epoch".to_string())?;
        let now_unix = i64::try_from(now_unix.as_secs())
            .map_err(|_| "witness system clock exceeds the supported range".to_string())?;
        let cert_vk = verify_root_cert(pinned_root_pub_hex, &root_cert, Some(now_unix))
            .map_err(|e| format!("witness root certificate failed verification: {e}"))?;
        if cert_vk != keys.verifying_keys() {
            return Err(
                "witness online keys do not match the public keys bound by the root certificate"
                    .to_string(),
            );
        }
        let active = policy::KeyBinding {
            epoch: root_cert.cert.key_epoch,
            ed25519_pub: root_cert.cert.ed25519_pub.clone(),
            ml_dsa_65_pub: root_cert.cert.ml_dsa_65_pub.clone(),
        };
        let root_key_id = root_cert.cert.root_key_id.clone();
        let mut conn =
            Connection::open(db_path).map_err(|e| format!("open witness ledger: {e}"))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| format!("set witness busy timeout: {e}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS witnessed_checkpoints (
                store_id TEXT NOT NULL,
                checkpoint_seq INTEGER NOT NULL,
                head_rowid INTEGER NOT NULL,
                canonical BLOB NOT NULL,
                envelope TEXT NOT NULL,
                PRIMARY KEY (store_id, checkpoint_seq)
            );",
        )
        .map_err(|e| format!("initialize witness ledger schema: {e}"))?;
        policy::migrate_startup(
            &mut conn,
            pinned_root_pub_hex,
            &root_key_id,
            &active,
            min_epoch,
        )?;
        let push_digest: [u8; 32] = Sha256::digest(push_token.as_bytes()).into();
        Ok(Self {
            inner: Mutex::new(Inner {
                conn,
                keys,
                root_cert,
                root_key_id,
                active,
                min_epoch,
            }),
            push_digest,
        })
    }

    fn lock_inner(&self) -> Result<MutexGuard<'_, Inner>, HttpReply> {
        self.inner
            .lock()
            .map_err(|_| error_reply(500, "ledger_lock_unavailable"))
    }

    fn push_authorized(&self, headers: &[(String, String)]) -> bool {
        let values: Vec<&str> = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.as_str())
            .collect();
        if values.len() != 1 {
            return false;
        }
        let Some((scheme, credential)) = values[0].split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("bearer")
            || credential.is_empty()
            || credential.chars().any(char::is_whitespace)
        {
            return false;
        }
        let presented: [u8; 32] = Sha256::digest(credential.as_bytes()).into();
        bool::from(self.push_digest.ct_eq(&presented))
    }

    pub fn handle(&self, request: &HttpRequest) -> HttpReply {
        let (path_only, query) = match request.path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (request.path.as_str(), ""),
        };
        match (request.method.as_str(), path_only) {
            ("POST", "/v1/checkpoints") => {
                if !self.push_authorized(&request.headers) {
                    return error_reply(401, "unauthorized");
                }
                let mut inner = match self.lock_inner() {
                    Ok(guard) => guard,
                    Err(reply) => return reply,
                };
                self.post_checkpoint(&mut inner, &request.body)
            }
            ("GET", "/v1/head") => {
                let inner = match self.lock_inner() {
                    Ok(guard) => guard,
                    Err(reply) => return reply,
                };
                self.get_head(&inner, query)
            }
            ("GET", "/v1/checkpoints") => {
                let inner = match self.lock_inner() {
                    Ok(guard) => guard,
                    Err(reply) => return reply,
                };
                self.get_checkpoints(&inner, query)
            }
            (_, "/v1/checkpoints" | "/v1/head") => error_reply(405, "method_not_allowed"),
            _ => error_reply(404, "not_found"),
        }
    }

    fn post_checkpoint(&self, inner: &mut Inner, body: &[u8]) -> HttpReply {
        let now_unix = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(now) => match i64::try_from(now.as_secs()) {
                Ok(now) => now,
                Err(_) => return error_reply(500, "clock_out_of_range"),
            },
            Err(_) => return error_reply(500, "clock_before_epoch"),
        };
        self.post_checkpoint_at(inner, body, now_unix)
    }

    fn post_checkpoint_at(&self, inner: &mut Inner, body: &[u8], now_unix: i64) -> HttpReply {
        if body.len() > MAX_BODY_BYTES {
            return error_reply(413, "body_too_large");
        }
        let candidate: CheckpointHead = match serde_json::from_slice(body) {
            Ok(head) => head,
            Err(_) => return error_reply(400, "invalid_checkpoint_json"),
        };
        if validate_checkpoint_fields(&candidate).is_err() {
            return error_reply(400, "invalid_checkpoint_fields");
        }
        let canonical = match canonical_checkpoint_bytes(&candidate) {
            Ok(bytes) => bytes,
            Err(_) => return error_reply(500, "canonicalization_failed"),
        };
        let (seq_sql, head_rowid_sql): (i64, i64) = match (
            i64::try_from(candidate.checkpoint_seq),
            i64::try_from(candidate.head_rowid),
        ) {
            (Ok(seq), Ok(rowid)) => (seq, rowid),
            _ => return error_reply(400, "invalid_checkpoint_fields"),
        };
        match existing_row(&inner.conn, &candidate.store_id, seq_sql) {
            Ok(Some((stored_canonical, stored_envelope))) => {
                return if stored_canonical == canonical {
                    HttpReply {
                        status: 200,
                        body: stored_envelope,
                    }
                } else {
                    error_reply(409, "checkpoint_conflict")
                };
            }
            Ok(None) => {}
            Err(_) => return error_reply(500, "ledger_read_failed"),
        }
        post_new_checkpoint(
            inner,
            candidate,
            canonical,
            seq_sql,
            head_rowid_sql,
            now_unix,
        )
        .unwrap_or_else(|reply| reply)
    }

    fn get_head(&self, inner: &Inner, query: &str) -> HttpReply {
        let store_filter = match query_param(query, "store_id") {
            Ok(Some(value)) => {
                if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return error_reply(400, "invalid_store_id_query");
                }
                Some(value)
            }
            Ok(None) => None,
            Err(_) => return error_reply(400, "invalid_query"),
        };
        let row: rusqlite::Result<Option<String>> = match &store_filter {
            Some(sid) => inner
                .conn
                .query_row(
                    "SELECT envelope FROM witnessed_checkpoints
                     WHERE store_id = ?1 ORDER BY checkpoint_seq DESC LIMIT 1",
                    params![sid],
                    |r| r.get(0),
                )
                .optional(),
            None => inner
                .conn
                .query_row(
                    "SELECT envelope FROM witnessed_checkpoints
                     ORDER BY rowid DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional(),
        };
        match row {
            Ok(Some(envelope)) => HttpReply {
                status: 200,
                body: envelope,
            },
            Ok(None) => error_reply(404, "no_checkpoints"),
            Err(_) => error_reply(500, "ledger_read_failed"),
        }
    }

    fn get_checkpoints(&self, inner: &Inner, query: &str) -> HttpReply {
        let after_seq: u64 = match query_param(query, "after_seq") {
            Ok(Some(v)) => match v.parse::<u64>() {
                Ok(n) => n,
                Err(_) => return error_reply(400, "invalid_after_seq"),
            },
            Ok(None) => 0,
            Err(_) => return error_reply(400, "invalid_query"),
        };
        let limit: usize = match query_param(query, "limit") {
            Ok(Some(v)) => match v.parse::<usize>() {
                Ok(n) if (1..=MAX_PAGE_LIMIT).contains(&n) => n,
                _ => return error_reply(400, "invalid_limit"),
            },
            Ok(None) => DEFAULT_PAGE_LIMIT,
            Err(_) => return error_reply(400, "invalid_query"),
        };
        let store_filter = match query_param(query, "store_id") {
            Ok(Some(value)) => {
                if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return error_reply(400, "invalid_store_id_query");
                }
                Some(value)
            }
            Ok(None) => None,
            Err(_) => return error_reply(400, "invalid_query"),
        };
        let after_sql = match i64::try_from(after_seq) {
            Ok(v) => v,
            Err(_) => return error_reply(400, "invalid_after_seq"),
        };
        let limit_sql = limit as i64;
        let mut rows_out: Vec<serde_json::Value> = Vec::new();
        let fetch = |sql: &str, store: Option<&str>| -> rusqlite::Result<Vec<String>> {
            let mut stmt = inner.conn.prepare(sql)?;
            let map_row = |r: &rusqlite::Row<'_>| r.get::<_, String>(0);
            let rows: Vec<String> = match store {
                Some(sid) => stmt
                    .query_map(params![sid, after_sql, limit_sql], map_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
                None => stmt
                    .query_map(params![after_sql, limit_sql], map_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
            };
            Ok(rows)
        };
        let fetched = match &store_filter {
            Some(sid) => fetch(
                "SELECT envelope FROM witnessed_checkpoints
                 WHERE store_id = ?1 AND checkpoint_seq > ?2
                 ORDER BY checkpoint_seq ASC LIMIT ?3",
                Some(sid),
            ),
            None => fetch(
                "SELECT envelope FROM witnessed_checkpoints
                 WHERE checkpoint_seq > ?1
                 ORDER BY checkpoint_seq ASC LIMIT ?2",
                None,
            ),
        };
        let strings = match fetched {
            Ok(rows) => rows,
            Err(_) => return error_reply(500, "ledger_read_failed"),
        };
        for text in strings {
            match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(value) => rows_out.push(value),
                Err(_) => return error_reply(500, "ledger_decode_failed"),
            }
        }
        json_reply(200, serde_json::Value::Array(rows_out))
    }
}

fn existing_row(
    conn: &Connection,
    store_id: &str,
    checkpoint_seq: i64,
) -> Result<Option<(Vec<u8>, String)>, String> {
    conn.query_row(
        "SELECT canonical, envelope FROM witnessed_checkpoints
         WHERE store_id = ?1 AND checkpoint_seq = ?2",
        params![store_id, checkpoint_seq],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .map_err(|_| "ledger_read_failed".to_string())
}

fn previous_head(conn: &Connection, store_id: &str) -> Result<Option<CheckpointHead>, String> {
    let bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT canonical FROM witnessed_checkpoints
             WHERE store_id = ?1 ORDER BY checkpoint_seq DESC LIMIT 1",
            params![store_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| "ledger_read_failed".to_string())?;
    bytes
        .map(|value| serde_json::from_slice(&value).map_err(|_| "ledger_decode_failed".to_string()))
        .transpose()
}

fn certificate_window_valid(root_cert: &SignedRootCert, now_unix: i64) -> bool {
    now_unix >= root_cert.cert.not_before_unix && now_unix <= root_cert.cert.not_after_unix
}

fn post_new_checkpoint(
    inner: &mut Inner,
    candidate: CheckpointHead,
    canonical: Vec<u8>,
    seq_sql: i64,
    head_rowid_sql: i64,
    now_unix: i64,
) -> Result<HttpReply, HttpReply> {
    let Inner {
        conn,
        keys,
        root_cert,
        root_key_id,
        active,
        min_epoch,
    } = inner;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| error_reply(500, "ledger_write_failed"))?;
    if let Some((stored_canonical, stored_envelope)) =
        existing_row(&tx, &candidate.store_id, seq_sql).map_err(|code| error_reply(500, &code))?
    {
        tx.commit()
            .map_err(|_| error_reply(500, "ledger_write_failed"))?;
        return Ok(if stored_canonical == canonical {
            HttpReply {
                status: 200,
                body: stored_envelope,
            }
        } else {
            error_reply(409, "checkpoint_conflict")
        });
    }
    let previous =
        previous_head(&tx, &candidate.store_id).map_err(|code| error_reply(500, &code))?;
    if validate_checkpoint_transition(previous.as_ref(), &candidate).is_err() {
        return Err(error_reply(400, "invalid_checkpoint_transition"));
    }
    if !certificate_window_valid(root_cert, now_unix) {
        return Err(error_reply(503, "certificate_expired"));
    }
    policy::check_active(&tx, root_key_id, active, *min_epoch).map_err(|error| match error {
        policy::PolicyError::StaleSigner(_) => error_reply(503, "stale_signer"),
        policy::PolicyError::Storage(_) => error_reply(500, "ledger_read_failed"),
    })?;
    policy::persist_active(&tx, root_key_id, active)
        .map_err(|_| error_reply(500, "ledger_write_failed"))?;
    let envelope = keys
        .sign_checkpoint(candidate.clone(), root_cert.clone())
        .map_err(|_| error_reply(500, "checkpoint_sign_failed"))?;
    let envelope_json =
        serde_json::to_string(&envelope).map_err(|_| error_reply(500, "envelope_encode_failed"))?;
    tx.execute(
        "INSERT INTO witnessed_checkpoints
            (store_id, checkpoint_seq, head_rowid, canonical, envelope)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            candidate.store_id,
            seq_sql,
            head_rowid_sql,
            canonical,
            envelope_json
        ],
    )
    .map_err(|_| error_reply(500, "ledger_write_failed"))?;
    tx.commit()
        .map_err(|_| error_reply(500, "ledger_write_failed"))?;
    Ok(HttpReply {
        status: 200,
        body: envelope_json,
    })
}

fn query_param(query: &str, key: &str) -> Result<Option<String>, ()> {
    let mut found = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(());
        };
        if k == key {
            if found.is_some() {
                return Err(());
            }
            found = Some(v.to_string());
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_core::checkpoint::{checkpoint_digest_hex, genesis_checkpoint_digest, sha256_hex};
    use mirage_pq::{OfflineRootKeypair, SignedCheckpoint};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;

    const TEST_TOKEN: &str = "witness-test-push-token-0123456789abcdef";

    struct TempDb(PathBuf);
    impl TempDb {
        fn new() -> Self {
            static N: AtomicU64 = AtomicU64::new(1);
            let id = N.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "mirage-witness-test-{}-{id}.db",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&p);
            Self(p)
        }
    }
    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn fixture() -> &'static (String, [u8; 32], [u8; 32], SignedRootCert) {
        static CELL: OnceLock<(String, [u8; 32], [u8; 32], SignedRootCert)> = OnceLock::new();
        CELL.get_or_init(|| {
            let root = OfflineRootKeypair::generate().expect("root keygen");
            let online = OnlineSigningKeys::generate().expect("online keygen");
            let (ed, ml) = online.export_seeds();
            let cert = root
                .issue_root_cert(
                    &online.verifying_keys(),
                    1,
                    1_700_000_000,
                    1_900_000_000,
                    "test-root",
                )
                .expect("cert issue");
            (root.verifying_key_hex(), ed, ml, cert)
        })
    }

    fn new_state(db: &TempDb) -> (WitnessState, String) {
        let (root_hex, ed, ml, cert) = fixture();
        let keys = OnlineSigningKeys::from_seeds(ed, ml).expect("from seeds");
        let state = WitnessState::open(&db.0, keys, cert.clone(), TEST_TOKEN, root_hex, 1)
            .expect("open witness state");
        (state, root_hex.clone())
    }

    fn chain(count: u64, tag: &str) -> Vec<CheckpointHead> {
        let sid = "0123456789abcdef0123456789abcdef".to_string();
        let mut out: Vec<CheckpointHead> = Vec::new();
        for i in 1..=count {
            let prev_digest = match out.last() {
                Some(prev) => checkpoint_digest_hex(prev).expect("prev digest"),
                None => genesis_checkpoint_digest(&sid),
            };
            out.push(CheckpointHead {
                checkpoint_version: 1,
                alg_suite: "ed25519+ml-dsa-65/v1".to_string(),
                store_id: sid.clone(),
                checkpoint_seq: i,
                head_rowid: i * 10,
                chain_head: sha256_hex(format!("{tag}-chain-{i}").as_bytes()),
                prev_checkpoint_digest: prev_digest,
                interval_secs: 60,
                created_at_unix: 1_800_000_000 + i as i64,
            });
        }
        out
    }

    fn post(state: &WitnessState, value: &serde_json::Value, token: Option<&str>) -> HttpReply {
        let mut headers = Vec::new();
        if let Some(t) = token {
            headers.push(("authorization".to_string(), format!("Bearer {t}")));
        }
        state.handle(&HttpRequest {
            method: "POST".to_string(),
            path: "/v1/checkpoints".to_string(),
            headers,
            body: serde_json::to_vec(value).expect("serialize"),
        })
    }

    fn get(state: &WitnessState, path: &str) -> HttpReply {
        state.handle(&HttpRequest {
            method: "GET".to_string(),
            path: path.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        })
    }

    #[test]
    fn rejects_unauthorized_and_duplicate_auth_without_signing() {
        let db = TempDb::new();
        let (state, _) = new_state(&db);
        let c = &chain(1, "auth")[0];
        let v = serde_json::to_value(c).expect("value");
        assert_eq!(post(&state, &v, None).status, 401);
        assert_eq!(
            post(&state, &v, Some("wrong-token-but-long-enough-1234")).status,
            401
        );
        let dup = state.handle(&HttpRequest {
            method: "POST".to_string(),
            path: "/v1/checkpoints".to_string(),
            headers: vec![
                ("Authorization".into(), format!("Bearer {TEST_TOKEN}")),
                ("authorization".into(), format!("Bearer {TEST_TOKEN}")),
            ],
            body: serde_json::to_vec(&v).expect("ser"),
        });
        assert_eq!(dup.status, 401);
        assert_eq!(get(&state, "/v1/head").status, 404);
    }

    #[test]
    fn idempotent_retry_is_byte_identical_and_fork_is_never_overwritten() {
        let db = TempDb::new();
        let (state, root_hex) = new_state(&db);
        let heads = chain(3, "fork");
        let r1 = post(
            &state,
            &serde_json::to_value(&heads[0]).unwrap(),
            Some(TEST_TOKEN),
        );
        assert_eq!(r1.status, 200, "{}", r1.body);
        let env1: SignedCheckpoint = serde_json::from_str(&r1.body).expect("envelope json");
        env1.verify(&root_hex)
            .expect("envelope verifies against root");

        // Retry with differently ordered JSON keys: canonical bytes match.
        let reordered = serde_json::json!({
            "created_at_unix": heads[0].created_at_unix,
            "interval_secs": heads[0].interval_secs,
            "prev_checkpoint_digest": heads[0].prev_checkpoint_digest,
            "chain_head": heads[0].chain_head,
            "head_rowid": heads[0].head_rowid,
            "checkpoint_seq": 1,
            "store_id": heads[0].store_id,
            "alg_suite": heads[0].alg_suite,
            "checkpoint_version": 1,
        });
        let r1_retry = post(&state, &reordered, Some(TEST_TOKEN));
        assert_eq!(r1_retry.status, 200);
        assert_eq!(
            r1_retry.body, r1.body,
            "idempotent retry returns stored envelope verbatim"
        );

        let mut fork1 = heads[0].clone();
        fork1.chain_head = "e".repeat(64);
        let rfork = post(
            &state,
            &serde_json::to_value(&fork1).unwrap(),
            Some(TEST_TOKEN),
        );
        assert_eq!(rfork.status, 409);
        assert_eq!(get(&state, "/v1/head").body, r1.body);
        let list: Vec<serde_json::Value> =
            serde_json::from_str(&get(&state, "/v1/checkpoints").body).expect("list json");
        assert_eq!(list.len(), 1);

        // Build forward chain and test invalid link and rollback candidates.
        assert_eq!(
            post(
                &state,
                &serde_json::to_value(&heads[1]).unwrap(),
                Some(TEST_TOKEN)
            )
            .status,
            200
        );
        assert_eq!(
            post(
                &state,
                &serde_json::to_value(&heads[2]).unwrap(),
                Some(TEST_TOKEN)
            )
            .status,
            200
        );
        let page: Vec<serde_json::Value> =
            serde_json::from_str(&get(&state, "/v1/checkpoints?after_seq=2&limit=1").body)
                .expect("page");
        assert_eq!(page.len(), 1);
        assert_eq!(page[0]["checkpoint"]["checkpoint_seq"].as_u64(), Some(3));

        let mut bad_link = heads[2].clone();
        bad_link.checkpoint_seq = 4;
        bad_link.prev_checkpoint_digest = "0".repeat(64);
        assert_eq!(
            post(
                &state,
                &serde_json::to_value(&bad_link).unwrap(),
                Some(TEST_TOKEN)
            )
            .status,
            400
        );

        let mut rollback = heads[2].clone();
        rollback.checkpoint_seq = 4;
        rollback.head_rowid = 5; // lower than witnessed head_rowid 30
        assert_eq!(
            post(
                &state,
                &serde_json::to_value(&rollback).unwrap(),
                Some(TEST_TOKEN)
            )
            .status,
            400
        );
        assert_eq!(
            serde_json::from_str::<SignedCheckpoint>(&get(&state, "/v1/head").body)
                .expect("head env")
                .checkpoint
                .checkpoint_seq,
            3
        );
    }

    #[test]
    fn startup_rejects_expired_and_not_yet_valid_certificates() {
        let root = OfflineRootKeypair::generate().expect("root keygen");
        let online = OnlineSigningKeys::generate().expect("online keygen");
        let (ed, ml) = online.export_seeds();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_secs() as i64;
        let expired = root
            .issue_root_cert(&online.verifying_keys(), 1, 0, 1, "expired")
            .expect("expired cert");
        let future = root
            .issue_root_cert(
                &online.verifying_keys(),
                2,
                now.saturating_add(3_600),
                now.saturating_add(7_200),
                "not-yet-valid",
            )
            .expect("future cert");

        for (tag, cert) in [("expired", expired), ("future", future)] {
            let db = TempDb::new();
            let keys = OnlineSigningKeys::from_seeds(&ed, &ml).expect("keys from seeds");
            assert!(
                WitnessState::open(&db.0, keys, cert, TEST_TOKEN, &root.verifying_key_hex(), 1)
                    .is_err(),
                "witness accepted {tag} certificate"
            );
        }
    }

    #[test]
    fn startup_fails_closed_on_key_cert_or_root_mismatch_and_weak_token() {
        let db = TempDb::new();
        let (root_hex, ed, ml, cert) = fixture();
        let online = OnlineSigningKeys::from_seeds(ed, ml).expect("keys");
        assert!(WitnessState::open(
            &db.0,
            OnlineSigningKeys::from_seeds(ed, ml).unwrap(),
            cert.clone(),
            "short",
            root_hex,
            1
        )
        .is_err());
        let other_root = OfflineRootKeypair::generate().expect("other root");
        assert!(WitnessState::open(
            &db.0,
            online,
            cert.clone(),
            TEST_TOKEN,
            &other_root.verifying_key_hex(),
            1
        )
        .is_err());
        let different_online = OnlineSigningKeys::generate().expect("other online");
        let db2 = TempDb::new();
        assert!(WitnessState::open(
            &db2.0,
            different_online,
            cert.clone(),
            TEST_TOKEN,
            root_hex,
            1
        )
        .is_err());
    }

    fn startup_error(result: Result<WitnessState, String>) -> String {
        match result {
            Ok(_) => panic!("startup unexpectedly succeeded"),
            Err(error) => error,
        }
    }

    fn insert_history(db: &TempDb, envelope: &SignedCheckpoint) {
        let conn = Connection::open(&db.0).expect("open history db");
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS witnessed_checkpoints (
                store_id TEXT NOT NULL,
                checkpoint_seq INTEGER NOT NULL,
                head_rowid INTEGER NOT NULL,
                canonical BLOB NOT NULL,
                envelope TEXT NOT NULL,
                PRIMARY KEY (store_id, checkpoint_seq)
            );",
        )
        .expect("history schema");
        conn.execute(
            "INSERT INTO witnessed_checkpoints
                (store_id, checkpoint_seq, head_rowid, canonical, envelope)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                envelope.checkpoint.store_id,
                i64::try_from(envelope.checkpoint.checkpoint_seq).expect("sequence range"),
                i64::try_from(envelope.checkpoint.head_rowid).expect("rowid range"),
                canonical_checkpoint_bytes(&envelope.checkpoint).expect("canonical"),
                serde_json::to_string(envelope).expect("envelope JSON"),
            ],
        )
        .expect("insert history");
    }

    #[test]
    fn startup_rejects_unverifiable_history() {
        let root = OfflineRootKeypair::generate().expect("root");
        let online = OnlineSigningKeys::generate().expect("online");
        let (ed, ml) = online.export_seeds();
        let cert = root
            .issue_root_cert(
                &online.verifying_keys(),
                1,
                1_700_000_000,
                1_900_000_000,
                "root",
            )
            .expect("cert");
        let head = chain(1, "startup-invalid")[0].clone();

        for damage in ["root", "online", "json"] {
            let db = TempDb::new();
            let mut envelope = online
                .sign_checkpoint(head.clone(), cert.clone())
                .expect("sign");
            match damage {
                "root" => envelope.root_cert.root_sig = "00".to_string(),
                "online" => envelope.signature.ed25519_sig = "00".to_string(),
                _ => {
                    let conn = Connection::open(&db.0).expect("db");
                    conn.execute_batch(
                        "CREATE TABLE witnessed_checkpoints (
                            store_id TEXT NOT NULL,
                            checkpoint_seq INTEGER NOT NULL,
                            head_rowid INTEGER NOT NULL,
                            canonical BLOB NOT NULL,
                            envelope TEXT NOT NULL,
                            PRIMARY KEY (store_id, checkpoint_seq)
                        );",
                    )
                    .expect("schema");
                    conn.execute(
                        "INSERT INTO witnessed_checkpoints VALUES ('store', 1, 1, X'00', '{')",
                        [],
                    )
                    .expect("malformed row");
                }
            }
            if damage != "json" {
                insert_history(&db, &envelope);
            }
            let keys = OnlineSigningKeys::from_seeds(&ed, &ml).expect("keys");
            assert!(
                WitnessState::open(
                    &db.0,
                    keys,
                    cert.clone(),
                    TEST_TOKEN,
                    &root.verifying_key_hex(),
                    1,
                )
                .is_err(),
                "accepted {damage} history"
            );
            let conn = Connection::open(&db.0).expect("verify unchanged");
            let policy_table_exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'witness_policy')",
                    [],
                    |row| row.get(0),
                )
                .expect("policy table check");
            if policy_table_exists {
                let policies = conn
                    .query_row("SELECT COUNT(*) FROM witness_policy", [], |row| {
                        row.get::<_, i64>(0)
                    })
                    .expect("policy count");
                assert_eq!(policies, 0, "{damage} changed policy");
            }
        }
    }

    #[test]
    fn startup_migration_requires_latest_legacy_binding_and_rejects_mixed_roots() {
        let root = OfflineRootKeypair::generate().expect("root");
        let first = OnlineSigningKeys::generate().expect("first keys");
        let second = OnlineSigningKeys::generate().expect("second keys");
        let first_cert = root
            .issue_root_cert(
                &first.verifying_keys(),
                1,
                1_700_000_000,
                1_900_000_000,
                "root",
            )
            .expect("first cert");
        let second_cert = root
            .issue_root_cert(
                &second.verifying_keys(),
                1,
                1_700_000_000,
                1_900_000_000,
                "root",
            )
            .expect("second cert");
        let heads = chain(2, "legacy");
        let db = TempDb::new();
        insert_history(
            &db,
            &first
                .sign_checkpoint(heads[0].clone(), first_cert.clone())
                .expect("first"),
        );
        insert_history(
            &db,
            &second
                .sign_checkpoint(heads[1].clone(), second_cert.clone())
                .expect("second"),
        );
        let (first_ed, first_ml) = first.export_seeds();
        let error = startup_error(WitnessState::open(
            &db.0,
            OnlineSigningKeys::from_seeds(&first_ed, &first_ml).expect("old keys"),
            first_cert,
            TEST_TOKEN,
            &root.verifying_key_hex(),
            1,
        ));
        assert!(error.contains("rotate to epoch 2 or higher"), "{error}");
        let (second_ed, second_ml) = second.export_seeds();
        WitnessState::open(
            &db.0,
            OnlineSigningKeys::from_seeds(&second_ed, &second_ml).expect("latest keys"),
            second_cert.clone(),
            TEST_TOKEN,
            &root.verifying_key_hex(),
            1,
        )
        .expect("latest legacy binding");

        let other_root = OfflineRootKeypair::generate().expect("other root");
        let mixed_cert = other_root
            .issue_root_cert(
                &second.verifying_keys(),
                1,
                1_700_000_000,
                1_900_000_000,
                "other",
            )
            .expect("other cert");
        let mixed_db = TempDb::new();
        insert_history(
            &mixed_db,
            &second
                .sign_checkpoint(heads[0].clone(), second_cert.clone())
                .expect("second"),
        );
        insert_history(
            &mixed_db,
            &second
                .sign_checkpoint(heads[1].clone(), mixed_cert)
                .expect("mixed"),
        );
        let error = startup_error(WitnessState::open(
            &mixed_db.0,
            OnlineSigningKeys::from_seeds(&second_ed, &second_ml).expect("latest keys"),
            second_cert,
            TEST_TOKEN,
            &root.verifying_key_hex(),
            1,
        ));
        assert!(error.contains("mixed_root_ledger"), "{error}");
    }

    #[test]
    fn startup_rotation_persists_before_any_new_checkpoint() {
        let root = OfflineRootKeypair::generate().expect("root");
        let old = OnlineSigningKeys::generate().expect("old keys");
        let new = OnlineSigningKeys::generate().expect("new keys");
        let old_cert = root
            .issue_root_cert(
                &old.verifying_keys(),
                1,
                1_700_000_000,
                1_900_000_000,
                "root",
            )
            .expect("old cert");
        let new_cert = root
            .issue_root_cert(
                &new.verifying_keys(),
                2,
                1_700_000_000,
                1_900_000_000,
                "root",
            )
            .expect("new cert");
        let db = TempDb::new();
        let (new_ed, new_ml) = new.export_seeds();
        WitnessState::open(
            &db.0,
            OnlineSigningKeys::from_seeds(&new_ed, &new_ml).expect("new keys"),
            new_cert,
            TEST_TOKEN,
            &root.verifying_key_hex(),
            1,
        )
        .expect("rotation");
        let (old_ed, old_ml) = old.export_seeds();
        assert!(
            WitnessState::open(
                &db.0,
                OnlineSigningKeys::from_seeds(&old_ed, &old_ml).expect("old keys"),
                old_cert,
                TEST_TOKEN,
                &root.verifying_key_hex(),
                1,
            )
            .is_err(),
            "old cert restarted after rotation"
        );
    }

    #[test]
    fn startup_rejects_active_cert_behind_verified_history() {
        let db = TempDb::new();
        let (root_hex, ed, ml, cert) = fixture();
        let keys = OnlineSigningKeys::from_seeds(ed, ml).expect("keys");
        let history = keys
            .sign_checkpoint(chain(1, "stale-history")[0].clone(), cert.clone())
            .expect("sign");
        insert_history(&db, &history);
        let error = startup_error(WitnessState::open(
            &db.0,
            keys,
            cert.clone(),
            TEST_TOKEN,
            root_hex,
            2,
        ));
        assert!(error.contains("epoch_below_minimum"), "{error}");
    }

    #[test]
    fn startup_rejects_zero_minimum_epoch() {
        let db = TempDb::new();
        let (root_hex, ed, ml, cert) = fixture();
        let keys = OnlineSigningKeys::from_seeds(ed, ml).expect("keys");
        let error = startup_error(WitnessState::open(
            &db.0,
            keys,
            cert.clone(),
            TEST_TOKEN,
            root_hex,
            0,
        ));
        assert!(error.contains("epoch_out_of_range"), "{error}");
    }

    fn ledger_row_count(db: &TempDb) -> i64 {
        Connection::open(&db.0)
            .expect("open ledger")
            .query_row("SELECT COUNT(*) FROM witnessed_checkpoints", [], |row| {
                row.get(0)
            })
            .expect("row count")
    }

    #[test]
    fn running_policy_rejects_stale_signer_without_inserting() {
        let root = OfflineRootKeypair::generate().expect("root");
        let old = OnlineSigningKeys::generate().expect("old keys");
        let new = OnlineSigningKeys::generate().expect("new keys");
        let old_cert = root
            .issue_root_cert(
                &old.verifying_keys(),
                1,
                1_700_000_000,
                1_900_000_000,
                "root",
            )
            .expect("old cert");
        let new_cert = root
            .issue_root_cert(
                &new.verifying_keys(),
                2,
                1_700_000_000,
                1_900_000_000,
                "root",
            )
            .expect("new cert");
        let db = TempDb::new();
        let (old_ed, old_ml) = old.export_seeds();
        let old_state = WitnessState::open(
            &db.0,
            OnlineSigningKeys::from_seeds(&old_ed, &old_ml).expect("old keys"),
            old_cert,
            TEST_TOKEN,
            &root.verifying_key_hex(),
            1,
        )
        .expect("old state");
        let (new_ed, new_ml) = new.export_seeds();
        let _new_state = WitnessState::open(
            &db.0,
            OnlineSigningKeys::from_seeds(&new_ed, &new_ml).expect("new keys"),
            new_cert,
            TEST_TOKEN,
            &root.verifying_key_hex(),
            1,
        )
        .expect("rotated state");
        let reply = post(
            &old_state,
            &serde_json::to_value(&chain(1, "running-stale")[0]).expect("head"),
            Some(TEST_TOKEN),
        );
        assert_eq!(reply.status, 503);
        assert!(reply.body.contains("stale_signer"), "{}", reply.body);
        assert_eq!(ledger_row_count(&db), 0);
    }

    #[test]
    fn running_policy_expiry_and_floor_do_not_break_identical_retry() {
        let db = TempDb::new();
        let (state, _) = new_state(&db);
        let head = chain(2, "running-window");
        let first = post(
            &state,
            &serde_json::to_value(&head[0]).expect("head"),
            Some(TEST_TOKEN),
        );
        assert_eq!(first.status, 200, "{}", first.body);
        {
            let mut inner = state.inner.lock().expect("inner");
            let expired = state.post_checkpoint_at(
                &mut inner,
                &serde_json::to_vec(&head[1]).expect("body"),
                1_900_000_001,
            );
            assert_eq!(expired.status, 503);
            assert!(expired.body.contains("certificate_expired"));
            inner.min_epoch = 2;
        }
        let retry = post(
            &state,
            &serde_json::to_value(&head[0]).expect("head"),
            Some(TEST_TOKEN),
        );
        assert_eq!(retry.status, 200);
        assert_eq!(retry.body, first.body);
        let blocked = post(
            &state,
            &serde_json::to_value(&head[1]).expect("head"),
            Some(TEST_TOKEN),
        );
        assert_eq!(blocked.status, 503);
        assert!(blocked.body.contains("stale_signer"));
        assert_eq!(ledger_row_count(&db), 1);
    }

    fn race_posts(
        db: &TempDb,
        first_head: CheckpointHead,
        second_head: CheckpointHead,
    ) -> (HttpReply, HttpReply) {
        let (first_state, _) = new_state(db);
        let (second_state, _) = new_state(db);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let first_value = serde_json::to_value(first_head).expect("first JSON");
        let second_value = serde_json::to_value(second_head).expect("second JSON");
        let first_barrier = std::sync::Arc::clone(&barrier);
        let first = std::thread::spawn(move || {
            first_barrier.wait();
            post(&first_state, &first_value, Some(TEST_TOKEN))
        });
        let second = std::thread::spawn(move || {
            barrier.wait();
            post(&second_state, &second_value, Some(TEST_TOKEN))
        });
        (
            first.join().expect("first POST"),
            second.join().expect("second POST"),
        )
    }

    #[test]
    fn two_processes_preserve_retry_and_conflict_semantics() {
        let identical_db = TempDb::new();
        let head = chain(1, "race-identical")[0].clone();
        let (first, second) = race_posts(&identical_db, head.clone(), head);
        assert_eq!(first.status, 200, "{}", first.body);
        assert_eq!(second.status, 200, "{}", second.body);
        assert_eq!(first.body, second.body);
        assert_eq!(ledger_row_count(&identical_db), 1);

        let conflict_db = TempDb::new();
        let original = chain(1, "race-original")[0].clone();
        let mut conflict = original.clone();
        conflict.chain_head = "f".repeat(64);
        let (first, second) = race_posts(&conflict_db, original, conflict);
        assert_eq!(
            [first.status, second.status]
                .iter()
                .filter(|s| **s == 200)
                .count(),
            1
        );
        assert_eq!(
            [first.status, second.status]
                .iter()
                .filter(|s| **s == 409)
                .count(),
            1
        );
        assert_eq!(ledger_row_count(&conflict_db), 1);
    }

    #[test]
    fn failed_checkpoint_insert_rolls_back_policy() {
        let db = TempDb::new();
        let (state, _) = new_state(&db);
        let conn = Connection::open(&db.0).expect("open ledger");
        let before: String = conn
            .query_row("SELECT group_concat(root_key_id || high_water_epoch || active_epoch || active_ed25519_pub || active_ml_dsa_65_pub) FROM witness_policy", [], |row| row.get(0))
            .expect("policy before");
        conn.execute_batch(
            "CREATE TRIGGER reject_new_checkpoint BEFORE INSERT ON witnessed_checkpoints
             BEGIN SELECT RAISE(ABORT, 'forced_insert_failure'); END;",
        )
        .expect("failure trigger");
        let reply = post(
            &state,
            &serde_json::to_value(&chain(1, "insert-failure")[0]).expect("head"),
            Some(TEST_TOKEN),
        );
        assert_eq!(reply.status, 500);
        assert_eq!(ledger_row_count(&db), 0);
        let after: String = conn
            .query_row("SELECT group_concat(root_key_id || high_water_epoch || active_epoch || active_ed25519_pub || active_ml_dsa_65_pub) FROM witness_policy", [], |row| row.get(0))
            .expect("policy after");
        assert_eq!(before, after);
    }

    #[test]
    fn secrets_never_persist_in_ledger_or_error_responses() {
        let db = TempDb::new();
        {
            let (state, _) = new_state(&db);
            let heads = chain(2, "secret");
            let bad = post(
                &state,
                &serde_json::to_value(&heads[0]).unwrap(),
                Some("attacker-guess-token-99999999"),
            );
            assert!(!bad.body.contains(TEST_TOKEN));
            let ok = post(
                &state,
                &serde_json::to_value(&heads[0]).unwrap(),
                Some(TEST_TOKEN),
            );
            assert!(!ok.body.contains(TEST_TOKEN));
            let rows = get(&state, "/v1/checkpoints");
            assert!(!rows.body.contains(TEST_TOKEN));
        }
        let raw = std::fs::read(&db.0).expect("read db bytes");
        let needle = TEST_TOKEN.as_bytes();
        assert!(
            raw.windows(needle.len()).all(|w| w != needle),
            "push token bytes in sqlite file"
        );
    }

    #[tokio::test]
    async fn loopback_http_wire_roundtrip_and_caps() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let db = TempDb::new();
        let (state, _root_hex) = new_state(&db);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(server::serve_listener(listener, std::sync::Arc::new(state)));

        let heads = chain(1, "wire");
        let body = serde_json::to_string(&heads[0]).unwrap();
        let raw = format!(
            "POST /v1/checkpoints HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TEST_TOKEN}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        stream.write_all(raw.as_bytes()).await.expect("write");
        let mut resp = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut resp),
        )
        .await
        .expect("response timeout")
        .expect("read response");
        let text = String::from_utf8(resp).expect("utf8");
        assert!(text.starts_with("HTTP/1.1 200 OK"), "got: {text}");
        let env_body = text.split("\r\n\r\n").nth(1).unwrap_or("");
        let env: SignedCheckpoint = serde_json::from_str(env_body).expect("parse wire envelope");
        env.verify(&fixture().0)
            .expect("wire envelope crypto verify");

        let oversized = "POST /v1/checkpoints HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999\r\nConnection: close\r\n\r\n";
        let mut s2 = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect 2");
        s2.write_all(oversized.as_bytes()).await.expect("write 2");
        let mut r2 = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), s2.read_to_end(&mut r2))
            .await
            .expect("timeout 2")
            .expect("read 2");
        let t2 = String::from_utf8(r2).expect("utf8 2");
        assert!(t2.starts_with("HTTP/1.1 413"), "expected 413 cap, got {t2}");
        task.abort();
    }
}
