use mirage_pq::SignedCheckpoint;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBinding {
    pub epoch: u64,
    pub ed25519_pub: String,
    pub ml_dsa_65_pub: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySnapshot {
    pub root_key_id: String,
    pub high_water_epoch: u64,
    pub active: KeyBinding,
}

#[derive(Debug)]
pub enum PolicyError {
    StaleSigner(&'static str),
    Storage(String),
}

fn epoch_sql(epoch: u64) -> Result<i64, PolicyError> {
    if epoch == 0 || epoch > i64::MAX as u64 {
        return Err(PolicyError::StaleSigner("epoch_out_of_range"));
    }
    i64::try_from(epoch).map_err(|_| PolicyError::StaleSigner("epoch_out_of_range"))
}

fn epoch_from_sql(epoch: i64) -> Result<u64, PolicyError> {
    u64::try_from(epoch)
        .ok()
        .filter(|epoch| *epoch > 0)
        .ok_or(PolicyError::Storage("invalid_stored_epoch".to_string()))
}

fn create_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS witness_policy (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            root_key_id TEXT NOT NULL,
            high_water_epoch INTEGER NOT NULL,
            active_epoch INTEGER NOT NULL,
            active_ed25519_pub TEXT NOT NULL,
            active_ml_dsa_65_pub TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS witness_epoch_bindings (
            epoch INTEGER NOT NULL,
            ed25519_pub TEXT NOT NULL,
            ml_dsa_65_pub TEXT NOT NULL,
            PRIMARY KEY (epoch, ed25519_pub, ml_dsa_65_pub)
        );",
    )
    .map_err(|error| format!("initialize witness policy schema: {error}"))
}

fn load_policy(conn: &Connection) -> Result<Option<PolicySnapshot>, PolicyError> {
    conn.query_row(
        "SELECT root_key_id, high_water_epoch, active_epoch,
                active_ed25519_pub, active_ml_dsa_65_pub
         FROM witness_policy WHERE singleton = 1",
        [],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        },
    )
    .optional()
    .map_err(|_| PolicyError::Storage("policy_read_failed".to_string()))?
    .map(
        |(root_key_id, high_water, active_epoch, ed25519_pub, ml_dsa_65_pub)| {
            Ok(PolicySnapshot {
                root_key_id,
                high_water_epoch: epoch_from_sql(high_water)?,
                active: KeyBinding {
                    epoch: epoch_from_sql(active_epoch)?,
                    ed25519_pub,
                    ml_dsa_65_pub,
                },
            })
        },
    )
    .transpose()
}

fn historical_bindings(conn: &Connection) -> Result<Vec<KeyBinding>, PolicyError> {
    let mut statement = conn
        .prepare("SELECT epoch, ed25519_pub, ml_dsa_65_pub FROM witness_epoch_bindings")
        .map_err(|_| PolicyError::Storage("policy_read_failed".to_string()))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(|_| PolicyError::Storage("policy_read_failed".to_string()))?;
    rows.map(|row| {
        let (epoch, ed25519_pub, ml_dsa_65_pub) =
            row.map_err(|_| PolicyError::Storage("policy_read_failed".to_string()))?;
        Ok(KeyBinding {
            epoch: epoch_from_sql(epoch)?,
            ed25519_pub,
            ml_dsa_65_pub,
        })
    })
    .collect()
}

pub fn check_active(
    conn: &Connection,
    root_key_id: &str,
    active: &KeyBinding,
    min_epoch: u64,
) -> Result<PolicySnapshot, PolicyError> {
    let active_epoch = epoch_sql(active.epoch)?;
    let minimum = epoch_sql(min_epoch)?;
    if active_epoch < minimum {
        return Err(PolicyError::StaleSigner("epoch_below_minimum"));
    }
    let snapshot = load_policy(conn)?
        .ok_or_else(|| PolicyError::Storage("policy_not_initialized".to_string()))?;
    if snapshot.root_key_id != root_key_id {
        return Err(PolicyError::StaleSigner("root_mismatch"));
    }
    if active.epoch < snapshot.high_water_epoch {
        return Err(PolicyError::StaleSigner("epoch_regression"));
    }
    if active.epoch == snapshot.active.epoch && *active != snapshot.active {
        return Err(PolicyError::StaleSigner("same_epoch_key_conflict"));
    }
    for previous in historical_bindings(conn)? {
        if previous.epoch != active.epoch
            && (previous.ed25519_pub == active.ed25519_pub
                || previous.ml_dsa_65_pub == active.ml_dsa_65_pub)
        {
            return Err(PolicyError::StaleSigner("cross_epoch_key_reuse"));
        }
    }
    Ok(snapshot)
}

pub fn persist_active(
    conn: &Connection,
    root_key_id: &str,
    active: &KeyBinding,
) -> Result<(), String> {
    let epoch = epoch_sql(active.epoch).map_err(|error| format!("{error:?}"))?;
    if let Some(snapshot) = load_policy(conn).map_err(|error| format!("{error:?}"))? {
        if snapshot.root_key_id != root_key_id {
            return Err("root_mismatch".to_string());
        }
        if active.epoch < snapshot.high_water_epoch {
            return Err("epoch_regression".to_string());
        }
        if active.epoch == snapshot.active.epoch && *active != snapshot.active {
            return Err("same_epoch_key_conflict".to_string());
        }
    }
    for previous in historical_bindings(conn).map_err(|error| format!("{error:?}"))? {
        if previous.epoch != active.epoch
            && (previous.ed25519_pub == active.ed25519_pub
                || previous.ml_dsa_65_pub == active.ml_dsa_65_pub)
        {
            return Err("cross_epoch_key_reuse".to_string());
        }
    }
    conn.execute(
        "INSERT OR IGNORE INTO witness_epoch_bindings
            (epoch, ed25519_pub, ml_dsa_65_pub) VALUES (?1, ?2, ?3)",
        params![epoch, active.ed25519_pub, active.ml_dsa_65_pub],
    )
    .map_err(|error| format!("persist witness epoch binding: {error}"))?;
    conn.execute(
        "INSERT INTO witness_policy
            (singleton, root_key_id, high_water_epoch, active_epoch,
             active_ed25519_pub, active_ml_dsa_65_pub)
         VALUES (1, ?1, ?2, ?2, ?3, ?4)
         ON CONFLICT(singleton) DO UPDATE SET
            root_key_id = excluded.root_key_id,
            high_water_epoch = MAX(witness_policy.high_water_epoch, excluded.high_water_epoch),
            active_epoch = excluded.active_epoch,
            active_ed25519_pub = excluded.active_ed25519_pub,
            active_ml_dsa_65_pub = excluded.active_ml_dsa_65_pub",
        params![root_key_id, epoch, active.ed25519_pub, active.ml_dsa_65_pub],
    )
    .map_err(|error| format!("persist witness policy: {error}"))?;
    Ok(())
}

fn binding_from_envelope(envelope: &SignedCheckpoint) -> KeyBinding {
    KeyBinding {
        epoch: envelope.root_cert.cert.key_epoch,
        ed25519_pub: envelope.root_cert.cert.ed25519_pub.clone(),
        ml_dsa_65_pub: envelope.root_cert.cert.ml_dsa_65_pub.clone(),
    }
}

fn policy_error_text(error: PolicyError) -> String {
    match error {
        PolicyError::StaleSigner(reason) => reason.to_string(),
        PolicyError::Storage(reason) => reason,
    }
}

pub fn migrate_startup(
    conn: &mut Connection,
    pinned_root_pub_hex: &str,
    root_key_id: &str,
    active: &KeyBinding,
    min_epoch: u64,
) -> Result<PolicySnapshot, String> {
    epoch_sql(active.epoch).map_err(policy_error_text)?;
    epoch_sql(min_epoch).map_err(policy_error_text)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("start witness policy migration: {error}"))?;
    create_schema(&tx)?;
    let rows = {
        let mut statement = tx
            .prepare("SELECT envelope FROM witnessed_checkpoints ORDER BY rowid ASC")
            .map_err(|error| format!("read witness history: {error}"))?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|error| format!("read witness history: {error}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("read witness history: {error}"))?
    };
    let mut roots = BTreeSet::new();
    let mut historical_high_water = 0_u64;
    let mut latest = None;
    for text in rows {
        let envelope: SignedCheckpoint =
            serde_json::from_str(&text).map_err(|_| "invalid_witness_history".to_string())?;
        roots.insert(envelope.root_cert.cert.root_key_id.clone());
        if roots.len() > 1 {
            return Err("mixed_root_ledger".to_string());
        }
        envelope
            .verify(pinned_root_pub_hex)
            .map_err(|_| "unverifiable_witness_history".to_string())?;
        let binding = binding_from_envelope(&envelope);
        let epoch = epoch_sql(binding.epoch).map_err(policy_error_text)?;
        tx.execute(
            "INSERT OR IGNORE INTO witness_epoch_bindings
                (epoch, ed25519_pub, ml_dsa_65_pub) VALUES (?1, ?2, ?3)",
            params![epoch, binding.ed25519_pub, binding.ml_dsa_65_pub],
        )
        .map_err(|error| format!("migrate witness binding: {error}"))?;
        let binding_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM witness_epoch_bindings WHERE epoch = ?1",
                params![epoch],
                |row| row.get(0),
            )
            .map_err(|error| format!("validate migrated binding: {error}"))?;
        if binding.epoch > 1 && binding_count > 1 {
            return Err("same_epoch_key_conflict".to_string());
        }
        historical_high_water = historical_high_water.max(binding.epoch);
        latest = Some(binding);
    }
    if active.epoch == 1 {
        if let Some(latest) = latest.as_ref() {
            if active != latest {
                return Err(
                    "active epoch-1 keys do not match the latest ledger entry; rotate to epoch 2 or higher"
                        .to_string(),
                );
            }
        }
    }
    if active.epoch < historical_high_water {
        return Err("epoch_regression".to_string());
    }
    let snapshot = match load_policy(&tx).map_err(policy_error_text)? {
        Some(_) => check_active(&tx, root_key_id, active, min_epoch).map_err(policy_error_text)?,
        None => {
            if active.epoch < min_epoch {
                return Err("epoch_below_minimum".to_string());
            }
            persist_active(&tx, root_key_id, active)?;
            load_policy(&tx)
                .map_err(policy_error_text)?
                .ok_or_else(|| "policy_not_initialized".to_string())?
        }
    };
    persist_active(&tx, root_key_id, active)?;
    tx.commit()
        .map_err(|error| format!("commit witness policy migration: {error}"))?;
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    fn binding(epoch: u64, ed: &str, ml: &str) -> KeyBinding {
        KeyBinding {
            epoch,
            ed25519_pub: ed.to_string(),
            ml_dsa_65_pub: ml.to_string(),
        }
    }

    #[test]
    fn active_checks_reject_regression_and_cross_epoch_reuse() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        let first = binding(1, "a", "b");
        persist_active(&conn, "root", &first).expect("initial binding");
        assert!(check_active(&conn, "root", &first, 1).is_ok());
        assert!(matches!(
            check_active(&conn, "root", &binding(2, "a", "c"), 1),
            Err(PolicyError::StaleSigner(_))
        ));
        assert!(matches!(
            check_active(&conn, "root", &binding(2, "c", "b"), 1),
            Err(PolicyError::StaleSigner(_))
        ));
        assert!(matches!(
            check_active(&conn, "root", &binding(2, "a", "b"), 1),
            Err(PolicyError::StaleSigner(_))
        ));
        assert!(matches!(
            check_active(&conn, "root", &binding(1, "c", "d"), 1),
            Err(PolicyError::StaleSigner(_))
        ));
        assert!(matches!(
            check_active(&conn, "root", &first, 2),
            Err(PolicyError::StaleSigner(_))
        ));
        let second = binding(2, "c", "d");
        persist_active(&conn, "root", &second).expect("rotation");
        assert!(matches!(
            check_active(&conn, "root", &first, 1),
            Err(PolicyError::StaleSigner(_))
        ));
        assert!(matches!(
            check_active(&conn, "other-root", &second, 1),
            Err(PolicyError::StaleSigner(_))
        ));
    }

    #[test]
    fn epoch_zero_and_values_above_sqlite_range_are_rejected() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        assert!(persist_active(&conn, "root", &binding(0, "a", "b")).is_err());
        assert!(persist_active(&conn, "root", &binding(i64::MAX as u64 + 1, "a", "b")).is_err());
    }

    #[test]
    fn persist_active_never_lowers_or_rebinds_an_epoch() {
        let conn = Connection::open_in_memory().expect("memory db");
        create_schema(&conn).expect("schema");
        persist_active(&conn, "root", &binding(2, "c", "d")).expect("initial binding");
        assert!(persist_active(&conn, "root", &binding(1, "a", "b")).is_err());
        assert!(persist_active(&conn, "root", &binding(2, "e", "f")).is_err());
        assert_eq!(
            check_active(&conn, "root", &binding(2, "c", "d"), 1).expect("unchanged"),
            PolicySnapshot {
                root_key_id: "root".to_string(),
                high_water_epoch: 2,
                active: binding(2, "c", "d"),
            }
        );
    }
}
