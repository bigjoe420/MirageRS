use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

pub const ISSUER_STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuerState {
    pub version: u32,
    pub root_key_id: String,
    pub active_legacy_epoch1: Option<String>,
    pub records: Vec<IssuanceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuanceRecord {
    pub epoch: u64,
    pub ed25519_pub: String,
    pub ml_dsa_65_pub: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub cert_digest: String,
    pub legacy: bool,
}

impl IssuerState {
    pub fn validate_new_binding(
        &self,
        epoch: u64,
        rotate: bool,
        online: &(String, String),
    ) -> Result<(), String> {
        if self.version != ISSUER_STATE_VERSION {
            return Err("unsupported issuer state version".to_string());
        }
        if epoch == 0 || epoch > i64::MAX as u64 {
            return Err("epoch must be in 1..=i64::MAX".to_string());
        }
        let same_epoch: Vec<_> = self.records.iter().filter(|r| r.epoch == epoch).collect();
        if !same_epoch.is_empty() {
            if rotate {
                return Err("an existing epoch may only be renewed without --rotate".to_string());
            }
            if same_epoch.iter().all(|record| {
                !record.legacy
                    && (record.ed25519_pub.as_str(), record.ml_dsa_65_pub.as_str())
                        == (online.0.as_str(), online.1.as_str())
            }) {
                return Ok(());
            }
            let selected = if epoch == 1 {
                let active = self.active_legacy_epoch1.as_deref().ok_or_else(|| {
                    "multiple legacy epoch-1 bindings require an explicit active selection"
                        .to_string()
                })?;
                same_epoch
                    .into_iter()
                    .find(|record| record.cert_digest == active)
                    .ok_or_else(|| "active legacy epoch-1 binding was not found".to_string())?
            } else {
                same_epoch[0]
            };
            if (
                selected.ed25519_pub.as_str(),
                selected.ml_dsa_65_pub.as_str(),
            ) != (online.0.as_str(), online.1.as_str())
            {
                return Err(
                    "renewal must use the exact public keys bound to this epoch".to_string()
                );
            }
            return Ok(());
        }
        if !rotate {
            return Err("new public keys require --rotate and a new higher epoch".to_string());
        }
        let highest = self.records.iter().map(|r| r.epoch).max().unwrap_or(0);
        if epoch <= highest {
            return Err(format!(
                "rotation epoch {epoch} must exceed recorded epoch {highest}"
            ));
        }
        if self.records.iter().any(|record| {
            record.ed25519_pub == online.0
                || record.ml_dsa_65_pub == online.0
                || record.ed25519_pub == online.1
                || record.ml_dsa_65_pub == online.1
        }) {
            return Err("rotation refuses reuse of any previous public-key component".to_string());
        }
        Ok(())
    }
}

pub struct IssuerStateStore {
    path: PathBuf,
}

pub struct IssuerStateLock {
    path: PathBuf,
}

impl Drop for IssuerStateLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.path);
    }
}

impl IssuerStateStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn acquire(&self) -> Result<IssuerStateLock, String> {
        let path = self.path.with_extension("lock");
        fs::create_dir(&path).map_err(|_| {
            format!(
                "issuer state is locked at {}; if no issuer is running, inspect and remove the stale lock explicitly",
                path.display()
            )
        })?;
        Ok(IssuerStateLock { path })
    }

    pub fn load(&self) -> Result<Option<IssuerState>, String> {
        let previous = self.path.with_extension("previous.json");
        let temp = self.path.with_extension("tmp");
        if !self.path.exists() && temp.is_file() {
            fs::rename(&temp, &self.path)
                .map_err(|e| format!("could not recover synced issuer state: {e}"))?;
        } else if !self.path.exists() && previous.is_file() {
            fs::rename(&previous, &self.path)
                .map_err(|e| format!("could not recover previous issuer state: {e}"))?;
        }
        if !self.path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&self.path)
            .map_err(|e| format!("could not read issuer state: {e}"))?;
        let state: IssuerState = serde_json::from_str(&text)
            .map_err(|_| "issuer state is not valid versioned JSON".to_string())?;
        if state.version != ISSUER_STATE_VERSION {
            return Err("unsupported issuer state version".to_string());
        }
        Ok(Some(state))
    }

    pub fn commit(&self, state: &IssuerState) -> Result<(), String> {
        let _guard = self.acquire()?;
        self.commit_locked(state)
    }

    pub fn commit_locked(&self, state: &IssuerState) -> Result<(), String> {
        let text = serde_json::to_string_pretty(state)
            .map_err(|e| format!("could not encode issuer state: {e}"))?;
        let temp = self.path.with_extension("tmp");
        let previous = self.path.with_extension("previous.json");
        if temp.exists() {
            fs::remove_file(&temp)
                .map_err(|e| format!("could not recover stale temporary issuer state: {e}"))?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|e| format!("could not create temporary issuer state: {e}"))?;
        file.write_all(text.as_bytes())
            .map_err(|e| format!("could not write temporary issuer state: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("could not sync temporary issuer state: {e}"))?;
        drop(file);
        if self.path.exists() {
            if previous.exists() {
                fs::remove_file(&previous)
                    .map_err(|e| format!("could not replace previous issuer state: {e}"))?;
            }
            fs::rename(&self.path, &previous)
                .map_err(|e| format!("could not preserve previous issuer state: {e}"))?;
        }
        fs::rename(&temp, &self.path)
            .map_err(|e| format!("could not activate new issuer state: {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state() -> IssuerState {
        IssuerState {
            version: 1,
            root_key_id: "root".to_string(),
            active_legacy_epoch1: None,
            records: vec![IssuanceRecord {
                epoch: 1,
                ed25519_pub: "a".repeat(64),
                ml_dsa_65_pub: "a".repeat(100),
                not_before_unix: 0,
                not_after_unix: 100,
                cert_digest: "cert-1".to_string(),
                legacy: false,
            }],
        }
    }

    #[test]
    fn binding_rules_reject_component_reuse_and_unflagged_rotation() {
        let state = sample_state();
        let original = ("a".repeat(64), "a".repeat(100));
        let changed_both = ("b".repeat(64), "c".repeat(100));
        assert!(state.validate_new_binding(1, false, &original).is_ok());
        assert!(state.validate_new_binding(2, false, &changed_both).is_err());
        assert!(state.validate_new_binding(2, true, &changed_both).is_ok());
        assert!(state.validate_new_binding(2, true, &original).is_err());
        assert!(state
            .validate_new_binding(3, true, &("a".repeat(64), "d".repeat(100)))
            .is_err());
        assert!(state
            .validate_new_binding(3, true, &("e".repeat(64), "a".repeat(100)))
            .is_err());
        assert!(state.validate_new_binding(1, false, &changed_both).is_err());
        assert!(state.validate_new_binding(0, true, &changed_both).is_err());
        assert!(state.validate_new_binding(1, true, &changed_both).is_err());
    }

    #[test]
    fn store_locks_and_recovers_previous_state() {
        let dir =
            std::env::temp_dir().join(format!("mirage-issuer-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        let path = dir.join("issuer-state.json");
        let store = IssuerStateStore::new(path.clone());
        let state = sample_state();
        let guard = store.acquire().expect("acquire first lock");
        assert!(store.commit(&state).is_err());
        drop(guard);
        store.commit(&state).expect("commit state");
        assert_eq!(store.load().expect("load state"), Some(state.clone()));
        std::fs::rename(&path, dir.join("issuer-state.previous.json")).expect("simulate crash");
        assert_eq!(store.load().expect("recover previous"), Some(state));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_recovers_newest_synced_state_after_rename_crash() {
        let dir =
            std::env::temp_dir().join(format!("mirage-issuer-crash-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        let path = dir.join("issuer-state.json");
        let store = IssuerStateStore::new(path.clone());
        let old_state = sample_state();
        store.commit(&old_state).expect("commit old state");
        let mut new_state = old_state.clone();
        new_state.records[0].epoch = 2;
        let temp = path.with_extension("tmp");
        std::fs::write(
            &temp,
            serde_json::to_vec_pretty(&new_state).expect("encode new state"),
        )
        .expect("write synced new state");
        std::fs::rename(&path, path.with_extension("previous.json"))
            .expect("simulate crash after preserving old state");

        assert_eq!(store.load().expect("recover new state"), Some(new_state));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
