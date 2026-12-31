use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const ISSUER_STATE_VERSION: u32 = 1;

fn default_minimum_epoch() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuerState {
    pub version: u32,
    pub root_key_id: String,
    #[serde(default = "default_minimum_epoch")]
    pub minimum_epoch: u64,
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
    pub fn validate_consistency(&self) -> Result<(), String> {
        if self.version != ISSUER_STATE_VERSION {
            return Err("unsupported issuer state version".to_string());
        }
        if self.minimum_epoch == 0 || self.minimum_epoch > i64::MAX as u64 {
            return Err("issuer state has an invalid operator floor".to_string());
        }
        if self.root_key_id.is_empty() {
            return Err("issuer state has an empty root_key_id".to_string());
        }
        for record in &self.records {
            if record.epoch == 0 || record.epoch > i64::MAX as u64 {
                return Err("issuer state contains an invalid epoch".to_string());
            }
            if record.not_before_unix >= record.not_after_unix {
                return Err("issuer state contains an invalid validity window".to_string());
            }
            if record.ed25519_pub.is_empty()
                || record.ml_dsa_65_pub.is_empty()
                || record.cert_digest.is_empty()
            {
                return Err("issuer state contains an empty key or certificate digest".to_string());
            }
        }
        if let Some(active) = &self.active_legacy_epoch1 {
            if !self
                .records
                .iter()
                .any(|record| record.epoch == 1 && record.legacy && record.cert_digest == *active)
            {
                return Err("issuer state active legacy binding was not found".to_string());
            }
        }
        for (index, record) in self.records.iter().enumerate() {
            for existing in &self.records[..index] {
                if existing.cert_digest == record.cert_digest && existing != record {
                    return Err(
                        "issuer state contains a conflicting certificate digest".to_string()
                    );
                }
                if existing.epoch == record.epoch
                    && (!existing.legacy || !record.legacy)
                    && (existing.ed25519_pub != record.ed25519_pub
                        || existing.ml_dsa_65_pub != record.ml_dsa_65_pub)
                {
                    return Err(
                        "issuer state contains conflicting non-legacy epoch bindings".to_string(),
                    );
                }
                if existing.epoch != record.epoch
                    && (existing.ed25519_pub == record.ed25519_pub
                        || existing.ml_dsa_65_pub == record.ed25519_pub
                        || existing.ed25519_pub == record.ml_dsa_65_pub
                        || existing.ml_dsa_65_pub == record.ml_dsa_65_pub)
                {
                    return Err("issuer state reuses a key component across epochs".to_string());
                }
            }
        }
        Ok(())
    }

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
        if epoch < self.minimum_epoch {
            return Err(format!(
                "issuance epoch {epoch} is below the operator floor {}",
                self.minimum_epoch
            ));
        }
        let highest = self.records.iter().map(|r| r.epoch).max().unwrap_or(0);
        let same_epoch: Vec<_> = self.records.iter().filter(|r| r.epoch == epoch).collect();
        if !same_epoch.is_empty() {
            if !rotate && epoch < highest {
                return Err(format!(
                    "renewal epoch {epoch} is below recorded epoch {highest}; only the highest recorded epoch may be renewed"
                ));
            }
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

    pub fn validate_legacy_import(
        &self,
        record: &IssuanceRecord,
        active: bool,
    ) -> Result<(), String> {
        if record.epoch != 1 || !record.legacy {
            return Err("legacy import requires a legacy epoch-1 record".to_string());
        }
        if active && self.records.iter().any(|existing| existing.epoch > 1) {
            return Err("legacy active selection is forbidden after epoch 1".to_string());
        }
        if self.records.iter().any(|existing| {
            existing.epoch > 1
                && (existing.ed25519_pub == record.ed25519_pub
                    || existing.ml_dsa_65_pub == record.ed25519_pub
                    || existing.ed25519_pub == record.ml_dsa_65_pub
                    || existing.ml_dsa_65_pub == record.ml_dsa_65_pub)
        }) {
            return Err(
                "legacy import reuses a public-key component from a later epoch".to_string(),
            );
        }
        let has_legacy_history = self.records.iter().any(|existing| existing.legacy);
        if !has_legacy_history
            && self.records.iter().any(|existing| {
                !existing.legacy
                    && (existing.epoch != record.epoch
                        || existing.ed25519_pub != record.ed25519_pub
                        || existing.ml_dsa_65_pub != record.ml_dsa_65_pub)
            })
        {
            return Err("legacy import cannot change a keygen-initialized binding".to_string());
        }
        Ok(())
    }

    pub fn validate_recovery_import(&self, record: &IssuanceRecord) -> Result<(), String> {
        if record.epoch == 0 || record.epoch > i64::MAX as u64 {
            return Err("recovery epoch must be in 1..=i64::MAX".to_string());
        }
        if self.records.iter().any(|existing| existing == record) {
            return Ok(());
        }
        if self.records.iter().any(|existing| {
            existing.epoch == record.epoch
                && (existing.ed25519_pub != record.ed25519_pub
                    || existing.ml_dsa_65_pub != record.ml_dsa_65_pub)
        }) {
            return Err(
                "recovery certificate rebinds an occupied epoch; epoch-1 alternatives require explicit legacy import"
                    .to_string(),
            );
        }
        if self.records.iter().any(|existing| {
            existing.epoch != record.epoch
                && (existing.ed25519_pub == record.ed25519_pub
                    || existing.ml_dsa_65_pub == record.ed25519_pub
                    || existing.ed25519_pub == record.ml_dsa_65_pub
                    || existing.ml_dsa_65_pub == record.ml_dsa_65_pub)
        }) {
            return Err(
                "recovery certificate reuses a key component from another epoch".to_string(),
            );
        }
        if self
            .records
            .iter()
            .any(|existing| existing.cert_digest == record.cert_digest && existing != record)
        {
            return Err("recovery certificate digest conflicts with issuer state".to_string());
        }
        Ok(())
    }

    pub fn inherits_nonlegacy_epoch1(&self, record: &IssuanceRecord) -> bool {
        record.epoch == 1
            && !self.records.iter().any(|existing| existing.legacy)
            && self.records.iter().any(|existing| {
                !existing.legacy
                    && existing.epoch == 1
                    && existing.ed25519_pub == record.ed25519_pub
                    && existing.ml_dsa_65_pub == record.ml_dsa_65_pub
            })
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

#[cfg(unix)]
fn validate_single_link(path: &Path, metadata: &fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if metadata.nlink() != 1 {
        return Err(format!(
            "issuer state must not be hard linked: {}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn validate_single_link(path: &Path, _metadata: &fs::Metadata) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let file =
        fs::File::open(path).map_err(|e| format!("could not inspect issuer state links: {e}"))?;
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` owns a live Windows handle for this call, `information`
    // points to a valid writable BY_HANDLE_FILE_INFORMATION of the exact size
    // expected by the API, and no pointer is retained after the call returns.
    let result =
        unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut information) };
    if result == 0 {
        return Err(format!(
            "could not inspect issuer state links: {}",
            std::io::Error::last_os_error()
        ));
    }
    if information.nNumberOfLinks != 1 {
        return Err(format!(
            "issuer state must not be hard linked: {}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn sync_parent_directory(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "issuer state path lacks a parent".to_string())?;
    fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| format!("could not sync issuer state directory: {e}"))
}

#[cfg(windows)]
fn sync_parent_directory(path: &Path) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let parent = path
        .parent()
        .ok_or_else(|| "issuer state path lacks a parent".to_string())?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| format!("could not sync issuer state directory: {e}"))
}

impl IssuerStateStore {
    pub fn new(path: PathBuf) -> Result<Self, String> {
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| "issuer state path lacks a UTF-8 file name".to_string())?;
        if file_name == ".json"
            || !file_name.ends_with(".json")
            || file_name.ends_with(".previous.json")
            || file_name.ends_with(".invalid.json")
        {
            return Err("issuer state must use a simple non-reserved .json file name".to_string());
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent = fs::canonicalize(parent)
            .map_err(|e| format!("could not canonicalize issuer state directory: {e}"))?;
        let canonical_path = parent.join(file_name);
        let store = Self {
            path: canonical_path,
        };
        let artifacts = [
            store.temp_path(),
            store.previous_path(),
            store.invalid_path(),
            store.lock_path(),
        ];
        if artifacts.iter().any(|artifact| artifact == &store.path) {
            return Err("issuer state path collides with a reserved artifact".to_string());
        }
        if let Ok(metadata) = fs::symlink_metadata(&store.path) {
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                return Err("issuer state must not be a symbolic link".to_string());
            }
            if !file_type.is_file() {
                return Err("issuer state path must name a regular file".to_string());
            }
            validate_single_link(&store.path, &metadata)?;
        }
        Ok(store)
    }

    fn temp_path(&self) -> PathBuf {
        self.path.with_extension("tmp")
    }

    fn previous_path(&self) -> PathBuf {
        self.path.with_extension("previous.json")
    }

    fn invalid_path(&self) -> PathBuf {
        self.path.with_extension("invalid.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.path.with_extension("lock")
    }

    pub fn acquire(&self) -> Result<IssuerStateLock, String> {
        let path = self.lock_path();
        fs::create_dir(&path).map_err(|_| {
            format!(
                "issuer state is locked at {}; if no issuer is running, inspect and remove the stale lock explicitly",
                path.display()
            )
        })?;
        Ok(IssuerStateLock { path })
    }

    pub fn acquire_initialization(&self) -> Result<IssuerStateLock, String> {
        let guard = self.acquire()?;
        for artifact in [
            self.path.clone(),
            self.temp_path(),
            self.previous_path(),
            self.invalid_path(),
        ] {
            if fs::symlink_metadata(&artifact).is_ok() {
                return Err(format!(
                    "issuer state already exists at {}",
                    artifact.display()
                ));
            }
        }
        Ok(guard)
    }

    pub fn load(&self) -> Result<Option<IssuerState>, String> {
        self.load_with_observer(&mut |_| {})
    }

    fn load_with_observer<F>(&self, observer: &mut F) -> Result<Option<IssuerState>, String>
    where
        F: FnMut(&'static str),
    {
        let previous = self.previous_path();
        let temp = self.temp_path();
        if !self.path.exists() && temp.is_file() {
            let temp_text = fs::read_to_string(&temp)
                .map_err(|e| format!("could not read temporary issuer state: {e}"))?;
            match serde_json::from_str::<serde_json::Value>(&temp_text) {
                Ok(temp_json) => {
                    let temp_state: IssuerState = serde_json::from_value(temp_json).map_err(|_| {
                        "temporary issuer state is unsupported or inconsistent; refusing promotion"
                            .to_string()
                    })?;
                    temp_state.validate_consistency().map_err(|_| {
                        "temporary issuer state is unsupported or inconsistent; refusing promotion"
                            .to_string()
                    })?;
                    fs::rename(&temp, &self.path)
                        .map_err(|e| format!("could not recover synced issuer state: {e}"))?;
                    observer("temp recovered as current");
                    sync_parent_directory(&self.path)?;
                    observer("parent directory synced");
                }
                Err(_) => {
                    return Err(
                        "temporary issuer state is malformed; refusing promotion or backup rollback"
                            .to_string(),
                    );
                }
            }
        } else if !self.path.exists() && previous.is_file() {
            return Err(
                "previous issuer state exists without current state; refusing automatic rollback"
                    .to_string(),
            );
        }
        if !self.path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&self.path)
            .map_err(|e| format!("could not read issuer state: {e}"))?;
        let state: IssuerState = serde_json::from_str(&text)
            .map_err(|_| "issuer state is not valid versioned JSON".to_string())?;
        state.validate_consistency()?;
        Ok(Some(state))
    }

    #[cfg(test)]
    pub fn commit(&self, state: &IssuerState) -> Result<(), String> {
        let _guard = self.acquire()?;
        self.commit_locked(state)
    }

    pub fn commit_locked(&self, state: &IssuerState) -> Result<(), String> {
        self.commit_locked_with_observer(state, &mut |_| {})
    }

    fn commit_locked_with_observer<F>(
        &self,
        state: &IssuerState,
        observer: &mut F,
    ) -> Result<(), String>
    where
        F: FnMut(&'static str),
    {
        state.validate_consistency()?;
        let text = serde_json::to_string_pretty(state)
            .map_err(|e| format!("could not encode issuer state: {e}"))?;
        let temp = self.temp_path();
        let previous = self.previous_path();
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
        observer("temp file synced");
        drop(file);
        if self.path.exists() {
            if previous.exists() {
                fs::remove_file(&previous)
                    .map_err(|e| format!("could not replace previous issuer state: {e}"))?;
            }
            fs::rename(&self.path, &previous)
                .map_err(|e| format!("could not preserve previous issuer state: {e}"))?;
            observer("current renamed to previous");
        }
        fs::rename(&temp, &self.path)
            .map_err(|e| format!("could not activate new issuer state: {e}"))?;
        observer("temp renamed to current");
        sync_parent_directory(&self.path)?;
        observer("parent directory synced");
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
            minimum_epoch: 1,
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
    fn binding_rules_reject_renewal_below_high_water() {
        let mut state = sample_state();
        state.records.push(IssuanceRecord {
            epoch: 2,
            ed25519_pub: "b".repeat(64),
            ml_dsa_65_pub: "b".repeat(100),
            not_before_unix: 101,
            not_after_unix: 200,
            cert_digest: "cert-2".to_string(),
            legacy: false,
        });
        let retired = ("a".repeat(64), "a".repeat(100));
        let current = ("b".repeat(64), "b".repeat(100));
        assert!(state.validate_new_binding(1, false, &retired).is_err());
        assert!(state.validate_new_binding(2, false, &current).is_ok());
    }

    fn state_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mirage-issuer-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create state path test dir");
        dir
    }

    #[test]
    fn state_paths_reject_reserved_names() {
        let dir = state_test_dir("reserved-names");
        for name in [
            "state",
            "state.tmp",
            "state.previous.json",
            "state.invalid.json",
            "state.lock",
        ] {
            let result = IssuerStateStore::new(dir.join(name));
            assert!(result.is_err(), "reserved state name accepted: {name}");
        }
        IssuerStateStore::new(dir.join("state.json")).expect("ordinary state name");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_paths_canonicalize_parent_and_separate_artifacts() {
        let dir = state_test_dir("canonical-parent");
        std::fs::create_dir(dir.join("nested")).expect("nested canonicalization fixture");
        let store = IssuerStateStore::new(dir.join("nested").join("..").join("state.json"))
            .expect("canonical state path");
        let canonical = std::fs::canonicalize(&dir)
            .expect("canonical test dir")
            .join("state.json");
        assert_eq!(store.path, canonical);
        let artifacts = [
            store.temp_path(),
            store.previous_path(),
            store.invalid_path(),
            store.lock_path(),
        ];
        assert!(artifacts
            .iter()
            .all(|path| path.parent() == canonical.parent()));
        assert!(artifacts.iter().all(|path| path != &store.path));
        for (index, path) in artifacts.iter().enumerate() {
            assert!(!artifacts[..index].contains(path));
        }

        let relative =
            IssuerStateStore::new(PathBuf::from("state.json")).expect("relative state path");
        assert_eq!(
            relative.path,
            std::fs::canonicalize(".")
                .expect("canonical current dir")
                .join("state.json")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_paths_reject_final_component_symlink() {
        let dir = state_test_dir("symlink");
        let real_dir = dir.join("real");
        let alias_dir = dir.join("alias");
        std::fs::create_dir(&real_dir).expect("real dir");
        std::fs::create_dir(&alias_dir).expect("alias dir");
        let real_path = real_dir.join("state.json");
        std::fs::write(&real_path, b"{}").expect("real state");
        let alias_path = alias_dir.join("state.json");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&real_path, &alias_path);
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&real_path, &alias_path);
        if linked.is_err() {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }

        let real = IssuerStateStore::new(real_path).expect("real state store");
        let _guard = real.acquire().expect("real state lock");
        assert!(
            IssuerStateStore::new(alias_path).is_err(),
            "symlink acquired a second lock"
        );
        drop(real);
        drop(_guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_paths_reject_hard_linked_state() {
        let dir = state_test_dir("hard-link");
        let real_path = dir.join("state.json");
        let alias_path = dir.join("alias.json");
        std::fs::write(&real_path, b"{}").expect("real state");
        if std::fs::hard_link(&real_path, &alias_path).is_err() {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let result = IssuerStateStore::new(alias_path);
        assert!(result.is_err(), "hard-linked state was accepted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_rejects_malformed_temp_without_backup_rollback() {
        let dir = state_test_dir("malformed-temp");
        let path = dir.join("state.json");
        let store = IssuerStateStore::new(path.clone()).expect("state store");
        store.commit(&sample_state()).expect("commit initial state");
        std::fs::rename(&path, store.previous_path()).expect("preserve previous state");
        std::fs::write(store.temp_path(), b"{truncated").expect("partial temp");
        let temp_before = std::fs::read(store.temp_path()).expect("temp before");
        let previous_before = std::fs::read(store.previous_path()).expect("previous before");

        assert!(store.load().is_err());
        assert!(!store.path.exists());
        assert_eq!(
            std::fs::read(store.temp_path()).expect("temp after"),
            temp_before
        );
        assert_eq!(
            std::fs::read(store.previous_path()).expect("previous after"),
            previous_before
        );
        assert!(!store.invalid_path().exists());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_rejects_malformed_temp_with_existing_invalid_artifact() {
        let dir = state_test_dir("occupied-quarantine");
        let path = dir.join("state.json");
        let store = IssuerStateStore::new(path.clone()).expect("state store");
        store.commit(&sample_state()).expect("commit initial state");
        std::fs::rename(&path, store.previous_path()).expect("preserve previous state");
        std::fs::write(store.temp_path(), b"{truncated").expect("partial temp");
        std::fs::write(store.invalid_path(), b"existing evidence").expect("invalid artifact");
        let before = [
            std::fs::read(store.temp_path()).expect("temp before"),
            std::fs::read(store.previous_path()).expect("previous before"),
            std::fs::read(store.invalid_path()).expect("invalid before"),
        ];

        assert!(store.load().is_err());
        assert!(!store.path.exists());
        assert_eq!(
            [
                std::fs::read(store.temp_path()).expect("temp after"),
                std::fs::read(store.previous_path()).expect("previous after"),
                std::fs::read(store.invalid_path()).expect("invalid after"),
            ],
            before
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_rejects_or_quarantines_parseable_unsupported_temp() {
        let dir = state_test_dir("unsupported-temp");
        let path = dir.join("state.json");
        let store = IssuerStateStore::new(path.clone()).expect("state store");
        let mut state = sample_state();
        state.version = 2;
        store.commit(&sample_state()).expect("commit initial state");
        std::fs::rename(&path, store.previous_path()).expect("preserve previous state");
        std::fs::write(
            store.temp_path(),
            serde_json::to_vec_pretty(&state).expect("unsupported state JSON"),
        )
        .expect("unsupported temp");

        assert!(store.load().is_err());
        assert!(!store.path.exists());
        assert!(store.temp_path().is_file());
        assert!(store.previous_path().is_file());
        assert!(!store.invalid_path().exists());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_rejects_valid_json_with_unknown_schema_without_quarantine() {
        let dir = state_test_dir("unknown-schema-temp");
        let path = dir.join("state.json");
        let store = IssuerStateStore::new(path.clone()).expect("state store");
        store.commit(&sample_state()).expect("commit initial state");
        std::fs::rename(&path, store.previous_path()).expect("preserve previous state");
        std::fs::write(store.temp_path(), br#"{"version":2}"#).expect("unknown schema temp");
        let temp_before = std::fs::read(store.temp_path()).expect("temp before");
        let previous_before = std::fs::read(store.previous_path()).expect("previous before");

        assert!(store.load().is_err());
        assert!(!store.path.exists());
        assert_eq!(
            std::fs::read(store.temp_path()).expect("temp after"),
            temp_before
        );
        assert_eq!(
            std::fs::read(store.previous_path()).expect("previous after"),
            previous_before
        );
        assert!(!store.invalid_path().exists());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_commit_rejects_inconsistent_state() {
        let dir = state_test_dir("inconsistent-commit");
        let path = dir.join("state.json");
        let store = IssuerStateStore::new(path.clone()).expect("state store");
        let mut state = sample_state();
        let mut conflict = state.records[0].clone();
        conflict.ed25519_pub = "b".repeat(64);
        conflict.ml_dsa_65_pub = "b".repeat(100);
        conflict.cert_digest = "cert-conflict".to_string();
        state.records.push(conflict);

        assert!(store.commit(&state).is_err());
        assert!(!store.path.exists());
        assert!(!store.temp_path().exists());
        assert!(!store.previous_path().exists());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_rejects_inconsistent_state_records() {
        let dir = state_test_dir("inconsistent-state");
        let mut invalid_epoch = sample_state();
        invalid_epoch.records[0].epoch = 0;
        let mut invalid_window = sample_state();
        invalid_window.records[0].not_after_unix = 0;
        let mut empty_key = sample_state();
        empty_key.records[0].ed25519_pub.clear();
        let mut invalid_active = sample_state();
        invalid_active.records[0].legacy = true;
        invalid_active.active_legacy_epoch1 = Some("missing".to_string());
        let mut conflicting_epoch = sample_state();
        let mut conflict = conflicting_epoch.records[0].clone();
        conflict.ed25519_pub = "b".repeat(64);
        conflict.ml_dsa_65_pub = "b".repeat(100);
        conflict.cert_digest = "cert-conflict".to_string();
        conflicting_epoch.records.push(conflict);

        for (index, invalid) in [
            invalid_epoch,
            invalid_window,
            empty_key,
            invalid_active,
            conflicting_epoch,
        ]
        .into_iter()
        .enumerate()
        {
            let path = dir.join(format!("invalid-{index}.json"));
            let store = IssuerStateStore::new(path.clone()).expect("state store");
            std::fs::write(
                &path,
                serde_json::to_vec_pretty(&invalid).expect("encode inconsistent fixture"),
            )
            .expect("write inconsistent fixture");
            assert!(store.load().is_err(), "invalid fixture {index} loaded");
        }

        let mut duplicates = sample_state();
        duplicates.records.push(duplicates.records[0].clone());
        let duplicate_store =
            IssuerStateStore::new(dir.join("identical-duplicates.json")).expect("state store");
        duplicate_store
            .commit(&duplicates)
            .expect("write identical duplicate fixture");
        assert_eq!(
            duplicate_store.load().expect("identical duplicates"),
            Some(duplicates)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_recovery_syncs_parent_after_temp_promotion() {
        let dir = state_test_dir("recovery-parent-sync");
        let path = dir.join("state.json");
        let store = IssuerStateStore::new(path.clone()).expect("state store");
        let old_state = sample_state();
        store.commit(&old_state).expect("commit initial state");
        let mut new_state = old_state;
        new_state.records[0].epoch = 2;
        std::fs::write(
            store.temp_path(),
            serde_json::to_vec_pretty(&new_state).expect("encode new state"),
        )
        .expect("write synced new state");
        std::fs::rename(&path, store.previous_path()).expect("preserve previous state");
        let mut events = Vec::new();
        let recovered = store
            .load_with_observer(&mut |event| events.push(event))
            .expect("recover temporary state");
        assert_eq!(recovered, Some(new_state));
        assert_eq!(
            events,
            vec!["temp recovered as current", "parent directory synced"]
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_commit_syncs_parent_before_completion() {
        let dir = state_test_dir("parent-sync");
        let path = dir.join("state.json");
        let store = IssuerStateStore::new(path).expect("state store");
        let mut state = sample_state();
        store.commit(&state).expect("commit initial state");
        state.records[0].epoch = 2;
        let _guard = store.acquire().expect("state lock");
        let mut events = Vec::new();
        store
            .commit_locked_with_observer(&state, &mut |event| events.push(event))
            .expect("commit replacement state");
        events.push("certificate file creation begins");
        assert_eq!(
            events,
            vec![
                "temp file synced",
                "current renamed to previous",
                "temp renamed to current",
                "parent directory synced",
                "certificate file creation begins",
            ]
        );
        drop(_guard);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_locks_and_rejects_lone_previous_state() {
        let dir =
            std::env::temp_dir().join(format!("mirage-issuer-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        let path = dir.join("issuer-state.json");
        let store = IssuerStateStore::new(path.clone()).expect("state store");
        let state = sample_state();
        let guard = store.acquire().expect("acquire first lock");
        assert!(store.commit(&state).is_err());
        drop(guard);
        store.commit(&state).expect("commit state");
        assert_eq!(store.load().expect("load state"), Some(state.clone()));
        std::fs::rename(&path, dir.join("issuer-state.previous.json")).expect("simulate crash");
        assert!(store.load().is_err());
        assert!(!store.path.exists());
        assert!(store.previous_path().is_file());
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
        let store = IssuerStateStore::new(path.clone()).expect("state store");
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
