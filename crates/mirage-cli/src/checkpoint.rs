//! Offline checkpoint key tooling and external witness audit for `mirage-cli`.
//!
//! Secret material is written only to create-new files (mode 0600 on Unix)
//! and is never printed to stdout/stderr or included in error strings.
//! `verify-witness` copies the supplied database to a private temporary file
//! before `EventStore::open` runs any additive migration, so original
//! evidence files are never modified.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::issuer::{IssuanceRecord, IssuerState, IssuerStateStore, ISSUER_STATE_VERSION};
use mirage_core::checkpoint::{
    checkpoint_digest_hex, sha256_hex, validate_checkpoint_transition, CheckpointHead,
};
use mirage_core::store::EventStore;
use mirage_pq::epoch::{validate_epoch, EpochTracker};
use mirage_pq::{
    hex_encode, verify_root_cert, OfflineRootKeypair, OnlineSigningKeys, OnlineVerifyingKeys,
    SignedCheckpoint, SignedRootCert,
};
use reqwest::Url;

const MAX_EXPORT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PAGE_BODY_BYTES: usize = 16 * 1024 * 1024;
const AUDIT_PAGE_LIMIT: usize = 100;

pub fn decode_lower_hex(field: &str, input: &str) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) {
        return Err(format!("{field} must be even-length lowercase hex"));
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.as_bytes().as_chunks::<2>().0 {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => return Err(format!("{field} must be lowercase hex")),
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => return Err(format!("{field} must be lowercase hex")),
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn valid_root_pub_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn write_new_file(path: &Path, contents: &[u8], secret: bool) -> Result<(), String> {
    #[cfg(not(unix))]
    let _ = secret;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if secret {
            options.mode(0o600);
        }
    }
    let mut file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!("refusing to overwrite existing file {}", path.display())
        } else {
            format!("could not create {}: {e}", path.display())
        }
    })?;
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("could not set 0600 permissions on {}: {e}", path.display()))?;
    }
    file.write_all(contents)
        .map_err(|e| format!("could not write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("could not sync {}: {e}", path.display()))?;
    Ok(())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn signed_cert_digest(cert: &SignedRootCert) -> Result<String, String> {
    let value = serde_json::to_value(cert)
        .map_err(|e| format!("could not encode root certificate digest: {e}"))?;
    let bytes = serde_json::to_vec(&value)
        .map_err(|e| format!("could not canonicalize root certificate digest: {e}"))?;
    Ok(sha256_hex(&bytes))
}

fn issuance_record(cert: &SignedRootCert, legacy: bool) -> Result<IssuanceRecord, String> {
    Ok(IssuanceRecord {
        epoch: cert.cert.key_epoch,
        ed25519_pub: cert.cert.ed25519_pub.clone(),
        ml_dsa_65_pub: cert.cert.ml_dsa_65_pub.clone(),
        not_before_unix: cert.cert.not_before_unix,
        not_after_unix: cert.cert.not_after_unix,
        cert_digest: signed_cert_digest(cert)?,
        legacy,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenSummary {
    pub root_pub_hex: String,
    pub root_cert_path: PathBuf,
}

fn write_online_key_files(
    out_dir: &Path,
    online: &OnlineSigningKeys,
) -> Result<(PathBuf, PathBuf), String> {
    let (ed_seed, ml_seed) = online.export_seeds();
    let keys_text = serde_json::to_string_pretty(&serde_json::json!({
        "ed25519_seed": hex_encode(&ed_seed),
        "ml_dsa_65_seed": hex_encode(&ml_seed),
    }))
    .map_err(|e| format!("could not encode online key file: {e}"))?;
    let (ed_pub, ml_pub) = online.verifying_keys().public_hex();
    let pubs_text = serde_json::to_string_pretty(&serde_json::json!({
        "ed25519_pub": ed_pub,
        "ml_dsa_65_pub": ml_pub,
    }))
    .map_err(|e| format!("could not encode online public key file: {e}"))?;
    let keys_path = out_dir.join("online-keys.json");
    let pubs_path = out_dir.join("online-pubs.json");
    write_new_file(&keys_path, keys_text.as_bytes(), true)?;
    write_new_file(&pubs_path, pubs_text.as_bytes(), false)?;
    Ok((keys_path, pubs_path))
}

pub fn run_online_keygen(out_dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    fs::create_dir_all(out_dir).map_err(|e| {
        format!(
            "could not create output directory {}: {e}",
            out_dir.display()
        )
    })?;
    let online =
        OnlineSigningKeys::generate().map_err(|e| format!("online key generation failed: {e}"))?;
    write_online_key_files(out_dir, &online)
}

/// Generate an offline SLH-DSA root and an online witness key bundle. The
/// initial `RootCert` is also issued locally so the operator has a complete
/// starting set; `cert_issue` later re-issues from exported public keys only.
pub fn run_keygen(out_dir: &Path, days: u64, label: &str) -> Result<KeygenSummary, String> {
    if !(1..=3650).contains(&days) {
        return Err("--days must be between 1 and 3650".to_string());
    }
    fs::create_dir_all(out_dir).map_err(|e| {
        format!(
            "could not create output directory {}: {e}",
            out_dir.display()
        )
    })?;
    let issuer_store = IssuerStateStore::new(out_dir.join("root-issuer-state.json"))?;
    let _issuer_guard = issuer_store.acquire_initialization()?;
    let root =
        OfflineRootKeypair::generate().map_err(|e| format!("root key generation failed: {e}"))?;
    let online =
        OnlineSigningKeys::generate().map_err(|e| format!("online key generation failed: {e}"))?;
    let now = now_unix();
    let cert = root
        .issue_root_cert(
            &online.verifying_keys(),
            1,
            now - 300,
            now.saturating_add(days as i64 * 86_400),
            label,
        )
        .map_err(|e| format!("root certificate issuance failed: {e}"))?;

    let root_sk_hex = hex_encode(&root.export_secret_bytes());
    write_new_file(
        &out_dir.join("root-secret.hex"),
        root_sk_hex.as_bytes(),
        true,
    )?;
    write_new_file(
        &out_dir.join("root-pub.hex"),
        root.verifying_key_hex().as_bytes(),
        false,
    )?;
    write_online_key_files(out_dir, &online)?;
    let issuer_state = IssuerState {
        version: ISSUER_STATE_VERSION,
        root_key_id: root.root_key_id(),
        minimum_epoch: 1,
        active_legacy_epoch1: None,
        records: vec![issuance_record(&cert, false)?],
    };
    issuer_store.commit_locked(&issuer_state)?;
    let cert_path = out_dir.join("root-cert.json");
    let cert_text = serde_json::to_string_pretty(&cert)
        .map_err(|e| format!("could not encode root certificate: {e}"))?;
    write_new_file(&cert_path, cert_text.as_bytes(), false)?;
    Ok(KeygenSummary {
        root_pub_hex: root.verifying_key_hex(),
        root_cert_path: cert_path,
    })
}

pub struct CertIssueRequest<'a> {
    pub days: u64,
    pub label: &'a str,
    pub out_path: &'a Path,
    pub issuer_state_path: &'a Path,
    pub epoch: u64,
    pub rotate: bool,
}

pub fn run_cert_issue(
    root_sk_path: &Path,
    online_pubs_path: &Path,
    request: CertIssueRequest<'_>,
) -> Result<SignedRootCert, String> {
    let CertIssueRequest {
        days,
        label,
        out_path,
        issuer_state_path,
        epoch,
        rotate,
    } = request;
    if !(1..=3650).contains(&days) {
        return Err("--days must be between 1 and 3650".to_string());
    }
    let sk_hex = fs::read_to_string(root_sk_path)
        .map_err(|e| format!("could not read root secret key file: {e}"))?;
    let sk_bytes = decode_lower_hex("root secret key", sk_hex.trim())?;
    let root = OfflineRootKeypair::from_secret_bytes(sk_bytes)
        .map_err(|e| format!("invalid root secret key: {e}"))?;
    let pubs_text = fs::read_to_string(online_pubs_path)
        .map_err(|e| format!("could not read online public key file: {e}"))?;
    let pubs: serde_json::Value = serde_json::from_str(&pubs_text)
        .map_err(|_| "online public key file is not valid JSON".to_string())?;
    let ed_pub = pubs
        .get("ed25519_pub")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "online public key file lacks ed25519_pub".to_string())?;
    let ml_pub = pubs
        .get("ml_dsa_65_pub")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "online public key file lacks ml_dsa_65_pub".to_string())?;
    let online_vk = OnlineVerifyingKeys::from_hex(ed_pub, ml_pub)
        .map_err(|e| format!("invalid online public keys: {e}"))?;
    let store = IssuerStateStore::new(issuer_state_path.to_path_buf())?;
    let _issuer_guard = store.acquire()?;
    let mut issuer_state = store.load()?.ok_or_else(|| {
        "issuer state is missing; use initial keygen or explicit legacy import first".to_string()
    })?;
    if issuer_state.root_key_id != root.root_key_id() {
        return Err("issuer state root_key_id does not match the offline root".to_string());
    }
    if fs::symlink_metadata(out_path).is_ok() {
        return Err(format!(
            "refusing to overwrite existing file {}",
            out_path.display()
        ));
    }
    let online_pair = (ed_pub.to_string(), ml_pub.to_string());
    issuer_state.validate_new_binding(epoch, rotate, &online_pair)?;
    let now = now_unix();
    let cert = root
        .issue_root_cert(
            &online_vk,
            epoch,
            now - 300,
            now.saturating_add(days as i64 * 86_400),
            label,
        )
        .map_err(|e| format!("root certificate issuance failed: {e}"))?;
    let cert_text = serde_json::to_string_pretty(&cert)
        .map_err(|e| format!("could not encode root certificate: {e}"))?;
    let legacy = epoch == 1 && issuer_state.records.iter().any(|record| record.legacy);
    let record = issuance_record(&cert, legacy)?;
    if !issuer_state
        .records
        .iter()
        .any(|existing| existing.cert_digest == record.cert_digest)
    {
        issuer_state.records.push(record);
    }
    store.commit_locked(&issuer_state)?;
    write_new_file(out_path, cert_text.as_bytes(), false).map_err(|e| {
        format!(
            "issuer state was advanced but certificate output failed; rerunning the same keys and epoch without --rotate recovers output: {e}"
        )
    })?;
    Ok(cert)
}

pub fn run_cert_import(
    root_sk_path: &Path,
    cert_path: &Path,
    issuer_state_path: &Path,
    active: bool,
    minimum_epoch: Option<u64>,
) -> Result<(), String> {
    let sk_hex = fs::read_to_string(root_sk_path)
        .map_err(|e| format!("could not read root secret key file: {e}"))?;
    let root =
        OfflineRootKeypair::from_secret_bytes(decode_lower_hex("root secret key", sk_hex.trim())?)
            .map_err(|e| format!("invalid root secret key: {e}"))?;
    let cert_text = fs::read_to_string(cert_path)
        .map_err(|e| format!("could not read root certificate: {e}"))?;
    let cert: SignedRootCert = serde_json::from_str(&cert_text)
        .map_err(|_| "root certificate is not valid SignedRootCert JSON".to_string())?;
    verify_root_cert(&root.verifying_key_hex(), &cert, None)
        .map_err(|e| format!("legacy certificate failed root verification: {e}"))?;
    if cert.cert.key_epoch != 1 {
        return Err("legacy import accepts only epoch-1 certificates".to_string());
    }
    let mut record = issuance_record(&cert, true)?;
    let store = IssuerStateStore::new(issuer_state_path.to_path_buf())?;
    let _issuer_guard = store.acquire()?;
    let loaded_state = store.load()?;
    if loaded_state.is_none() && minimum_epoch.is_none() {
        return Err("missing issuer state requires an explicit --min-epoch".to_string());
    }
    let mut state = loaded_state.unwrap_or_else(|| IssuerState {
        version: ISSUER_STATE_VERSION,
        root_key_id: root.root_key_id(),
        minimum_epoch: minimum_epoch.unwrap_or(1),
        active_legacy_epoch1: None,
        records: Vec::new(),
    });
    if let Some(floor) = minimum_epoch {
        if floor < state.minimum_epoch {
            return Err("operator floor cannot lower the stored minimum epoch".to_string());
        }
    }
    if state.root_key_id != root.root_key_id() {
        return Err("issuer state root_key_id does not match the offline root".to_string());
    }
    state.validate_legacy_import(&record, active)?;
    let inherits_nonlegacy = state.inherits_nonlegacy_epoch1(&record);
    if inherits_nonlegacy {
        record.legacy = false;
    }
    if !state
        .records
        .iter()
        .any(|existing| existing.cert_digest == record.cert_digest)
    {
        state.records.push(record.clone());
    }
    if active && record.legacy {
        state.active_legacy_epoch1 = Some(record.cert_digest);
    }
    if !inherits_nonlegacy && state.active_legacy_epoch1.is_none() {
        return Err(
            "legacy import requires --active to select the sole renewable epoch-1 binding"
                .to_string(),
        );
    }
    if let Some(floor) = minimum_epoch {
        state.minimum_epoch = floor;
    }
    store.commit_locked(&state)
}

pub fn run_cert_recover(
    root_sk_path: &Path,
    cert_path: &Path,
    issuer_state_path: &Path,
    minimum_epoch: Option<u64>,
) -> Result<(), String> {
    let sk_hex = fs::read_to_string(root_sk_path)
        .map_err(|e| format!("could not read root secret key file: {e}"))?;
    let root =
        OfflineRootKeypair::from_secret_bytes(decode_lower_hex("root secret key", sk_hex.trim())?)
            .map_err(|e| format!("invalid root secret key: {e}"))?;
    let cert_text = fs::read_to_string(cert_path)
        .map_err(|e| format!("could not read root certificate: {e}"))?;
    let cert: SignedRootCert = serde_json::from_str(&cert_text)
        .map_err(|_| "root certificate is not valid SignedRootCert JSON".to_string())?;
    verify_root_cert(&root.verifying_key_hex(), &cert, None)
        .map_err(|e| format!("recovery certificate failed root verification: {e}"))?;
    if cert.cert.root_key_id != root.root_key_id() {
        return Err("recovery certificate root_key_id does not match the offline root".to_string());
    }
    let mut record = issuance_record(&cert, true)?;
    let store = IssuerStateStore::new(issuer_state_path.to_path_buf())?;
    let _issuer_guard = store.acquire()?;
    let loaded_state = store.load()?;
    if loaded_state.is_none() && minimum_epoch.is_none() {
        return Err("missing issuer state requires an explicit --min-epoch".to_string());
    }
    let mut state = loaded_state.unwrap_or_else(|| IssuerState {
        version: ISSUER_STATE_VERSION,
        root_key_id: root.root_key_id(),
        minimum_epoch: minimum_epoch.unwrap_or(1),
        active_legacy_epoch1: None,
        records: Vec::new(),
    });
    if state.root_key_id != root.root_key_id() {
        return Err("issuer state root_key_id does not match the offline root".to_string());
    }
    if let Some(floor) = minimum_epoch {
        if floor < state.minimum_epoch {
            return Err("operator floor cannot lower the stored minimum epoch".to_string());
        }
    }
    if record.epoch == 1 {
        record.legacy = !state.inherits_nonlegacy_epoch1(&record);
    } else {
        record.legacy = false;
    }
    state.validate_recovery_import(&record)?;
    if !state
        .records
        .iter()
        .any(|existing| existing.cert_digest == record.cert_digest)
    {
        state.records.push(record);
    }
    if let Some(floor) = minimum_epoch {
        state.minimum_epoch = floor;
    }
    store.commit_locked(&state)
}

pub enum VerifySource {
    WitnessUrl(String),
    ExportFile(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOutcome {
    pub store_id: String,
    pub checkpoint_count: usize,
    pub first_head_rowid: u64,
    pub last_head_rowid: u64,
    pub last_checkpoint_seq: u64,
    pub final_checkpoint_digest: String,
}

struct TempAuditDir(PathBuf);

impl TempAuditDir {
    fn create() -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        for _ in 0..16 {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = now_unix() as u128 ^ (std::process::id() as u128) << 32 ^ u128::from(n);
            let dir =
                std::env::temp_dir().join(format!("mirage-audit-{}-{nanos:x}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("could not create temporary audit directory: {e}")),
            }
        }
        Err("could not allocate a unique temporary audit directory".to_string())
    }

    fn db_path(&self) -> PathBuf {
        self.0.join("evidence-copy.db")
    }
}

impl Drop for TempAuditDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn resolve_root_pub(arg: &str) -> Result<String, String> {
    let trimmed = arg.trim();
    if valid_root_pub_hex(trimmed) {
        return Ok(trimmed.to_string());
    }
    let path = Path::new(trimmed);
    let text = fs::read_to_string(path).map_err(|_| {
        "--root-pub must be 64 lowercase hex chars or a readable hex file".to_string()
    })?;
    let candidate = text.trim();
    if !valid_root_pub_hex(candidate) {
        return Err(
            "pinned root public key file must contain 64 lowercase hex characters".to_string(),
        );
    }
    Ok(candidate.to_string())
}

fn parse_export(text: &str) -> Result<Vec<SignedCheckpoint>, String> {
    if let Ok(list) = serde_json::from_str::<Vec<SignedCheckpoint>>(text) {
        return Ok(list);
    }
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let env: SignedCheckpoint = serde_json::from_str(line).map_err(|_| {
            format!(
                "export line {} is not a valid SignedCheckpoint JSON object",
                idx + 1
            )
        })?;
        out.push(env);
    }
    Ok(out)
}

fn witness_collection_base(raw: &str) -> Result<Url, String> {
    let mut url = Url::parse(raw).map_err(|_| "--witness-url is not a valid URL".to_string())?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "--witness-url must be an http(s) URL without credentials, query, or fragment"
                .to_string(),
        );
    }
    if url.path() == "/v1/checkpoints" || url.path() == "/" || url.path().is_empty() {
        url.set_path("/v1/checkpoints");
        Ok(url)
    } else {
        Err("--witness-url path must be the server root or /v1/checkpoints".to_string())
    }
}

async fn fetch_all_from_witness(
    raw_url: &str,
    store_id: &str,
) -> Result<Vec<SignedCheckpoint>, String> {
    let url = witness_collection_base(raw_url)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(3))
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("could not build witness HTTP client: {e}"))?;
    let mut out: Vec<SignedCheckpoint> = Vec::new();
    let mut after_seq: u64 = 0;
    loop {
        let response = client
            .get(url.clone())
            .query(&[
                ("store_id", store_id),
                ("after_seq", after_seq.to_string().as_str()),
                ("limit", AUDIT_PAGE_LIMIT.to_string().as_str()),
            ])
            .send()
            .await
            .map_err(|e| format!("witness export pull failed: {e}"))?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(format!(
                "witness export endpoint returned HTTP {}",
                response.status()
            ));
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_PAGE_BODY_BYTES as u64)
        {
            return Err("witness export page exceeds response size cap".to_string());
        }
        let mut bytes = Vec::new();
        let mut response = response;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| format!("witness export page read failed: {e}"))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_PAGE_BODY_BYTES {
                return Err("witness export page exceeds response size cap".to_string());
            }
            bytes.extend_from_slice(&chunk);
        }
        let page: Vec<SignedCheckpoint> = serde_json::from_slice(&bytes)
            .map_err(|_| "witness export page is not a SignedCheckpoint array".to_string())?;
        if page.is_empty() {
            break;
        }
        for env in &page {
            if env.checkpoint.checkpoint_seq <= after_seq {
                return Err("witness export returned non-increasing checkpoint_seq".to_string());
            }
            after_seq = env.checkpoint.checkpoint_seq;
        }
        out.extend(page);
        if out.len() > 10_000_000 {
            return Err("witness export exceeds maximum supported checkpoint count".to_string());
        }
    }
    Ok(out)
}

/// Pull witnessed envelopes (from the witness directly or an export file)
/// and audit the supplied SQLite database copy against them.
pub async fn verify_witness(
    db_path: &Path,
    root_pub_arg: &str,
    source: VerifySource,
    min_epoch: u64,
) -> Result<VerifyOutcome, String> {
    validate_epoch(min_epoch).map_err(|error| error.to_string())?;
    let root_pub_hex = resolve_root_pub(root_pub_arg)?;
    if !db_path.is_file() {
        return Err(format!(
            "database file {} does not exist",
            db_path.display()
        ));
    }
    let temp_dir = TempAuditDir::create()?;
    let copy_path = temp_dir.db_path();
    fs::copy(db_path, &copy_path)
        .map_err(|e| format!("could not copy database to temporary audit file: {e}"))?;
    // Carry a pending WAL sidecar onto the copy if present; never touch the source.
    let wal_src = PathBuf::from(format!("{}-wal", db_path.display()));
    if wal_src.is_file() {
        let wal_dst = PathBuf::from(format!("{}-wal", copy_path.display()));
        fs::copy(&wal_src, &wal_dst)
            .map_err(|e| format!("could not copy WAL sidecar to audit copy: {e}"))?;
    }
    let store = EventStore::open(&copy_path)
        .map_err(|e| format!("could not open temporary database copy: {e}"))?;
    let store_id = store
        .store_identity()
        .map_err(|e| format!("could not read store_identity from copy: {e}"))?;
    drop(store);

    let envelopes = match source {
        VerifySource::ExportFile(path) => {
            let meta =
                fs::metadata(&path).map_err(|e| format!("could not stat export file: {e}"))?;
            if meta.len() > MAX_EXPORT_BYTES {
                return Err("export file exceeds 128 MiB size cap".to_string());
            }
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("could not read export file as UTF-8: {e}"))?;
            parse_export(&text)?
        }
        VerifySource::WitnessUrl(url) => fetch_all_from_witness(&url, &store_id).await?,
    };
    if envelopes.is_empty() {
        return Err(
            "no witnessed checkpoints were found; nothing is externally anchored".to_string(),
        );
    }

    let store = EventStore::open(&copy_path)
        .map_err(|e| format!("could not reopen temporary database copy: {e}"))?;
    let mut prev: Option<&CheckpointHead> = None;
    let mut epoch_tracker = EpochTracker::default();
    for env in &envelopes {
        let seq = env.checkpoint.checkpoint_seq;
        let rowid = env.checkpoint.head_rowid;
        if env.checkpoint.store_id != store_id {
            return Err(format!(
                "checkpoint_seq {seq} (head_rowid {rowid}) store_id does not match audited database"
            ));
        }
        env.verify(&root_pub_hex).map_err(|e| {
            format!("checkpoint_seq {seq} (head_rowid {rowid}) signature/certificate verification failed: {e}")
        })?;
        epoch_tracker
            .accept(&env.checkpoint.store_id, &env.root_cert, min_epoch)
            .map_err(|error| {
                format!(
                    "checkpoint_seq {seq} (head_rowid {rowid}) certificate epoch policy failed: {error}"
                )
            })?;
        validate_checkpoint_transition(prev, &env.checkpoint).map_err(|e| {
            format!("checkpoint_seq {seq} (head_rowid {rowid}) chain transition invalid: {e}")
        })?;
        prev = Some(&env.checkpoint);
    }

    let local_snap = store
        .checkpoint_snapshot()
        .map_err(|e| format!("could not read local database snapshot from copy: {e}"))?;
    let last = envelopes
        .last()
        .map(|e| &e.checkpoint)
        .ok_or_else(|| "no witnessed checkpoints were found".to_string())?;
    if local_snap.head_rowid < last.head_rowid {
        return Err(format!(
            "database rollback proven: local database ends at rowid {} but last witnessed checkpoint_seq {} anchors rowid {} (missing rows {}..={})",
            local_snap.head_rowid,
            last.checkpoint_seq,
            last.head_rowid,
            local_snap.head_rowid.saturating_add(1),
            last.head_rowid
        ));
    }
    for env in &envelopes {
        let recomputed = store
            .chain_head_at(env.checkpoint.head_rowid)
            .map_err(|e| {
                format!(
                    "chain recomputation failed at checkpoint_seq {}: {e}",
                    env.checkpoint.checkpoint_seq
                )
            })?;
        if recomputed != env.checkpoint.chain_head {
            return Err(format!(
                "chain_head mismatch at checkpoint_seq {} head_rowid {}: witnessed {} but database recomputes to {}",
                env.checkpoint.checkpoint_seq,
                env.checkpoint.head_rowid,
                env.checkpoint.chain_head,
                recomputed
            ));
        }
    }

    let final_checkpoint_digest = checkpoint_digest_hex(last)
        .map_err(|error| format!("could not encode final checkpoint digest: {error}"))?;
    Ok(VerifyOutcome {
        store_id,
        checkpoint_count: envelopes.len(),
        first_head_rowid: envelopes[0].checkpoint.head_rowid,
        last_head_rowid: last.head_rowid,
        last_checkpoint_seq: last.checkpoint_seq,
        final_checkpoint_digest,
    })
}

/// Parse strict `--flag value` pairs; duplicates and unknown flags fail.
pub fn parse_flags(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let allowed_set: std::collections::BTreeSet<&str> = allowed.iter().copied().collect();
    let mut map = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if !allowed_set.contains(flag) {
            return Err(format!("unknown or unexpected argument '{flag}'"));
        }
        if map.contains_key(flag) {
            return Err(format!("duplicate argument '{flag}'"));
        }
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("argument '{flag}' requires a value"))?;
        map.insert(flag.to_string(), value.clone());
        i += 2;
    }
    Ok(map)
}

pub fn required_flag<'a>(map: &'a BTreeMap<String, String>, flag: &str) -> Result<&'a str, String> {
    map.get(flag)
        .map(String::as_str)
        .ok_or_else(|| format!("required argument '{flag}' is missing"))
}
