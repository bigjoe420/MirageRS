//! Opt-in background checkpoint pushing to an external `mirage-witness`.
//!
//! Disabled unless `MIRAGE_CHECKPOINT_INTERVAL_SECS` is in `5..=86400`.
//! The worker runs on its own task with its own SQLite `EventStore` handle:
//! MCP request handling never awaits witness network IO, and witness outages
//! leave an explicitly unwitnessed local tail (throttled stderr logs only).
//! The push token is redacted from `Debug` and never logged.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::liveness::{CheckpointExitGuard, CheckpointHealth};

use mirage_core::checkpoint::{
    checkpoint_digest_hex, genesis_checkpoint_digest, validate_checkpoint_transition,
    CheckpointHead, ALG_SUITE_ED25519_ML_DSA_65, CHECKPOINT_VERSION,
};
use mirage_core::store::{CheckpointSnapshot, EventStore, StoreLimits};
use mirage_pq::epoch::{validate_epoch, EpochTracker};
use mirage_pq::SignedCheckpoint;
use reqwest::{Client, Url};

const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(60);
const MIN_INTERVAL_SECS: u64 = 5;
const MAX_INTERVAL_SECS: u64 = 86_400;

/// Validated server checkpoint push configuration. Construct via `from_env`
/// or `parse_config` (tests may build values directly with short intervals).
#[derive(Clone, PartialEq, Eq)]
pub struct CheckpointConfig {
    pub push_url: Url,
    pub head_url: Url,
    pub push_token: String,
    pub root_pub_hex: String,
    pub interval_secs: u64,
    pub min_epoch: u64,
    pub liveness: Option<LivenessConfig>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct LivenessConfig {
    pub heartbeat_url: Url,
    pub heartbeat_token: String,
    pub interval_secs: u64,
}

impl fmt::Debug for LivenessConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LivenessConfig")
            .field("heartbeat_url", &self.heartbeat_url)
            .field("heartbeat_token", &"<redacted>")
            .field("interval_secs", &self.interval_secs)
            .finish()
    }
}

impl fmt::Debug for CheckpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckpointConfig")
            .field("push_url", &self.push_url)
            .field("head_url", &self.head_url)
            .field("push_token", &"<redacted>")
            .field("root_pub_hex", &self.root_pub_hex)
            .field("interval_secs", &self.interval_secs)
            .field("min_epoch", &self.min_epoch)
            .field("liveness", &self.liveness)
            .finish()
    }
}

fn parse_push_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|_| "MIRAGE_WITNESS_URL is not a valid URL".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("MIRAGE_WITNESS_URL must use http or https".to_string());
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/v1/checkpoints"
        || url.host().is_none()
        || url.port_or_known_default().is_none()
    {
        return Err(
            "MIRAGE_WITNESS_URL must be a full /v1/checkpoints URL without credentials, query, or fragment"
                .to_string(),
        );
    }
    Ok(url)
}

fn is_literal_loopback(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    match host.trim_matches(&['[', ']'][..]).parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

fn approved_push_url(raw: &str, allowed_raw: Option<&str>) -> Result<Url, String> {
    let url = parse_push_url(raw)?;
    if is_literal_loopback(&url) {
        return Ok(url);
    }
    let allowed_raw = allowed_raw.ok_or_else(|| {
        "non-loopback MIRAGE_WITNESS_URL requires an exact MIRAGE_WITNESS_ALLOWED_URL exception"
            .to_string()
    })?;
    let allowed = parse_push_url(allowed_raw).map_err(|_| {
        "MIRAGE_WITNESS_ALLOWED_URL must be a valid /v1/checkpoints URL".to_string()
    })?;
    if url != allowed {
        return Err(
            "MIRAGE_WITNESS_URL does not exactly match MIRAGE_WITNESS_ALLOWED_URL".to_string(),
        );
    }
    Ok(url)
}

fn parse_heartbeat_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw)
        .map_err(|_| "MIRAGE_WITNESS_LIVENESS_URL is not a valid URL".to_string())?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/v1/heartbeat"
        || url.host().is_none()
        || url.port_or_known_default().is_none()
    {
        return Err("MIRAGE_WITNESS_LIVENESS_URL must be a full /v1/heartbeat URL without credentials, query, or fragment".to_string());
    }
    Ok(url)
}

fn approved_heartbeat_url(
    raw: &str,
    allowed_raw: Option<&str>,
    push_url: &Url,
) -> Result<Url, String> {
    let url = parse_heartbeat_url(raw)?;
    if url.port_or_known_default() == push_url.port_or_known_default() {
        return Err("liveness heartbeat and checkpoint push must use separate ports".to_string());
    }
    if is_literal_loopback(&url) {
        return Ok(url);
    }
    let allowed = allowed_raw.ok_or_else(|| {
        "non-loopback MIRAGE_WITNESS_LIVENESS_URL requires an exact MIRAGE_WITNESS_LIVENESS_ALLOWED_URL exception".to_string()
    })?;
    if url != parse_heartbeat_url(allowed)? {
        return Err(
            "MIRAGE_WITNESS_LIVENESS_URL does not exactly match its allowed URL".to_string(),
        );
    }
    Ok(url)
}

fn valid_lower_hex_32(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl CheckpointConfig {
    pub fn from_env() -> Result<Option<Self>, String> {
        fn read(name: &str) -> Result<Option<String>, String> {
            match std::env::var(name) {
                Ok(value) => Ok(Some(value)),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(std::env::VarError::NotUnicode(_)) => {
                    Err(format!("{name} must be valid UTF-8"))
                }
            }
        }
        Self::parse_config_with_liveness(
            read("MIRAGE_CHECKPOINT_INTERVAL_SECS")?.as_deref(),
            read("MIRAGE_WITNESS_URL")?.as_deref(),
            read("MIRAGE_WITNESS_ALLOWED_URL")?.as_deref(),
            read("MIRAGE_WITNESS_PUSH_TOKEN")?.as_deref(),
            read("MIRAGE_WITNESS_ROOT_PUB")?.as_deref(),
            read("MIRAGE_WITNESS_MIN_EPOCH")?.as_deref(),
            read("MIRAGE_WITNESS_LIVENESS_ENABLED")?.as_deref(),
            read("MIRAGE_WITNESS_LIVENESS_URL")?.as_deref(),
            read("MIRAGE_WITNESS_LIVENESS_ALLOWED_URL")?.as_deref(),
            read("MIRAGE_WITNESS_LIVENESS_INTERVAL_SECS")?.as_deref(),
            read("MIRAGE_WITNESS_LIVENESS_TOKEN")?.as_deref(),
        )
    }

    pub fn parse_config(
        interval_raw: Option<&str>,
        url_raw: Option<&str>,
        allowed_raw: Option<&str>,
        token_raw: Option<&str>,
        root_pub_raw: Option<&str>,
        min_epoch_raw: Option<&str>,
    ) -> Result<Option<Self>, String> {
        Self::parse_config_with_liveness(
            interval_raw,
            url_raw,
            allowed_raw,
            token_raw,
            root_pub_raw,
            min_epoch_raw,
            None,
            None,
            None,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn parse_config_with_liveness(
        interval_raw: Option<&str>,
        url_raw: Option<&str>,
        allowed_raw: Option<&str>,
        token_raw: Option<&str>,
        root_pub_raw: Option<&str>,
        min_epoch_raw: Option<&str>,
        enabled_raw: Option<&str>,
        heartbeat_url_raw: Option<&str>,
        heartbeat_allowed_url_raw: Option<&str>,
        heartbeat_interval_raw: Option<&str>,
        heartbeat_token_raw: Option<&str>,
    ) -> Result<Option<Self>, String> {
        let enabled = match enabled_raw {
            None | Some("0") => false,
            Some("1") => true,
            Some(_) => return Err("MIRAGE_WITNESS_LIVENESS_ENABLED must be 0 or 1".to_string()),
        };
        let any_liveness_setting = heartbeat_url_raw.is_some()
            || heartbeat_allowed_url_raw.is_some()
            || heartbeat_interval_raw.is_some()
            || heartbeat_token_raw.is_some();
        if !enabled && any_liveness_setting && enabled_raw != Some("0") {
            return Err("partial liveness configuration requires explicit enablement".to_string());
        }
        if !enabled && any_liveness_setting && enabled_raw == Some("0") {
            return Err("disabled liveness cannot retain partial configuration".to_string());
        }
        if enabled && interval_raw.is_none_or(|raw| raw.trim() == "0") {
            return Err("liveness requires an enabled checkpoint interval".to_string());
        }
        let Some(interval_raw) = interval_raw.map(str::trim) else {
            return Ok(None);
        };
        if interval_raw == "0" {
            return Ok(None);
        }
        let interval_secs: u64 = interval_raw.parse().map_err(|_| {
            "MIRAGE_CHECKPOINT_INTERVAL_SECS must be 0 or an integer in 5..=86400".to_string()
        })?;
        if !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&interval_secs) {
            return Err(
                "MIRAGE_CHECKPOINT_INTERVAL_SECS must be 0 or an integer in 5..=86400".to_string(),
            );
        }
        let push_url = approved_push_url(
            url_raw.ok_or_else(|| {
                "MIRAGE_WITNESS_URL is required when checkpoint push is enabled".to_string()
            })?,
            allowed_raw,
        )?;
        let push_token = token_raw.ok_or_else(|| {
            "MIRAGE_WITNESS_PUSH_TOKEN is required when checkpoint push is enabled".to_string()
        })?;
        if push_token.len() < 32 || !push_token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(
                "MIRAGE_WITNESS_PUSH_TOKEN must be at least 32 ASCII graphic non-whitespace characters"
                    .to_string(),
            );
        }
        let root_pub_hex = root_pub_raw
            .ok_or_else(|| {
                "MIRAGE_WITNESS_ROOT_PUB is required when checkpoint push is enabled".to_string()
            })?
            .to_string();
        if !valid_lower_hex_32(&root_pub_hex) {
            return Err("MIRAGE_WITNESS_ROOT_PUB must be 64 lowercase hex characters".to_string());
        }
        let min_epoch = match min_epoch_raw {
            None => 1,
            Some(value) => value
                .parse::<u64>()
                .ok()
                .filter(|epoch| validate_epoch(*epoch).is_ok())
                .ok_or_else(|| {
                    "MIRAGE_WITNESS_MIN_EPOCH must be an integer in 1..=i64::MAX".to_string()
                })?,
        };
        let liveness = if enabled {
            let heartbeat_url = approved_heartbeat_url(
                heartbeat_url_raw.ok_or_else(|| {
                    "MIRAGE_WITNESS_LIVENESS_URL is required when liveness is enabled".to_string()
                })?,
                heartbeat_allowed_url_raw,
                &push_url,
            )?;
            let heartbeat_token = heartbeat_token_raw.ok_or_else(|| {
                "MIRAGE_WITNESS_LIVENESS_TOKEN is required when liveness is enabled".to_string()
            })?;
            if heartbeat_token.len() < 32
                || !heartbeat_token.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err("MIRAGE_WITNESS_LIVENESS_TOKEN must be at least 32 ASCII graphic non-whitespace characters".to_string());
            }
            if heartbeat_token == push_token {
                return Err("liveness heartbeat and checkpoint push tokens must differ".to_string());
            }
            let interval_secs = match heartbeat_interval_raw {
                None => 30,
                Some(raw) => raw
                    .parse::<u64>()
                    .ok()
                    .filter(|interval| (5..=300).contains(interval))
                    .ok_or_else(|| {
                        "MIRAGE_WITNESS_LIVENESS_INTERVAL_SECS must be in 5..=300".to_string()
                    })?,
            };
            Some(LivenessConfig {
                heartbeat_url,
                heartbeat_token: heartbeat_token.to_string(),
                interval_secs,
            })
        } else {
            None
        };
        let mut head_url = push_url.clone();
        head_url.set_path("/v1/head");
        head_url.set_query(None);
        head_url.set_fragment(None);
        Ok(Some(Self {
            push_url,
            head_url,
            push_token: push_token.to_string(),
            root_pub_hex,
            interval_secs,
            min_epoch,
            liveness,
        }))
    }

    pub fn build_client(&self) -> Result<Client, String> {
        Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| format!("could not build witness HTTP client: {e}"))
    }
}

async fn read_capped_body(mut response: reqwest::Response) -> Result<Vec<u8>, String> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err("witness response exceeds size cap".to_string());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("witness response read failed: {e}"))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err("witness response exceeds size cap".to_string());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointStep {
    /// Local tip already matches the last witnessed checkpoint rowid.
    Unchanged { head_rowid: u64 },
    Witnessed {
        checkpoint_seq: u64,
        head_rowid: u64,
    },
    /// Candidate not anchored; local tail is explicitly unwitnessed.
    Unwitnessed { reason: String },
    /// Auto-push stopped due to local rollback or ledger divergence.
    Halted { reason: String },
}

pub struct CheckpointWorker {
    config: CheckpointConfig,
    client: Client,
    last_heads: BTreeMap<String, CheckpointHead>,
    epoch_tracker: EpochTracker,
    halted: bool,
    last_log_at: Option<Instant>,
    last_log_note: Option<String>,
}

impl CheckpointWorker {
    pub fn new(config: CheckpointConfig) -> Result<Self, String> {
        let client = config.build_client()?;
        Ok(Self {
            config,
            client,
            last_heads: BTreeMap::new(),
            epoch_tracker: EpochTracker::default(),
            halted: false,
            last_log_at: None,
            last_log_note: None,
        })
    }

    fn log_throttled(&mut self, note: &str) {
        let changed = self.last_log_note.as_deref() != Some(note);
        let due = self
            .last_log_at
            .is_none_or(|at| at.elapsed() >= FAILURE_LOG_INTERVAL);
        if changed || due {
            eprintln!("mirage-server: checkpoint unwitnessed: {note}");
            self.last_log_at = Some(Instant::now());
            self.last_log_note = Some(note.to_string());
        }
    }

    fn halt(&mut self, reason: &str) -> CheckpointStep {
        self.halted = true;
        eprintln!(
            "mirage-server: CHECKPOINT AUTO-PUSH HALTED ALERT: {reason}; investigate before restarting"
        );
        CheckpointStep::Halted {
            reason: reason.to_string(),
        }
    }

    /// Run one coalesced checkpoint cycle. At most one HTTP request is in
    /// flight inside a cycle and the background loop skips missed ticks, so
    /// slow witnesses never queue unbounded work.
    pub async fn step(&mut self, snapshot: CheckpointSnapshot, db_path: &Path) -> CheckpointStep {
        if self.halted {
            return CheckpointStep::Halted {
                reason: "auto-push already halted".to_string(),
            };
        }

        // Reconcile from the witness ledger before every candidate so an
        // ambiguous timeout or process restart resumes the true chain.
        let head_req = self
            .client
            .get(self.config.head_url.clone())
            .query(&[("store_id", snapshot.store_id.as_str())]);
        let remote_head = match self.fetch_remote_head(head_req).await {
            Ok(head) => head,
            Err(reason) => {
                self.log_throttled(&reason);
                return CheckpointStep::Unwitnessed { reason };
            }
        };
        let remote_head = match remote_head {
            Some(envelope) => {
                if let Err(error) = self.epoch_tracker.accept(
                    &envelope.checkpoint.store_id,
                    &envelope.root_cert,
                    self.config.min_epoch,
                ) {
                    return self.halt(&format!(
                        "witness head certificate epoch policy failed: {error}"
                    ));
                }
                Some(envelope.checkpoint)
            }
            None => None,
        };
        match (self.last_heads.get(&snapshot.store_id), &remote_head) {
            (Some(_), None) => {
                return self
                    .halt("witness ledger returned 404 after earlier checkpoints were witnessed");
            }
            (Some(prev), Some(remote)) if remote.checkpoint_seq < prev.checkpoint_seq => {
                return self.halt("witness head checkpoint_seq moved backwards");
            }
            _ => {}
        }
        if let Some(remote) = remote_head {
            if remote.store_id != snapshot.store_id {
                return self.halt("witness head store_id differs from local store_identity");
            }
            self.last_heads.insert(remote.store_id.clone(), remote);
        }

        let (checkpoint_seq, prev_digest) = match self.last_heads.get(&snapshot.store_id) {
            Some(prev) => {
                if snapshot.head_rowid < prev.head_rowid {
                    return self.halt(&format!(
                        "local database rollback detected: local head_rowid {} is below witness head_rowid {}",
                        snapshot.head_rowid, prev.head_rowid
                    ));
                }
                let audit_store = match EventStore::open(db_path) {
                    Ok(store) => store,
                    Err(e) => {
                        let reason = format!("witnessed prefix store reopen failed: {e}");
                        self.log_throttled(&reason);
                        return CheckpointStep::Unwitnessed { reason };
                    }
                };
                let witnessed_chain = match audit_store.chain_head_at(prev.head_rowid) {
                    Ok(chain_head) => chain_head,
                    Err(e) => {
                        let reason = format!("witnessed prefix recomputation failed: {e}");
                        self.log_throttled(&reason);
                        return CheckpointStep::Unwitnessed { reason };
                    }
                };
                if witnessed_chain != prev.chain_head {
                    return self.halt(&format!(
                        "local database divergence detected at witnessed head_rowid {}",
                        prev.head_rowid
                    ));
                }
                if snapshot.head_rowid == prev.head_rowid {
                    return CheckpointStep::Unchanged {
                        head_rowid: snapshot.head_rowid,
                    };
                }
                let digest = match checkpoint_digest_hex(prev) {
                    Ok(digest) => digest,
                    Err(e) => {
                        self.log_throttled(&format!("checkpoint digest failed: {e}"));
                        return CheckpointStep::Unwitnessed {
                            reason: "checkpoint digest failed".to_string(),
                        };
                    }
                };
                (prev.checkpoint_seq.saturating_add(1), digest)
            }
            None => (1, genesis_checkpoint_digest(&snapshot.store_id)),
        };

        let created_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let candidate = CheckpointHead {
            checkpoint_version: CHECKPOINT_VERSION,
            alg_suite: ALG_SUITE_ED25519_ML_DSA_65.to_string(),
            store_id: snapshot.store_id,
            checkpoint_seq,
            head_rowid: snapshot.head_rowid,
            chain_head: snapshot.chain_head,
            prev_checkpoint_digest: prev_digest,
            interval_secs: self.config.interval_secs,
            created_at_unix,
        };
        let response = self
            .client
            .post(self.config.push_url.clone())
            .bearer_auth(&self.config.push_token)
            .json(&candidate)
            .send()
            .await;
        let response = match response {
            Ok(resp) => resp,
            Err(e) => {
                let reason = format!("witness push transport failed: {e}");
                self.log_throttled(&reason);
                return CheckpointStep::Unwitnessed { reason };
            }
        };
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            let status = response.status();
            if let Ok(bytes) = read_capped_body(response).await {
                if serde_json::from_slice::<serde_json::Value>(&bytes)
                    .ok()
                    .and_then(|value| {
                        value
                            .get("error")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string)
                    })
                    .as_deref()
                    == Some("stale_signer")
                {
                    return self.halt("witness rejected the active signer as stale");
                }
            }
            let reason = format!("witness push returned HTTP {status}");
            self.log_throttled(&reason);
            return CheckpointStep::Unwitnessed { reason };
        }
        if response.status() != reqwest::StatusCode::OK {
            let status = response.status();
            let reason = format!("witness push returned HTTP {status}");
            self.log_throttled(&reason);
            return CheckpointStep::Unwitnessed { reason };
        }
        let bytes = match read_capped_body(response).await {
            Ok(bytes) => bytes,
            Err(reason) => {
                self.log_throttled(&reason);
                return CheckpointStep::Unwitnessed { reason };
            }
        };
        let envelope: SignedCheckpoint = match serde_json::from_slice(&bytes) {
            Ok(env) => env,
            Err(_) => {
                let reason = "witness receipt was not valid SignedCheckpoint JSON".to_string();
                self.log_throttled(&reason);
                return CheckpointStep::Unwitnessed { reason };
            }
        };
        if envelope.verify(&self.config.root_pub_hex).is_err()
            || envelope.checkpoint != candidate
            || validate_checkpoint_transition(
                self.last_heads.get(&candidate.store_id),
                &envelope.checkpoint,
            )
            .is_err()
        {
            let reason = "witness receipt failed signature or transition verification".to_string();
            self.log_throttled(&reason);
            return CheckpointStep::Unwitnessed { reason };
        }
        if let Err(error) = self.epoch_tracker.accept(
            &envelope.checkpoint.store_id,
            &envelope.root_cert,
            self.config.min_epoch,
        ) {
            return self.halt(&format!(
                "witness receipt certificate epoch policy failed: {error}"
            ));
        }
        self.last_heads
            .insert(candidate.store_id.clone(), candidate.clone());
        eprintln!(
            "mirage-server: checkpoint seq {} witnessed at head_rowid {}",
            checkpoint_seq, candidate.head_rowid
        );
        CheckpointStep::Witnessed {
            checkpoint_seq,
            head_rowid: candidate.head_rowid,
        }
    }

    async fn fetch_remote_head(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<Option<SignedCheckpoint>, String> {
        let response = request
            .send()
            .await
            .map_err(|e| format!("witness head query failed: {e}"))?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status != reqwest::StatusCode::OK {
            return Err(format!("witness head query returned HTTP {status}"));
        }
        let bytes = read_capped_body(response).await?;
        let envelope: SignedCheckpoint = serde_json::from_slice(&bytes)
            .map_err(|_| "witness head was not valid SignedCheckpoint JSON".to_string())?;
        envelope
            .verify(&self.config.root_pub_hex)
            .map_err(|_| "witness head failed root or dual signature verification".to_string())?;
        Ok(Some(envelope))
    }
}

/// Background entry point spawned by `mirage-server` only when enabled.
pub async fn run_checkpoint_scheduler(
    config: CheckpointConfig,
    db_path: PathBuf,
    limits: StoreLimits,
) {
    let health = Arc::new(CheckpointHealth::new(config.interval_secs));
    run_checkpoint_scheduler_observed(config, db_path, limits, health).await;
}

/// Checkpoint worker with process-local health shared with the heartbeat task.
pub async fn run_checkpoint_scheduler_observed(
    config: CheckpointConfig,
    db_path: PathBuf,
    limits: StoreLimits,
    health: Arc<CheckpointHealth>,
) {
    let _exit_guard = CheckpointExitGuard::new(Arc::clone(&health));
    let mut worker = match CheckpointWorker::new(config) {
        Ok(worker) => worker,
        Err(e) => {
            eprintln!("mirage-server: checkpoint task client init failed: {e}");
            return;
        }
    };

    let mut retry = tokio::time::interval(Duration::from_secs(5));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_open_log = None;
    let store = loop {
        retry.tick().await;
        match EventStore::open_with_limits(&db_path, limits) {
            Ok(store) => break store,
            Err(_) => {
                let should_log = last_open_log
                    .is_none_or(|logged_at: Instant| logged_at.elapsed() >= FAILURE_LOG_INTERVAL);
                if should_log {
                    eprintln!(
                        "mirage-server: checkpoint task could not open its store handle; retrying"
                    );
                    last_open_log = Some(Instant::now());
                }
            }
        }
    };

    let period = Duration::from_secs(worker.config.interval_secs);
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        match store.checkpoint_snapshot() {
            Ok(snapshot) => {
                let step = worker.step(snapshot, &db_path).await;
                health.note_cycle(step);
            }
            Err(e) => {
                health.note_snapshot_failure();
                eprintln!("mirage-server: checkpoint local snapshot failed: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "server-checkpoint-token-0123456789abcdef";

    fn parse(
        interval: Option<&str>,
        url: Option<&str>,
        allowed: Option<&str>,
    ) -> Result<Option<CheckpointConfig>, String> {
        CheckpointConfig::parse_config(
            interval,
            url,
            allowed,
            Some(TOKEN),
            Some(&"a".repeat(64)),
            None,
        )
    }

    #[test]
    fn disabled_by_default_and_interval_bounds_enforced() {
        assert_eq!(parse(None, None, None).expect("unset"), None);
        assert_eq!(parse(Some("0"), None, None).expect("zero"), None);
        for bad in ["", "-1", "1", "4", "86401", "abc", "300.5"] {
            assert!(parse(
                Some(bad),
                Some("http://127.0.0.1:9787/v1/checkpoints"),
                None
            )
            .is_err());
        }
        for good in ["5", "60", "86400"] {
            let cfg = parse(
                Some(good),
                Some("http://127.0.0.1:9787/v1/checkpoints"),
                None,
            )
            .expect("valid interval")
            .expect("enabled");
            assert_eq!(cfg.head_url.as_str(), "http://127.0.0.1:9787/v1/head");
            assert_eq!(cfg.min_epoch, 1);
            assert!(!format!("{cfg:?}").contains(TOKEN));
        }
    }

    #[test]
    fn accepted_heads_are_isolated_by_store() {
        let config = parse(
            Some("30"),
            Some("http://127.0.0.1:9787/v1/checkpoints"),
            None,
        )
        .expect("valid")
        .expect("enabled");
        let mut worker = CheckpointWorker::new(config).expect("worker");
        let head = CheckpointHead {
            checkpoint_version: CHECKPOINT_VERSION,
            alg_suite: ALG_SUITE_ED25519_ML_DSA_65.to_string(),
            store_id: "a".repeat(32),
            checkpoint_seq: 1,
            head_rowid: 10,
            chain_head: "b".repeat(64),
            prev_checkpoint_digest: genesis_checkpoint_digest(&"a".repeat(32)),
            interval_secs: 30,
            created_at_unix: 1_800_000_000,
        };
        worker
            .last_heads
            .insert(head.store_id.clone(), head.clone());
        assert_eq!(worker.last_heads.get(&head.store_id), Some(&head));
        assert_eq!(worker.last_heads.get(&"c".repeat(32)), None);
    }

    #[test]
    fn minimum_epoch_defaults_and_bounds_are_enforced() {
        for bad in ["", "0", "-1", "abc", "9223372036854775808"] {
            assert!(CheckpointConfig::parse_config(
                Some("30"),
                Some("http://127.0.0.1:9787/v1/checkpoints"),
                None,
                Some(TOKEN),
                Some(&"a".repeat(64)),
                Some(bad),
            )
            .is_err());
        }
        let config = CheckpointConfig::parse_config(
            Some("30"),
            Some("http://127.0.0.1:9787/v1/checkpoints"),
            None,
            Some(TOKEN),
            Some(&"a".repeat(64)),
            Some("2"),
        )
        .expect("valid config")
        .expect("enabled");
        assert_eq!(config.min_epoch, 2);
    }

    #[test]
    fn endpoint_policy_matches_literal_loopback_or_exact_exception() {
        for ok in [
            "http://127.0.0.1:9787/v1/checkpoints",
            "http://127.8.1.2:9787/v1/checkpoints",
            "http://[::1]:9787/v1/checkpoints",
        ] {
            assert!(parse(Some("30"), Some(ok), None).is_ok(), "rejected {ok}");
        }
        for bad in [
            "http://localhost:9787/v1/checkpoints",
            "http://witness:9787/v1/checkpoints",
            "http://192.168.1.5:9787/v1/checkpoints",
            "http://user:pw@127.0.0.1:9787/v1/checkpoints",
            "http://127.0.0.1:9787/v1/checkpoints?x=1",
            "http://127.0.0.1:9787/",
            "file:///v1/checkpoints",
        ] {
            assert!(
                parse(Some("30"), Some(bad), None).is_err(),
                "approved {bad}"
            );
        }
        assert!(parse(
            Some("30"),
            Some("http://witness:9787/v1/checkpoints"),
            Some("http://witness:9787/v1/checkpoints"),
        )
        .is_ok());
        assert!(parse(
            Some("30"),
            Some("http://witness:9787/v1/checkpoints"),
            Some("http://other:9787/v1/checkpoints"),
        )
        .is_err());
    }

    #[test]
    fn token_and_root_pub_fail_closed_without_echoing_secrets() {
        let root = "b".repeat(64);
        let short31 = "a".repeat(31);
        for bad_token in [Some("short"), Some(short31.as_str()), None] {
            let err = CheckpointConfig::parse_config(
                Some("30"),
                Some("http://127.0.0.1:9787/v1/checkpoints"),
                None,
                bad_token,
                Some(&root),
                None,
            )
            .expect_err("weak token must fail");
            if let Some(t) = bad_token {
                assert!(!err.contains(t));
            }
        }
        assert!(CheckpointConfig::parse_config(
            Some("30"),
            Some("http://127.0.0.1:9787/v1/checkpoints"),
            None,
            Some(TOKEN),
            Some("ABCD"),
            None,
        )
        .is_err());
    }

    fn parse_liveness(
        checkpoint_interval: Option<&str>,
        enabled: Option<&str>,
        heartbeat_url: Option<&str>,
        allowed_url: Option<&str>,
        heartbeat_interval: Option<&str>,
        heartbeat_token: Option<&str>,
    ) -> Result<Option<CheckpointConfig>, String> {
        CheckpointConfig::parse_config_with_liveness(
            checkpoint_interval,
            Some("http://127.0.0.1:9787/v1/checkpoints"),
            None,
            Some(TOKEN),
            Some(&"a".repeat(64)),
            None,
            enabled,
            heartbeat_url,
            allowed_url,
            heartbeat_interval,
            heartbeat_token,
        )
    }

    #[test]
    fn liveness_configuration_is_strict_and_redacted() {
        let heartbeat_token = "heartbeat-heartbeat-heartbeat-0123456789";
        let config = parse_liveness(
            Some("30"),
            Some("1"),
            Some("http://127.0.0.1:9788/v1/heartbeat"),
            None,
            None,
            Some(heartbeat_token),
        )
        .expect("valid liveness")
        .expect("checkpoint enabled");
        let liveness = config.liveness.as_ref().expect("liveness enabled");
        assert_eq!(liveness.interval_secs, 30);
        let debug = format!("{config:?} {liveness:?}");
        assert!(!debug.contains(TOKEN));
        assert!(!debug.contains(heartbeat_token));

        let explicitly_disabled = parse_liveness(Some("30"), Some("0"), None, None, None, None)
            .expect("explicitly disabled liveness")
            .expect("checkpoint remains enabled");
        assert_eq!(explicitly_disabled.liveness, None);

        for invalid in [
            (None, Some("1")),
            (Some("0"), Some("1")),
            (Some("30"), Some("yes")),
            (Some("30"), None),
        ] {
            assert!(parse_liveness(
                invalid.0,
                invalid.1,
                Some("http://127.0.0.1:9788/v1/heartbeat"),
                None,
                None,
                Some(heartbeat_token),
            )
            .is_err());
        }
        for bad in ["4", "301", "0", "-1", "5.5", "abc"] {
            assert!(parse_liveness(
                Some("30"),
                Some("1"),
                Some("http://127.0.0.1:9788/v1/heartbeat"),
                None,
                Some(bad),
                Some(heartbeat_token),
            )
            .is_err());
        }
        assert!(parse_liveness(
            Some("30"),
            Some("1"),
            Some("http://127.0.0.1:9787/v1/heartbeat"),
            None,
            None,
            Some(heartbeat_token),
        )
        .is_err());
        assert!(parse_liveness(
            Some("30"),
            Some("1"),
            Some("http://127.0.0.1:9788/v1/heartbeat"),
            None,
            None,
            Some(TOKEN),
        )
        .is_err());
    }

    #[test]
    fn liveness_remote_url_requires_exact_exception() {
        let heartbeat_token = "heartbeat-heartbeat-heartbeat-0123456789";
        let remote = "https://witness.example:9443/v1/heartbeat";
        assert!(parse_liveness(
            Some("30"),
            Some("1"),
            Some(remote),
            None,
            None,
            Some(heartbeat_token),
        )
        .is_err());
        assert!(parse_liveness(
            Some("30"),
            Some("1"),
            Some(remote),
            Some(remote),
            None,
            Some(heartbeat_token),
        )
        .is_ok());
        assert!(parse_liveness(
            Some("30"),
            Some("1"),
            Some(remote),
            Some("https://other.example:9443/v1/heartbeat"),
            None,
            Some(heartbeat_token),
        )
        .is_err());
    }
}
