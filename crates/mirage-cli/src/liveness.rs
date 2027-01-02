//! Fail-closed external liveness health checks and reviewed local halt clearing.
//!
//! Non-loopback checks require HTTPS with reqwest's bundled public WebPKI roots.
//! Private/self-signed CAs need separate trust support; there is no insecure bypass.

use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mirage_core::liveness::{
    valid_store_id, CommunicationState, IntegrityState, LivenessStatus, EVALUATOR_STALE_AFTER_SECS,
    MAX_LIVENESS_RESPONSE_BYTES,
};
use mirage_witness::liveness::store::LivenessStore;
use reqwest::{Client, Url};

pub fn overall_healthy(status: &LivenessStatus) -> bool {
    let active_count = status.stores.iter().filter(|store| !store.retired).count();
    active_count > 0
        && !status.persistence_fault
        && status
            .evaluator_age_secs
            .is_some_and(|age| age <= EVALUATOR_STALE_AFTER_SECS)
        && status
            .stores
            .iter()
            .all(|store| store.retired || store.healthy())
}

fn liveness_url(raw: &str) -> Result<Url, String> {
    let mut url = Url::parse(raw).map_err(|_| "witness URL is invalid".to_string())?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host().is_none()
        || url.port_or_known_default().is_none()
        || !matches!(url.path(), "/" | "/v1/liveness")
    {
        return Err("witness URL must be the server root or exact /v1/liveness URL without credentials, query, or fragment".to_string());
    }
    let literal_ip = url
        .host_str()
        .and_then(|host| host.trim_matches(&['[', ']'][..]).parse::<IpAddr>().ok());
    if url.scheme() == "http" && !literal_ip.is_some_and(|ip| ip.is_loopback()) {
        return Err("plain HTTP is permitted only to a literal loopback IP".to_string());
    }
    url.set_path("/v1/liveness");
    Ok(url)
}

fn read_token(path: &PathBuf) -> Result<String, String> {
    let file =
        std::fs::File::open(path).map_err(|_| "could not open read-token file".to_string())?;
    let mut bytes = Vec::new();
    file.take(4097)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read read-token file".to_string())?;
    if bytes.len() > 4096 {
        return Err("read-token file exceeds 4096 bytes".to_string());
    }
    let token = String::from_utf8(bytes).map_err(|_| "read-token file is not UTF-8".to_string())?;
    let token = token.trim_end_matches(&['\r', '\n'][..]);
    if token.len() < 32 || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err("read token must contain at least 32 ASCII graphic characters".to_string());
    }
    Ok(token.to_string())
}

async fn read_capped_response(mut response: reqwest::Response) -> Result<Vec<u8>, String> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_LIVENESS_RESPONSE_BYTES as u64)
    {
        return Err("liveness response exceeds 64 KiB".to_string());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "liveness response was incomplete or unreadable".to_string())?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_LIVENESS_RESPONSE_BYTES {
            return Err("liveness response exceeds 64 KiB".to_string());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn communication_name(value: CommunicationState) -> &'static str {
    match value {
        CommunicationState::AwaitingFirst => "awaiting_first",
        CommunicationState::NeverSeen => "never_seen",
        CommunicationState::Healthy => "healthy",
        CommunicationState::Late => "late",
        CommunicationState::Unverified => "unverified",
    }
}

fn integrity_name(value: IntegrityState) -> &'static str {
    match value {
        IntegrityState::Ok => "ok",
        IntegrityState::Failing => "failing",
        IntegrityState::HaltedLatched => "halted_latched",
    }
}

pub async fn run_check_liveness(args: &[String]) -> Result<String, String> {
    let map = crate::checkpoint::parse_flags(args, &["--witness-url", "--read-token-file"])?;
    let url = liveness_url(crate::checkpoint::required_flag(&map, "--witness-url")?)?;
    let token = read_token(&PathBuf::from(crate::checkpoint::required_flag(
        &map,
        "--read-token-file",
    )?));
    let token = token?;
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| "could not initialize the liveness HTTP client".to_string())?;
    let response = client
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| "liveness request failed or timed out".to_string())?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!(
            "liveness endpoint returned HTTP {}",
            response.status()
        ));
    }
    let bytes = read_capped_response(response).await?;
    let status: LivenessStatus =
        serde_json::from_slice(&bytes).map_err(|_| "liveness response was invalid".to_string())?;
    status.validate()?;

    let mut output = String::new();
    for store in &status.stores {
        output.push_str(&format!(
            "store_id={} communication={} integrity={} retired={} persistence_fault={} halt_latch_pending={} failing_report_pending={}\n",
            store.store_id,
            communication_name(store.communication),
            integrity_name(store.integrity),
            store.retired,
            store.persistence_fault,
            store.halt_latch_pending,
            store.failing_report_pending
        ));
    }
    if !overall_healthy(&status) {
        return Err("liveness health check failed".to_string());
    }
    let active = status.stores.iter().filter(|store| !store.retired).count();
    output.push_str(&format!("check-liveness: PASS active_stores={active}"));
    Ok(output)
}

pub fn run_clear_liveness_halt(args: &[String]) -> Result<String, String> {
    let reviewed_count = args
        .iter()
        .filter(|arg| arg.as_str() == "--reviewed")
        .count();
    if reviewed_count != 1 {
        return Err(if reviewed_count > 1 {
            "duplicate argument '--reviewed'".to_string()
        } else {
            "clearing a halt requires explicit --reviewed after human incident review".to_string()
        });
    }
    let filtered: Vec<String> = args
        .iter()
        .filter(|arg| arg.as_str() != "--reviewed")
        .cloned()
        .collect();
    let map = crate::checkpoint::parse_flags(&filtered, &["--db", "--store-id"])?;
    let path = PathBuf::from(crate::checkpoint::required_flag(&map, "--db")?);
    let store_id = crate::checkpoint::required_flag(&map, "--store-id")?;
    if !valid_store_id(store_id) {
        return Err("--store-id must be 32 lowercase hex characters".to_string());
    }
    let mut store = LivenessStore::open_for_local_clear(&path)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system wall clock is before the Unix epoch".to_string())?;
    let now = i64::try_from(now.as_secs())
        .map_err(|_| "system wall clock exceeds the supported range".to_string())?;
    if !store.clear_halt(store_id, now)? {
        return Err("store is unknown or does not have a latched halt".to_string());
    }
    Ok(format!(
        "clear-liveness-halt: cleared reviewed halt for store_id={store_id}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_core::liveness::LivenessStoreStatus;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn store() -> LivenessStoreStatus {
        LivenessStoreStatus {
            store_id: ID.to_string(),
            communication: CommunicationState::Healthy,
            integrity: IntegrityState::Ok,
            retired: false,
            persistence_fault: false,
            halt_latch_pending: false,
            failing_report_pending: false,
            last_receipt_unix: Some(1),
            last_transition_unix: 1,
            episode_count: 0,
            episode_started_unix: None,
            episode_ended_unix: None,
        }
    }

    fn status() -> LivenessStatus {
        LivenessStatus {
            version: 1,
            evaluator_last_run_unix: Some(1),
            evaluator_age_secs: Some(0),
            persistence_fault: false,
            stores: vec![store()],
        }
    }

    #[test]
    fn overall_health_is_fail_closed_for_every_active_fault_and_state() {
        let healthy = status();
        assert!(overall_healthy(&healthy));
        assert!(overall_healthy(&LivenessStatus {
            evaluator_age_secs: Some(15),
            ..healthy.clone()
        }));
        assert!(!overall_healthy(&LivenessStatus {
            evaluator_age_secs: Some(16),
            ..healthy.clone()
        }));
        assert!(!overall_healthy(&LivenessStatus {
            evaluator_age_secs: None,
            ..healthy.clone()
        }));
        assert!(!overall_healthy(&LivenessStatus {
            persistence_fault: true,
            ..healthy.clone()
        }));
        assert!(!overall_healthy(&LivenessStatus {
            stores: Vec::new(),
            ..healthy.clone()
        }));
        assert!(!overall_healthy(&LivenessStatus {
            stores: vec![LivenessStoreStatus {
                retired: true,
                ..store()
            }],
            ..healthy.clone()
        }));

        for communication in [
            CommunicationState::AwaitingFirst,
            CommunicationState::NeverSeen,
            CommunicationState::Late,
            CommunicationState::Unverified,
        ] {
            assert!(!overall_healthy(&LivenessStatus {
                stores: vec![LivenessStoreStatus {
                    communication,
                    ..store()
                }],
                ..healthy.clone()
            }));
        }
        for integrity in [IntegrityState::Failing, IntegrityState::HaltedLatched] {
            assert!(!overall_healthy(&LivenessStatus {
                stores: vec![LivenessStoreStatus {
                    integrity,
                    ..store()
                }],
                ..healthy.clone()
            }));
        }
        for fault in ["persistence", "halt", "failure"] {
            let mut row = store();
            match fault {
                "persistence" => row.persistence_fault = true,
                "halt" => row.halt_latch_pending = true,
                _ => row.failing_report_pending = true,
            }
            assert!(!overall_healthy(&LivenessStatus {
                stores: vec![row],
                ..healthy.clone()
            }));
        }
    }

    #[test]
    fn retired_rows_are_informational_when_an_active_store_is_healthy() {
        let retired = LivenessStoreStatus {
            store_id: "11111111111111111111111111111111".to_string(),
            communication: CommunicationState::Late,
            integrity: IntegrityState::HaltedLatched,
            retired: true,
            persistence_fault: true,
            halt_latch_pending: true,
            failing_report_pending: true,
            ..store()
        };
        assert!(overall_healthy(&LivenessStatus {
            stores: vec![store(), retired],
            ..status()
        }));
    }

    #[test]
    fn liveness_url_allows_only_loopback_cleartext_and_exact_paths() {
        for valid in [
            "http://127.0.0.1:9788",
            "http://[::1]:9788/v1/liveness",
            "https://127.0.0.1:9788/v1/liveness",
            "https://witness.example/v1/liveness",
        ] {
            assert!(liveness_url(valid).is_ok(), "rejected {valid}");
        }
        for invalid in [
            "http://localhost:9788",
            "http://192.168.1.4:9788",
            "http://witness.example",
            "https://witness.example/other",
            "https://witness.example/v1/liveness?x=1",
            "file:///v1/liveness",
        ] {
            assert!(liveness_url(invalid).is_err(), "accepted {invalid}");
        }
    }
}
