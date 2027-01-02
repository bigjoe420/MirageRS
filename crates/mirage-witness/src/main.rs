//! Loopback-only HTTP server binary for the external checkpoint witness.

use mirage_pq::{OnlineSigningKeys, SignedRootCert};
use mirage_witness::liveness::config::LivenessConfig;
use mirage_witness::liveness::monitor::LivenessMonitor;
use mirage_witness::liveness::store::{Clock, LivenessStore, SystemClock};
use mirage_witness::server::{serve_listener, serve_liveness_listener};
use mirage_witness::WitnessState;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

struct Config {
    listen: SocketAddr,
    db_path: PathBuf,
    key_file: PathBuf,
    cert_file: PathBuf,
    root_pub_hex: String,
    push_token: String,
    min_epoch: u64,
    liveness: Option<LivenessConfig>,
}

fn parse_min_epoch(raw: Option<&str>) -> Result<u64, String> {
    match raw {
        None => Ok(1),
        Some(value) => value
            .parse::<u64>()
            .ok()
            .filter(|epoch| *epoch > 0 && *epoch <= i64::MAX as u64)
            .ok_or_else(|| {
                "MIRAGE_WITNESS_MIN_EPOCH must be an integer in 1..=i64::MAX".to_string()
            }),
    }
}

fn required_env<F>(read: &mut F, name: &str) -> Result<String, String>
where
    F: FnMut(&str) -> Result<Option<String>, String>,
{
    read(name)?.ok_or_else(|| format!("required environment variable {name} is not set"))
}

fn config_from_env() -> Result<Config, String> {
    config_from_reader(|name| match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} must be valid UTF-8")),
    })
}

fn config_from_reader<F>(mut read: F) -> Result<Config, String>
where
    F: FnMut(&str) -> Result<Option<String>, String>,
{
    let listen_raw = read("MIRAGE_WITNESS_LISTEN")?.unwrap_or_else(|| "127.0.0.1:9787".to_string());
    let listen: SocketAddr = listen_raw
        .parse()
        .map_err(|_| "MIRAGE_WITNESS_LISTEN must be a valid socket address".to_string())?;
    if !listen.ip().is_loopback() {
        return Err("MIRAGE_WITNESS_LISTEN must bind a loopback IP address".to_string());
    }

    let db_path = PathBuf::from(required_env(&mut read, "MIRAGE_WITNESS_DB")?);
    let key_file = PathBuf::from(required_env(&mut read, "MIRAGE_WITNESS_KEY_FILE")?);
    let cert_file = PathBuf::from(required_env(&mut read, "MIRAGE_WITNESS_ROOT_CERT_FILE")?);
    let root_pub_hex = required_env(&mut read, "MIRAGE_WITNESS_ROOT_PUB")?;
    let push_token = required_env(&mut read, "MIRAGE_WITNESS_PUSH_TOKEN")?;
    let min_epoch_raw = read("MIRAGE_WITNESS_MIN_EPOCH")?;
    let min_epoch = parse_min_epoch(min_epoch_raw.as_deref())?;

    let liveness_enabled = read("MIRAGE_WITNESS_LIVENESS_ENABLED")?;
    let liveness_listen = read("MIRAGE_WITNESS_LIVENESS_LISTEN")?;
    let liveness_allowlist = read("MIRAGE_WITNESS_LIVENESS_ALLOWLIST_FILE")?;
    let liveness_db = read("MIRAGE_WITNESS_LIVENESS_DB")?;
    let liveness_read_token = read("MIRAGE_WITNESS_LIVENESS_READ_TOKEN")?;
    let liveness = LivenessConfig::parse(
        liveness_enabled.as_deref(),
        liveness_listen.as_deref(),
        liveness_allowlist.as_deref(),
        liveness_db.as_deref(),
        liveness_read_token.as_deref(),
        listen,
        &db_path,
        &push_token,
    )?;

    Ok(Config {
        listen,
        db_path,
        key_file,
        cert_file,
        root_pub_hex,
        push_token,
        min_epoch,
        liveness,
    })
}

fn hex_decode(field: &str, input: &str) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) {
        return Err(format!("{field} must be even-length hex"));
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.as_bytes().as_chunks::<2>().0 {
        let h = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| format!("{field} hex invalid"))?;
        let l = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("{field} hex invalid"))?;
        out.push(((h << 4) | l) as u8);
    }
    Ok(out)
}

#[derive(serde::Deserialize)]
struct KeyFile {
    ed25519_seed: String,
    ml_dsa_65_seed: String,
}

fn load_keys(cfg: &Config) -> Result<OnlineSigningKeys, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta =
            std::fs::metadata(&cfg.key_file).map_err(|e| format!("read key file metadata: {e}"))?;
        if meta.mode() & 0o077 != 0 {
            return Err(
                "witness key file must not be group/world accessible (chmod 600)".to_string(),
            );
        }
    }
    let text = std::fs::read_to_string(&cfg.key_file)
        .map_err(|e| format!("read witness key file: {e}"))?;
    let parsed: KeyFile = serde_json::from_str(&text).map_err(|_| {
        "witness key file must be JSON with ed25519_seed and ml_dsa_65_seed".to_string()
    })?;
    let ed = hex_decode("ed25519_seed", &parsed.ed25519_seed)?;
    let ml = hex_decode("ml_dsa_65_seed", &parsed.ml_dsa_65_seed)?;
    OnlineSigningKeys::from_seeds(&ed, &ml).map_err(|e| format!("load online keys: {e}"))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cfg = match config_from_env() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("mirage-witness config error: {e}");
            return ExitCode::from(2);
        }
    };
    if let Some(liveness) = &cfg.liveness {
        eprintln!(
            "mirage-witness liveness configuration validated for {} configured store(s)",
            liveness.allowlist.stores.len()
        );
    }
    let keys = match load_keys(&cfg) {
        Ok(keys) => keys,
        Err(e) => {
            eprintln!("mirage-witness key load error: {e}");
            return ExitCode::from(2);
        }
    };
    let cert_text = match std::fs::read_to_string(&cfg.cert_file) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("mirage-witness cert file error: {e}");
            return ExitCode::from(2);
        }
    };
    let cert: SignedRootCert = match serde_json::from_str(&cert_text) {
        Ok(cert) => cert,
        Err(_) => {
            eprintln!("mirage-witness root cert file is not valid SignedRootCert JSON");
            return ExitCode::from(2);
        }
    };
    let state = match WitnessState::open(
        &cfg.db_path,
        keys,
        cert,
        &cfg.push_token,
        &cfg.root_pub_hex,
        cfg.min_epoch,
    ) {
        Ok(state) => Arc::new(state),
        Err(e) => {
            eprintln!("mirage-witness startup check failed: {e}");
            return ExitCode::from(2);
        }
    };
    let liveness = match &cfg.liveness {
        Some(config) => {
            let clock = Arc::new(SystemClock::new());
            let now = match clock.observe() {
                Ok(now) => now,
                Err(error) => {
                    eprintln!("mirage-witness liveness clock failed: {error}");
                    return ExitCode::from(2);
                }
            };
            let store = match LivenessStore::open(&config.db_path, &config.allowlist, now) {
                Ok(store) => store,
                Err(error) => {
                    eprintln!("mirage-witness liveness startup failed: {error}");
                    return ExitCode::from(2);
                }
            };
            let read_token = match std::env::var("MIRAGE_WITNESS_LIVENESS_READ_TOKEN") {
                Ok(token) => token,
                Err(_) => {
                    eprintln!("mirage-witness liveness read token is unavailable");
                    return ExitCode::from(2);
                }
            };
            let monitor =
                match LivenessMonitor::open(store, config.allowlist.clone(), &read_token, clock) {
                    Ok(monitor) => Arc::new(monitor),
                    Err(error) => {
                        eprintln!("mirage-witness liveness monitor startup failed: {error}");
                        return ExitCode::from(2);
                    }
                };
            Some((config.listen, monitor))
        }
        None => None,
    };
    let listener = match tokio::net::TcpListener::bind(cfg.listen).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("mirage-witness bind failed: {e}");
            return ExitCode::from(1);
        }
    };
    let liveness_listener = match liveness.as_ref() {
        Some((address, _)) => match tokio::net::TcpListener::bind(address).await {
            Ok(listener) => Some(listener),
            Err(error) => {
                drop(listener);
                eprintln!("mirage-witness liveness bind failed: {error}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    eprintln!(
        "mirage-witness listening on http://{}/v1/checkpoints",
        cfg.listen
    );
    match (liveness_listener, liveness) {
        (Some(liveness_listener), Some((address, monitor))) => {
            eprintln!("mirage-witness liveness listening on http://{address}/v1/liveness");
            let mut ledger_task = tokio::spawn(serve_listener(listener, state));
            let mut liveness_task = tokio::spawn(serve_liveness_listener(
                liveness_listener,
                Arc::clone(&monitor),
            ));
            let mut evaluator_task = tokio::spawn(Arc::clone(&monitor).run_evaluator());
            let result = tokio::select! {
                result = &mut ledger_task => result.map_err(|error| error.to_string()).and_then(|result| result),
                result = &mut liveness_task => result.map_err(|error| error.to_string()).and_then(|result| result),
                result = &mut evaluator_task => result.map_err(|error| error.to_string()),
            };
            ledger_task.abort();
            liveness_task.abort();
            evaluator_task.abort();
            if let Err(error) = result {
                eprintln!("mirage-witness server task failed: {error}");
                return ExitCode::from(1);
            }
            eprintln!("mirage-witness server task exited unexpectedly");
            ExitCode::from(1)
        }
        (None, None) => match serve_listener(listener, state).await {
            Ok(()) => {
                eprintln!("mirage-witness listener exited unexpectedly");
                ExitCode::from(1)
            }
            Err(error) => {
                eprintln!("mirage-witness listener failed: {error}");
                ExitCode::from(1)
            }
        },
        _ => {
            eprintln!("mirage-witness listener startup mismatch");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_epoch_is_strict_and_defaults_to_one() {
        assert_eq!(parse_min_epoch(None).expect("default"), 1);
        assert_eq!(parse_min_epoch(Some("2")).expect("two"), 2);
        for raw in ["0", "-1", "abc", "9223372036854775808"] {
            assert!(parse_min_epoch(Some(raw)).is_err(), "accepted {raw}");
        }
    }

    fn base_environment() -> std::collections::BTreeMap<String, String> {
        std::collections::BTreeMap::from([
            (
                "MIRAGE_WITNESS_LISTEN".to_string(),
                "127.0.0.1:9787".to_string(),
            ),
            (
                "MIRAGE_WITNESS_DB".to_string(),
                std::env::temp_dir()
                    .join("mirage-task2-ledger.db")
                    .display()
                    .to_string(),
            ),
            (
                "MIRAGE_WITNESS_KEY_FILE".to_string(),
                "key.json".to_string(),
            ),
            (
                "MIRAGE_WITNESS_ROOT_CERT_FILE".to_string(),
                "cert.json".to_string(),
            ),
            ("MIRAGE_WITNESS_ROOT_PUB".to_string(), "00".to_string()),
            (
                "MIRAGE_WITNESS_PUSH_TOKEN".to_string(),
                "push-push-push-push-push-push-push-push".to_string(),
            ),
        ])
    }

    fn parse_environment(
        values: &std::collections::BTreeMap<String, String>,
    ) -> Result<Config, String> {
        config_from_reader(|name| Ok(values.get(name).cloned()))
    }

    fn enable_liveness(
        values: &mut std::collections::BTreeMap<String, String>,
        suffix: &str,
    ) -> PathBuf {
        let allowlist_path = std::env::temp_dir().join(format!(
            "mirage-task2-allowlist-{suffix}-{}.json",
            std::process::id()
        ));
        std::fs::write(
            &allowlist_path,
            "{\"version\":1,\"stores\":[{\"store_id\":\"0123456789abcdef0123456789abcdef\",\"heartbeat_token_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"expected_send_interval_secs\":30,\"late_after_secs\":90,\"retired\":false}]}",
        )
        .expect("write allowlist");
        values.insert(
            "MIRAGE_WITNESS_LIVENESS_ENABLED".to_string(),
            "1".to_string(),
        );
        values.insert(
            "MIRAGE_WITNESS_LIVENESS_LISTEN".to_string(),
            "127.0.0.1:9788".to_string(),
        );
        values.insert(
            "MIRAGE_WITNESS_LIVENESS_ALLOWLIST_FILE".to_string(),
            allowlist_path.display().to_string(),
        );
        values.insert(
            "MIRAGE_WITNESS_LIVENESS_DB".to_string(),
            std::env::temp_dir()
                .join(format!("mirage-task2-liveness-{suffix}.db"))
                .display()
                .to_string(),
        );
        values.insert(
            "MIRAGE_WITNESS_LIVENESS_READ_TOKEN".to_string(),
            "read-read-read-read-read-read-read-read".to_string(),
        );
        allowlist_path
    }

    #[test]
    fn disabled_liveness_needs_no_secrets_and_accepts_only_strict_enablement() {
        let values = base_environment();
        let config = parse_environment(&values).expect("disabled by omission");
        assert!(config.liveness.is_none());

        let mut disabled = values.clone();
        disabled.insert(
            "MIRAGE_WITNESS_LIVENESS_ENABLED".to_string(),
            "0".to_string(),
        );
        disabled.insert(
            "MIRAGE_WITNESS_LIVENESS_READ_TOKEN".to_string(),
            "short".to_string(),
        );
        assert!(parse_environment(&disabled)
            .expect("explicitly disabled")
            .liveness
            .is_none());

        for raw in ["yes", "true", "2", "", " "] {
            let mut invalid = values.clone();
            invalid.insert(
                "MIRAGE_WITNESS_LIVENESS_ENABLED".to_string(),
                raw.to_string(),
            );
            assert!(
                parse_environment(&invalid).is_err(),
                "accepted enablement {raw:?}"
            );
        }
    }

    #[test]
    fn enabled_liveness_requires_every_setting() {
        for name in [
            "MIRAGE_WITNESS_LIVENESS_LISTEN",
            "MIRAGE_WITNESS_LIVENESS_ALLOWLIST_FILE",
            "MIRAGE_WITNESS_LIVENESS_DB",
            "MIRAGE_WITNESS_LIVENESS_READ_TOKEN",
        ] {
            let mut values = base_environment();
            let path = enable_liveness(&mut values, &format!("missing-{name}"));
            values.remove(name);
            let error = parse_environment(&values)
                .map(|_| ())
                .expect_err("missing enabled setting");
            assert!(error.contains(name), "{error}");
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn enabled_liveness_validates_listener_token_and_paths() {
        let mut valid = base_environment();
        let path = enable_liveness(&mut valid, "valid");
        let config = parse_environment(&valid).expect("valid liveness configuration");
        let liveness = config.liveness.expect("liveness configured");
        let debug = format!("{liveness:?}");
        assert!(!debug.contains("read-read-read-read-read-read-read-read"));
        assert!(!debug.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        let _ = std::fs::remove_file(path);

        for (name, value) in [
            ("MIRAGE_WITNESS_LIVENESS_LISTEN", "0.0.0.0:9788"),
            ("MIRAGE_WITNESS_LIVENESS_LISTEN", "not-an-address"),
            ("MIRAGE_WITNESS_LIVENESS_LISTEN", "127.0.0.1:9787"),
            ("MIRAGE_WITNESS_LIVENESS_READ_TOKEN", "short"),
            (
                "MIRAGE_WITNESS_LIVENESS_READ_TOKEN",
                "0123456789abcdef0123456789abcde ",
            ),
        ] {
            let mut values = base_environment();
            let path = enable_liveness(&mut values, "invalid");
            values.insert(name.to_string(), value.to_string());
            assert!(
                parse_environment(&values).is_err(),
                "accepted {name}={value}"
            );
            let _ = std::fs::remove_file(path);
        }

        let mut same_db = base_environment();
        let path = enable_liveness(&mut same_db, "same-db");
        let ledger = same_db["MIRAGE_WITNESS_DB"].clone();
        same_db.insert("MIRAGE_WITNESS_LIVENESS_DB".to_string(), ledger);
        assert!(parse_environment(&same_db).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn read_and_push_credential_collision_fails_startup() {
        let mut values = base_environment();
        let path = enable_liveness(&mut values, "credential-collision");
        let push = values["MIRAGE_WITNESS_PUSH_TOKEN"].clone();
        values.insert("MIRAGE_WITNESS_LIVENESS_READ_TOKEN".to_string(), push);
        assert!(parse_environment(&values).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn non_utf8_environment_values_are_rejected() {
        let values = base_environment();
        let error = config_from_reader(|name| {
            if name == "MIRAGE_WITNESS_LIVENESS_ENABLED" {
                Err("MIRAGE_WITNESS_LIVENESS_ENABLED must be valid UTF-8".to_string())
            } else {
                Ok(values.get(name).cloned())
            }
        })
        .map(|_| ())
        .expect_err("non-UTF-8 value");
        assert!(error.contains("valid UTF-8"));
    }
}
