//! Loopback-only HTTP server binary for the external checkpoint witness.

use mirage_pq::{OnlineSigningKeys, SignedRootCert};
use mirage_witness::server::serve_listener;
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

fn required_env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("required environment variable {name} is not set"))
}

fn config_from_env() -> Result<Config, String> {
    let listen_raw =
        std::env::var("MIRAGE_WITNESS_LISTEN").unwrap_or_else(|_| "127.0.0.1:9787".to_string());
    let listen: SocketAddr = listen_raw
        .parse()
        .map_err(|_| "MIRAGE_WITNESS_LISTEN must be a valid socket address".to_string())?;
    if !listen.ip().is_loopback() {
        return Err("MIRAGE_WITNESS_LISTEN must bind a loopback IP address".to_string());
    }
    Ok(Config {
        listen,
        db_path: PathBuf::from(required_env("MIRAGE_WITNESS_DB")?),
        key_file: PathBuf::from(required_env("MIRAGE_WITNESS_KEY_FILE")?),
        cert_file: PathBuf::from(required_env("MIRAGE_WITNESS_ROOT_CERT_FILE")?),
        root_pub_hex: required_env("MIRAGE_WITNESS_ROOT_PUB")?,
        push_token: required_env("MIRAGE_WITNESS_PUSH_TOKEN")?,
        min_epoch: parse_min_epoch(std::env::var("MIRAGE_WITNESS_MIN_EPOCH").ok().as_deref())?,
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
    let listener = match tokio::net::TcpListener::bind(cfg.listen).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("mirage-witness bind failed: {e}");
            return ExitCode::from(1);
        }
    };
    eprintln!(
        "mirage-witness listening on http://{}/v1/checkpoints",
        cfg.listen
    );
    serve_listener(listener, state).await;
    ExitCode::SUCCESS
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
}
