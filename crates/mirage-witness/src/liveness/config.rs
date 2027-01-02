//! Strict, fail-closed configuration for independent checkpoint liveness.

use mirage_core::liveness::{
    valid_store_id, MAX_HEARTBEAT_INTERVAL_SECS, MAX_LATE_AFTER_SECS, MAX_LIVENESS_STORES,
    MIN_HEARTBEAT_INTERVAL_SECS, MIN_LATE_AFTER_SECS,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub const MAX_ALLOWLIST_BYTES: u64 = 64 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct StorePolicy {
    pub store_id: String,
    pub heartbeat_digest: [u8; 32],
    pub expected_send_interval_secs: u64,
    pub late_after_secs: u64,
    pub retired: bool,
}

impl fmt::Debug for StorePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorePolicy")
            .field("store_id", &self.store_id)
            .field("heartbeat_digest", &"<redacted>")
            .field(
                "expected_send_interval_secs",
                &self.expected_send_interval_secs,
            )
            .field("late_after_secs", &self.late_after_secs)
            .field("retired", &self.retired)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct Allowlist {
    pub stores: BTreeMap<String, StorePolicy>,
}

#[derive(Clone)]
pub struct LivenessConfig {
    pub listen: SocketAddr,
    pub allowlist: Allowlist,
    pub db_path: PathBuf,
    pub read_digest: [u8; 32],
}

impl fmt::Debug for LivenessConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LivenessConfig")
            .field("listen", &self.listen)
            .field("allowlist", &self.allowlist)
            .field("db_path", &self.db_path)
            .field("read_digest", &"<redacted>")
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllowlist {
    version: u32,
    stores: Vec<RawStorePolicy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStorePolicy {
    store_id: String,
    heartbeat_token_sha256: String,
    expected_send_interval_secs: u64,
    late_after_secs: u64,
    retired: bool,
}

pub fn validate_intervals(send: u64, late: u64) -> Result<(), String> {
    if !(MIN_HEARTBEAT_INTERVAL_SECS..=MAX_HEARTBEAT_INTERVAL_SECS).contains(&send) {
        return Err(format!(
            "expected_send_interval_secs must be in {MIN_HEARTBEAT_INTERVAL_SECS}..={MAX_HEARTBEAT_INTERVAL_SECS}"
        ));
    }
    if !(MIN_LATE_AFTER_SECS..=MAX_LATE_AFTER_SECS).contains(&late) {
        return Err(format!(
            "late_after_secs must be in {MIN_LATE_AFTER_SECS}..={MAX_LATE_AFTER_SECS}"
        ));
    }
    if late < send.saturating_mul(3) {
        return Err(
            "late_after_secs must be at least three times expected_send_interval_secs".to_string(),
        );
    }
    Ok(())
}

fn parse_digest(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("heartbeat_token_sha256 must be 64 lowercase hex characters".to_string());
    }

    let mut digest = [0u8; 32];
    for (index, pair) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| "heartbeat_token_sha256 contains invalid hex".to_string())?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| "heartbeat_token_sha256 contains invalid hex".to_string())?;
        digest[index] = ((high << 4) | low) as u8;
    }
    Ok(digest)
}

impl Allowlist {
    pub fn load(path: &Path) -> Result<Self, String> {
        let file = std::fs::File::open(path)
            .map_err(|error| format!("open liveness allowlist: {error}"))?;
        let metadata = file
            .metadata()
            .map_err(|error| format!("read liveness allowlist metadata: {error}"))?;
        if metadata.len() > MAX_ALLOWLIST_BYTES {
            return Err(format!(
                "liveness allowlist exceeds the {MAX_ALLOWLIST_BYTES}-byte (64 KiB) limit"
            ));
        }

        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_ALLOWLIST_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("read liveness allowlist: {error}"))?;
        if bytes.len() as u64 > MAX_ALLOWLIST_BYTES {
            return Err(format!(
                "liveness allowlist exceeds the {MAX_ALLOWLIST_BYTES}-byte (64 KiB) limit"
            ));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| "liveness allowlist must be valid UTF-8".to_string())?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let raw: RawAllowlist = serde_json::from_str(text)
            .map_err(|error| format!("invalid liveness allowlist JSON: {error}"))?;
        if raw.version != 1 {
            return Err("liveness allowlist version must be 1".to_string());
        }
        if raw.stores.is_empty() || raw.stores.iter().all(|store| store.retired) {
            return Err("liveness allowlist requires at least one active store".to_string());
        }
        if raw.stores.len() > MAX_LIVENESS_STORES {
            return Err(format!(
                "liveness allowlist exceeds the {MAX_LIVENESS_STORES}-store limit"
            ));
        }

        let mut stores = BTreeMap::new();
        let mut heartbeat_digests = BTreeSet::new();
        for store in raw.stores {
            if !valid_store_id(&store.store_id) {
                return Err(
                    "allowlist store_id must be exactly 32 lowercase hexadecimal characters"
                        .to_string(),
                );
            }
            validate_intervals(store.expected_send_interval_secs, store.late_after_secs)?;
            let heartbeat_digest = parse_digest(&store.heartbeat_token_sha256)?;
            if !heartbeat_digests.insert(heartbeat_digest) {
                return Err("duplicate heartbeat token digest in liveness allowlist".to_string());
            }
            let store_id = store.store_id;
            let policy = StorePolicy {
                store_id: store_id.clone(),
                heartbeat_digest,
                expected_send_interval_secs: store.expected_send_interval_secs,
                late_after_secs: store.late_after_secs,
                retired: store.retired,
            };
            if stores.insert(store_id, policy).is_some() {
                return Err("duplicate store ID in liveness allowlist".to_string());
            }
        }
        Ok(Self { stores })
    }
}

pub fn digest_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub fn valid_read_token(token: &str) -> bool {
    token.len() >= 32 && token.bytes().all(|byte| byte.is_ascii_graphic())
}

pub fn validate_credential_separation(
    push_digest: &[u8; 32],
    read_digest: &[u8; 32],
    allowlist: &Allowlist,
) -> Result<(), String> {
    if push_digest == read_digest {
        return Err("checkpoint-push and liveness-read credentials must differ".to_string());
    }
    for policy in allowlist.stores.values() {
        if &policy.heartbeat_digest == push_digest {
            return Err(format!(
                "heartbeat and checkpoint-push credentials must differ for configured store {}",
                policy.store_id
            ));
        }
        if &policy.heartbeat_digest == read_digest {
            return Err(format!(
                "heartbeat and liveness-read credentials must differ for configured store {}",
                policy.store_id
            ));
        }
    }
    Ok(())
}

fn paths_refer_to_same_file(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

impl LivenessConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn parse(
        enabled_raw: Option<&str>,
        listen_raw: Option<&str>,
        allowlist_path_raw: Option<&str>,
        db_path_raw: Option<&str>,
        read_token_raw: Option<&str>,
        ledger_listen: SocketAddr,
        ledger_db_path: &Path,
        push_token: &str,
    ) -> Result<Option<Self>, String> {
        let enabled = match enabled_raw {
            None | Some("0") => false,
            Some("1") => true,
            Some(_) => {
                return Err("MIRAGE_WITNESS_LIVENESS_ENABLED must be 0 or 1".to_string());
            }
        };
        if !enabled {
            return Ok(None);
        }

        let listen_raw = listen_raw.ok_or_else(|| {
            "MIRAGE_WITNESS_LIVENESS_LISTEN is required when liveness is enabled".to_string()
        })?;
        let listen: SocketAddr = listen_raw.parse().map_err(|_| {
            "MIRAGE_WITNESS_LIVENESS_LISTEN must be a valid socket address".to_string()
        })?;
        if !listen.ip().is_loopback() {
            return Err(
                "MIRAGE_WITNESS_LIVENESS_LISTEN must bind a loopback IP address".to_string(),
            );
        }
        if listen.port() == ledger_listen.port() {
            return Err("liveness and ledger listeners must use different ports".to_string());
        }

        let allowlist_path = PathBuf::from(allowlist_path_raw.ok_or_else(|| {
            "MIRAGE_WITNESS_LIVENESS_ALLOWLIST_FILE is required when liveness is enabled"
                .to_string()
        })?);
        let allowlist = Allowlist::load(&allowlist_path)?;
        let db_path_raw = db_path_raw.ok_or_else(|| {
            "MIRAGE_WITNESS_LIVENESS_DB is required when liveness is enabled".to_string()
        })?;
        if db_path_raw.is_empty() {
            return Err("MIRAGE_WITNESS_LIVENESS_DB must not be empty".to_string());
        }
        let db_path = PathBuf::from(db_path_raw);
        if paths_refer_to_same_file(&db_path, ledger_db_path) {
            return Err("liveness and witness ledger databases must be separate".to_string());
        }

        let read_token = read_token_raw.ok_or_else(|| {
            "MIRAGE_WITNESS_LIVENESS_READ_TOKEN is required when liveness is enabled".to_string()
        })?;
        if !valid_read_token(read_token) {
            return Err(
                "MIRAGE_WITNESS_LIVENESS_READ_TOKEN must be at least 32 ASCII graphic non-whitespace characters"
                    .to_string(),
            );
        }
        let read_digest = digest_token(read_token);
        validate_credential_separation(&digest_token(push_token), &read_digest, &allowlist)?;

        Ok(Some(Self {
            listen,
            allowlist,
            db_path,
            read_digest,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn entry(id: &str, digest: &str, send: u64, late: u64, retired: bool) -> String {
        format!(
            "{{\"store_id\":\"{id}\",\"heartbeat_token_sha256\":\"{digest}\",\"expected_send_interval_secs\":{send},\"late_after_secs\":{late},\"retired\":{retired}}}"
        )
    }

    fn document(entries: &[String]) -> String {
        format!("{{\"version\":1,\"stores\":[{}]}}", entries.join(","))
    }

    fn valid_document() -> String {
        document(&[entry(ID, DIGEST, 30, 90, false)])
    }

    fn parsed_policy(retired: bool) -> Allowlist {
        let mut entries = vec![entry(ID, DIGEST, 30, 90, retired)];
        if retired {
            entries.push(entry(
                "22222222222222222222222222222222",
                &"ee".repeat(32),
                30,
                90,
                false,
            ));
        }
        Allowlist::parse(&document(&entries)).expect("valid allowlist")
    }

    #[test]
    fn parses_one_valid_active_store() {
        let allowlist = Allowlist::parse(&valid_document()).expect("valid allowlist");
        assert_eq!(allowlist.stores.len(), 1);
        let policy = &allowlist.stores[ID];
        assert_eq!(policy.store_id, ID);
        assert_eq!(policy.heartbeat_digest, [0xaa; 32]);
        assert_eq!(policy.expected_send_interval_secs, 30);
        assert_eq!(policy.late_after_secs, 90);
        assert!(!policy.retired);
    }

    #[test]
    fn empty_all_retired_and_excess_lists_fail_closed() {
        assert!(Allowlist::parse("{\"version\":1,\"stores\":[]}").is_err());
        assert!(Allowlist::parse(&document(&[entry(ID, DIGEST, 30, 90, true)])).is_err());

        let entries: Vec<String> = (0..64)
            .map(|index| {
                entry(
                    &format!("{index:032x}"),
                    &format!("{index:064x}"),
                    30,
                    90,
                    index == 0,
                )
            })
            .collect();
        assert!(Allowlist::parse(&document(&entries)).is_ok());

        let mut excess = entries;
        excess.push(entry(
            "ffffffffffffffffffffffffffffffff",
            &"ff".repeat(32),
            30,
            90,
            false,
        ));
        assert!(Allowlist::parse(&document(&excess)).is_err());
    }

    #[test]
    fn duplicate_ids_and_heartbeat_digests_are_rejected_including_retired_entries() {
        let duplicate_id = document(&[
            entry(ID, DIGEST, 30, 90, false),
            entry(ID, &"bb".repeat(32), 30, 90, false),
        ]);
        assert!(Allowlist::parse(&duplicate_id).is_err());

        let duplicate_digest = document(&[
            entry(ID, DIGEST, 30, 90, false),
            entry("11111111111111111111111111111111", DIGEST, 30, 90, true),
        ]);
        assert!(Allowlist::parse(&duplicate_digest).is_err());
    }

    #[test]
    fn malformed_unknown_and_missing_fields_are_rejected() {
        for bad in [
            "not json".to_string(),
            "{\"version\":2,\"stores\":[]}".to_string(),
            "{\"version\":1,\"stores\":[],\"unknown\":true}".to_string(),
            "{\"version\":1}".to_string(),
            "{\"stores\":[]}".to_string(),
            document(&[format!(
                "{{\"store_id\":\"{ID}\",\"heartbeat_token_sha256\":\"{DIGEST}\",\"expected_send_interval_secs\":30,\"late_after_secs\":90,\"retired\":false,\"unknown\":1}}"
            )]),
            document(&[entry(
                "0123456789ABCDEF0123456789ABCDEF",
                DIGEST,
                30,
                90,
                false,
            )]),
            document(&[entry(ID, &"AA".repeat(32), 30, 90, false)]),
            document(&[entry(ID, "ab", 30, 90, false)]),
            document(&[entry(ID, &"gg".repeat(32), 30, 90, false)]),
            "{\"version\":1,\"stores\":[{\"store_id\":\"0123456789abcdef0123456789abcdef\"}]}".to_string(),
        ] {
            assert!(Allowlist::parse(&bad).is_err(), "accepted invalid input: {bad}");
        }
    }

    #[test]
    fn interval_relationship_is_operator_owned_and_fail_closed() {
        for (send, late, valid) in [
            (4, 15, false),
            (5, 14, false),
            (5, 15, true),
            (30, 89, false),
            (30, 90, true),
            (300, 899, false),
            (300, 900, true),
            (301, 900, false),
            (30, 86_400, true),
            (30, 86_401, false),
        ] {
            let result = validate_intervals(send, late);
            assert_eq!(result.is_ok(), valid, "send={send} late={late}");
            let parsed = Allowlist::parse(&document(&[entry(ID, DIGEST, send, late, false)]));
            assert_eq!(parsed.is_ok(), valid, "send={send} late={late}");
        }
    }

    #[test]
    fn errors_do_not_echo_secret_material() {
        let digest = "ab".repeat(32);
        let error = Allowlist::parse(&format!(
            "{{\"version\":1,\"stores\":[{{\"store_id\":\"bad\",\"heartbeat_token_sha256\":\"{digest}\",\"expected_send_interval_secs\":30,\"late_after_secs\":90,\"retired\":false}}]}}"
        ))
        .expect_err("invalid entry");
        assert!(!error.contains(&digest));

        let allowlist = parsed_policy(false);
        let rendered = format!("{:?}", allowlist.stores[ID]);
        assert!(!rendered.contains(DIGEST));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn load_enforces_file_cap_and_reads_valid_allowlist() {
        let base = std::env::temp_dir();
        let valid_path = base.join(format!(
            "mirage-allowlist-valid-{}.json",
            std::process::id()
        ));
        let oversized_path = base.join(format!(
            "mirage-allowlist-oversized-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&valid_path);
        let _ = std::fs::remove_file(&oversized_path);

        std::fs::write(&valid_path, valid_document()).expect("write valid allowlist");
        assert!(Allowlist::load(&valid_path).is_ok());
        std::fs::write(&oversized_path, vec![b' '; 64 * 1024 + 1]).expect("write oversized file");
        let error = Allowlist::load(&oversized_path).expect_err("oversized allowlist");
        assert!(error.contains("64"), "{error}");

        let _ = std::fs::remove_file(valid_path);
        let _ = std::fs::remove_file(oversized_path);
    }

    #[test]
    fn every_credential_role_is_unique_including_retired_entries() {
        let allowlist = parsed_policy(false);
        let heartbeat = allowlist.stores[ID].heartbeat_digest;
        let read = [0xbb; 32];
        let push = [0xcc; 32];
        assert!(validate_credential_separation(&push, &read, &allowlist).is_ok());
        assert!(validate_credential_separation(&heartbeat, &read, &allowlist).is_err());
        assert!(validate_credential_separation(&push, &heartbeat, &allowlist).is_err());
        assert!(validate_credential_separation(&read, &read, &allowlist).is_err());

        let retired = parsed_policy(true);
        assert!(validate_credential_separation(&heartbeat, &read, &retired).is_err());
        assert!(validate_credential_separation(&push, &heartbeat, &retired).is_err());

        let other = [0xdd; 32];
        let error = validate_credential_separation(&other, &other, &retired)
            .expect_err("read/push collision");
        assert!(!error.contains(&format!("{:02x?}", other)));
    }

    #[test]
    fn token_digest_validation_uses_fixed_size_sha256() {
        let token = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            digest_token(token),
            <[u8; 32]>::from(Sha256::digest(token.as_bytes()))
        );
        assert!(valid_read_token(token));
        assert!(!valid_read_token("short"));
        assert!(!valid_read_token("0123456789abcdef0123456789abcde "));
    }
}
