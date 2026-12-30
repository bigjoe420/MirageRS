//! Optional authenticated trusted-agent bypass for the HTTP `/mcp` endpoint.
//! Missing or rejected credentials fall through to the normal decoy path;
//! configuration errors fail closed at startup. Tokens are never logged.

use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

pub const TOKEN_ENV: &str = "MIRAGE_BYPASS_TOKEN";
pub const PREVIOUS_TOKEN_ENV: &str = "MIRAGE_BYPASS_TOKEN_PREVIOUS";
pub const PREVIOUS_TTL_ENV: &str = "MIRAGE_BYPASS_PREVIOUS_TTL_SECS";
pub const DEFAULT_PREVIOUS_TTL_SECS: u64 = 600;
const MAX_PREVIOUS_TTL_SECS: u64 = 86_400;
const MIN_TOKEN_BYTES: usize = 32;
const DUMMY_CANDIDATE: &[u8] = b"mirage-bypass-dummy-candidate-fixed-block";

#[derive(Debug)]
pub enum BypassDecision {
    Absent,
    Granted {
        fingerprint: String,
    },
    Rejected {
        reason: &'static str,
        fingerprint: Option<String>,
    },
}

pub struct BypassConfig {
    pepper: [u8; 32],
    audit_key: [u8; 32],
    active_mac: [u8; 32],
    previous: Option<([u8; 32], Instant)>,
}

impl BypassConfig {
    pub fn from_env() -> Result<Option<Self>, String> {
        let active = non_empty_env(TOKEN_ENV)?;
        let previous = non_empty_env(PREVIOUS_TOKEN_ENV)?;
        let ttl_secs = match std::env::var(PREVIOUS_TTL_ENV) {
            Ok(value) => value
                .parse::<u64>()
                .map_err(|_| format!("{PREVIOUS_TTL_ENV} must be an integer number of seconds"))?,
            Err(std::env::VarError::NotPresent) => DEFAULT_PREVIOUS_TTL_SECS,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!("{PREVIOUS_TTL_ENV} must be valid UTF-8"));
            }
        };
        Self::from_values(active.as_deref(), previous.as_deref(), ttl_secs)
    }

    pub fn from_values(
        active_token: Option<&str>,
        previous_token: Option<&str>,
        previous_ttl_secs: u64,
    ) -> Result<Option<Self>, String> {
        let active_token = active_token.map(str::trim).filter(|t| !t.is_empty());
        let previous_token = previous_token.map(str::trim).filter(|t| !t.is_empty());
        let Some(active) = active_token else {
            if previous_token.is_some() {
                return Err(format!("{PREVIOUS_TOKEN_ENV} requires {TOKEN_ENV}"));
            }
            return Ok(None);
        };
        validate_token(active)?;
        if previous_ttl_secs > MAX_PREVIOUS_TTL_SECS {
            return Err(format!(
                "{PREVIOUS_TTL_ENV} must be at most {MAX_PREVIOUS_TTL_SECS}"
            ));
        }
        if let Some(prev) = previous_token {
            validate_token(prev)?;
        }

        let pepper = random_bytes()?;
        let audit_key = random_bytes()?;
        let active_mac = hmac_digest(&pepper, active.as_bytes());
        let previous = match previous_token {
            Some(token) => {
                let ttl = Duration::from_secs(previous_ttl_secs);
                let expires_at = Instant::now().checked_add(ttl).unwrap_or_else(Instant::now);
                Some((hmac_digest(&pepper, token.as_bytes()), expires_at))
            }
            None => None,
        };
        Ok(Some(BypassConfig {
            pepper,
            audit_key,
            active_mac,
            previous,
        }))
    }

    pub fn evaluate(&self, headers: &[(String, String)]) -> BypassDecision {
        self.evaluate_at(headers, Instant::now())
    }

    fn evaluate_at(&self, headers: &[(String, String)], now: Instant) -> BypassDecision {
        let values: Vec<&str> = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.as_str())
            .collect();

        if values.is_empty() {
            // Fixed-shape HMAC work on absent traffic so a tokenless request
            // pays the same hash cost as a token-bearing request.
            let _ = hmac_digest(&self.pepper, DUMMY_CANDIDATE);
            return BypassDecision::Absent;
        }
        if values.len() > 1 {
            let _ = hmac_digest(&self.pepper, DUMMY_CANDIDATE);
            return BypassDecision::Rejected {
                reason: "duplicate_header",
                fingerprint: None,
            };
        }

        let raw = values[0].trim();
        let candidate = match raw.split_once(' ') {
            Some((scheme, token))
                if scheme.eq_ignore_ascii_case("bearer") && valid_bearer_token(token.trim()) =>
            {
                token.trim()
            }
            _ => {
                let _ = hmac_digest(&self.pepper, DUMMY_CANDIDATE);
                return BypassDecision::Rejected {
                    reason: "malformed",
                    fingerprint: None,
                };
            }
        };

        let candidate_mac = hmac_digest(&self.pepper, candidate.as_bytes());
        let active_ok = bool::from(candidate_mac.ct_eq(&self.active_mac));
        let (prev_match, prev_unexpired) = match &self.previous {
            Some((mac, expires_at)) => (candidate_mac.ct_eq(mac), now < *expires_at),
            None => (candidate_mac.ct_eq(&self.active_mac), false),
        };
        // Compute both comparisons before combining; never short-circuit.
        let previous_ok = bool::from(prev_match) & prev_unexpired;
        let fingerprint = self.fingerprint(candidate.as_bytes());
        if active_ok || previous_ok {
            BypassDecision::Granted { fingerprint }
        } else {
            BypassDecision::Rejected {
                reason: "invalid",
                fingerprint: Some(fingerprint),
            }
        }
    }

    fn fingerprint(&self, token_bytes: &[u8]) -> String {
        let digest = hmac_digest(&self.audit_key, token_bytes);
        digest[..8].iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn non_empty_env(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} must be valid UTF-8")),
    }
}

fn validate_token(token: &str) -> Result<(), String> {
    if !valid_bearer_token(token) {
        return Err(format!(
            "{TOKEN_ENV} must be at least {MIN_TOKEN_BYTES} ASCII non-whitespace characters"
        ));
    }
    Ok(())
}

fn valid_bearer_token(token: &str) -> bool {
    token.len() >= MIN_TOKEN_BYTES && token.bytes().all(|b| b.is_ascii_graphic())
}

fn random_bytes() -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    getrandom::fill(&mut out)
        .map_err(|e| format!("cannot obtain operating-system randomness for bypass keys: {e}"))?;
    Ok(out)
}

fn hmac_digest(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = match Hmac::<Sha256>::new_from_slice(key) {
        Ok(mac) => mac,
        // HMAC accepts keys of any length; this branch is unreachable.
        Err(_) => return [0u8; 32],
    };
    mac.update(data);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTIVE: &str = "test-active-token-0123456789abcdef0123456789";
    const PREV: &str = "test-previous-token-0123456789abcdef0123456";

    fn headers(values: &[&str]) -> Vec<(String, String)> {
        values
            .iter()
            .map(|v| ("authorization".to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn missing_previous_only_fails_closed() {
        assert!(BypassConfig::from_values(None, Some(PREV), 600).is_err());
        assert!(BypassConfig::from_values(None, None, 600)
            .expect("none")
            .is_none());
        assert!(BypassConfig::from_values(Some("short"), None, 600).is_err());
        assert!(BypassConfig::from_values(Some(ACTIVE), None, 100_000).is_err());
    }

    #[test]
    fn bearer_parsing_and_duplicate_handling() {
        let cfg = BypassConfig::from_values(Some(ACTIVE), None, 600)
            .expect("valid")
            .expect("some");
        assert!(matches!(
            cfg.evaluate(&headers(&[])),
            BypassDecision::Absent
        ));
        assert!(matches!(
            cfg.evaluate(&headers(&[&format!("Bearer {ACTIVE}")])),
            BypassDecision::Granted { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&headers(&[&format!("bearer  {ACTIVE}")])),
            BypassDecision::Granted { .. }
        ));
        for bad in [
            format!("Basic {ACTIVE}"),
            "Bearer".to_string(),
            format!("Bearer {}x", ACTIVE),
            format!("Bearer {}", &ACTIVE[..ACTIVE.len() - 1]),
            "Bearer short".to_string(),
        ] {
            assert!(matches!(
                cfg.evaluate(&headers(&[&bad])),
                BypassDecision::Rejected { .. }
            ));
        }
        assert!(matches!(
            cfg.evaluate(&headers(&[
                &format!("Bearer {ACTIVE}"),
                &format!("Bearer {ACTIVE}")
            ])),
            BypassDecision::Rejected {
                reason: "duplicate_header",
                ..
            }
        ));
    }

    #[test]
    fn previous_token_expires_on_monotonic_clock() {
        let cfg = BypassConfig::from_values(Some(ACTIVE), Some(PREV), 60)
            .expect("valid")
            .expect("some");
        let now = Instant::now();
        let line = format!("Bearer {PREV}");
        assert!(matches!(
            cfg.evaluate_at(&headers(&[&line]), now + Duration::from_secs(59)),
            BypassDecision::Granted { .. }
        ));
        assert!(matches!(
            cfg.evaluate_at(&headers(&[&line]), now + Duration::from_secs(60)),
            BypassDecision::Rejected { .. }
        ));
    }

    #[test]
    fn fingerprints_never_contain_token_and_distinguish_values() {
        let cfg = BypassConfig::from_values(Some(ACTIVE), None, 600)
            .expect("valid")
            .expect("some");
        let BypassDecision::Granted { fingerprint } =
            cfg.evaluate(&headers(&[&format!("Bearer {ACTIVE}")]))
        else {
            panic!("expected granted");
        };
        assert_eq!(fingerprint.len(), 16);
        assert!(!ACTIVE.contains(&fingerprint));
    }
}
