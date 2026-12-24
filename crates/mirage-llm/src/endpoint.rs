use std::net::IpAddr;

use reqwest::Url;

use crate::LlmError;

fn parse_root_url(candidate: &str) -> Result<Url, LlmError> {
    let url = Url::parse(candidate)
        .map_err(|_| LlmError::ForbiddenEndpoint("invalid URL".to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(LlmError::ForbiddenEndpoint(
            "only HTTP and HTTPS URLs are supported".to_string(),
        ));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || url.host().is_none()
        || url.port_or_known_default().is_none()
    {
        return Err(LlmError::ForbiddenEndpoint(
            "use a root URL without credentials, paths, queries, or fragments".to_string(),
        ));
    }
    Ok(url)
}

fn is_literal_loopback(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    match host.trim_matches(&['[', ']'][..]).parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => address.is_loopback(),
        Ok(IpAddr::V6(address)) => address.is_loopback(),
        Err(_) => false,
    }
}

pub(crate) fn approved_endpoint(
    endpoint: &str,
    allowed_endpoint: Option<&str>,
) -> Result<Url, LlmError> {
    let endpoint = parse_root_url(endpoint)?;
    if is_literal_loopback(&endpoint) {
        return Ok(endpoint);
    }
    let allowed = allowed_endpoint.ok_or_else(|| {
        LlmError::ForbiddenEndpoint(
            "non-loopback endpoints require MIRAGE_LLM_ALLOWED_URL".to_string(),
        )
    })?;
    let allowed = parse_root_url(allowed)?;
    if endpoint != allowed {
        return Err(LlmError::ForbiddenEndpoint(
            "endpoint does not exactly match MIRAGE_LLM_ALLOWED_URL".to_string(),
        ));
    }
    Ok(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_loopback_ips_are_approved_by_default() {
        for url in [
            "http://127.0.0.1:11434",
            "http://127.8.9.10:11434/",
            "http://[::1]:11434",
            "https://127.0.0.1:11434",
        ] {
            assert!(approved_endpoint(url, None).is_ok(), "rejected {url}");
        }
    }

    #[test]
    fn non_loopback_destinations_require_an_exact_exception() {
        for url in [
            "http://localhost:11434",
            "http://ollama:11434",
            "http://192.168.1.20:11434",
            "https://models.example.com",
        ] {
            assert!(approved_endpoint(url, None).is_err(), "approved {url}");
        }
        assert!(approved_endpoint("http://ollama:11434", Some("http://ollama:11434")).is_ok());
        assert!(approved_endpoint("http://ollama:11434", Some("http://other:11434")).is_err());
    }

    #[test]
    fn malformed_or_confusing_urls_are_rejected() {
        for url in [
            "not a URL",
            "file:///tmp/model",
            "ftp://127.0.0.1/model",
            "http://user:password@127.0.0.1:11434",
            "http://127.0.0.1:11434/path",
            "http://127.0.0.1:11434?next=http://example.com",
            "http://127.0.0.1:11434#fragment",
        ] {
            assert!(approved_endpoint(url, None).is_err(), "approved {url}");
        }
    }

    #[test]
    fn exception_must_also_be_a_valid_root_url() {
        assert!(approved_endpoint(
            "http://ollama:11434",
            Some("http://user:secret@ollama:11434")
        )
        .is_err());
        assert!(
            approved_endpoint("http://ollama:11434", Some("http://ollama:11434/path")).is_err()
        );
    }
}
