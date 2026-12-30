//! PHP HostNameMatcher for certificate DNS and IP identities.
use super::{Certificate, ExtensionValue, GeneralName, ext_oid};
use crate::{PkiError, Result};
use std::net::IpAddr;

/// Matches an ASCII host against a certificate, independently of chain validation.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostNameMatcher {
    legacy: bool,
}

fn fold(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}
fn dns(name: &str, host: &str) -> bool {
    let name = fold(name);
    name == host
        || name.strip_prefix("*.").is_some_and(|suffix| {
            suffix.contains('.') && host.split_once('.').is_some_and(|(_, h)| h == suffix)
        })
}
pub(super) fn common_host(text: &str) -> Option<&str> {
    let s = text.strip_suffix('.').unwrap_or(text);
    (s.contains('.')
        && s.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'*'))
        }))
    .then_some(s)
}
fn valid(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or_default();
    host.len() <= 253
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        && host.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}
impl HostNameMatcher {
    /// Enables the legacy common-name fallback, off by default.
    #[must_use]
    pub fn with_legacy_common_name_fallback(mut self, flag: bool) -> Self {
        self.legacy = flag;
        self
    }
    /// Matches a DNS name or IP. Invalid reference identifiers return an error.
    pub fn matches(&self, certificate: &Certificate, host: &str) -> Result<bool> {
        let tbs = certificate.tbs_certificate();
        let names = match tbs.extensions().get(ext_oid::SUBJECT_ALT_NAME).map(|e| e.value()) {
            Some(ExtensionValue::SubjectAltName(n)) => n.all(),
            _ => &[],
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(names.iter().any(|name| match name {
                GeneralName::Ipv4 { addr, mask: None } => IpAddr::V4(*addr) == ip,
                GeneralName::Ipv6 { addr, mask: None } => IpAddr::V6(*addr) == ip,
                _ => false,
            }));
        }
        let host = fold(host);
        if !valid(&host) {
            return Err(PkiError::X509("invalid reference host".into()));
        }
        let mut fallback = self.legacy;
        for name in names {
            match name {
                GeneralName::DnsName(s) => {
                    if dns(s, &host) {
                        return Ok(true);
                    }
                    fallback = false;
                }
                GeneralName::Ipv4 { .. } | GeneralName::Ipv6 { .. } | GeneralName::Uri(_) => fallback = false,
                GeneralName::OtherName { type_id, .. } if type_id == "1.3.6.1.5.5.7.8.7" => fallback = false,
                _ => (),
            }
        }
        if fallback {
            for value in tbs.subject().all_values_of("2.5.4.3")? {
                if common_host(&value.identity_text()?).is_some_and(|s| dns(s, &host)) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}
