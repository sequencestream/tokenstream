//! Bidirectional hop-by-hop, forwarding, and credential header policy.
//!
//! The policy is a pure function of the inbound headers, the request-local
//! provider snapshot, and the direct downstream peer. It never reads a body and
//! performs no I/O, so it is safe to run on the hot path before any upstream
//! contact.
//!
//! Two rules govern every request:
//!
//! - Hop-by-hop headers, headers nominated by `Connection`, and the untrusted
//!   inbound forwarding chain are dropped. The only forwarding information the
//!   gateway adds is a single `X-Forwarded-For` value derived from the direct
//!   downstream peer, so a caller cannot forge a chain the gateway trusts.
//! - The provider-native credential header is replaced in place: the gateway key
//!   never reaches an upstream, and the upstream key never reaches a downstream.
//!   A duplicate native header, or the other provider's native header, is
//!   rejected so two credentials can never both survive to an upstream.
//!
//! Responses travel the other way with the same hop-by-hop discipline: an
//! upstream response is relayed only after its hop-by-hop headers are removed.
//! No error or rendered header produced here carries a credential value.

use std::error::Error;
use std::fmt;
use std::net::SocketAddr;

use hyper::HeaderMap;
use hyper::header::{
    AUTHORIZATION, CONNECTION, FORWARDED, HOST, HeaderName, HeaderValue, PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use url::{Position, Url};

use crate::domain::{ProtocolType, ProviderSnapshot};

/// Header carrying the gateway credential on Anthropic-native routes.
const ANTHROPIC_CREDENTIAL_HEADER: HeaderName = HeaderName::from_static("x-api-key");
/// Header the gateway sets to the direct downstream peer address.
const FORWARDED_FOR_HEADER: HeaderName = HeaderName::from_static("x-forwarded-for");

static OTHER_HOP_BY_HOP: [HeaderName; 8] = [
    HeaderName::from_static("keep-alive"),
    PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION,
    HeaderName::from_static("proxy-connection"),
    TE,
    TRAILER,
    TRANSFER_ENCODING,
    UPGRADE,
];

static UNTRUSTED_FORWARDING: [HeaderName; 6] = [
    FORWARDED,
    FORWARDED_FOR_HEADER,
    HeaderName::from_static("x-forwarded-host"),
    HeaderName::from_static("x-forwarded-port"),
    HeaderName::from_static("x-forwarded-proto"),
    HeaderName::from_static("x-real-ip"),
];

/// A rejected header transformation that carries no credential material.
///
/// The variants hold no header value, so an error can be surfaced or logged
/// without echoing a gateway key, an upstream key, or a forwarding chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderError {
    /// No provider-native credential header was supplied.
    MissingCredential,
    /// A provider-native credential header appeared more than once.
    DuplicateCredential,
    /// The credential header does not match the resolved provider protocol.
    ConflictingCredential,
    /// The upstream key cannot be represented as an outbound header value.
    InvalidUpstreamKey,
    /// The configured endpoint cannot produce an upstream authority.
    InvalidUpstreamAuthority,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::MissingCredential => "the provider-native credential header is missing",
            Self::DuplicateCredential => "the provider-native credential header is duplicated",
            Self::ConflictingCredential => "the credential header does not match the provider",
            Self::InvalidUpstreamKey => "the upstream credential cannot be forwarded",
            Self::InvalidUpstreamAuthority => "the upstream authority cannot be forwarded",
        };
        formatter.write_str(message)
    }
}

impl Error for HeaderError {}

/// Builds the headers that are forwarded to the configured upstream.
///
/// The result keeps every end-to-end header except the inbound forwarding chain,
/// which is replaced by one `X-Forwarded-For` value for `downstream_peer`. The
/// provider-native credential header is replaced with the snapshot's upstream
/// key, and `Host` is set from the endpoint authority.
///
/// A missing, duplicated, or protocol-mismatched credential header is rejected
/// before any value is produced. Neither the inbound gateway key nor the
/// decrypted upstream key is included in a returned error.
pub fn build_upstream_request_headers(
    snapshot: &ProviderSnapshot,
    inbound: &HeaderMap,
    downstream_peer: SocketAddr,
) -> Result<HeaderMap, HeaderError> {
    rewrite_request_headers(snapshot, inbound.clone(), downstream_peer)
}

pub(super) fn rewrite_request_headers(
    snapshot: &ProviderSnapshot,
    mut headers: HeaderMap,
    downstream_peer: SocketAddr,
) -> Result<HeaderMap, HeaderError> {
    require_single_native_credential(snapshot.protocol_type(), &headers)?;
    strip_hop_by_hop(&mut headers);
    for name in &UNTRUSTED_FORWARDING {
        headers.remove(name);
    }

    let key = snapshot.upstream_api_key().expose();
    let (name, value) = match snapshot.protocol_type() {
        ProtocolType::OpenAi => (
            AUTHORIZATION,
            HeaderValue::try_from(["Bearer ", key].concat()),
        ),
        ProtocolType::Anthropic => (ANTHROPIC_CREDENTIAL_HEADER, HeaderValue::from_str(key)),
    };
    let mut credential = value.map_err(|_| HeaderError::InvalidUpstreamKey)?;
    credential.set_sensitive(true);
    headers.insert(name, credential);
    headers.insert(
        HOST,
        HeaderValue::from_str(upstream_authority(snapshot.endpoint())?)
            .map_err(|_| HeaderError::InvalidUpstreamAuthority)?,
    );
    headers.insert(
        FORWARDED_FOR_HEADER,
        HeaderValue::try_from(downstream_peer.ip().to_string())
            .expect("an IP address is always a valid header value"),
    );
    Ok(headers)
}

/// Builds the headers that are relayed to the downstream client.
///
/// Upstream response headers pass through untouched except that hop-by-hop
/// headers and headers nominated by `Connection` are removed. The response body
/// is never inspected, so an upstream error body is relayed as received.
pub fn build_downstream_response_headers(upstream: &HeaderMap) -> HeaderMap {
    let mut headers = upstream.clone();
    strip_hop_by_hop(&mut headers);
    headers
}

pub(super) fn strip_hop_by_hop(headers: &mut HeaderMap) {
    // remove returns only the first value. Save any others before mutating the map.
    let rest: Vec<_> = headers
        .get_all(CONNECTION)
        .iter()
        .skip(1)
        .cloned()
        .collect();
    for value in headers.remove(CONNECTION).into_iter().chain(rest) {
        if let Ok(tokens) = value.to_str() {
            for token in tokens.split(',') {
                headers.remove(token.trim());
            }
        }
    }
    for name in &OTHER_HOP_BY_HOP {
        headers.remove(name);
    }
}

/// Requires exactly one credential header, and the one the protocol uses.
///
/// This restates the authentication invariant as a pure precondition so the
/// header builder is safe to call on its own: two native headers can never both
/// reach an upstream, and a credential for the wrong provider is rejected.
fn require_single_native_credential(
    protocol_type: ProtocolType,
    headers: &HeaderMap,
) -> Result<(), HeaderError> {
    let authorization = headers.get_all(AUTHORIZATION).iter().count();
    let api_key = headers.get_all(ANTHROPIC_CREDENTIAL_HEADER).iter().count();

    match (authorization, api_key) {
        (0, 0) => return Err(HeaderError::MissingCredential),
        (count, _) if count > 1 => return Err(HeaderError::DuplicateCredential),
        (_, count) if count > 1 => return Err(HeaderError::DuplicateCredential),
        (1, 1) => return Err(HeaderError::ConflictingCredential),
        _ => {}
    }

    match protocol_type {
        ProtocolType::OpenAi if authorization == 1 => Ok(()),
        ProtocolType::Anthropic if api_key == 1 => Ok(()),
        _ => Err(HeaderError::ConflictingCredential),
    }
}

/// Returns the `host[:port]` authority of the configured endpoint.
fn upstream_authority(endpoint: &Url) -> Result<&str, HeaderError> {
    if !endpoint.has_host() {
        return Err(HeaderError::InvalidUpstreamAuthority);
    }
    Ok(&endpoint[Position::BeforeHost..Position::AfterPort])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ProviderId, SecretString};

    fn header(name: &str, value: &str) -> (HeaderName, HeaderValue) {
        (
            HeaderName::from_bytes(name.as_bytes()).expect("valid header name"),
            HeaderValue::from_str(value).expect("valid header value"),
        )
    }

    fn snapshot(protocol_type: ProtocolType, endpoint: &str, key: &str) -> ProviderSnapshot {
        ProviderSnapshot::new(
            crate::domain::AccountId::try_from(1).expect("positive account ID"),
            crate::domain::ApiKeyId::try_from(1).expect("positive credential ID"),
            ProviderId::try_from(1).expect("positive ID"),
            protocol_type,
            Url::parse(endpoint).expect("valid endpoint"),
            SecretString::new(key),
        )
    }

    #[test]
    fn hop_by_hop_membership_is_exact() {
        let mut headers = HeaderMap::new();
        for name in [
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        ] {
            headers.insert(name, HeaderValue::from_static("removed"));
        }
        let retained = ["authorization", "content-type", "anthropic-version", "host"];
        for name in retained {
            headers.insert(name, HeaderValue::from_static("kept"));
        }
        strip_hop_by_hop(&mut headers);
        assert_eq!(headers.len(), retained.len());
        for name in retained {
            assert_eq!(headers[name], "kept");
        }
    }

    #[test]
    fn the_authority_keeps_only_a_non_default_port() {
        assert_eq!(
            upstream_authority(&Url::parse("https://api.example.com").expect("valid URL")),
            Ok("api.example.com")
        );
        assert_eq!(
            upstream_authority(&Url::parse("https://api.example.com:8443/proxy").expect("URL")),
            Ok("api.example.com:8443")
        );
        assert_eq!(
            upstream_authority(&Url::parse("http://api.example.com:80").expect("valid URL")),
            Ok("api.example.com")
        );
    }

    #[test]
    fn an_ipv6_authority_keeps_its_brackets() {
        assert_eq!(
            upstream_authority(&Url::parse("http://[::1]:8080").expect("valid URL")),
            Ok("[::1]:8080")
        );
    }

    #[test]
    fn every_connection_value_can_nominate_repeated_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONNECTION,
            HeaderValue::from_static("Connection, X-Hop, , bad name"),
        );
        headers.append(CONNECTION, HeaderValue::from_static("X-Second, x-hop"));
        for name in ["x-hop", "x-second", "x-kept"] {
            headers.append(name, HeaderValue::from_static("first"));
            headers.append(name, HeaderValue::from_static("second"));
        }
        strip_hop_by_hop(&mut headers);
        assert_eq!(headers.keys_len(), 1);
        let values: Vec<_> = headers.get_all("x-kept").iter().collect();
        assert_eq!(values, ["first", "second"]);
    }

    #[test]
    fn nominated_trusted_headers_are_rebuilt_after_validation() {
        for (protocol, name, expected) in [
            (
                ProtocolType::OpenAi,
                "authorization",
                "Bearer upstream-secret",
            ),
            (ProtocolType::Anthropic, "x-api-key", "upstream-secret"),
        ] {
            let provider = snapshot(protocol, "https://api.example.com", "upstream-secret");
            let peer = "203.0.113.7:5555".parse().unwrap();
            let mut inbound = HeaderMap::new();
            inbound.insert(name, HeaderValue::from_static("gateway-key"));
            inbound.insert(
                CONNECTION,
                HeaderValue::from_static("Authorization, X-Api-Key, Host, X-Forwarded-For"),
            );
            let headers = build_upstream_request_headers(&provider, &inbound, peer).unwrap();
            assert_eq!(headers[name], expected);
            assert!(headers[name].is_sensitive());
            assert!(!format!("{headers:?}").contains("upstream-secret"));
            assert_eq!(headers[HOST], "api.example.com");
            assert_eq!(headers[FORWARDED_FOR_HEADER], "203.0.113.7");
            assert_eq!(inbound[name], "gateway-key");
            inbound.append(name, HeaderValue::from_static("another"));
            assert_eq!(
                rewrite_request_headers(&provider, inbound, peer),
                Err(HeaderError::DuplicateCredential)
            );
        }
    }

    #[test]
    fn a_mismatched_protocol_header_is_rejected() {
        let openai = snapshot(ProtocolType::OpenAi, "https://api.example.com", "upstream");
        let mut inbound = HeaderMap::new();
        let (name, value) = header("x-api-key", "gateway-key");
        inbound.insert(name, value);

        assert_eq!(
            build_upstream_request_headers(
                &openai,
                &inbound,
                "203.0.113.7:5555".parse().expect("socket address"),
            ),
            Err(HeaderError::ConflictingCredential)
        );
    }

    #[test]
    fn an_unforwardable_upstream_key_leaks_no_value() {
        let snapshot = snapshot(
            ProtocolType::OpenAi,
            "https://api.example.com",
            "sup3r-secret\ninjected",
        );
        let mut inbound = HeaderMap::new();
        let (name, value) = header("authorization", "Bearer gateway-key");
        inbound.insert(name, value);

        let error = build_upstream_request_headers(
            &snapshot,
            &inbound,
            "203.0.113.7:5555".parse().expect("socket address"),
        )
        .expect_err("a control character cannot be forwarded");

        assert_eq!(error, HeaderError::InvalidUpstreamKey);
        assert!(!format!("{error}").contains("sup3r-secret"));
        assert!(!format!("{error:?}").contains("injected"));
        assert!(!format!("{error}").contains("gateway-key"));
    }
}
