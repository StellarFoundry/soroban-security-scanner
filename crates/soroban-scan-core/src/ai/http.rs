//! Opt-in outbound HTTP policy for model-backed providers.
//!
//! This module is compiled only with the non-default `ai-http` feature. It
//! centralizes every network decision so the policy can be audited in one
//! place:
//!
//! * HTTPS only (unless a test explicitly permits loopback HTTP).
//! * An explicit destination allowlist, validated when the policy is built.
//! * Connect and read timeouts.
//! * A hard response-size limit.
//! * Redirects are never followed automatically; each target is re-validated.
//! * Loopback, link-local, private, carrier-grade NAT, documentation, and
//!   multicast destinations are rejected, as are hostnames commonly used for
//!   internal services.
//! * Every failure is returned as an error. There is no fallback transport.
//!
//! The default build does not enable this feature and therefore performs no
//! network access at all.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;
use url::Url;

/// Default connection timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default read timeout (response headers and body).
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Default maximum response body size (1 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Default maximum number of redirects.
pub const DEFAULT_MAX_REDIRECTS: usize = 3;

/// Errors from the outbound HTTP policy.
///
/// Errors are deliberately explicit so callers can fail closed and log a clear
/// reason without falling back to an unvalidated request.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NetworkError {
    /// No destinations were configured. Network access is denied.
    #[error("network access denied: the destination allowlist is empty")]
    EmptyAllowlist,
    /// An allowlist entry is malformed or unsafe.
    #[error("invalid destination allowlist entry: {0}")]
    InvalidAllowlist(String),
    /// A policy limit is zero or otherwise invalid.
    #[error("invalid network policy limit: {0}")]
    InvalidLimit(String),
    /// The URL could not be parsed.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    /// The URL scheme is not allowed.
    #[error("URL scheme is not allowed: {0}")]
    SchemeNotAllowed(String),
    /// The destination is not on the allowlist.
    #[error("destination is not allowlisted: {0}")]
    HostNotAllowed(String),
    /// The destination resolves to a prohibited address.
    #[error("destination resolves to a prohibited address: {0}")]
    DeniedAddress(String),
    /// The destination host could not be resolved.
    #[error("destination host could not be resolved: {0}")]
    HostUnresolved(String),
    /// A connect or read timeout elapsed.
    #[error("network request timed out")]
    Timeout,
    /// The redirect budget was exhausted.
    #[error("too many redirects")]
    TooManyRedirects,
    /// A redirect was malformed or targeted a disallowed destination.
    #[error("unsafe or malformed redirect")]
    UnsafeRedirect,
    /// The response body exceeded the configured limit.
    #[error("response exceeds the configured size limit")]
    ResponseTooLarge,
    /// The peer returned a malformed HTTP response.
    #[error("malformed response: {0}")]
    InvalidResponse(String),
    /// A non-success HTTP status was returned.
    #[error("unexpected HTTP status: {0}")]
    UnexpectedStatus(u16),
    /// The response content type is not accepted.
    #[error("unexpected content type: {0}")]
    InvalidContentType(String),
    /// A transport-level failure occurred.
    #[error("transport error: {0}")]
    Transport(String),
}

/// A validated destination allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AllowlistEntry {
    host: String,
    port: u16,
    wildcard: bool,
}

impl AllowlistEntry {
    fn parse(raw: &str) -> Result<Self, NetworkError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(NetworkError::InvalidAllowlist(
                "entries must not be empty".to_string(),
            ));
        }
        if raw.contains("://")
            || raw.contains('/')
            || raw.contains('?')
            || raw.contains('#')
            || raw.contains('@')
            || raw.chars().any(char::is_whitespace)
        {
            return Err(NetworkError::InvalidAllowlist(format!(
                "{raw:?} must be a bare host name with an optional port"
            )));
        }

        let (host, port) = match raw.rsplit_once(':') {
            Some((host, port)) => {
                if host.contains(':') {
                    return Err(NetworkError::InvalidAllowlist(format!(
                        "{raw:?} is not a supported IPv6 allowlist entry"
                    )));
                }
                let port = port.parse::<u16>().map_err(|_| {
                    NetworkError::InvalidAllowlist(format!("{raw:?} has an invalid port"))
                })?;
                (host, port)
            }
            None => (raw, 443),
        };
        if port == 0 {
            return Err(NetworkError::InvalidAllowlist(format!(
                "{raw:?} has an invalid port"
            )));
        }

        let wildcard = host.starts_with("*.");
        let bare = if wildcard { &host[2..] } else { host };
        if wildcard && (bare.is_empty() || bare.contains('*')) {
            return Err(NetworkError::InvalidAllowlist(format!(
                "{raw:?} has an invalid wildcard"
            )));
        }
        if bare.contains('*') {
            return Err(NetworkError::InvalidAllowlist(format!(
                "{raw:?} has an invalid wildcard"
            )));
        }

        let host = bare.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Err(NetworkError::InvalidAllowlist(format!(
                "{raw:?} has an empty host"
            )));
        }
        if is_internal_name(&host) {
            return Err(NetworkError::InvalidAllowlist(format!(
                "{raw:?} names an internal service"
            )));
        }

        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_forbidden_ip(ip) {
                return Err(NetworkError::InvalidAllowlist(format!(
                    "{raw:?} is not a publicly routable destination"
                )));
            }
        } else {
            validate_domain(&host).map_err(|reason| {
                NetworkError::InvalidAllowlist(format!("{raw:?} is invalid: {reason}"))
            })?;
        }

        Ok(AllowlistEntry {
            host,
            port,
            wildcard,
        })
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        if self.port != port {
            return false;
        }
        if self.wildcard {
            host.len() > self.host.len()
                && host.ends_with(&self.host)
                && host.as_bytes()[host.len() - self.host.len() - 1] == b'.'
        } else {
            host == self.host
        }
    }
}

/// Validates a DNS host name.
fn validate_domain(host: &str) -> Result<(), &'static str> {
    if host.len() > 253 {
        return Err("host name is too long");
    }
    for label in host.split('.') {
        if label.is_empty() {
            return Err("host name contains an empty label");
        }
        if label.len() > 63 {
            return Err("host label is too long");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("host label starts or ends with a hyphen");
        }
        if !label
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        {
            return Err("host contains unsupported characters");
        }
    }
    if !host.contains('.') {
        return Err("host name must be fully qualified");
    }
    Ok(())
}

/// Returns true for names that commonly resolve to internal services.
fn is_internal_name(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".lan")
        || host.ends_with(".home")
        || host.ends_with(".corp")
        || host == "metadata.google.internal"
        || host == "instance-data"
}

/// Resolves a host name to the socket addresses the policy will validate.
trait HostResolver: std::fmt::Debug + Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>>;
}

/// The default resolver backed by the operating system.
#[derive(Debug, Default)]
struct SystemResolver;

impl HostResolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        (host, port)
            .to_socket_addrs()
            .map(|addresses| addresses.collect())
    }
}

/// The outbound network policy.
#[derive(Debug, Clone)]
pub struct NetworkPolicy {
    entries: Vec<AllowlistEntry>,
    connect_timeout: Duration,
    read_timeout: Duration,
    max_response_bytes: usize,
    max_redirects: usize,
    /// Only enabled by tests that exercise the transport against a local socket.
    allow_insecure_http: bool,
    #[cfg(test)]
    allow_loopback: bool,
    resolver: Arc<dyn HostResolver>,
}

impl NetworkPolicy {
    /// Builds a policy from an explicit destination allowlist.
    ///
    /// An empty allowlist is an error: there is no implicit "allow everything"
    /// mode.
    pub fn new<I, S>(allowlist: I) -> Result<Self, NetworkError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut entries = Vec::new();
        for raw in allowlist {
            entries.push(AllowlistEntry::parse(raw.as_ref())?);
        }
        if entries.is_empty() {
            return Err(NetworkError::EmptyAllowlist);
        }
        Ok(NetworkPolicy {
            entries,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            allow_insecure_http: false,
            #[cfg(test)]
            allow_loopback: false,
            resolver: Arc::new(SystemResolver),
        })
    }

    /// Sets explicit timeouts, response-size limit, and redirect budget.
    pub fn with_limits(
        mut self,
        connect_timeout: Duration,
        read_timeout: Duration,
        max_response_bytes: usize,
        max_redirects: usize,
    ) -> Result<Self, NetworkError> {
        if connect_timeout.is_zero() {
            return Err(NetworkError::InvalidLimit(
                "connect timeout must be greater than zero".to_string(),
            ));
        }
        if read_timeout.is_zero() {
            return Err(NetworkError::InvalidLimit(
                "read timeout must be greater than zero".to_string(),
            ));
        }
        if max_response_bytes == 0 {
            return Err(NetworkError::InvalidLimit(
                "response-size limit must be greater than zero".to_string(),
            ));
        }
        if max_redirects > 10 {
            return Err(NetworkError::InvalidLimit(
                "redirect limit must be 10 or less".to_string(),
            ));
        }
        self.connect_timeout = connect_timeout;
        self.read_timeout = read_timeout;
        self.max_response_bytes = max_response_bytes;
        self.max_redirects = max_redirects;
        Ok(self)
    }

    /// Validates a destination URL against the allowlist and SSRF rules.
    ///
    /// The returned URL is safe to pass to the transport. Redirect targets are
    /// validated with this same function.
    pub fn validate_url(&self, input: &str) -> Result<Url, NetworkError> {
        self.validate_pinned(input).map(|target| target.url)
    }

    /// Validates a URL and returns the exact resolved addresses to connect to.
    fn validate_pinned(&self, input: &str) -> Result<PinnedTarget, NetworkError> {
        let url = Url::parse(input).map_err(|error| NetworkError::InvalidUrl(error.to_string()))?;
        let scheme = url.scheme();
        if scheme != "https" && !(self.allow_insecure_http && scheme == "http") {
            return Err(NetworkError::SchemeNotAllowed(scheme.to_string()));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(NetworkError::InvalidUrl(
                "embedded credentials are not allowed".to_string(),
            ));
        }

        let host = url
            .host_str()
            .ok_or_else(|| NetworkError::InvalidUrl("missing host".to_string()))?;
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| NetworkError::InvalidUrl("the URL has no usable port".to_string()))?;

        if !self.entries.iter().any(|entry| entry.matches(&host, port)) {
            return Err(NetworkError::HostNotAllowed(host));
        }

        let addresses = self.resolve_destination(&host, port)?;
        Ok(PinnedTarget {
            url,
            host,
            port,
            addresses,
        })
    }

    /// Rejects an internal address and resolves DNS names to check every answer.
    ///
    /// The returned addresses are the ones the transport must connect to so a
    /// second DNS lookup cannot change the destination.
    fn resolve_destination(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, NetworkError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            self.check_ip(ip)?;
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let addresses = self
            .resolver
            .resolve(host, port)
            .map_err(|_| NetworkError::HostUnresolved(host.to_string()))?;
        if addresses.is_empty() {
            return Err(NetworkError::HostUnresolved(host.to_string()));
        }
        for address in &addresses {
            self.check_ip(address.ip())?;
        }
        // ureq's ResolvedSocketAddrs holds at most 16 addresses.
        let mut addresses = addresses;
        addresses.truncate(16);
        Ok(addresses)
    }

    fn check_ip(&self, ip: IpAddr) -> Result<(), NetworkError> {
        #[cfg(test)]
        if self.allow_loopback && ip.is_loopback() {
            return Ok(());
        }
        if is_forbidden_ip(ip) {
            return Err(NetworkError::DeniedAddress(ip.to_string()));
        }
        Ok(())
    }

    /// The configured connect timeout.
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// The configured read timeout.
    pub fn read_timeout(&self) -> Duration {
        self.read_timeout
    }

    /// The configured response-size limit.
    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// The configured redirect budget.
    pub fn max_redirects(&self) -> usize {
        self.max_redirects
    }
}

/// Returns true when an IP address must never be contacted.
fn ipv6_transition_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = ip.segments();

    // IPv4-compatible IPv6 (deprecated) and IPv4-mapped IPv6.
    if segments[..5] == [0, 0, 0, 0, 0] && segments[5] == 0 {
        return Some(Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        ));
    }

    // 6to4: 2002:w.x.y.z::/48.
    if segments[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (segments[1] >> 8) as u8,
            segments[1] as u8,
            (segments[2] >> 8) as u8,
            segments[2] as u8,
        ));
    }

    // Teredo: 2001:0000::/32, with the embedded IPv4 address XORed with ffff.
    if segments[0] == 0x2001 && segments[1] == 0 {
        return Some(Ipv4Addr::new(
            ((segments[6] >> 8) as u8) ^ 0xff,
            (segments[6] as u8) ^ 0xff,
            ((segments[7] >> 8) as u8) ^ 0xff,
            (segments[7] as u8) ^ 0xff,
        ));
    }

    // NAT64 well-known prefix: 64:ff9b::/96.
    if segments[..5] == [0x0064, 0xff9b, 0, 0, 0] && segments[5] == 0 {
        return Some(Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        ));
    }

    None
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_forbidden_v4(ip),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            if let Some(embedded) = ipv6_transition_ipv4(ip) {
                return is_forbidden_v4(embedded);
            }
            let segments = ip.segments();
            if let Some(embedded) = embedded_ipv4(&segments) {
                return is_forbidden_v4(embedded);
            }
            // Teredo also carries the server IPv4 address in bits 32-63.
            if segments[0] == 0x2001
                && segments[1] == 0
                && is_forbidden_v4(ipv4_from_words(segments[2], segments[3]))
            {
                return true;
            }
            let site_local = (segments[0] & 0xffc0) == 0xfec0;
            let local_nat64 =
                segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001;
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
                || ip.is_unique_local()
                || site_local
                || local_nat64
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
                || (segments[0] == 0x0100
                    && segments[1] == 0
                    && segments[2] == 0
                    && segments[3] == 0)
        }
    }
}

fn ipv4_from_words(high: u16, low: u16) -> Ipv4Addr {
    Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8)
}

/// Returns the IPv4 address embedded in an IPv6 transition prefix.
fn embedded_ipv4(segments: &[u16; 8]) -> Option<Ipv4Addr> {
    // IPv4-compatible ::/96.
    if segments[..6] == [0; 6] {
        return Some(ipv4_from_words(segments[6], segments[7]));
    }
    // IPv4-translated ::ffff:0:0/96.
    if segments[..4] == [0; 4] && segments[4] == 0xffff && segments[5] == 0 {
        return Some(ipv4_from_words(segments[6], segments[7]));
    }
    // 6to4 2002::/16.
    if segments[0] == 0x2002 {
        return Some(ipv4_from_words(segments[1], segments[2]));
    }
    // Teredo 2001:0000::/32 inverts the client IPv4 address in the last 32 bits.
    if segments[0] == 0x2001 && segments[1] == 0 {
        return Some(ipv4_from_words(!segments[6], !segments[7]));
    }
    // NAT64 well-known prefix 64:ff9b::/96.
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2..6] == [0, 0, 0, 0] {
        return Some(ipv4_from_words(segments[6], segments[7]));
    }
    None
}

/// Returns true for IPv4 ranges that are not globally routable.
fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || octets[0] == 0
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 198 && (18..=19).contains(&octets[1]))
        || octets[0] >= 240
}

/// A validated HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    status: u16,
    content_type: Option<String>,
    body: Vec<u8>,
}

impl HttpResponse {
    /// The HTTP status code.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The `Content-Type` header, when present.
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// The response body.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Parses and validates a JSON provider response.
    ///
    /// Validation is strict: a 2xx status, a JSON media type, and valid JSON are
    /// all required. Anything else fails closed.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, NetworkError> {
        if !(200..300).contains(&self.status) {
            return Err(NetworkError::UnexpectedStatus(self.status));
        }
        let content_type = self.content_type.as_deref().unwrap_or("");
        let media_type = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if media_type != "application/json" && !media_type.ends_with("+json") {
            return Err(NetworkError::InvalidContentType(content_type.to_string()));
        }
        serde_json::from_slice(&self.body)
            .map_err(|_| NetworkError::InvalidResponse("response is not valid JSON".to_string()))
    }
}

/// A validated URL together with the exact addresses resolved for it.
#[derive(Debug, Clone)]
struct PinnedTarget {
    url: Url,
    host: String,
    port: u16,
    addresses: Vec<SocketAddr>,
}

/// A ureq resolver that only returns the addresses validated by the policy.
#[derive(Debug)]
struct PinnedResolver {
    host: String,
    port: u16,
    addresses: Vec<SocketAddr>,
}

impl Resolver for PinnedResolver {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri
            .host()
            .map(|host| host.trim_end_matches('.').to_ascii_lowercase());
        let port = uri.port_u16().or_else(|| match uri.scheme_str() {
            Some("https") => Some(443),
            Some("http") => Some(80),
            _ => None,
        });
        if host.as_deref() != Some(self.host.as_str()) || port != Some(self.port) {
            return Err(ureq::Error::HostNotFound);
        }

        let mut addresses = self.empty();
        for address in self.addresses.iter().take(16) {
            addresses.push(*address);
        }
        if addresses.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(addresses)
    }
}

/// An HTTP client bound to a [`NetworkPolicy`].
#[derive(Debug, Clone)]
pub struct HttpClient {
    policy: NetworkPolicy,
    config: Config,
}

impl HttpClient {
    /// Builds a client with the policy's timeouts and no automatic redirects.
    pub fn new(policy: NetworkPolicy) -> Self {
        let total = policy
            .connect_timeout
            .saturating_add(policy.read_timeout.saturating_mul(2));
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .https_only(!policy.allow_insecure_http)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .save_redirect_history(false)
            .proxy(None)
            .timeout_connect(Some(policy.connect_timeout))
            .timeout_recv_response(Some(policy.read_timeout))
            .timeout_recv_body(Some(policy.read_timeout))
            .timeout_global(Some(total))
            .max_response_header_size(16 * 1024)
            .build();
        HttpClient { policy, config }
    }

    /// The policy enforced by this client.
    pub fn policy(&self) -> &NetworkPolicy {
        &self.policy
    }

    /// Performs a GET request, validating every URL and redirect target.
    pub fn get(&self, url: &str) -> Result<HttpResponse, NetworkError> {
        let mut current = url.to_string();
        for redirects in 0..=self.policy.max_redirects {
            let target = self.policy.validate_pinned(&current)?;
            let agent = ureq::Agent::with_parts(
                self.config.clone(),
                ureq::unversioned::transport::DefaultConnector::default(),
                PinnedResolver {
                    host: target.host.clone(),
                    port: target.port,
                    addresses: target.addresses.clone(),
                },
            );
            let response = agent
                .get(target.url.as_str())
                .call()
                .map_err(map_transport_error)?;
            let status = response.status().as_u16();

            if (300..400).contains(&status) && status != 304 {
                if redirects == self.policy.max_redirects {
                    return Err(NetworkError::TooManyRedirects);
                }
                let location = response
                    .headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok())
                    .ok_or(NetworkError::UnsafeRedirect)?;
                current = target
                    .url
                    .join(location)
                    .map_err(|_| NetworkError::UnsafeRedirect)?
                    .to_string();
                continue;
            }

            let content_type = response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            let limit = self.policy.max_response_bytes.saturating_add(1);
            let body = response
                .into_body()
                .into_with_config()
                .limit(limit as u64)
                .read_to_vec()
                .map_err(map_transport_error)?;
            if body.len() > self.policy.max_response_bytes {
                return Err(NetworkError::ResponseTooLarge);
            }
            return Ok(HttpResponse {
                status,
                content_type,
                body,
            });
        }
        Err(NetworkError::TooManyRedirects)
    }
}

/// Maps transport failures onto the policy's stable error surface.
fn map_transport_error(error: ureq::Error) -> NetworkError {
    match error {
        ureq::Error::Timeout(_) => NetworkError::Timeout,
        ureq::Error::BodyExceedsLimit(_) => NetworkError::ResponseTooLarge,
        ureq::Error::RequireHttpsOnly(_) => NetworkError::SchemeNotAllowed("https".to_string()),
        ureq::Error::HostNotFound => NetworkError::HostUnresolved("destination".to_string()),
        ureq::Error::TooManyRedirects => NetworkError::TooManyRedirects,
        ureq::Error::StatusCode(code) => NetworkError::UnexpectedStatus(code),
        ureq::Error::BadUri(_)
        | ureq::Error::Protocol(_)
        | ureq::Error::Http(_)
        | ureq::Error::RedirectFailed => {
            NetworkError::InvalidResponse("malformed HTTP response".to_string())
        }
        ureq::Error::Io(error) if error.kind() == std::io::ErrorKind::TimedOut => {
            NetworkError::Timeout
        }
        ureq::Error::Io(error) => NetworkError::Transport(error.to_string()),
        _ => NetworkError::Transport("request failed".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn test_policy(entries: &[String], max_bytes: usize, timeout: Duration) -> NetworkPolicy {
        let mut policy = NetworkPolicy::new(["8.8.8.8"])
            .unwrap()
            .with_limits(timeout, timeout, max_bytes, 2)
            .unwrap();
        // The public constructor correctly rejects loopback entries. Test-only
        // transport checks use a local listener, so build that entry directly.
        policy.entries = entries
            .iter()
            .map(|entry| {
                let (host, port) = entry.rsplit_once(':').expect("test entry has a port");
                AllowlistEntry {
                    host: host.to_string(),
                    port: port.parse().expect("test entry port"),
                    wildcard: false,
                }
            })
            .collect();
        policy.allow_insecure_http = true;
        policy.allow_loopback = true;
        policy
    }

    fn spawn_server(response: Vec<u8>, delay: Duration) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 2048];
                let _ = stream.read(&mut buffer);
                thread::sleep(delay);
                let _ = stream.write_all(&response);
            }
        });
        (port, handle)
    }

    fn response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    #[test]
    fn empty_allowlist_is_rejected() {
        assert_eq!(
            NetworkPolicy::new(Vec::<String>::new()).unwrap_err(),
            NetworkError::EmptyAllowlist
        );
    }

    #[test]
    fn invalid_allowlist_entries_are_rejected() {
        for entry in [
            "*",
            "https://api.example.com",
            "api.example.com/path",
            "user@api.example.com",
            "api.example.com:0",
            "localhost",
            "metadata.google.internal",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "::1",
        ] {
            assert!(
                NetworkPolicy::new([entry]).is_err(),
                "entry should be rejected: {entry}"
            );
        }
    }

    #[test]
    fn invalid_limits_fail_closed() {
        let policy = NetworkPolicy::new(["api.example.com"]).unwrap();
        assert!(policy
            .clone()
            .with_limits(Duration::ZERO, Duration::from_secs(1), 10, 1)
            .is_err());
        assert!(policy
            .clone()
            .with_limits(Duration::from_secs(1), Duration::ZERO, 10, 1)
            .is_err());
        assert!(policy
            .clone()
            .with_limits(Duration::from_secs(1), Duration::from_secs(1), 0, 1)
            .is_err());
        assert!(policy
            .with_limits(Duration::from_secs(1), Duration::from_secs(1), 10, 11)
            .is_err());
    }

    #[test]
    fn http_and_unlisted_destinations_are_rejected() {
        let policy = NetworkPolicy::new(["8.8.8.8"]).unwrap();
        assert_eq!(
            policy.validate_url("http://8.8.8.8/").unwrap_err(),
            NetworkError::SchemeNotAllowed("http".to_string())
        );
        assert!(policy.validate_url("not a url").is_err());
        assert!(matches!(
            policy.validate_url("https://1.1.1.1/").unwrap_err(),
            NetworkError::HostNotAllowed(_)
        ));
        assert!(policy.validate_url("https://user:pass@8.8.8.8/").is_err());
    }

    #[test]
    fn private_and_special_addresses_are_forbidden() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "fc00::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "::10.0.0.1",
            "::192.168.1.1",
            "::ffff:0:127.0.0.1",
            "::ffff:0:10.0.0.1",
            "2002:7f00:1::",
            "2002:a00:1::",
            "2002:c0a8:101::",
            "2001:0:4136:e378:8000:63bf:80ff:fffe",
            "2001:0:4136:e378:8000:63bf:f5ff:fffe",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b::c0a8:101",
            "64:ff9b:1::1",
            "fec0::1",
            "feff::1",
            "2002:7f00:1::",
            "64:ff9b::7f00:1",
            "2001:0000:0000:0000:0000:0000:7f00:0001",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(is_forbidden_ip(ip), "address should be denied: {ip}");
        }
        assert!(!is_forbidden_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_forbidden_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_forbidden_ip("2002:808:808::".parse().unwrap()));
        assert!(!is_forbidden_ip("64:ff9b::808:808".parse().unwrap()));
        assert!(!is_forbidden_ip("::8.8.8.8".parse().unwrap()));
        assert!(!is_forbidden_ip("::ffff:0:8.8.8.8".parse().unwrap()));
        assert!(!is_forbidden_ip(
            "2001:0:4136:e378:8000:63bf:f7f7:f7f7".parse().unwrap()
        ));
    }

    #[test]
    fn wildcard_entries_only_match_subdomains() {
        let policy = NetworkPolicy::new(["*.example.com:443"]).unwrap();
        assert!(policy.entries[0].matches("api.example.com", 443));
        assert!(!policy.entries[0].matches("example.com", 443));
        assert!(!policy.entries[0].matches("evil-example.com", 443));
        assert!(!policy.entries[0].matches("api.example.com", 8443));
    }

    #[test]
    fn redirects_are_validated_before_following() {
        let (port, handle) = spawn_server(
            b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            Duration::ZERO,
        );
        let policy = test_policy(
            &[format!("127.0.0.1:{port}")],
            DEFAULT_MAX_RESPONSE_BYTES,
            Duration::from_secs(1),
        );
        let client = HttpClient::new(policy);
        let error = client
            .get(&format!("http://127.0.0.1:{port}/"))
            .unwrap_err();
        assert!(
            matches!(
                error,
                NetworkError::HostNotAllowed(_) | NetworkError::DeniedAddress(_)
            ),
            "unexpected error: {error:?}"
        );
        handle.join().unwrap();
    }

    #[derive(Debug)]
    struct ChangingResolver {
        calls: std::sync::atomic::AtomicUsize,
        first: SocketAddr,
        later: SocketAddr,
    }

    impl HostResolver for ChangingResolver {
        fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                Ok(vec![self.first])
            } else {
                Ok(vec![self.later])
            }
        }
    }

    #[test]
    fn transport_uses_pinned_addresses_when_resolver_answers_change() {
        let pinned_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let pinned_port = pinned_listener.local_addr().unwrap().port();
        let later_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let later_port = later_listener.local_addr().unwrap().port();

        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_clone = std::sync::Arc::clone(&captured);
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = pinned_listener.accept() {
                let mut buffer = [0_u8; 2048];
                if let Ok(read) = stream.read(&mut buffer) {
                    captured_clone
                        .lock()
                        .unwrap()
                        .extend_from_slice(&buffer[..read]);
                }
                let _ = stream.write_all(&response(
                    "200 OK",
                    "application/json",
                    br#"{"pinned":true}"#,
                ));
            }
        });

        let mut policy = test_policy(
            &[format!("api.example.com:{pinned_port}")],
            DEFAULT_MAX_RESPONSE_BYTES,
            Duration::from_secs(1),
        );
        let resolver = std::sync::Arc::new(ChangingResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            first: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), pinned_port),
            later: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), later_port),
        });
        policy.resolver = resolver.clone();
        let client = HttpClient::new(policy);

        let body = client
            .get(&format!("http://api.example.com:{pinned_port}/"))
            .unwrap();

        assert_eq!(body.body(), br#"{"pinned":true}"#);
        assert_eq!(
            resolver.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the transport must not resolve the host again"
        );
        let request = String::from_utf8_lossy(&captured.lock().unwrap()).to_ascii_lowercase();
        assert!(
            request.contains("api.example.com"),
            "original host name must be preserved in the request: {request}"
        );
        handle.join().unwrap();
        drop(later_listener);
    }

    #[test]
    fn response_size_limit_is_enforced() {
        let body = vec![b'x'; 1024];
        let (port, handle) = spawn_server(
            response("200 OK", "application/json", &body),
            Duration::ZERO,
        );
        let policy = test_policy(&[format!("127.0.0.1:{port}")], 32, Duration::from_secs(1));
        let client = HttpClient::new(policy);
        let error = client
            .get(&format!("http://127.0.0.1:{port}/"))
            .unwrap_err();
        assert_eq!(error, NetworkError::ResponseTooLarge);
        handle.join().unwrap();
    }

    #[test]
    fn read_timeout_is_enforced() {
        let (port, handle) = spawn_server(
            response("200 OK", "application/json", b"{}"),
            Duration::from_millis(500),
        );
        let policy = test_policy(
            &[format!("127.0.0.1:{port}")],
            DEFAULT_MAX_RESPONSE_BYTES,
            Duration::from_millis(50),
        );
        let client = HttpClient::new(policy);
        let error = client
            .get(&format!("http://127.0.0.1:{port}/"))
            .unwrap_err();
        assert_eq!(error, NetworkError::Timeout);
        handle.join().unwrap();
    }

    #[test]
    fn malformed_responses_are_rejected() {
        let (port, handle) = spawn_server(b"definitely not http\r\n\r\n".to_vec(), Duration::ZERO);
        let policy = test_policy(
            &[format!("127.0.0.1:{port}")],
            DEFAULT_MAX_RESPONSE_BYTES,
            Duration::from_secs(1),
        );
        let client = HttpClient::new(policy);
        let error = client
            .get(&format!("http://127.0.0.1:{port}/"))
            .unwrap_err();
        assert!(
            matches!(
                error,
                NetworkError::InvalidResponse(_) | NetworkError::Transport(_)
            ),
            "unexpected error: {error:?}"
        );
        handle.join().unwrap();
    }

    #[test]
    fn json_response_validation_fails_closed() {
        let valid = HttpResponse {
            status: 200,
            content_type: Some("application/json; charset=utf-8".to_string()),
            body: br#"{"ok":true}"#.to_vec(),
        };
        let value: serde_json::Value = valid.json().unwrap();
        assert_eq!(value["ok"], true);

        let bad_status = HttpResponse {
            status: 500,
            ..valid.clone()
        };
        assert_eq!(
            bad_status.json::<serde_json::Value>().unwrap_err(),
            NetworkError::UnexpectedStatus(500)
        );

        let bad_type = HttpResponse {
            content_type: Some("text/plain".to_string()),
            ..valid.clone()
        };
        assert!(matches!(
            bad_type.json::<serde_json::Value>().unwrap_err(),
            NetworkError::InvalidContentType(_)
        ));

        let malformed = HttpResponse {
            body: b"not json".to_vec(),
            ..valid
        };
        assert!(matches!(
            malformed.json::<serde_json::Value>().unwrap_err(),
            NetworkError::InvalidResponse(_)
        ));
    }
}
