//! Small, opt-in HTTP transport for the in-process scan API.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use serde_json::Value;
use soroban_scan_core::api_auth::ApiAuthConfig;
use soroban_scan_core::config::ScanConfig;
use soroban_scan_core::registry::RuleRegistry;
use soroban_scan_core::service::{ApiRequest, JobLimits, RateLimitConfig, ScanApi};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Starts a sequential, bounded HTTP server. It intentionally accepts only
/// loopback binds and requires its bearer token through the environment.
pub fn run(
    bind: SocketAddr,
    config: ScanConfig,
    registry: RuleRegistry,
    rate_limit: Option<RateLimitConfig>,
) -> Result<u8, String> {
    if !bind.ip().is_loopback() {
        return Err("HTTP API may only bind to a loopback address".to_string());
    }
    let token = std::env::var("SOROBAN_SCAN_API_TOKEN")
        .map_err(|_| "SOROBAN_SCAN_API_TOKEN must be set to enable the HTTP API".to_string())?;
    let auth = ApiAuthConfig {
        bearer_token: Some(token),
    };
    auth.validate()
        .map_err(|_| "SOROBAN_SCAN_API_TOKEN is invalid".to_string())?;
    let listener =
        TcpListener::bind(bind).map_err(|error| format!("cannot bind HTTP API: {error}"))?;
    eprintln!(
        "soroban-scan API listening on {}",
        listener.local_addr().unwrap_or(bind)
    );
    let mut api = ScanApi::with_scan(auth, JobLimits::default(), config, registry);
    if let Some(rate_limit) = rate_limit {
        api = api.with_rate_limit(rate_limit);
    }
    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let _ = handle_connection(&mut stream, &api);
            }
            Err(error) => eprintln!("HTTP API connection failed: {error}"),
        }
    }
    Ok(0)
}

fn handle_connection(stream: &mut TcpStream, api: &ScanApi) -> std::io::Result<()> {
    let (status, body, headers) = match read_request(stream) {
        Ok((method, path, authorization, body)) => {
            let request = ApiRequest {
                method,
                path,
                authorization,
                body,
            };
            let response = api.handle(&request);
            if response.status == 202 {
                let accepted: Value = serde_json::from_str(&response.body).unwrap_or(Value::Null);
                if let Some(id) = accepted.get("job_id").and_then(Value::as_str) {
                    let _ = api.run_next();
                    let completed = api.job_view(id);
                    let report = serde_json::from_str::<Value>(&completed.body)
                        .ok()
                        .and_then(|value| value.get("report").cloned())
                        .filter(|value| !value.is_null())
                        .map(|value| value.to_string())
                        .unwrap_or(response.body);
                    let status = if completed.status == 200 {
                        200
                    } else {
                        completed.status
                    };
                    // The synchronous job lookup is internal, so forward the
                    // rate-limit headers from the request that produced it.
                    (status, report, response.headers)
                } else {
                    (response.status, response.body, response.headers)
                }
            } else {
                (response.status, response.body, response.headers)
            }
        }
        Err(status) => (
            status,
            serde_json::json!({"error":{"code":"invalid_request","message":"invalid or oversized HTTP request"}}).to_string(),
            Vec::new(),
        ),
    };
    let head = response_head(status, body.len(), &headers);
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())
}

fn response_head(status: u16, content_length: usize, headers: &[(String, String)]) -> String {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {content_length}\r\nConnection: close\r\n",
        status_text(status)
    );
    for (name, value) in headers {
        if is_reserved_header_name(name)
            || !is_valid_header_name(name)
            || !is_valid_header_value(value)
        {
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    head
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte))
}

fn is_reserved_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "content-type"
            | "content-length"
            | "connection"
            | "transfer-encoding"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "trailer"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
    ) || lower.starts_with("sec-websocket-")
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn read_request(stream: &mut TcpStream) -> Result<(String, String, Option<String>, Vec<u8>), u16> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 2048];
    let header_end = loop {
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
        if bytes.len() >= MAX_HEADER_BYTES {
            return Err(413);
        }
        let count = stream.read(&mut buffer).map_err(|_| 400u16)?;
        if count == 0 {
            return Err(400);
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len() > MAX_HEADER_BYTES && !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            return Err(413);
        }
    };
    let headers = std::str::from_utf8(&bytes[..header_end]).map_err(|_| 400u16)?;
    let mut lines = headers.split("\r\n");
    let mut request_line = lines.next().ok_or(400u16)?.split_whitespace();
    let method = request_line.next().ok_or(400u16)?.to_string();
    let path = request_line.next().ok_or(400u16)?.to_string();
    if request_line.next().is_none() {
        return Err(400);
    }
    let mut length = None;
    let mut authorization = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').ok_or(400u16)?;
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(400);
            }
            length = Some(value.trim().parse::<usize>().map_err(|_| 400u16)?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(400);
        } else if name.eq_ignore_ascii_case("authorization") {
            authorization = Some(value.trim().to_string());
        }
    }
    let length = length.unwrap_or(0);
    if length > MAX_BODY_BYTES {
        return Err(413);
    }
    let already_read = bytes.len().saturating_sub(header_end);
    if already_read > length {
        return Err(400);
    }
    while bytes.len() - header_end < length {
        let remaining = length - (bytes.len() - header_end);
        let chunk_len = remaining.min(buffer.len());
        let count = stream.read(&mut buffer[..chunk_len]).map_err(|_| 400u16)?;
        if count == 0 {
            return Err(400);
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    Ok((method, path, authorization, bytes[header_end..].to_vec()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn status_lines_cover_all_adapter_status_codes() {
        let cases = [
            (200, "OK"),
            (202, "Accepted"),
            (400, "Bad Request"),
            (401, "Unauthorized"),
            (404, "Not Found"),
            (409, "Conflict"),
            (410, "Gone"),
            (413, "Payload Too Large"),
            (429, "Too Many Requests"),
            (503, "Service Unavailable"),
        ];
        for (status, expected) in cases {
            assert_eq!(status_text(status), expected, "status {status}");
        }
    }

    fn raw_request_response(api: ScanApi, request: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            handle_connection(&mut stream, &api).unwrap();
        });
        let mut client = TcpStream::connect(address).unwrap();
        client.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        server.join().unwrap();
        response
    }

    fn assert_bad_request_error(response: &str) {
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{response}"
        );
        let response_body = response.split_once("\r\n\r\n").unwrap().1;
        let error: Value = serde_json::from_str(response_body).unwrap();
        assert_eq!(error["error"]["code"], "invalid_request");
        assert!(error["error"]["message"].is_string());
    }

    #[test]
    fn rejects_duplicate_equal_content_length_headers() {
        let api = ScanApi::new(
            ApiAuthConfig {
                bearer_token: Some("test-token".to_string()),
            },
            JobLimits::default(),
        );
        let body = r#"{"source":"pub fn fixture() {}","file":"fixture.rs"}"#;
        let request = format!(
            "POST /v1/scans HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{body}",
            len = body.len()
        );
        let response = raw_request_response(api, &request);
        assert_bad_request_error(&response);
    }

    #[test]
    fn rejects_conflicting_content_length_headers() {
        let api = ScanApi::new(
            ApiAuthConfig {
                bearer_token: Some("test-token".to_string()),
            },
            JobLimits::default(),
        );
        let body = r#"{"source":"pub fn fixture() {}","file":"fixture.rs"}"#;
        let request = format!(
            "POST /v1/scans HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nContent-Length: {other}\r\nConnection: close\r\n\r\n{body}",
            len = body.len(),
            other = body.len() + 1
        );
        let response = raw_request_response(api, &request);
        assert_bad_request_error(&response);
    }

    #[test]
    fn rejects_oversized_body_with_413() {
        let api = ScanApi::new(
            ApiAuthConfig {
                bearer_token: Some("test-token".to_string()),
            },
            JobLimits::default(),
        );
        let request = format!(
            "POST /v1/scans HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        let response = raw_request_response(api, &request);
        assert!(
            response.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
            "{response}"
        );
    }

    #[test]
    fn expired_job_returns_410_gone_with_json_error_body() {
        let api = ScanApi::new(
            ApiAuthConfig {
                bearer_token: Some("test-token".to_string()),
            },
            JobLimits {
                retention: Duration::ZERO,
                ..JobLimits::default()
            },
        );
        let body = r#"{"source":"pub fn fixture() {}","file":"fixture.rs"}"#;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                handle_connection(&mut stream, &api).unwrap();
            }
        });

        let mut client = TcpStream::connect(address).unwrap();
        write!(
            client,
            "POST /v1/scans HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
        let mut accepted = String::new();
        client.read_to_string(&mut accepted).unwrap();
        drop(client);

        let mut client = TcpStream::connect(address).unwrap();
        write!(
            client,
            "GET /v1/jobs/job-1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        server.join().unwrap();

        assert!(response.starts_with("HTTP/1.1 410 Gone\r\n"), "{response}");
        let response_body = response.split_once("\r\n\r\n").unwrap().1;
        let error: Value = serde_json::from_str(response_body).unwrap();
        assert_eq!(error["error"]["code"], "job_expired");
        assert!(error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("expired"));
    }

    fn response_header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
        let head = response.split_once("\r\n\r\n")?.0;
        let mut lines = head.split("\r\n");
        let _status = lines.next()?;
        lines
            .filter_map(|line| line.split_once(':'))
            .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then(|| value.trim()))
    }

    #[test]
    fn rate_limited_server_emits_rate_limit_headers_for_allowed_and_denied_responses() {
        let api = ScanApi::new(
            ApiAuthConfig {
                bearer_token: Some("test-token".to_string()),
            },
            JobLimits::default(),
        )
        .with_rate_limit(RateLimitConfig::per_window(1, Duration::from_secs(60)));
        let body = r#"{"source":"pub fn fixture() {}","file":"fixture.rs"}"#;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                handle_connection(&mut stream, &api).unwrap();
            }
        });

        let mut responses = Vec::new();
        for _ in 0..2 {
            let mut client = TcpStream::connect(address).unwrap();
            write!(
                client,
                "POST /v1/scans HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            responses.push(response);
        }
        server.join().unwrap();

        let allowed = &responses[0];
        assert!(allowed.starts_with("HTTP/1.1 200 OK\r\n"), "{allowed}");
        assert_eq!(response_header(allowed, "RateLimit-Limit"), Some("1"));
        assert_eq!(response_header(allowed, "RateLimit-Remaining"), Some("0"));
        let reset = response_header(allowed, "RateLimit-Reset").unwrap();
        assert!(reset.parse::<u64>().unwrap() > 0, "{allowed}");
        assert_eq!(response_header(allowed, "Retry-After"), None);

        let denied = &responses[1];
        assert!(
            denied.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
            "{denied}"
        );
        assert_eq!(response_header(denied, "RateLimit-Limit"), Some("1"));
        assert_eq!(response_header(denied, "RateLimit-Remaining"), Some("0"));
        let retry_after = response_header(denied, "Retry-After").unwrap();
        assert!(retry_after.parse::<u64>().unwrap() > 0, "{denied}");
        assert_eq!(
            response_header(denied, "RateLimit-Reset"),
            Some(retry_after)
        );
    }

    #[test]
    fn invalid_or_reserved_response_headers_are_not_written() {
        let headers = vec![
            ("X-Good".to_string(), "ok".to_string()),
            ("Bad Name".to_string(), "value".to_string()),
            ("X-Inject".to_string(), "value\r\nX-Evil: 1".to_string()),
            ("X-Nul".to_string(), "a\0b".to_string()),
            ("X-Latin1".to_string(), "caf\u{00e9}".to_string()),
            ("X-Empty-Name".to_string(), String::new()),
            ("".to_string(), "orphan".to_string()),
            ("Content-Length".to_string(), "999".to_string()),
            ("connection".to_string(), "keep-alive".to_string()),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("X-Empty-Value".to_string(), String::new()),
        ];
        let head = response_head(200, 2, &headers);

        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.contains("X-Good: ok\r\n"), "{head}");
        assert!(head.contains("X-Empty-Value: \r\n"), "{head}");
        assert!(!head.contains("Bad Name"), "{head}");
        assert!(!head.contains("X-Inject"), "{head}");
        assert!(!head.contains("X-Evil"), "{head}");
        assert!(!head.contains("X-Nul"), "{head}");
        assert!(!head.contains("X-Latin1"), "{head}");
        assert!(!head.contains("999"), "{head}");
        assert!(!head.contains("keep-alive"), "{head}");
        assert!(!head.contains("chunked"), "{head}");
        assert_eq!(head.matches("Content-Length:").count(), 1);
        assert_eq!(head.matches("Connection:").count(), 1);
    }

    #[test]
    fn api_scans_a_fixture_and_returns_cli_json_report() {
        let api = ScanApi::new(
            ApiAuthConfig {
                bearer_token: Some("test-token".to_string()),
            },
            JobLimits::default(),
        );
        let body = r#"{"source":"pub fn fixture() {}","file":"fixture.rs"}"#;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            handle_connection(&mut stream, &api).unwrap();
        });
        let mut client = TcpStream::connect(address).unwrap();
        write!(
            client,
            "POST /v1/scans HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        server.join().unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        let response_body = response.split_once("\r\n\r\n").unwrap().1;
        let report: Value = serde_json::from_str(response_body).unwrap();
        let cli = serde_json::from_str::<Value>(
            &soroban_scan_core::report::render_json(&soroban_scan_core::engine::scan_source_str(
                "pub fn fixture() {}",
                "fixture.rs",
                &ScanConfig::default(),
                &RuleRegistry::with_default_rules(),
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(report["schema_version"], cli["schema_version"]);
        assert_eq!(
            report["findings"].as_array().unwrap().len(),
            cli["findings"].as_array().unwrap().len()
        );
    }
}
