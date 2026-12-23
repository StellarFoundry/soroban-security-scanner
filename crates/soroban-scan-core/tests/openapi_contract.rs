//! OpenAPI 3.1.0 contract generation, validation, and CI drift checks (`#355`).
//!
//! Ensures `docs/integration/openapi.json` stays byte-for-byte in sync with the
//! route table in `soroban_scan_core::openapi`, validates structurally, excludes
//! internal endpoints, and aligns with `docs/integration/report.schema.json`.
//!
//! Update procedure when a public route changes:
//!
//! ```text
//! UPDATE_SNAPSHOTS=1 cargo test -p soroban-scan-core --test openapi_contract
//! ```

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{json, Value};

use soroban_scan_core::api_auth::ApiAuthConfig;
use soroban_scan_core::openapi::{
    generate_openapi_from_routes, implemented_routes, is_internal_path, public_routes,
    render_openapi_json, validate_openapi,
};
use soroban_scan_core::service::{
    ApiRequest, ApiResponse, JobLimits, RateLimitConfig, ScanApi, SERVED_ROUTES,
};

const TOKEN: &str = "openapi-contract-token";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn openapi_path() -> PathBuf {
    repo_root().join("docs/integration/openapi.json")
}

#[test]
fn openapi_document_matches_committed_artifact() {
    let path = openapi_path();
    let generated = render_openapi_json()
        .expect("OpenAPI JSON must render")
        .replace("\r\n", "\n");

    if std::env::var("UPDATE_SNAPSHOTS").as_deref() == Ok("1") {
        std::fs::write(&path, generated.as_bytes())
            .unwrap_or_else(|error| panic!("cannot write {}: {error}", path.display()));
        return;
    }

    let committed = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| {
            panic!(
                "missing OpenAPI artifact {}: {error}\n\
                 Generate it with `soroban-scan openapi --output docs/integration/openapi.json`",
                path.display()
            )
        })
        .replace("\r\n", "\n");

    assert_eq!(
        committed, generated,
        "docs/integration/openapi.json has drifted from implemented_routes(). \
         Regenerate with `soroban-scan openapi --output docs/integration/openapi.json`."
    );
}

#[test]
fn openapi_document_validates_and_matches_public_routes() {
    let routes = implemented_routes();
    let public = public_routes();
    assert!(!public.is_empty());
    assert!(
        routes.len() > public.len(),
        "implemented_routes must contain internal endpoints to verify exclusion"
    );

    let doc = generate_openapi_from_routes(&routes).expect("OpenAPI generation must succeed");
    validate_openapi(&doc, &routes).expect("OpenAPI document must validate");

    let paths = doc["paths"].as_object().expect("paths must be an object");
    for route in &public {
        let item = paths
            .get(&route.path)
            .unwrap_or_else(|| panic!("missing public path {}", route.path));
        assert!(
            item.get(route.method.as_str()).is_some(),
            "missing method {} on {}",
            route.method,
            route.path
        );
    }

    for route in routes.iter().filter(|r| r.internal) {
        assert!(
            !paths.contains_key(&route.path),
            "internal route {} must not appear in OpenAPI paths",
            route.path
        );
    }
    for key in paths.keys() {
        assert!(
            !is_internal_path(key),
            "internal path {key} must not appear in OpenAPI paths"
        );
    }
}

#[test]
fn documented_operations_are_served_by_scan_api() {
    let doc = generate_openapi_from_routes(&implemented_routes())
        .expect("OpenAPI generation must succeed");
    let paths = doc["paths"].as_object().expect("paths must be an object");
    let api = ScanApi::new(
        ApiAuthConfig {
            bearer_token: Some(TOKEN.to_string()),
        },
        JobLimits::default(),
    );

    let mut documented = BTreeSet::new();
    let mut dispatched = 0;

    for (path_template, path_item) in paths {
        let path_item = path_item.as_object().expect("path item must be an object");
        for method in ["get", "post", "put", "delete"] {
            let Some(operation) = path_item.get(method) else {
                continue;
            };
            documented.insert((method.to_string(), path_template.clone()));

            let mut path = path_template.clone();
            if let Some(params) = operation["parameters"].as_array() {
                for param in params {
                    let name = param["name"].as_str().expect("path parameter name");
                    path = path.replace(&format!("{{{name}}}"), "job-1");
                }
            }

            let body = if method == "post" || method == "put" {
                json!({ "source": "pub fn f() {}", "file": "lib.rs" }).to_string()
            } else {
                String::new()
            };
            let request = ApiRequest::new(method.to_uppercase(), path, body)
                .with_authorization(format!("Bearer {TOKEN}"));
            let response = api.handle(&request);
            let parsed: Value =
                serde_json::from_str(&response.body).expect("response body must be JSON");
            assert!(
                !(response.status == 404 && parsed["error"]["code"] == "not_found"),
                "documented operation {} {} returned 404 not_found",
                method.to_uppercase(),
                path_template
            );
            dispatched += 1;
        }
    }

    assert!(dispatched > 0, "OpenAPI document must document operations");
    let served: BTreeSet<(String, String)> = SERVED_ROUTES
        .iter()
        .map(|route| (route.method.to_ascii_lowercase(), route.path.to_string()))
        .collect();
    assert_eq!(
        documented, served,
        "documented operations must match ScanApi's served route table"
    );
}

#[test]
fn documented_scan_request_example_is_accepted_by_scan_api() {
    let doc = generate_openapi_from_routes(&implemented_routes())
        .expect("OpenAPI generation must succeed");
    let schema = &doc["components"]["schemas"]["ScanRequest"];
    let example = schema["examples"]
        .as_array()
        .and_then(|examples| examples.first())
        .expect("ScanRequest must document at least one example")
        .clone();
    assert!(
        example["source"].is_string(),
        "documented example must include source"
    );
    assert_eq!(schema["additionalProperties"], json!(false));

    let api = ScanApi::new(
        ApiAuthConfig {
            bearer_token: Some(TOKEN.to_string()),
        },
        JobLimits::default(),
    );
    let response = api.handle(
        &ApiRequest::new("POST", "/v1/scans", example.to_string())
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_eq!(
        response.status, 202,
        "documented ScanRequest example must be accepted: {}",
        response.body
    );
    let accepted: Value = serde_json::from_str(&response.body).expect("response body must be JSON");
    assert_eq!(accepted["status"], "queued");
    assert!(accepted["job_id"].is_string());

    // Omitting the optional file name uses the documented default `input.rs`.
    let default_api = ScanApi::new(
        ApiAuthConfig {
            bearer_token: Some(TOKEN.to_string()),
        },
        JobLimits::default(),
    );
    let source = std::fs::read_to_string(repo_root().join("fixtures/corpus/SS-001/positive.rs"))
        .expect("fixture must be readable");
    let minimal = json!({ "source": source }).to_string();
    let accepted = default_api.handle(
        &ApiRequest::new("POST", "/v1/scans", minimal)
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_eq!(accepted.status, 202, "{}", accepted.body);
    let accepted: Value = serde_json::from_str(&accepted.body).expect("response body must be JSON");
    let job_id = accepted["job_id"].as_str().expect("job id").to_string();
    default_api.run_next().expect("job must run");
    let job = default_api.handle(
        &ApiRequest::new("GET", format!("/v1/jobs/{job_id}"), "")
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_eq!(job.status, 200, "{}", job.body);
    let job: Value = serde_json::from_str(&job.body).expect("job body must be JSON");
    assert_eq!(job["status"], "completed");
    let findings = job["report"]["findings"]
        .as_array()
        .expect("report must contain findings");
    assert!(!findings.is_empty());
    assert!(
        findings
            .iter()
            .all(|finding| finding["location"]["file"] == "input.rs"),
        "omitted file must default to input.rs: {findings:?}"
    );

    // Unknown fields are rejected, matching ScanSubmission's deny_unknown_fields.
    let mut with_unknown = example;
    with_unknown["unexpected"] = json!(true);
    let rejected = api.handle(
        &ApiRequest::new("POST", "/v1/scans", with_unknown.to_string())
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_eq!(rejected.status, 400, "{}", rejected.body);
    let rejected: Value = serde_json::from_str(&rejected.body).expect("error body must be JSON");
    assert_eq!(rejected["error"]["code"], "invalid_request");
}

#[test]
fn openapi_rate_limit_headers_match_adapter_responses() {
    let doc = generate_openapi_from_routes(&implemented_routes())
        .expect("OpenAPI generation must succeed");
    let declared = doc["components"]["headers"]
        .as_object()
        .expect("components.headers must be an object");

    let api = ScanApi::new(
        ApiAuthConfig {
            bearer_token: Some(TOKEN.to_string()),
        },
        JobLimits::default(),
    )
    .with_rate_limit(RateLimitConfig::per_window(1, Duration::from_secs(60)));
    let body = json!({ "source": "pub fn f() {}", "file": "lib.rs" }).to_string();
    let allowed = api.handle(
        &ApiRequest::new("POST", "/v1/scans", body.clone())
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_eq!(allowed.status, 202);
    let denied = api.handle(
        &ApiRequest::new("POST", "/v1/scans", body).with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_eq!(denied.status, 429);

    let allowed_names: BTreeSet<String> = allowed
        .headers
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    let denied_names: BTreeSet<String> = denied
        .headers
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    assert_eq!(
        allowed_names,
        BTreeSet::from([
            "RateLimit-Limit".to_string(),
            "RateLimit-Remaining".to_string(),
            "RateLimit-Reset".to_string(),
        ])
    );
    assert_eq!(
        denied_names,
        BTreeSet::from([
            "RateLimit-Limit".to_string(),
            "RateLimit-Remaining".to_string(),
            "RateLimit-Reset".to_string(),
            "Retry-After".to_string(),
        ])
    );

    let declared_names: BTreeSet<String> = declared.keys().cloned().collect();
    assert_eq!(declared_names, denied_names);
    for name in &denied_names {
        assert!(
            declared.contains_key(name),
            "OpenAPI components.headers is missing emitted header {name}"
        );
    }

    let serialized = serde_json::to_string(&doc).expect("OpenAPI doc must serialize");
    assert!(
        !serialized.contains("X-RateLimit"),
        "OpenAPI document must not declare legacy X-RateLimit-* header names"
    );

    let routes = doc["paths"].as_object().expect("paths must be an object");
    for (path, path_item) in routes {
        let path_item = path_item.as_object().expect("path item must be an object");
        for method in ["get", "post", "put", "delete"] {
            let Some(operation) = path_item.get(method) else {
                continue;
            };
            let responses = operation["responses"]
                .as_object()
                .expect("responses must be an object");
            for (status, response) in responses {
                if let Some(headers) = response.get("headers").and_then(Value::as_object) {
                    for header in headers.keys() {
                        assert!(
                            declared.contains_key(header),
                            "{method} {path} {status} references undeclared header {header}"
                        );
                    }
                }
            }
            let component_responses = doc["components"]["responses"]
                .as_object()
                .expect("components.responses must be an object");
            let too_many_response = &operation["responses"]["429"];
            let resolved_response = match too_many_response.get("$ref").and_then(Value::as_str) {
                Some(reference) => {
                    let name = reference
                        .strip_prefix("#/components/responses/")
                        .unwrap_or_else(|| panic!("unsupported 429 ref {reference}"));
                    &component_responses[name]
                }
                None => too_many_response,
            };
            let too_many = resolved_response["headers"]
                .as_object()
                .expect("429 response must declare headers");
            let too_many_names: BTreeSet<String> = too_many.keys().cloned().collect();
            assert_eq!(
                too_many_names, denied_names,
                "{method} {path} 429 headers must match emitted rate-limited headers"
            );
        }
    }
}

fn resolve_schema<'a>(doc: &'a Value, schema: &'a Value) -> &'a Value {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        let pointer = reference
            .strip_prefix('#')
            .unwrap_or_else(|| panic!("unsupported schema ref {reference}"));
        doc.pointer(pointer)
            .unwrap_or_else(|| panic!("unresolved schema ref {reference}"))
    } else {
        schema
    }
}

fn validate_against_openapi_schema(
    doc: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
    errors: &mut Vec<String>,
) {
    let schema = resolve_schema(doc, schema);
    if let Some(expected) = schema.get("type").and_then(Value::as_str) {
        let matches = match expected {
            "object" => value.is_object(),
            "string" => value.is_string(),
            "array" => value.is_array(),
            "integer" => value.is_i64() || value.is_u64(),
            _ => true,
        };
        if !matches {
            errors.push(format!("{path}: expected {expected}, got {value}"));
            return;
        }
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !allowed.iter().any(|candidate| candidate == value) {
            errors.push(format!("{path}: {value} is not one of {allowed:?}"));
        }
    }
    let Some(map) = value.as_object() else {
        return;
    };
    let properties = schema.get("properties").and_then(Value::as_object);
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for name in required.iter().filter_map(Value::as_str) {
            if !map.contains_key(name) {
                errors.push(format!("{path}: missing required property {name}"));
            }
        }
    }
    for (key, child) in map {
        if let Some(child_schema) = properties.and_then(|properties| properties.get(key)) {
            validate_against_openapi_schema(
                doc,
                child_schema,
                child,
                &format!("{path}.{key}"),
                errors,
            );
        } else if schema.get("additionalProperties") == Some(&Value::Bool(false)) {
            errors.push(format!("{path}: unexpected property {key}"));
        }
    }
}

fn assert_error_response_matches_openapi(
    doc: &Value,
    schema: &Value,
    label: &str,
    expected_status: u16,
    expected_code: &str,
    response: &ApiResponse,
) {
    assert_eq!(response.status, expected_status, "{label}");
    let body: Value = serde_json::from_str(&response.body)
        .unwrap_or_else(|error| panic!("{label}: invalid JSON response: {error}"));
    assert_eq!(
        body["error"]["code"].as_str(),
        Some(expected_code),
        "{label}: unexpected error code in {body}"
    );
    let mut errors = Vec::new();
    validate_against_openapi_schema(doc, schema, &body, label, &mut errors);
    assert!(errors.is_empty(), "{label}: {errors:?} in {body}");
}

#[test]
fn real_error_responses_match_openapi_api_error_schema() {
    let doc = generate_openapi_from_routes(&implemented_routes())
        .expect("OpenAPI generation must succeed");
    let schema = &doc["components"]["schemas"]["ApiError"];

    let api = ScanApi::new(
        ApiAuthConfig {
            bearer_token: Some(TOKEN.to_string()),
        },
        JobLimits::default(),
    );

    let unauthorized = api.handle(&ApiRequest::new("POST", "/v1/scans", "{}"));
    assert_error_response_matches_openapi(
        &doc,
        schema,
        "unauthorized",
        401,
        "unauthorized",
        &unauthorized,
    );

    let invalid = api.handle(
        &ApiRequest::new("POST", "/v1/scans", "not json")
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_error_response_matches_openapi(
        &doc,
        schema,
        "invalid_request",
        400,
        "invalid_request",
        &invalid,
    );

    let unknown_route = api.handle(
        &ApiRequest::new("DELETE", "/v1/scans", "")
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_error_response_matches_openapi(
        &doc,
        schema,
        "not_found",
        404,
        "not_found",
        &unknown_route,
    );

    let missing_job = api.handle(
        &ApiRequest::new("GET", "/v1/jobs/job-missing", "")
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_error_response_matches_openapi(
        &doc,
        schema,
        "job_not_found",
        404,
        "job_not_found",
        &missing_job,
    );

    let small = ScanApi::new(
        ApiAuthConfig {
            bearer_token: Some(TOKEN.to_string()),
        },
        JobLimits {
            max_payload_bytes: 16,
            ..JobLimits::default()
        },
    );
    let oversized = small.handle(
        &ApiRequest::new("POST", "/v1/scans", "x".repeat(17))
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_error_response_matches_openapi(
        &doc,
        schema,
        "payload_too_large",
        413,
        "payload_too_large",
        &oversized,
    );

    let full = ScanApi::new(
        ApiAuthConfig {
            bearer_token: Some(TOKEN.to_string()),
        },
        JobLimits {
            max_jobs: 1,
            ..JobLimits::default()
        },
    );
    let submission = json!({ "source": "pub fn f() {}", "file": "lib.rs" }).to_string();
    let accepted = full.handle(
        &ApiRequest::new("POST", "/v1/scans", submission.clone())
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_eq!(accepted.status, 202);
    let store_full = full.handle(
        &ApiRequest::new("POST", "/v1/scans", submission)
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_error_response_matches_openapi(
        &doc,
        schema,
        "store_full",
        503,
        "store_full",
        &store_full,
    );

    let limited = ScanApi::new(
        ApiAuthConfig {
            bearer_token: Some(TOKEN.to_string()),
        },
        JobLimits::default(),
    )
    .with_rate_limit(RateLimitConfig::per_window(1, Duration::from_secs(3600)));
    let submission = json!({ "source": "pub fn f() {}", "file": "lib.rs" }).to_string();
    let allowed = limited.handle(
        &ApiRequest::new("POST", "/v1/scans", submission.clone())
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_eq!(allowed.status, 202);
    let rate_limited = limited.handle(
        &ApiRequest::new("POST", "/v1/scans", submission)
            .with_authorization(format!("Bearer {TOKEN}")),
    );
    assert_error_response_matches_openapi(
        &doc,
        schema,
        "rate_limited",
        429,
        "rate_limited",
        &rate_limited,
    );

    let unconfigured = ScanApi::new(ApiAuthConfig::default(), JobLimits::default());
    let not_configured =
        unconfigured.handle(&ApiRequest::new("GET", "/v1/jobs/job-1", ""));
    assert_error_response_matches_openapi(
        &doc,
        schema,
        "authentication_not_configured",
        503,
        "authentication_not_configured",
        &not_configured,
    );

    let mut flat_errors = Vec::new();
    validate_against_openapi_schema(
        &doc,
        schema,
        &json!({ "code": "unauthorized", "message": "flat payload" }),
        "legacy_flat_error",
        &mut flat_errors,
    );
    assert!(
        !flat_errors.is_empty(),
        "ApiError schema must reject the legacy flat {{code, message}} shape"
    );
}

#[test]
fn openapi_report_schema_aligns_with_report_schema_json() {
    let report_schema_text =
        std::fs::read_to_string(repo_root().join("docs/integration/report.schema.json"))
            .expect("report.schema.json must exist");
    let report_schema: Value =
        serde_json::from_str(&report_schema_text).expect("report.schema.json must parse");

    let openapi_doc =
        generate_openapi_from_routes(&implemented_routes()).expect("OpenAPI must generate");

    let expected_top_required = report_schema["required"]
        .as_array()
        .expect("report.schema.json required array");
    let actual_top_required = openapi_doc["components"]["schemas"]["ScanReport"]["required"]
        .as_array()
        .expect("OpenAPI ScanReport required array");
    assert_eq!(actual_top_required, expected_top_required);

    let expected_finding_required = report_schema["properties"]["findings"]["items"]["required"]
        .as_array()
        .expect("report.schema.json Finding required array");
    let actual_finding_required = openapi_doc["components"]["schemas"]["Finding"]["required"]
        .as_array()
        .expect("OpenAPI Finding required array");
    assert_eq!(actual_finding_required, expected_finding_required);
}
