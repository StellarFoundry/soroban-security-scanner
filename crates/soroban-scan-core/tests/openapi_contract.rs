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

use serde_json::{json, Value};

use soroban_scan_core::api_auth::ApiAuthConfig;
use soroban_scan_core::openapi::{
    generate_openapi_from_routes, implemented_routes, is_internal_path, public_routes,
    render_openapi_json, validate_openapi,
};
use soroban_scan_core::service::{ApiRequest, JobLimits, ScanApi, SERVED_ROUTES};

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
