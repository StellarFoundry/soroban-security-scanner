//! Real-world third-party corpus entries (#321).
//!
//! Each entry under `fixtures/third-party/` is provenance-checked and scanned
//! with the default rule registry. Expected findings are read from each
//! entry's expected-findings manifest. Entries marked `status = "unverified"`
//! must not declare expected findings, so ambiguity is recorded rather than
//! guessed; only `status = "verified"` entries assert exact scan results.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use soroban_scan_core::confidence::Confidence;
use soroban_scan_core::config::ScanConfig;
use soroban_scan_core::engine;
use soroban_scan_core::registry::RuleRegistry;
use soroban_scan_core::severity::Severity;

const ALLOWED_LICENSES: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unlicense",
    "CC0-1.0",
];

const MIN_ENTRIES: usize = 5;

fn third_party_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/third-party")
}

fn str_field<'a>(table: &'a toml::Table, key: &str) -> Result<&'a str, String> {
    match table.get(key).and_then(|v| v.as_str()).map(str::trim) {
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err(format!("missing `{key}`")),
    }
}

fn entry_dirs() -> Vec<PathBuf> {
    let base = third_party_dir();
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&base)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", base.display()))
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    dirs
}

fn rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in std::fs::read_dir(&current)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", current.display()))
            .filter_map(Result::ok)
        {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension == "rs")
            {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn validate_provenance(dir: &Path) -> Result<PathBuf, String> {
    let text = std::fs::read_to_string(dir.join("PROVENANCE.toml"))
        .map_err(|_| "missing PROVENANCE.toml".to_string())?;
    let table: toml::Table = text
        .parse()
        .map_err(|error| format!("invalid PROVENANCE.toml: {error}"))?;

    match str_field(&table, "license") {
        Ok(license) if ALLOWED_LICENSES.contains(&license) => {}
        Ok(license) => return Err(format!("incompatible license `{license}`")),
        Err(error) => return Err(error),
    }
    match str_field(&table, "source_url") {
        Ok(url) if url.starts_with("https://") && url.len() > "https://".len() => {}
        Ok(url) => return Err(format!("`source_url` must be an https URL, got `{url}`")),
        Err(error) => return Err(error),
    }
    let manifest = str_field(&table, "expected_findings")?;
    let rel = Path::new(manifest);
    if rel.is_absolute() || rel.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "`expected_findings` must stay inside the entry: `{manifest}`"
        ));
    }
    let path = dir.join(rel);
    if !path.is_file() {
        return Err(format!(
            "expected-findings manifest `{manifest}` does not exist"
        ));
    }
    Ok(path)
}

fn actual_findings(
    paths: &[PathBuf],
    config: &ScanConfig,
    registry: &RuleRegistry,
) -> BTreeMap<String, (usize, String)> {
    let mut counts: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for path in paths {
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("contract.rs");
        let source = std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        let outcome = engine::scan_source_str(&source, file_name, config, registry);
        assert!(
            !outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains("failed to parse")),
            "{}: contract source failed to parse: {:?}",
            path.display(),
            outcome.diagnostics
        );
        for finding in outcome.findings {
            let entry = counts
                .entry(finding.rule_id)
                .or_insert_with(|| (0, finding.severity.as_str().to_string()));
            entry.0 += 1;
        }
    }
    counts
}

#[test]
fn third_party_corpus_scans_and_matches_expected_findings() {
    let registry = RuleRegistry::with_default_rules();
    let config = ScanConfig::default();
    let entries = entry_dirs();
    assert!(
        entries.len() >= MIN_ENTRIES,
        "expected at least {MIN_ENTRIES} real-world corpus entries, found {}",
        entries.len()
    );

    let mut failures = Vec::new();
    for dir in &entries {
        let name = dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("<entry>");
        let manifest_path = match validate_provenance(dir) {
            Ok(path) => path,
            Err(error) => {
                failures.push(format!("{name}: {error}"));
                continue;
            }
        };
        let manifest_text = std::fs::read_to_string(&manifest_path).unwrap_or_else(|error| {
            panic!("{name}: cannot read {}: {error}", manifest_path.display())
        });
        let manifest: toml::Table = match manifest_text.parse() {
            Ok(table) => table,
            Err(error) => {
                failures.push(format!(
                    "{name}: invalid expected-findings manifest: {error}"
                ));
                continue;
            }
        };
        if manifest.get("schema_version").and_then(|v| v.as_integer()) != Some(1) {
            failures.push(format!("{name}: unsupported manifest schema_version"));
        }
        let status = match str_field(&manifest, "status") {
            Ok(value @ ("verified" | "unverified")) => value,
            Ok(other) => {
                failures.push(format!("{name}: unknown expectation status `{other}`"));
                continue;
            }
            Err(error) => {
                failures.push(format!("{name}: {error}"));
                continue;
            }
        };
        let expected_entries = match manifest.get("findings").and_then(|v| v.as_array()) {
            Some(array) => array,
            None => {
                failures.push(format!("{name}: missing `findings` array"));
                continue;
            }
        };
        if status == "unverified" && !expected_entries.is_empty() {
            failures.push(format!(
                "{name}: unverified entries must record `findings = []` instead of guessing"
            ));
            continue;
        }

        let mut expected: BTreeMap<String, (usize, String)> = BTreeMap::new();
        let mut seen_rules = BTreeSet::new();
        for entry in expected_entries {
            let Some(table) = entry.as_table() else {
                failures.push(format!("{name}: finding entry must be a table"));
                continue;
            };
            let rule_id = match str_field(table, "rule_id") {
                Ok(rule_id) => rule_id.to_string(),
                Err(error) => {
                    failures.push(format!("{name}: {error}"));
                    continue;
                }
            };
            if registry.by_id(&rule_id).is_none() {
                failures.push(format!("{name}: unknown rule `{rule_id}`"));
            }
            if !seen_rules.insert(rule_id.clone()) {
                failures.push(format!("{name}: rule `{rule_id}` listed more than once"));
            }
            let count = match table.get("count").and_then(|v| v.as_integer()) {
                Some(count) if count > 0 => usize::try_from(count).unwrap_or(usize::MAX),
                _ => {
                    failures.push(format!("{name}: rule `{rule_id}` needs a positive count"));
                    continue;
                }
            };
            let severity = match str_field(table, "severity") {
                Ok(value) if value.parse::<Severity>().is_ok() => value.to_string(),
                Ok(value) => {
                    failures.push(format!("{name}: invalid severity `{value}`"));
                    continue;
                }
                Err(error) => {
                    failures.push(format!("{name}: {error}"));
                    continue;
                }
            };
            if let Some(value) = table.get("confidence").and_then(|v| v.as_str()) {
                if value.parse::<Confidence>().is_err() {
                    failures.push(format!("{name}: invalid confidence `{value}`"));
                }
            }
            expected.insert(rule_id, (count, severity));
        }

        let files = rs_files(dir);
        if files.is_empty() {
            failures.push(format!("{name}: no Rust source files found"));
            continue;
        }
        let actual = actual_findings(&files, &config, &registry);
        if status == "verified" && actual != expected {
            failures.push(format!(
                "{name}: findings changed: expected {expected:?}, got {actual:?}"
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "third-party corpus scan failures:\n{}",
        failures.join("\n")
    );
}
