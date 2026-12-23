//! Black-box CLI integration tests.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_soroban-scan"))
}

fn fixture(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(relative)
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Output {
    stdout: String,
    stderr: String,
    code: i32,
}

fn run(args: &[&str]) -> Output {
    let result = Command::new(bin())
        .args(args)
        .output()
        .expect("failed to run soroban-scan");
    Output {
        stdout: String::from_utf8_lossy(&result.stdout).to_string(),
        stderr: String::from_utf8_lossy(&result.stderr).to_string(),
        code: result.status.code().unwrap_or(-1),
    }
}

fn run_with_env(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(bin());
    command.args(args);
    for (key, value) in env {
        command.env(key, value);
    }
    let result = command.output().expect("failed to run soroban-scan");
    Output {
        stdout: String::from_utf8_lossy(&result.stdout).to_string(),
        stderr: String::from_utf8_lossy(&result.stderr).to_string(),
        code: result.status.code().unwrap_or(-1),
    }
}

fn run_with_stdin(args: &[&str], input: &str) -> Output {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new(bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn soroban-scan");
    if let Err(error) = child
        .stdin
        .take()
        .expect("stdin was piped")
        .write_all(input.as_bytes())
    {
        // Argument validation can reject the invocation before stdin is read.
        // The child then exits and closes the pipe; that is the behavior under
        // test, not a harness failure.
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::BrokenPipe,
            "failed to write to stdin: {error}"
        );
    }
    let result = child.wait_with_output().expect("failed to read output");
    Output {
        stdout: String::from_utf8_lossy(&result.stdout).to_string(),
        stderr: String::from_utf8_lossy(&result.stderr).to_string(),
        code: result.status.code().unwrap_or(-1),
    }
}

fn run_in(dir: &Path, args: &[&str]) -> Output {
    let result = Command::new(bin())
        .current_dir(dir)
        .args(args)
        .output()
        .expect("failed to run soroban-scan");
    Output {
        stdout: String::from_utf8_lossy(&result.stdout).to_string(),
        stderr: String::from_utf8_lossy(&result.stderr).to_string(),
        code: result.status.code().unwrap_or(-1),
    }
}

fn run_in_with_env(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let result = Command::new(bin())
        .current_dir(dir)
        .args(args)
        .envs(env.iter().copied())
        .output()
        .expect("failed to run soroban-scan");
    Output {
        stdout: String::from_utf8_lossy(&result.stdout).to_string(),
        stderr: String::from_utf8_lossy(&result.stderr).to_string(),
        code: result.status.code().unwrap_or(-1),
    }
}

#[test]
fn scan_multiple_paths_is_deterministic_across_worker_counts() {
    let args = [
        "scan",
        "fixtures/corpus/SS-001",
        "fixtures/corpus/SS-003",
        "fixtures/corpus/SS-004",
        "--format",
        "json",
        "--fail-on",
        "none",
    ];
    let serial = run_in_with_env(&repo_root(), &args, &[("SOROBAN_SCAN_JOBS", "1")]);
    let parallel = run_in_with_env(&repo_root(), &args, &[("SOROBAN_SCAN_JOBS", "4")]);

    assert_eq!(serial.code, parallel.code, "stderr: {}", parallel.stderr);
    assert_eq!(serial.stdout, parallel.stdout);
}

#[test]
fn scan_piped_terminal_report_is_complete() {
    // A tiny threshold would page on a terminal, but stdout is a pipe here, so
    // the report must be written verbatim.
    let out = run_with_env(
        &[
            "scan",
            fixture("corpus/SS-001").to_str().unwrap(),
            "--quiet",
        ],
        &[("SOROBAN_SCAN_PAGE_THRESHOLD", "1")],
    );
    assert_eq!(out.code, 1, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("SS-001"));
}

#[test]
fn scan_pager_never_writes_the_whole_report() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--quiet",
        "--pager",
        "never",
    ]);
    assert_eq!(out.code, 1, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("SS-001"));
}

#[test]
fn scan_json_is_never_paged() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
        "--pager",
        "always",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let _: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
}

#[test]
fn scan_stdin_uses_the_supplied_filename_for_locations() {
    let source = std::fs::read_to_string(fixture("corpus/SS-001/positive.rs")).unwrap();
    let out = run_with_stdin(
        &[
            "scan",
            "--stdin-filename",
            "src/lib.rs",
            "--format",
            "json",
            "--fail-on",
            "none",
        ],
        &source,
    );
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    let findings = value["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert_eq!(findings[0]["location"]["file"], "src/lib.rs");
}

#[test]
fn scan_stdin_respects_the_failure_gate() {
    let source = std::fs::read_to_string(fixture("corpus/SS-001/positive.rs")).unwrap();
    let out = run_with_stdin(
        &["scan", "--stdin-filename", "src/lib.rs", "--quiet"],
        &source,
    );
    assert_eq!(out.code, 1, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("SS-001"));
}

#[test]
fn scan_stdin_rejects_a_filename_escaping_the_root() {
    let out = run_with_stdin(&["scan", "--stdin-filename", "../escape.rs"], "fn f() {}");
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("escape"), "stderr: {}", out.stderr);
}

#[test]
fn scan_stdin_rejects_an_empty_filename() {
    let out = run_with_stdin(&["scan", "--stdin-filename", "   "], "fn f() {}");
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("empty"), "stderr: {}", out.stderr);
}

#[test]
fn scan_multiple_paths_merges_results_with_unambiguous_locations() {
    let out = run_in(
        &repo_root(),
        &[
            "scan",
            "fixtures/corpus/SS-001",
            "fixtures/corpus/SS-003",
            "--format",
            "json",
            "--fail-on",
            "none",
        ],
    );
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    let findings = value["findings"].as_array().unwrap();
    let files: Vec<&str> = findings
        .iter()
        .map(|f| f["location"]["file"].as_str().unwrap())
        .collect();
    assert!(files
        .iter()
        .any(|f| f.starts_with("fixtures/corpus/SS-001/")));
    assert!(files
        .iter()
        .any(|f| f.starts_with("fixtures/corpus/SS-003/")));
    let rules: Vec<&str> = findings
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"SS-001"));
    assert!(rules.contains(&"SS-003"));
}

#[test]
fn scan_multiple_paths_applies_the_failure_gate() {
    let out = run_in(
        &repo_root(),
        &[
            "scan",
            "fixtures/corpus/SS-001",
            "fixtures/corpus/SS-003",
            "--quiet",
        ],
    );
    assert_eq!(out.code, 1, "stderr: {}", out.stderr);
}

#[test]
fn scan_multiple_paths_rejects_paths_outside_the_working_directory() {
    let out = run_in(
        &repo_root(),
        &["scan", "fixtures/corpus/SS-001", "..", "--fail-on", "none"],
    );
    assert_eq!(out.code, 2);
    assert!(
        out.stderr.contains("inside the current directory"),
        "stderr: {}",
        out.stderr
    );
}

#[test]
fn version_exits_zero_and_prints_name() {
    let out = run(&["version"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("soroban-scan"));
    assert!(out.stdout.contains(soroban_scan_core::VERSION));
}

#[test]
fn doctor_reports_generic_and_confirmed_classifications() {
    let generic = run(&["doctor", fixture("projects/generic-rust").to_str().unwrap()]);
    assert_eq!(generic.code, 0, "stderr: {}", generic.stderr);
    assert!(generic.stdout.contains("generic_rust"));
    assert!(generic.stdout.contains("Manifests:"));
    assert!(!generic.stdout.contains(env!("CARGO_MANIFEST_DIR")));

    let confirmed = run(&[
        "doctor",
        fixture("projects/soroban-confirmed").to_str().unwrap(),
    ]);
    assert_eq!(confirmed.code, 0, "stderr: {}", confirmed.stderr);
    assert!(confirmed.stdout.contains("confirmed_soroban"));
    assert!(confirmed.stdout.contains("soroban-sdk"));
    assert!(!confirmed.stdout.contains(env!("CARGO_MANIFEST_DIR")));
}

#[test]
fn doctor_json_is_machine_readable() {
    let out = run(&[
        "doctor",
        fixture("projects/soroban-confirmed").to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(value["classification"], "confirmed_soroban");
    assert!(value["effective_config"].is_object());
    assert!(!value["enabled_rules"].as_array().unwrap().is_empty());
    assert!(!out.stdout.contains(env!("CARGO_MANIFEST_DIR")));
}

#[test]
fn generic_mode_is_opt_in_and_visible_in_output() {
    let generic = fixture("projects/generic-rust");
    let out = run(&[
        "scan",
        generic.to_str().unwrap(),
        "--mode",
        "generic",
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(value["stats"]["mode"], "generic");
    assert_eq!(value["stats"]["rules_run"], 0);
    assert!(value["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diagnostic| diagnostic["code"] == "MODE-001"));

    let default = run(&[
        "scan",
        generic.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    let value: serde_json::Value = serde_json::from_str(&default.stdout).unwrap();
    assert_eq!(value["stats"]["mode"], "soroban");
    assert_eq!(value["stats"]["rules_run"], 47);
}

#[test]
fn target_analysis_is_opt_in_and_reported() {
    let root = fixture("targets/wasm32");
    let out = run(&[
        "scan",
        root.to_str().unwrap(),
        "--target-analysis",
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(
        value["stats"]["target"]["requested"],
        "wasm32-unknown-unknown"
    );
    assert_eq!(value["stats"]["target"]["supported"], true);

    let default = run(&[
        "scan",
        root.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    let value: serde_json::Value = serde_json::from_str(&default.stdout).unwrap();
    assert!(value["stats"].get("target").is_none());
}

#[test]
fn detection_manifest_is_exposed_in_json_stats() {
    let out = run(&[
        "scan",
        fixture("detection/rust-soroban").to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(value["stats"]["detection"]["language"], "rust");
    assert_eq!(
        value["stats"]["detection"]["project_type"],
        "confirmed_soroban"
    );
    assert_eq!(value["stats"]["detection"]["confidence"], "strong");
    assert!(value["stats"]["detection"]["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["detail"].as_str().is_some()));
}

#[test]
fn scan_help_includes_copy_pasteable_examples() {
    let out = run(&["scan", "--help"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("Examples:"));
    assert!(out.stdout.contains("soroban-scan scan ./contracts"));
    assert!(out
        .stdout
        .contains("soroban-scan scan ./contracts --format json --output report.json"));
    assert!(out
        .stdout
        .contains("soroban-scan scan ./contracts --min-severity high --fail-on high"));
}

#[test]
fn policy_guide_examples_are_valid_and_linked_from_help() {
    let doc = std::fs::read_to_string(repo_root().join("docs/policy.md")).unwrap();
    for heading in [
        "## Policy schema",
        "## Precedence",
        "## Waivers",
        "## Report formats",
        "## CI examples",
        "## Limitations",
    ] {
        assert!(doc.contains(heading), "policy.md is missing {heading}");
    }

    let fenced = |language: &str| -> Vec<String> {
        let marker = format!("```{language}\n");
        let mut blocks = Vec::new();
        let mut rest = doc.as_str();
        while let Some(start) = rest.find(&marker) {
            let body = &rest[start + marker.len()..];
            let Some(end) = body.find("```") else { break };
            blocks.push(body[..end].to_string());
            rest = &body[end + 3..];
        }
        blocks
    };

    let toml = fenced("toml")
        .into_iter()
        .find(|block| block.contains("[[waivers]]"))
        .expect("policy.md must show a waiver example");
    soroban_scan_core::config::ScanConfig::from_toml(&toml)
        .expect("the documented policy TOML must parse");

    let waiver_json = fenced("json")
        .into_iter()
        .next()
        .expect("policy.md must show a waiver audit JSON example");
    let value: serde_json::Value = serde_json::from_str(&waiver_json).unwrap();
    assert_eq!(value["owner"], "security-team");
    assert_eq!(value["expired"], false);

    let help = run(&["--help"]);
    assert_eq!(help.code, 0, "{}", help.stderr);
    assert!(
        help.stdout.contains("docs/policy.md"),
        "top-level help must link the policy guide"
    );
    let scan_help = run(&["scan", "--help"]);
    assert!(
        scan_help.stdout.contains("docs/policy.md"),
        "scan help must link the policy guide"
    );
}

#[test]
fn rules_lists_built_in_rules() {
    let out = run(&["rules"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("SS-001"));
    assert!(out.stdout.contains("SS-007"));
}

#[test]
fn rules_markdown_format_matches_the_docs_table() {
    let out = run(&["rules", "--format", "markdown"]);
    assert_eq!(out.code, 0);
    assert!(out
        .stdout
        .starts_with("| Rule | Title | Severity | Confidence | Category |\n"));
    assert!(out
        .stdout
        .contains("| ---- | ----- | -------- | ---------- | -------- |\n"));
    assert!(out.stdout.contains("| [SS-001](detectors/SS-001.md) |"));
}

#[test]
fn explain_known_rule_succeeds() {
    let out = run(&["explain", "SS-001"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("SS-001"));
    assert!(out.stdout.contains("Remediation"));
}

#[test]
fn explain_unknown_rule_is_usage_error() {
    let out = run(&["explain", "SS-999"]);
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("unknown rule id"));
}

#[test]
fn scan_json_reports_parse_telemetry() {
    let dir = std::env::temp_dir().join(format!(
        "soroban-scan-cli-parse-stats-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/lib.rs"), "fn good() {}\n").unwrap();
    std::fs::write(dir.join("src/broken.rs"), "fn broken( {\n").unwrap();

    let out = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(value["stats"]["files_analyzed"], 2);
    assert_eq!(value["stats"]["files_parsed"], 1);
    assert_eq!(value["stats"]["files_failed"], 1);
    assert_eq!(value["stats"]["files_skipped"], 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ineffective_overrides_emit_diagnostics() {
    let dir =
        std::env::temp_dir().join(format!("soroban-scan-cli-overrides-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/lib.rs"), "fn a() {}\n").unwrap();
    let config = dir.join("scan.toml");
    std::fs::write(
        &config,
        "[rules]\ndisabled = [\"SS-007\"]\n\
         severity_overrides = { SS-999 = \"high\", SS-007 = \"low\" }\n\
         confidence_overrides = { SS-007 = \"high\" }\n",
    )
    .unwrap();

    let out = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    let messages: Vec<&str> = value["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|diagnostic| diagnostic["message"].as_str().unwrap())
        .collect();
    assert!(
        messages
            .iter()
            .any(|message| message.contains("SS-999") && message.contains("unknown rule id")),
        "got: {messages:?}"
    );
    assert!(
        messages.iter().any(|message| {
            message.contains("severity and confidence override for SS-007")
                && message.contains("disabled by configuration")
        }),
        "got: {messages:?}"
    );

    let validate = run(&["config", "validate", "--config", config.to_str().unwrap()]);
    assert_eq!(validate.code, 0, "stderr: {}", validate.stderr);
    assert!(
        validate.stderr.contains("CONFIG-001"),
        "got: {}",
        validate.stderr
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn documented_upgrade_dry_run_commands_succeed() {
    let version = run(&["version"]);
    assert_eq!(version.code, 0, "stderr: {}", version.stderr);
    assert!(version.stdout.contains(soroban_scan_core::VERSION));

    let flag = run(&["--version"]);
    assert_eq!(flag.code, 0, "stderr: {}", flag.stderr);
    assert!(flag.stdout.contains(soroban_scan_core::VERSION));

    let dir = std::env::temp_dir().join(format!(
        "soroban-scan-cli-upgrade-dry-run-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let init = run_in(&dir, &["init"]);
    assert_eq!(init.code, 0, "stderr: {}", init.stderr);

    let validate = run_in(
        &dir,
        &["config", "validate", "--config", "soroban-scan.toml"],
    );
    assert_eq!(validate.code, 0, "stderr: {}", validate.stderr);
    assert!(validate.stdout.contains("configuration is valid"));

    let baseline = dir.join("pre-upgrade-baseline.json");
    let before = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--write-baseline",
        baseline.to_str().unwrap(),
        "--fail-on",
        "none",
    ]);
    assert_eq!(before.code, 0, "stderr: {}", before.stderr);
    assert!(baseline.is_file());

    let after = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(after.code, 0, "stderr: {}", after.stderr);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_positive_fixture_fails_the_gate() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--quiet",
    ]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("SS-001"));
}

#[test]
fn scan_with_fail_on_none_exits_zero() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--quiet",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0);
}

#[test]
fn scan_json_output_is_machine_readable() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(value["tool"]["name"], "soroban-scan");
    assert!(!value["findings"].as_array().unwrap().is_empty());
}

#[test]
fn timings_are_opt_in_stderr_only_and_do_not_change_the_report() {
    let without = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(without.code, 0, "stderr: {}", without.stderr);
    assert!(!without.stderr.contains("timing:"));
    let baseline: serde_json::Value = serde_json::from_str(&without.stdout).unwrap();

    let with = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
        "--timings",
    ]);
    assert_eq!(with.code, 0, "stderr: {}", with.stderr);
    assert!(
        with.stderr.contains("timing: SS-"),
        "missing timing lines: {}",
        with.stderr
    );
    assert!(with.stderr.contains("category timing: authorization"));
    assert!(with.stderr.contains(" ms (completed)"));
    assert!(!with.stdout.contains("timing:"));

    let report: serde_json::Value = serde_json::from_str(&with.stdout).unwrap();
    assert_eq!(report["findings"], baseline["findings"]);
    assert_eq!(report["stats"], baseline["stats"]);
}

#[test]
fn scan_json_includes_diagnostic_codes_and_levels() {
    let out = run(&[
        "scan",
        fixture("projects/parse-error").to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    let diagnostics = value["diagnostics"].as_array().unwrap();
    assert!(!diagnostics.is_empty());
    assert_eq!(diagnostics[0]["code"], "PARSE-001");
    assert_eq!(diagnostics[0]["level"], "warning");
}

#[test]
fn scan_github_output_emits_workflow_annotations() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "github",
        "--min-severity",
        "high",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let lines: Vec<_> = out.stdout.lines().collect();
    assert!(!lines.is_empty(), "expected at least one annotation");
    for line in lines {
        assert!(
            line.starts_with("::error file=") || line.starts_with("::warning "),
            "unexpected annotation: {line}"
        );
        assert!(line.contains("line="), "missing line property: {line}");
        assert!(line.contains("title=SS-001"), "missing title: {line}");
        assert!(line.contains("::SS-001:"), "missing message: {line}");
    }
}

#[test]
fn scan_sarif_output_is_valid() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "sarif",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(value["version"], "2.1.0");
    assert_eq!(value["runs"][0]["tool"]["driver"]["name"], "soroban-scan");
}

#[test]
fn sarif_policy_annotations_are_opt_in_and_schema_safe() {
    let fixture = fixture("corpus/SS-001");
    let base = [
        "scan",
        fixture.to_str().unwrap(),
        "--format",
        "sarif",
        "--fail-on",
        "none",
    ];

    let plain = run(&base);
    assert_eq!(plain.code, 0, "stderr: {}", plain.stderr);
    let plain: serde_json::Value = serde_json::from_str(&plain.stdout).unwrap();
    for result in plain["runs"][0]["results"].as_array().unwrap() {
        assert!(result["properties"].get("policyStatus").is_none());
        assert!(result["properties"].get("policyReason").is_none());
    }

    let mut args = base.to_vec();
    args.extend(["--sarif-policy", "high"]);
    let annotated = run(&args);
    assert_eq!(annotated.code, 0, "stderr: {}", annotated.stderr);
    let annotated: serde_json::Value = serde_json::from_str(&annotated.stdout).unwrap();
    let results = annotated["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for result in results {
        assert!(matches!(
            result["properties"]["policyStatus"].as_str(),
            Some("pass" | "fail" | "accepted" | "suppressed")
        ));
        assert!(!result["properties"]["policyReason"]
            .as_str()
            .unwrap()
            .is_empty());
    }
}

#[test]
fn sarif_policy_requires_the_sarif_format() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "json",
        "--sarif-policy",
        "high",
    ]);
    assert_eq!(out.code, 2, "stderr: {}", out.stderr);
    assert!(
        out.stderr
            .contains("--sarif-policy requires --format sarif"),
        "got: {}",
        out.stderr
    );
}

#[test]
fn scan_html_output_is_self_contained() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "html",
    ]);
    assert_eq!(out.code, 1, "stderr: {}", out.stderr);
    assert!(out.stdout.starts_with("<!DOCTYPE html>"));
    assert!(out.stdout.contains("<style>"));
    assert!(out.stdout.contains("SS-001"));
    assert!(out.stdout.contains("@media print"));
    assert!(out.stdout.contains("Policy status"));
    assert!(out.stdout.contains("Gate threshold"));
    assert!(!out.stdout.contains("<script"));
    assert!(!out.stdout.contains("<link"));
    assert!(!out.stdout.contains("@import"));
    assert!(!out.stdout.contains("url("));
}

#[test]
fn scan_missing_path_is_runtime_error() {
    let out = run(&["scan", "definitely/not/a/real/path/xyz"]);
    assert_eq!(out.code, 3);
}

#[test]
fn init_creates_then_refuses_to_overwrite() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-init-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let first = run(&["init", dir.to_str().unwrap()]);
    assert_eq!(first.code, 0);
    assert!(dir.join("soroban-scan.toml").exists());

    let second = run(&["init", dir.to_str().unwrap()]);
    assert_eq!(second.code, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn init_interactive_reads_scripted_answers_and_respects_force() {
    let dir = std::env::temp_dir().join(format!(
        "soroban-scan-cli-init-interactive-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let out = run_with_stdin(
        &["init", dir.to_str().unwrap(), "--interactive"],
        "medium\nstorage, authorization\nvendor/**, target/**\n",
    );
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);

    let config_path = dir.join("soroban-scan.toml");
    let text = std::fs::read_to_string(&config_path).unwrap();
    assert!(text.contains("min_severity = \"medium\""), "got: {text}");
    assert!(text.contains("\"storage\""), "got: {text}");
    assert!(text.contains("\"authorization\""), "got: {text}");
    assert!(text.contains("\"vendor/**\""), "got: {text}");
    assert!(text.contains("\"target/**\""), "got: {text}");

    let validate = run(&[
        "config",
        "validate",
        "--config",
        config_path.to_str().unwrap(),
    ]);
    assert_eq!(validate.code, 0, "stderr: {}", validate.stderr);

    let overwrite = run_with_stdin(
        &["init", dir.to_str().unwrap(), "--interactive", "--force"],
        "critical\n\nexamples/**\n",
    );
    assert_eq!(overwrite.code, 0, "stderr: {}", overwrite.stderr);
    let text = std::fs::read_to_string(&config_path).unwrap();
    assert!(text.contains("min_severity = \"critical\""), "got: {text}");
    assert!(text.contains("\"examples/**\""), "got: {text}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baseline_suppresses_existing_findings() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-bl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let baseline = dir.join("baseline.json");

    let write = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--write-baseline",
        baseline.to_str().unwrap(),
        "--quiet",
    ]);
    assert_eq!(write.code, 0);
    assert!(baseline.exists());

    // Known findings no longer fail the high gate.
    let known = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--fail-on",
        "high",
        "--quiet",
    ]);
    assert_eq!(known.code, 0);

    // new-only output is empty because everything is baselined.
    let new_only = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--new-only",
        "--fail-on",
        "none",
        "--quiet",
    ]);
    assert_eq!(new_only.code, 0);
    assert!(new_only.stdout.contains("0 finding(s)"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baseline_machine_reports_include_status() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-bl-json-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let baseline_path = dir.join("baseline.json");

    let write = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--write-baseline",
        baseline_path.to_str().unwrap(),
        "--quiet",
    ]);
    assert_eq!(write.code, 0);

    // Remove one accepted fingerprint so it is reported as new, and add an entry
    // that no longer appears in the scan so it is reported as resolved.
    let text = std::fs::read_to_string(&baseline_path).unwrap();
    let mut baseline: serde_json::Value = serde_json::from_str(&text).unwrap();
    let removed = baseline["findings"].as_array_mut().unwrap().remove(0);
    let removed_fingerprint = removed["fingerprint"].as_str().unwrap().to_string();
    baseline["findings"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "fingerprint": "resolved-entry",
            "rule_id": "SS-001",
            "file": "src/gone.rs",
            "severity": "high",
            "title": "Gone"
        }));
    std::fs::write(
        &baseline_path,
        serde_json::to_string_pretty(&baseline).unwrap(),
    )
    .unwrap();

    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--baseline",
        baseline_path.to_str().unwrap(),
        "--fail-on",
        "none",
        "--format",
        "json",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);

    let report: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(report["baseline"]["new"], 1);
    assert_eq!(report["baseline"]["resolved"], 1);
    assert_eq!(
        report["baseline"]["resolved_findings"][0]["fingerprint"],
        "resolved-entry"
    );
    let findings = report["findings"].as_array().unwrap();
    assert!(findings.iter().any(|finding| {
        finding["fingerprint"] == removed_fingerprint.as_str()
            && finding["baseline_status"] == "new"
    }));
    for finding in findings {
        assert!(
            matches!(
                finding["baseline_status"].as_str().unwrap(),
                "new" | "existing"
            ),
            "unexpected status in {finding}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oversized_baseline_is_rejected_before_reading() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-bl-big-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let baseline = dir.join("huge.json");

    // A sparse file: the size is reported by metadata without writing the data.
    let file = std::fs::File::create(&baseline).unwrap();
    file.set_len(soroban_scan_core::baseline::MAX_BASELINE_BYTES as u64 + 1)
        .unwrap();
    drop(file);

    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--fail-on",
        "none",
    ]);

    assert_eq!(out.code, 3, "stderr: {}", out.stderr);
    assert!(
        out.stderr.to_lowercase().contains("too large"),
        "got: {}",
        out.stderr
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn truncated_baseline_reports_actionable_runtime_error() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-bad-bl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let baseline = dir.join("truncated.json");
    std::fs::write(
        &baseline,
        "{\n  \"version\": 1,\n  \"tool\": \"soroban-scan\",\n  \
         \"tool_version\": \"0.2.0\",\n  \"findings\": [\n    {\"fingerprint\": \"abc\"",
    )
    .unwrap();

    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--fail-on",
        "none",
    ]);

    assert_eq!(out.code, 3, "stderr: {}", out.stderr);
    let stderr = out.stderr.to_lowercase();
    assert!(stderr.contains("truncated"), "got: {}", out.stderr);
    assert!(stderr.contains("truncated.json"), "got: {}", out.stderr);
    assert!(stderr.contains("line"), "got: {}", out.stderr);
    assert!(stderr.contains("column"), "got: {}", out.stderr);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baseline_from_clean_project_flags_all_findings_as_new() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-bl2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let baseline = dir.join("baseline.json");

    let write = run(&[
        "scan",
        fixture("projects/soroban-confirmed").to_str().unwrap(),
        "--write-baseline",
        baseline.to_str().unwrap(),
        "--quiet",
    ]);
    assert_eq!(write.code, 0);

    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--fail-on",
        "high",
        "--quiet",
    ]);
    assert_eq!(out.code, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baseline_unknown_rule_ids_emit_diagnostics() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-blstale-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let baseline = dir.join("baseline.json");
    std::fs::write(
        &baseline,
        r#"{
  "version": 1,
  "tool": "soroban-scan",
  "tool_version": "0.1.0",
  "findings": [
    {
      "fingerprint": "stale",
      "rule_id": "SS-999",
      "file": "src/lib.rs",
      "severity": "low",
      "title": "Old rule"
    }
  ]
}"#,
    )
    .unwrap();

    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    let messages: Vec<&str> = value["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|diagnostic| diagnostic["message"].as_str().unwrap())
        .collect();
    assert!(
        messages
            .iter()
            .any(|message| message.contains("SS-999") && message.contains("unknown rule id")),
        "got: {messages:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baseline_prune_removes_resolved_entries() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-blprune-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let baseline = dir.join("baseline.json");

    let write = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--write-baseline",
        baseline.to_str().unwrap(),
        "--quiet",
    ]);
    assert_eq!(write.code, 0, "stderr: {}", write.stderr);

    let text = std::fs::read_to_string(&baseline).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let before = value["findings"].as_array().unwrap().len();
    value["findings"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "fingerprint": "stale",
            "rule_id": "SS-001",
            "file": "src/lib.rs",
            "severity": "low",
            "title": "Resolved"
        }));
    std::fs::write(&baseline, serde_json::to_string_pretty(&value).unwrap()).unwrap();

    let prune = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--prune-baseline",
        baseline.to_str().unwrap(),
    ]);
    assert_eq!(prune.code, 0, "stderr: {}", prune.stderr);
    assert!(prune.stderr.contains("1 removed"), "got: {}", prune.stderr);

    let text = std::fs::read_to_string(&baseline).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let findings = value["findings"].as_array().unwrap();
    assert_eq!(findings.len(), before);
    assert!(!findings.iter().any(|entry| entry["fingerprint"] == "stale"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baseline_toml_round_trips_and_is_auto_detected() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-bltoml-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let baseline = dir.join("baseline.toml");

    let write = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--write-baseline",
        baseline.to_str().unwrap(),
        "--quiet",
    ]);
    assert_eq!(write.code, 0, "stderr: {}", write.stderr);
    let text = std::fs::read_to_string(&baseline).unwrap();
    assert!(
        text.contains("format = \"soroban-scan-baseline\""),
        "got: {text}"
    );

    let known = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--fail-on",
        "high",
        "--quiet",
    ]);
    assert_eq!(known.code, 0, "stderr: {}", known.stderr);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baseline_accepts_multiple_files() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-blmerge-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let first = dir.join("first.json");
    let second = dir.join("second.toml");

    let write_first = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--write-baseline",
        first.to_str().unwrap(),
        "--quiet",
    ]);
    assert_eq!(write_first.code, 0);
    let write_second = run(&[
        "scan",
        fixture("projects/soroban-confirmed").to_str().unwrap(),
        "--write-baseline",
        second.to_str().unwrap(),
        "--quiet",
    ]);
    assert_eq!(write_second.code, 0);

    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--baseline",
        first.to_str().unwrap(),
        "--baseline",
        second.to_str().unwrap(),
        "--fail-on",
        "high",
        "--quiet",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn files_from_scans_only_listed_files() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-ff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("changed.txt");
    std::fs::write(&list, "fixtures/corpus/SS-001/positive.rs\n").unwrap();

    let out = run(&[
        "scan",
        repo_root().to_str().unwrap(),
        "--files-from",
        list.to_str().unwrap(),
        "--quiet",
        "--fail-on",
        "high",
    ]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("positive.rs"));
    assert!(!out.stdout.contains("negative.rs"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rules_search_filters_results() {
    let out = run(&["rules", "--search", "ttl"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("SS-006"));
    assert!(!out.stdout.contains("SS-001"));
}

#[test]
fn rules_unknown_category_is_usage_error() {
    let out = run(&["rules", "--category", "nonsense"]);
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("unknown category"));
}

#[test]
fn guidance_is_offline_and_labeled() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--fail-on",
        "none",
        "--quiet",
        "--guidance",
    ]);
    assert_eq!(out.code, 0);
    assert!(out.stderr.contains("GUIDANCE (offline, rule-based)"));
    assert!(out.stderr.contains("deterministic findings"));
}

#[test]
fn guidance_request_budget_is_enforced_and_scan_completes() {
    let dir =
        std::env::temp_dir().join(format!("soroban-scan-cli-ai-budget-{}", std::process::id()));
    write_suppression_project(&dir, false);
    std::fs::write(
        dir.join("soroban-scan.toml"),
        "[ai]\nenabled = false\nmax_requests = 1\n",
    )
    .unwrap();

    let out = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--fail-on",
        "none",
        "--quiet",
        "--guidance",
    ]);

    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(
        out.stderr.contains("AI-001"),
        "missing budget diagnostic: {}",
        out.stderr
    );
    assert!(out.stderr.contains("budget exhausted"));
    // The summary was still produced; only later calls were skipped.
    assert!(out.stderr.contains("GUIDANCE"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn enabling_ai_without_a_provider_falls_back_to_offline_guidance() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-ai-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("ai.toml");
    std::fs::write(&config, "[ai]\nenabled = true\nprovider = \"openai\"\n").unwrap();

    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--fail-on",
        "none",
        "--quiet",
        "--guidance",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(out.stderr.contains("assistance is unavailable"));
    assert!(out.stderr.contains("GUIDANCE (offline, rule-based)"));
    assert!(out.stderr.contains("SS-001"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deterministic_scan_is_unchanged_by_ai_configuration() {
    // The fixture has findings, so the high gate fails with exit code 1.
    let baseline = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "high",
    ]);
    assert_eq!(baseline.code, 1, "stderr: {}", baseline.stderr);

    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-ai-off-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("ai.toml");
    std::fs::write(&config, "[ai]\nenabled = true\nprovider = \"openai\"\n").unwrap();

    // Enabling an unavailable provider must not alter findings or the exit code.
    let enabled = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "high",
    ]);
    assert_eq!(enabled.code, baseline.code, "stderr: {}", enabled.stderr);
    let baseline_json: serde_json::Value = serde_json::from_str(&baseline.stdout).unwrap();
    let enabled_json: serde_json::Value = serde_json::from_str(&enabled.stdout).unwrap();
    assert_eq!(enabled_json["findings"], baseline_json["findings"]);
    assert_eq!(
        enabled_json["stats"]["findings_raw"],
        baseline_json["stats"]["findings_raw"]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn files_from_rejects_path_traversal() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-ff2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("changed.txt");
    std::fs::write(&list, "../outside.rs\n").unwrap();

    let out = run(&[
        "scan",
        repo_root().to_str().unwrap(),
        "--files-from",
        list.to_str().unwrap(),
    ]);
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("escapes the scan root"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn files_from_rejects_absolute_and_escaping_entries_cross_platform() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-ff3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("changed.txt");

    let entries = [
        "/etc/passwd",
        "C:\\Windows\\System32\\config",
        "C:/Windows/System32/config",
        "C:relative-drive.rs",
        "\\\\server\\share\\outside.rs",
        "//server/share/outside.rs",
        "../outside.rs",
        "src/../../outside.rs",
        "..\\outside.rs",
    ];
    for entry in entries {
        std::fs::write(&list, format!("{entry}\n")).unwrap();
        let out = run(&[
            "scan",
            repo_root().to_str().unwrap(),
            "--files-from",
            list.to_str().unwrap(),
        ]);
        assert_eq!(out.code, 2, "entry {entry:?} should be rejected");
        assert!(
            out.stderr.contains("scan root"),
            "entry {entry:?} stderr: {}",
            out.stderr
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn changed_from_file_rejects_absolute_entries() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-cff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("changed.txt");
    std::fs::write(&list, "/etc/passwd\n").unwrap();

    let out = run(&[
        "scan",
        repo_root().to_str().unwrap(),
        "--changed-since",
        "HEAD",
        "--changed-from-file",
        list.to_str().unwrap(),
    ]);
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("scan root"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn files_from_accepts_valid_relative_entries() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-ff4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("changed.txt");
    std::fs::write(
        &list,
        "# comment\n\n./fixtures/corpus/SS-001/positive.rs\nfixtures/corpus/SS-001/positive.rs\n",
    )
    .unwrap();

    let out = run(&[
        "scan",
        repo_root().to_str().unwrap(),
        "--files-from",
        list.to_str().unwrap(),
        "--quiet",
        "--fail-on",
        "high",
    ]);
    assert_eq!(out.code, 1, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("positive.rs"));
    assert!(!out.stdout.contains("negative.rs"));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Writes a minimal Soroban project whose single entry point lacks
/// authorization. With `directive` set, an inline suppression comment sits above
/// the entry point.
fn write_suppression_project(dir: &std::path::Path, directive: bool) {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"vault\"\nversion = \"0.1.0\"\n\n[dependencies]\nsoroban-sdk = \"21.0.0\"\n",
    )
    .unwrap();

    let mut src = String::new();
    src.push_str("use soroban_sdk::{contractimpl, symbol_short, Address, Env};\n\n");
    src.push_str("#[contractimpl]\n");
    src.push_str("impl Vault {\n");
    if directive {
        src.push_str("    // soroban-scan: ignore SS-001 -- reviewed by the security team\n");
    }
    src.push_str("    pub fn set_admin(env: Env, new_admin: Address) {\n");
    src.push_str(
        "        env.storage().persistent().set(&symbol_short!(\"ADMIN\"), &new_admin);\n",
    );
    src.push_str("    }\n");
    src.push_str("}\n");
    std::fs::write(dir.join("src/lib.rs"), src).unwrap();
}

fn rule_ids(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["rule_id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn inline_suppressions_are_applied_and_reported() {
    let dir = std::env::temp_dir().join(format!(
        "soroban-scan-cli-suppression-{}",
        std::process::id()
    ));

    // Without a directive the finding is reported and fails the gate.
    write_suppression_project(&dir, false);
    let plain = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--format",
        "json",
        "--rule",
        "SS-001",
        "--fail-on",
        "high",
    ]);
    assert_eq!(plain.code, 1, "an unsuppressed SS-001 must fail the gate");
    let value: serde_json::Value = serde_json::from_str(&plain.stdout).unwrap();
    assert!(rule_ids(&value["findings"]).contains(&"SS-001".to_string()));
    assert_eq!(value["stats"]["findings_suppressed"], 0);

    // With the directive the finding leaves the gate but is still reported.
    write_suppression_project(&dir, true);
    let suppressed = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--format",
        "json",
        "--rule",
        "SS-001",
        "--fail-on",
        "high",
    ]);
    assert_eq!(
        suppressed.code, 0,
        "suppressed findings must not fail the gate: {}",
        suppressed.stdout
    );
    let value: serde_json::Value = serde_json::from_str(&suppressed.stdout).unwrap();
    assert_eq!(value["stats"]["suppressions_detected"], 1);
    assert_eq!(value["stats"]["findings_suppressed"], 1);
    assert!(!rule_ids(&value["findings"]).contains(&"SS-001".to_string()));
    assert_eq!(value["suppressed"][0]["rule_id"], "SS-001");
    assert_eq!(value["suppressed"][0]["suppression"]["file"], "src/lib.rs");
    assert_eq!(value["suppressed"][0]["suppression"]["rules"], "SS-001");
    assert_eq!(
        value["suppressed"][0]["suppression"]["reason"],
        "reviewed by the security team"
    );
    assert_eq!(value["suppressions"][0]["applied"], true);

    // The terminal report surfaces the count, the directive and the reason.
    let terminal = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--rule",
        "SS-001",
        "--fail-on",
        "high",
    ]);
    assert_eq!(terminal.code, 0);
    assert!(
        terminal.stdout.contains("1 suppressed finding(s)"),
        "{}",
        terminal.stdout
    );
    assert!(terminal.stdout.contains("reviewed by the security team"));

    // SARIF keeps the result and marks it as an in-source suppression.
    let sarif = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--format",
        "sarif",
        "--rule",
        "SS-001",
        "--fail-on",
        "high",
    ]);
    let value: serde_json::Value = serde_json::from_str(&sarif.stdout).unwrap();
    let results = value["runs"][0]["results"].as_array().unwrap();
    let marked = results
        .iter()
        .find(|result| result["ruleId"] == "SS-001")
        .expect("SS-001 result stays in SARIF");
    assert_eq!(marked["suppressions"][0]["kind"], "inSource");
    assert_eq!(marked["suppressions"][0]["status"], "accepted");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_redaction_hashes_selected_fields_and_keeps_identity() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-redact-{}", std::process::id()));
    write_suppression_project(&dir, true);

    let plain = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--format",
        "json",
        "--rule",
        "SS-001",
        "--fail-on",
        "none",
    ]);
    assert_eq!(plain.code, 0, "{}", plain.stderr);
    let plain: serde_json::Value = serde_json::from_str(&plain.stdout).unwrap();
    let plain_fingerprint = plain["suppressed"][0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();

    let redacted = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--format",
        "json",
        "--rule",
        "SS-001",
        "--fail-on",
        "none",
        "--redact",
        "finding.evidence",
        "--redact",
        "finding.location.file",
        "--redact",
        "suppression.reason",
        "--redact",
        "suppression.file",
    ]);
    assert_eq!(redacted.code, 0, "{}", redacted.stderr);
    let value: serde_json::Value = serde_json::from_str(&redacted.stdout).unwrap();

    let suppressed = &value["suppressed"][0];
    assert!(suppressed["evidence"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert!(suppressed["location"]["file"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert!(suppressed["suppression"]["reason"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert!(suppressed["suppression"]["file"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    // Identity is unchanged: rule, line and fingerprint survive redaction.
    assert_eq!(suppressed["rule_id"], "SS-001");
    assert_eq!(suppressed["fingerprint"], plain_fingerprint);
    assert_eq!(
        suppressed["location"]["line"],
        plain["suppressed"][0]["location"]["line"]
    );
    assert_eq!(suppressed["title"], plain["suppressed"][0]["title"]);

    let unknown = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--fail-on",
        "none",
        "--redact",
        "not.a.field",
    ]);
    assert_eq!(unknown.code, 2, "{}", unknown.stderr);
    assert!(unknown.stderr.contains("unknown redaction field"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn waivers_apply_until_their_expiry_and_report_ownership() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-waiver-{}", std::process::id()));
    write_suppression_project(&dir, false);
    let config = dir.join("waiver.toml");

    let scan = |extra: &[&str]| {
        let mut args = vec![
            "scan".to_string(),
            dir.to_string_lossy().into_owned(),
            "--config".to_string(),
            config.to_string_lossy().into_owned(),
            "--format".to_string(),
            "json".to_string(),
            "--rule".to_string(),
            "SS-001".to_string(),
        ];
        args.extend(extra.iter().map(|arg| arg.to_string()));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&refs)
    };

    // A future expiry keeps the waiver active and the owner visible.
    std::fs::write(
        &config,
        "[[waivers]]\npath = \"src/**\"\nrule = \"SS-001\"\nowner = \"security-team\"\n\
         reason = \"migration tracked in SEC-42\"\nexpires = \"2999-12-31\"\n",
    )
    .unwrap();
    let active = scan(&["--fail-on", "high"]);
    assert_eq!(active.code, 0, "{}", active.stderr);
    let value: serde_json::Value = serde_json::from_str(&active.stdout).unwrap();
    assert!(value["findings"].as_array().unwrap().is_empty());
    assert_eq!(value["waivers"][0]["owner"], "security-team");
    assert_eq!(value["waivers"][0]["expires"], "2999-12-31");
    assert_eq!(value["waivers"][0]["applied"], true);
    assert_eq!(value["waivers"][0]["expired"], false);
    assert_eq!(value["suppressed"][0]["suppression"]["source"], "waiver");

    // An expired waiver stops suppressing, is reported as an error, and fails
    // the run unless the gate is explicitly disabled.
    std::fs::write(
        &config,
        "[[waivers]]\npath = \"src/**\"\nrule = \"SS-001\"\nowner = \"security-team\"\n\
         reason = \"migration tracked in SEC-42\"\nexpires = \"2000-01-01\"\n",
    )
    .unwrap();
    let expired = scan(&["--fail-on", "high"]);
    assert_eq!(expired.code, 1, "{}", expired.stderr);
    let value: serde_json::Value = serde_json::from_str(&expired.stdout).unwrap();
    assert_eq!(value["findings"].as_array().unwrap().len(), 1);
    assert_eq!(value["waivers"][0]["expired"], true);
    assert_eq!(value["waivers"][0]["applied"], false);
    assert!(value["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diagnostic| diagnostic["code"] == "CONFIG-003" && diagnostic["level"] == "error"));

    let non_failing = scan(&["--fail-on", "none"]);
    assert_eq!(non_failing.code, 0, "{}", non_failing.stderr);
    assert!(non_failing.stdout.contains("CONFIG-003"));

    // A waiver without a reason is rejected as invalid configuration.
    std::fs::write(
        &config,
        "[[waivers]]\npath = \"src/**\"\nrule = \"SS-001\"\nowner = \"security-team\"\n\
         expires = \"2999-12-31\"\n",
    )
    .unwrap();
    let missing_reason = scan(&["--fail-on", "high"]);
    assert_eq!(missing_reason.code, 2, "{}", missing_reason.stderr);
    assert!(
        missing_reason.stderr.contains("reason"),
        "stderr: {}",
        missing_reason.stderr
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn category_filters_apply_to_scans() {
    let dir = std::env::temp_dir().join(format!(
        "soroban-scan-cli-categories-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    write_suppression_project(&dir, false);
    let config = dir.join("category-filter.toml");

    // Disabling `authorization` skips SS-001 even when the rule is requested.
    std::fs::write(
        &config,
        "[rules]\ndisabled_categories = [\"authorization\"]\n",
    )
    .unwrap();
    let disabled = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--format",
        "json",
        "--rule",
        "SS-001",
        "--fail-on",
        "none",
    ]);
    assert_eq!(disabled.code, 0, "{}", disabled.stderr);
    let value: serde_json::Value = serde_json::from_str(&disabled.stdout).unwrap();
    assert!(
        value["findings"].as_array().unwrap().is_empty(),
        "{}",
        disabled.stdout
    );

    // Selecting only `authorization` keeps the same rule active.
    std::fs::write(
        &config,
        "[rules]\nenabled_categories = [\"authorization\"]\n",
    )
    .unwrap();
    let enabled = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--format",
        "json",
        "--rule",
        "SS-001",
        "--fail-on",
        "none",
    ]);
    assert_eq!(enabled.code, 0, "{}", enabled.stderr);
    let value: serde_json::Value = serde_json::from_str(&enabled.stdout).unwrap();
    assert!(rule_ids(&value["findings"]).contains(&"SS-001".to_string()));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_validate_rejects_unknown_category() {
    let dir = std::env::temp_dir().join(format!(
        "soroban-scan-cli-bad-category-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("bad-category.toml");
    std::fs::write(&config, "[rules]\ndisabled_categories = [\"nonsense\"]\n").unwrap();

    let out = run(&["config", "validate", "--config", config.to_str().unwrap()]);
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(
        out.stderr.contains("unknown category"),
        "stderr: {}",
        out.stderr
    );
}

#[test]
fn exclude_tests_skips_cfg_test_items_and_test_directories() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-tests-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join("tests")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"tests-demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nsoroban-sdk = \"21.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        r#"
#[contractimpl]
impl C {
    pub fn vulnerable(env: Env) {
        env.storage().persistent().set(&Key::V, &1);
    }

    #[cfg(test)]
    pub fn test_only(env: Env) {
        env.storage().persistent().set(&Key::T, &1);
    }
}

#[cfg(test)]
mod tests {
    #[contractimpl]
    impl C {
        pub fn nested_test(env: Env) {
            env.storage().persistent().set(&Key::N, &1);
        }
    }
}
"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("tests/integration.rs"),
        r#"
#[contractimpl]
impl T {
    pub fn integration(env: Env) {
        env.storage().persistent().set(&Key::I, &1);
    }
}
"#,
    )
    .unwrap();

    let plain = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--rule",
        "SS-001",
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(plain.code, 0, "stderr: {}", plain.stderr);
    let value: serde_json::Value = serde_json::from_str(&plain.stdout).unwrap();
    assert_eq!(
        rule_ids(&value["findings"]).len(),
        2,
        "cfg(test) items are skipped by default, test directories are not: {}",
        plain.stdout
    );

    let included = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--rule",
        "SS-001",
        "--format",
        "json",
        "--fail-on",
        "none",
        "--include-cfg-test",
    ]);
    assert_eq!(included.code, 0, "stderr: {}", included.stderr);
    let value: serde_json::Value = serde_json::from_str(&included.stdout).unwrap();
    assert_eq!(
        rule_ids(&value["findings"]).len(),
        4,
        "--include-cfg-test must restore cfg(test) items: {}",
        included.stdout
    );

    let excluded = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--rule",
        "SS-001",
        "--format",
        "json",
        "--fail-on",
        "none",
        "--exclude-tests",
    ]);
    assert_eq!(excluded.code, 0, "stderr: {}", excluded.stderr);
    let value: serde_json::Value = serde_json::from_str(&excluded.stdout).unwrap();
    let findings = value["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        1,
        "only the non-test finding may remain: {}",
        excluded.stdout
    );
    assert!(findings[0]["location"]["file"]
        .as_str()
        .unwrap()
        .ends_with("src/lib.rs"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_config_ignores_discovered_configuration() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-noconf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    // A minimal project with an SS-001 finding plus a repository-provided
    // configuration that would hide it.
    write_suppression_project(&dir, false);
    let repo_config = dir.join("soroban-scan.toml");
    std::fs::write(&repo_config, "min_severity = \"critical\"\n").unwrap();

    // The discovered configuration filters the high-severity finding out.
    let discovered = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--format",
        "json",
        "--rule",
        "SS-001",
        "--fail-on",
        "high",
    ]);
    assert_eq!(discovered.code, 0, "{}", discovered.stdout);
    let value: serde_json::Value = serde_json::from_str(&discovered.stdout).unwrap();
    assert!(
        value["findings"].as_array().unwrap().is_empty(),
        "the repository configuration must be applied by default: {}",
        discovered.stdout
    );

    // --no-config ignores it: the finding is reported and fails the gate.
    let ignored = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--no-config",
        "--format",
        "json",
        "--rule",
        "SS-001",
        "--fail-on",
        "high",
    ]);
    assert_eq!(ignored.code, 1, "{}", ignored.stdout);
    let value: serde_json::Value = serde_json::from_str(&ignored.stdout).unwrap();
    assert!(rule_ids(&value["findings"]).contains(&"SS-001".to_string()));

    // It cannot be combined with --config.
    let both = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--no-config",
        "--config",
        repo_config.to_str().unwrap(),
    ]);
    assert_eq!(both.code, 2, "{}", both.stderr);
    assert!(both.stderr.contains("--no-config"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn findings_are_rendered_in_the_documented_order() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-order-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"ordering-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"20\"\n",
    )
    .unwrap();

    let address_a = format!("G{}B", "A".repeat(54));
    let address_b = format!("G{}C", "A".repeat(54));
    let address_c = format!("G{}D", "A".repeat(54));
    std::fs::write(
        dir.join("src/a.rs"),
        format!(
            "use soroban_sdk::contractimpl;\n\n#[contractimpl]\nimpl C {{\n    pub fn addrs() -> (&'static str, &'static str) {{ (\"{address_a}\", \"{address_b}\") }}\n}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("src/b.rs"),
        format!(
            "use soroban_sdk::contractimpl;\n\n#[contractimpl]\nimpl D {{\n    pub fn addr() -> &'static str {{ \"{address_c}\" }}\n}}\n"
        ),
    )
    .unwrap();

    let out = run_in(
        &dir,
        &[
            "scan",
            ".",
            "--format",
            "json",
            "--fail-on",
            "none",
            "--no-config",
        ],
    );
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);

    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    let ordered: Vec<(String, usize, Option<usize>, String)> = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["rule_id"] == "SS-007")
        .map(|finding| {
            (
                finding["location"]["file"].as_str().unwrap().to_string(),
                finding["location"]["line"].as_u64().unwrap() as usize,
                finding["location"]["column"].as_u64().map(|c| c as usize),
                finding["evidence"].as_str().unwrap().to_string(),
            )
        })
        .collect();

    assert_eq!(ordered.len(), 3, "findings: {ordered:?}");
    assert_eq!(ordered[0].0, "src/a.rs");
    assert_eq!(ordered[1].0, "src/a.rs");
    assert_eq!(ordered[2].0, "src/b.rs");
    // Same file and line: the column tie-break is ascending.
    assert_eq!(ordered[0].1, ordered[1].1);
    assert!(ordered[0].2.unwrap() < ordered[1].2.unwrap());
    assert!(ordered[0].3.contains(&address_a));
    assert!(ordered[1].3.contains(&address_b));
    assert!(ordered[2].3.contains(&address_c));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn json_report_records_the_effective_configuration() {
    let dir = std::env::temp_dir().join(format!(
        "soroban-scan-cli-effective-config-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("scan.toml");
    std::fs::write(
        &config,
        "[rules]\ndisabled = [\"SS-007\"]\nenabled = [\"SS-001\"]\nseverity_overrides = { SS-001 = \"critical\" }\nconfidence_overrides = { SS-001 = \"high\" }\n",
    )
    .unwrap();

    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--format",
        "json",
        "--min-severity",
        "medium",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);

    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    let effective = &value["effective_config"];
    assert_eq!(effective["min_severity"], "medium");
    assert_eq!(effective["min_confidence"], "low");
    assert_eq!(effective["rules"]["disabled"][0], "SS-007");
    assert_eq!(effective["rules"]["enabled"][0], "SS-001");
    assert_eq!(
        effective["rules"]["severity_overrides"]["SS-001"],
        "critical"
    );
    assert_eq!(effective["rules"]["confidence_overrides"]["SS-001"], "high");
    assert!(effective["ai"]["enabled"] == false);
    assert!(effective["ai"]["provider"].is_null());
    assert!(effective.get("environment").is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_color_never_emits_no_ansi_escapes() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--quiet",
        "--color",
        "never",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(!out.stdout.contains('\u{1b}'), "got: {:?}", out.stdout);
}

#[test]
fn scan_color_always_emits_ansi_for_terminal_format() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--quiet",
        "--color",
        "always",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.contains('\u{1b}'), "got: {:?}", out.stdout);
}

#[test]
fn scan_color_auto_is_plain_when_stdout_is_not_a_tty() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--quiet",
        "--color",
        "auto",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(!out.stdout.contains('\u{1b}'), "got: {:?}", out.stdout);
}

#[test]
fn scan_color_auto_respects_no_color() {
    let out = run_with_env(
        &[
            "scan",
            fixture("corpus/SS-001").to_str().unwrap(),
            "--quiet",
            "--color",
            "auto",
            "--fail-on",
            "none",
        ],
        &[("NO_COLOR", "1")],
    );
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(!out.stdout.contains('\u{1b}'), "got: {:?}", out.stdout);
}

#[test]
fn scan_machine_formats_never_contain_ansi_even_with_color_always() {
    for format in ["json", "sarif", "markdown", "html", "github"] {
        let out = run(&[
            "scan",
            fixture("corpus/SS-001").to_str().unwrap(),
            "--format",
            format,
            "--color",
            "always",
            "--fail-on",
            "none",
        ]);
        assert_eq!(out.code, 0, "format {format}: {}", out.stderr);
        assert!(
            !out.stdout.contains('\u{1b}'),
            "format {format} leaked ANSI: {:?}",
            out.stdout
        );
    }
}

#[test]
fn scan_json_includes_the_report_schema_version() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(
        value["schema_version"],
        soroban_scan_core::report::REPORT_SCHEMA_VERSION
    );
    assert_eq!(value["schema_version"], "1");
}

#[test]
fn max_findings_truncates_deterministically_without_changing_the_gate() {
    let corpus = fixture("corpus");
    let corpus = corpus.to_str().unwrap();

    let full = run(&[
        "scan",
        corpus,
        "--format",
        "json",
        "--fail-on",
        "none",
        "--no-config",
    ]);
    assert_eq!(full.code, 0, "stderr: {}", full.stderr);
    let full_value: serde_json::Value = serde_json::from_str(&full.stdout).unwrap();
    let total = full_value["findings"].as_array().unwrap().len();
    assert!(total > 2, "need several findings to truncate, got {total}");
    assert!(full_value.get("truncation").is_none());

    let limited = run(&[
        "scan",
        corpus,
        "--format",
        "json",
        "--fail-on",
        "none",
        "--max-findings",
        "2",
        "--no-config",
    ]);
    assert_eq!(limited.code, 0, "stderr: {}", limited.stderr);
    let limited_value: serde_json::Value = serde_json::from_str(&limited.stdout).unwrap();
    let findings = limited_value["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{}", limited.stdout);
    assert_eq!(limited_value["truncation"]["shown"], 2);
    assert_eq!(limited_value["truncation"]["total"], total);
    assert_eq!(limited_value["truncation"]["omitted"], total - 2);
    // Truncation keeps the first rows of the already-sorted report.
    for (shown, original) in findings
        .iter()
        .zip(full_value["findings"].as_array().unwrap())
    {
        assert_eq!(shown["fingerprint"], original["fingerprint"]);
    }

    // The gate considers every finding, even when none is displayed.
    let gated = run(&[
        "scan",
        corpus,
        "--max-findings",
        "0",
        "--quiet",
        "--no-config",
    ]);
    assert_eq!(
        gated.code, 1,
        "--max-findings must not change the exit gate: {}",
        gated.stdout
    );
    assert!(
        gated
            .stdout
            .contains(&format!("{total} more finding(s) not shown")),
        "the terminal report must state what it omitted: {}",
        gated.stdout
    );

    let markdown = run(&[
        "scan",
        corpus,
        "--format",
        "markdown",
        "--fail-on",
        "none",
        "--max-findings",
        "1",
        "--no-config",
    ]);
    assert!(
        markdown
            .stdout
            .contains(&format!("{} more finding(s)", total - 1)),
        "markdown must state what it omitted: {}",
        markdown.stdout
    );

    let github = run(&[
        "scan",
        corpus,
        "--format",
        "github",
        "--fail-on",
        "none",
        "--max-findings",
        "1",
        "--no-config",
    ]);
    assert!(
        github.stdout.contains("::notice::") && github.stdout.contains("more finding(s)"),
        "github output must state what it omitted: {}",
        github.stdout
    );
}

fn write_policy_project(dir: &Path, with_new_finding: bool) {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"policy-demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nsoroban-sdk = \"21.0.0\"\n",
    )
    .unwrap();

    let mut src = String::from(
        "use soroban_sdk::{contractimpl, symbol_short, Address, Env};\n\n#[contractimpl]\nimpl Vault {\n",
    );
    src.push_str("    pub fn set_admin(env: Env, admin: Address) {\n");
    src.push_str("        env.storage().persistent().set(&symbol_short!(\"ADMIN\"), &admin);\n");
    src.push_str("    }\n");
    if with_new_finding {
        src.push_str("    pub fn set_owner(env: Env, owner: Address) {\n");
        src.push_str(
            "        env.storage().persistent().set(&symbol_short!(\"OWNER\"), &owner);\n",
        );
        src.push_str("    }\n");
    }
    src.push_str("}\n");
    std::fs::write(dir.join("src/lib.rs"), src).unwrap();
}

fn run_policy_scan(dir: &Path, extra: &[&str]) -> Output {
    let mut args = vec![
        "scan".to_string(),
        dir.to_string_lossy().into_owned(),
        "--format".to_string(),
        "json".to_string(),
        "--rule".to_string(),
        "SS-001".to_string(),
        "--no-config".to_string(),
    ];
    args.extend(extra.iter().map(|arg| arg.to_string()));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run(&refs)
}

fn reported_findings(out: &Output) -> usize {
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    value["findings"].as_array().unwrap().len()
}

#[test]
fn baseline_new_only_fail_on_policy_matrix() {
    let root = std::env::temp_dir().join(format!(
        "soroban-scan-cli-policy-matrix-{}",
        std::process::id()
    ));
    let dir = root.join("project");
    let baseline = root.join("baseline.json");
    std::fs::create_dir_all(&root).unwrap();
    write_policy_project(&dir, false);

    let write = run_policy_scan(
        &dir,
        &[
            "--write-baseline",
            baseline.to_str().unwrap(),
            "--fail-on",
            "none",
        ],
    );
    assert_eq!(write.code, 0, "stderr: {}", write.stderr);

    // The baseline has one known high finding. Without new findings, the gate
    // ignores it even though the report still lists it.
    let known = run_policy_scan(
        &dir,
        &[
            "--baseline",
            baseline.to_str().unwrap(),
            "--fail-on",
            "high",
        ],
    );
    assert_eq!(
        known.code, 0,
        "known findings must not fail: {}",
        known.stdout
    );
    assert_eq!(reported_findings(&known), 1);

    let known_new_only = run_policy_scan(
        &dir,
        &[
            "--baseline",
            baseline.to_str().unwrap(),
            "--new-only",
            "--fail-on",
            "high",
        ],
    );
    assert_eq!(known_new_only.code, 0);
    assert_eq!(reported_findings(&known_new_only), 0);

    // Without a baseline, every finding is gated and --new-only is a usage error.
    let no_baseline_high = run_policy_scan(&dir, &["--fail-on", "high"]);
    assert_eq!(no_baseline_high.code, 1);
    assert_eq!(reported_findings(&no_baseline_high), 1);

    let no_baseline_new_only = run_policy_scan(&dir, &["--new-only", "--fail-on", "high"]);
    assert_eq!(no_baseline_new_only.code, 2);

    // Add a second high finding that is not in the baseline.
    write_policy_project(&dir, true);

    let cases: &[(&[&str], i32, usize)] = &[
        // Known + new are reported; only the new one is gated.
        (&["--baseline", "BASE", "--fail-on", "high"], 1, 2),
        // --new-only changes the report but not the gate.
        (
            &["--baseline", "BASE", "--new-only", "--fail-on", "high"],
            1,
            1,
        ),
        // A higher threshold ignores both high findings, known or new.
        (&["--baseline", "BASE", "--fail-on", "critical"], 0, 2),
        (
            &["--baseline", "BASE", "--new-only", "--fail-on", "critical"],
            0,
            1,
        ),
        // --fail-on none always exits successfully.
        (&["--baseline", "BASE", "--fail-on", "none"], 0, 2),
        (
            &["--baseline", "BASE", "--new-only", "--fail-on", "none"],
            0,
            1,
        ),
        // --incremental only suppresses resolved reporting; the gate is unchanged.
        (
            &["--baseline", "BASE", "--incremental", "--fail-on", "high"],
            1,
            2,
        ),
    ];

    let baseline = baseline.to_str().unwrap();
    for (extra, expected_code, expected_findings) in cases {
        let resolved: Vec<&str> = extra
            .iter()
            .map(|arg| if *arg == "BASE" { baseline } else { *arg })
            .collect();
        let out = run_policy_scan(&dir, &resolved);
        assert_eq!(
            out.code, *expected_code,
            "args {resolved:?} produced the wrong exit code: {}",
            out.stdout
        );
        assert_eq!(
            reported_findings(&out),
            *expected_findings,
            "args {resolved:?} reported the wrong number of findings: {}",
            out.stdout
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn scan_github_format_emits_one_annotation_per_finding() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "github",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(!out.stdout.is_empty(), "expected annotation output");
    for line in out.stdout.lines() {
        assert!(
            line.starts_with("::error ")
                || line.starts_with("::warning ")
                || line.starts_with("::notice "),
            "unexpected annotation: {line:?}"
        );
        assert!(line.contains("file="), "{line}");
        assert!(line.contains("line="), "{line}");
        assert!(line.contains("title="), "{line}");
    }
}

#[test]
fn structured_logging_writes_to_stderr_and_leaves_stdout_clean() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "json",
        "--no-config",
        "--log-level",
        "info",
    ]);

    assert!(
        serde_json::from_str::<serde_json::Value>(&out.stdout).is_ok(),
        "stdout was not valid JSON: {}",
        out.stdout
    );
    assert!(
        out.stderr.contains("\"event\":\"scan.start\""),
        "stderr: {}",
        out.stderr
    );
    assert!(
        out.stderr.contains("\"event\":\"scan.complete\""),
        "stderr: {}",
        out.stderr
    );
    assert!(
        !out.stderr.contains("require_auth"),
        "stderr: {}",
        out.stderr
    );
}

#[test]
fn structured_logging_is_off_by_default() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "json",
        "--no-config",
    ]);

    assert!(
        !out.stderr.contains("\"event\":\"scan.start\""),
        "stderr: {}",
        out.stderr
    );
    assert!(
        !out.stderr.contains("\"event\":\"scan.complete\""),
        "stderr: {}",
        out.stderr
    );
}

#[test]
fn json_report_matches_the_published_schema() {
    let out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--format",
        "json",
        "--no-config",
        "--fail-on",
        "none",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);

    let report: serde_json::Value =
        serde_json::from_str(&out.stdout).expect("report must be valid JSON");
    let schema_text =
        std::fs::read_to_string(repo_root().join("docs/integration/report.schema.json"))
            .expect("published schema must exist");
    let schema: serde_json::Value =
        serde_json::from_str(&schema_text).expect("schema must be valid JSON");

    let validator = jsonschema::validator_for(&schema).expect("schema must compile");
    let errors: Vec<String> = validator
        .iter_errors(&report)
        .map(|error| error.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "report does not match schema: {errors:#?}"
    );
}

#[test]
fn completions_emit_a_script_naming_the_binary_for_each_shell() {
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = run(&["completions", shell]);
        assert_eq!(out.code, 0, "{shell}: {}", out.stderr);
        assert!(!out.stdout.trim().is_empty(), "{shell}: empty output");
        assert!(
            out.stdout.contains("soroban-scan"),
            "{shell}: script must contain the binary name"
        );
    }
}

#[test]
fn completions_command_is_hidden_from_help() {
    let out = run(&["--help"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(!out.stdout.contains("completions"), "{}", out.stdout);
}

#[test]
fn completions_rejects_an_unknown_shell() {
    let out = run(&["completions", "tcsh"]);
    assert_eq!(out.code, 2, "{}", out.stderr);
}

#[test]
fn artifact_name_uses_the_documented_scheme() {
    let out = run(&[
        "artifact-name",
        "--project",
        "Vault Contract",
        "--commit",
        "ABCDEF12345678",
        "--timestamp",
        "2024-03-01T10:20:30Z",
    ]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(
        out.stdout.trim(),
        "vault-contract-abcdef1-20240301T102030Z.json"
    );

    let sarif = run(&[
        "artifact-name",
        "--project",
        "vault",
        "--commit",
        "abcdef12345678",
        "--timestamp",
        "2024-03-01T10:20:30Z",
        "--format",
        "sarif",
    ]);
    assert_eq!(sarif.code, 0, "{}", sarif.stderr);
    assert_eq!(sarif.stdout.trim(), "vault-abcdef1-20240301T102030Z.sarif");

    let sanitized = run(&[
        "artifact-name",
        "--project",
        "../../etc/passwd",
        "--commit",
        "abcdef12345678",
        "--timestamp",
        "2024-03-01T10:20:30Z",
    ]);
    assert_eq!(sanitized.code, 0, "{}", sanitized.stderr);
    assert!(!sanitized.stdout.contains('/'), "{}", sanitized.stdout);
    assert!(sanitized.stdout.starts_with("etc-passwd-"));

    let invalid = run(&["artifact-name", "--project", "vault", "--commit", "not-hex"]);
    assert_eq!(invalid.code, 2, "{}", invalid.stderr);
    assert!(
        invalid.stderr.contains("commit must be"),
        "{}",
        invalid.stderr
    );
}

#[test]
fn artifact_name_accepts_every_documented_format() {
    for (format, extension) in [
        ("json", "json"),
        ("sarif", "sarif"),
        ("html", "html"),
        ("md", "md"),
        ("txt", "txt"),
        ("xml", "xml"),
    ] {
        let out = run(&[
            "artifact-name",
            "--project",
            "vault",
            "--commit",
            "abcdef12345678",
            "--timestamp",
            "2024-03-01T10:20:30Z",
            "--format",
            format,
        ]);
        assert_eq!(out.code, 0, "{format}: {}", out.stderr);
        assert_eq!(
            out.stdout.trim(),
            format!("vault-abcdef1-20240301T102030Z.{extension}"),
            "format {format}"
        );
    }
}

#[test]
fn artifact_name_help_lists_only_documented_formats() {
    let out = run(&["artifact-name", "--help"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    for format in ["json", "sarif", "html", "md", "txt", "xml"] {
        assert!(
            out.stdout.contains(format),
            "help must document format `{format}`: {}",
            out.stdout
        );
    }
    for hidden in ["markdown", "github"] {
        assert!(
            !out.stdout.contains(hidden),
            "help must not advertise legacy format `{hidden}`: {}",
            out.stdout
        );
    }
}

#[test]
fn compare_reports_counts_and_lists_findings() {
    let before = fixture("reports/comparison-before.json");
    let after = fixture("reports/comparison-after.json");
    let out = run(&["compare", before.to_str().unwrap(), after.to_str().unwrap()]);

    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(
        out.stdout
            .contains("Unchanged: 1  New: 1  Fixed: 2  Renamed: 1"),
        "got: {}",
        out.stdout
    );
    assert!(out.stdout.contains("New findings (1)"));
    assert!(out.stdout.contains("Fixed findings (2)"));
    assert!(out.stdout.contains("Renamed findings (1)"));
    // Unmatched entries include the findings themselves, not only counts.
    assert!(out.stdout.contains("src/storage.rs"));
    assert!(out.stdout.contains("src/admin.rs"));
    assert!(out.stdout.contains("fingerprint:"));
}

#[test]
fn compare_json_output_is_machine_readable() {
    let before = fixture("reports/comparison-before.json");
    let after = fixture("reports/comparison-after.json");
    let out = run(&[
        "compare",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--format",
        "json",
    ]);

    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(value["summary"]["unchanged"], 1);
    assert_eq!(value["summary"]["new"], 1);
    assert_eq!(value["summary"]["fixed"], 2);
    assert_eq!(value["summary"]["renamed"], 1);
    assert!(value["renamed"][0]["before"]["fingerprint"].is_string());
}

#[test]
fn compare_rejects_a_malformed_report() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-compare-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let before = fixture("reports/comparison-before.json");
    let bad = dir.join("bad.json");
    std::fs::write(&bad, "{\"schema_version\":\"1\"}").unwrap();

    let out = run(&["compare", before.to_str().unwrap(), bad.to_str().unwrap()]);
    assert_eq!(out.code, 3, "stderr: {}", out.stderr);
    assert!(out.stderr.contains("invalid report"), "got: {}", out.stderr);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dashboard_renders_multiple_reports_without_source_text() {
    let first = fixture("reports/trend-run-1.json");
    let second = fixture("reports/trend-run-2.json");
    let third = fixture("reports/trend-run-3.json");
    let out = run(&[
        "dashboard",
        first.to_str().unwrap(),
        second.to_str().unwrap(),
        third.to_str().unwrap(),
    ]);

    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.starts_with("<!DOCTYPE html>"));
    assert!(out.stdout.contains("<table>"));
    assert!(out.stdout.contains("trend-run-1.json"));
    assert!(out.stdout.contains("trend-run-3.json"));
    assert!(out.stdout.contains("—"));
    assert!(!out.stdout.contains("<script"));
    assert!(!out.stdout.contains("<link"));
    assert!(!out.stdout.contains("EVIDENCE_MARKER"));
}

#[test]
fn dashboard_rejects_a_malformed_report() {
    let dir =
        std::env::temp_dir().join(format!("soroban-scan-cli-dashboard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let good = fixture("reports/trend-run-1.json");
    let bad = dir.join("bad.json");
    std::fs::write(&bad, "not json").unwrap();

    let out = run(&["dashboard", good.to_str().unwrap(), bad.to_str().unwrap()]);
    assert_eq!(out.code, 3, "stderr: {}", out.stderr);
    assert!(out.stderr.contains("invalid report"), "got: {}", out.stderr);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_accepts_allow_unsigned_packs_flag() {
    let target = fixture("corpus/SS-001");
    let out = run(&[
        "scan",
        target.to_str().unwrap(),
        "--fail-on",
        "none",
        "--allow-unsigned-packs",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
}

#[test]
fn fingerprint_strategy_changes_fingerprints() {
    let target = fixture("corpus/SS-032/positive.rs");
    let default = run(&[
        "scan",
        target.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(default.code, 0, "stderr: {}", default.stderr);
    let default: serde_json::Value = serde_json::from_str(&default.stdout).unwrap();
    let default_findings = default["findings"].as_array().unwrap();
    assert!(!default_findings.is_empty());
    let default_fingerprint = default_findings[0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();

    let path_independent = run(&[
        "scan",
        target.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
        "--fingerprint-strategy",
        "path-independent",
    ]);
    assert_eq!(
        path_independent.code, 0,
        "stderr: {}",
        path_independent.stderr
    );
    let path_independent: serde_json::Value =
        serde_json::from_str(&path_independent.stdout).unwrap();
    let path_independent_fingerprint = path_independent["findings"][0]["fingerprint"]
        .as_str()
        .unwrap();
    assert_ne!(default_fingerprint, path_independent_fingerprint);
    assert_eq!(
        default_findings[0]["rule_id"],
        path_independent["findings"][0]["rule_id"]
    );

    let invalid = run(&[
        "scan",
        target.to_str().unwrap(),
        "--fingerprint-strategy",
        "nope",
        "--fail-on",
        "none",
    ]);
    assert_eq!(invalid.code, 2, "stderr: {}", invalid.stderr);
    assert!(invalid.stderr.contains("unknown fingerprint strategy"));
}

#[test]
fn policy_file_applies_thresholds_and_reports_effective_policy() {
    let policy = std::env::temp_dir().join(format!("soroban-policy-{}.toml", std::process::id()));
    std::fs::write(
        &policy,
        "schema_version = 1\nfail_on = \"critical\"\nmin_severity = \"high\"\n",
    )
    .unwrap();
    let target = fixture("corpus/SS-016");
    let policy_arg = policy.to_str().unwrap();

    let out = run(&[
        "scan",
        target.to_str().unwrap(),
        "--policy-file",
        policy_arg,
        "--fail-on",
        "none",
        "--format",
        "json",
    ]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(
        out.stderr
            .contains("effective policy: fail_on=none min_severity=high"),
        "stderr: {}",
        out.stderr
    );
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    let filtered = value["findings"].as_array().unwrap();
    assert!(
        filtered
            .iter()
            .all(|finding| { matches!(finding["severity"].as_str(), Some("high" | "critical")) }),
        "policy min_severity should filter findings below high: {filtered:?}"
    );

    let overridden = run(&[
        "scan",
        target.to_str().unwrap(),
        "--policy-file",
        policy_arg,
        "--min-severity",
        "info",
        "--fail-on",
        "none",
        "--format",
        "json",
    ]);
    assert!(
        overridden.stderr.contains("min_severity=info"),
        "explicit flag should override the policy: {}",
        overridden.stderr
    );
    let value: serde_json::Value = serde_json::from_str(&overridden.stdout).unwrap();
    assert!(
        value["findings"].as_array().unwrap().len() > filtered.len(),
        "explicit min_severity=info should restore lower-severity findings"
    );

    let invalid = std::env::temp_dir().join(format!(
        "soroban-policy-invalid-{}.toml",
        std::process::id()
    ));
    std::fs::write(&invalid, "schema_version = 1\nmystery = true\n").unwrap();
    let error = run(&[
        "scan",
        target.to_str().unwrap(),
        "--policy-file",
        invalid.to_str().unwrap(),
    ]);
    assert_eq!(error.code, 2, "stderr: {}", error.stderr);
    assert!(error.stderr.contains("invalid policy"));

    std::fs::remove_file(policy).ok();
    std::fs::remove_file(invalid).ok();
}

#[test]
fn policy_fail_on_matches_library_apply_for_none_and_severity() {
    let cases = [
        ("none", None, "none", 0),
        (
            "high",
            Some(soroban_scan_core::severity::Severity::High),
            "high",
            1,
        ),
    ];
    for (fail_on, expected, label, expected_code) in cases {
        let policy_path = std::env::temp_dir().join(format!(
            "soroban-policy-fail-on-{}-{fail_on}.toml",
            std::process::id()
        ));
        std::fs::write(
            &policy_path,
            format!("schema_version = 1\nfail_on = \"{fail_on}\"\n"),
        )
        .unwrap();

        let document = soroban_scan_core::policy::PolicyDocument::load(&policy_path).unwrap();
        let mut config = soroban_scan_core::config::ScanConfig::default();
        let resolved = document.apply(&mut config).unwrap();
        assert_eq!(resolved, expected, "library threshold for {fail_on}");
        assert_eq!(config.fail_on, expected, "config threshold for {fail_on}");

        let policy_arg = policy_path.to_str().unwrap();
        let out = run(&[
            "scan",
            fixture("corpus/SS-001").to_str().unwrap(),
            "--no-config",
            "--policy-file",
            policy_arg,
            "--format",
            "json",
        ]);
        assert_eq!(out.code, expected_code, "stderr: {}", out.stderr);
        assert!(
            out.stderr
                .contains(&format!("effective policy: fail_on={label}")),
            "stderr: {}",
            out.stderr
        );
        let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(value["effective_config"]["fail_on"], label);
        std::fs::remove_file(policy_path).ok();
    }
}

#[test]
fn changed_since_scans_only_changed_rust_files() {
    let dir = std::env::temp_dir().join(format!("soroban-scan-changed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).expect("src");
    let root = dir.as_path();
    std::fs::write(root.join("src/unchanged.rs"), "pub fn unchanged() {}\n").expect("write");
    std::fs::write(root.join("src/changed.rs"), "pub fn changed() {}\n").expect("write");

    let run_git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .status()
            .expect("git is available");
        assert!(status.success());
    };
    run_git(&["init", "-q"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-qm", "base"]);
    std::fs::write(
        root.join("src/changed.rs"),
        "pub fn changed() { let _ = 1; }\n",
    )
    .expect("modify");

    let list = root.join("changed.txt");
    std::fs::write(&list, "src/changed.rs\n").expect("write list");
    let output = run(&[
        "scan",
        root.to_str().unwrap(),
        "--changed-since",
        "HEAD",
        "--changed-from-file",
        list.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "none",
    ]);
    assert_eq!(output.code, 0, "stderr: {}", output.stderr);
    let value: ::serde_json::Value = ::serde_json::from_str(&output.stdout).expect("json report");
    assert_eq!(value["stats"]["files_analyzed"], 1);
}

#[test]
fn changed_since_conflicts_with_changed_files() {
    let out = run(&[
        "scan",
        ".",
        "--changed-since",
        "HEAD",
        "--changed-files",
        "changed.txt",
    ]);
    assert_eq!(out.code, 2, "stderr: {}", out.stderr);
    assert!(
        out.stderr.contains("cannot be used with"),
        "stderr: {}",
        out.stderr
    );
}

#[test]
fn changed_since_conflicts_with_project_filters() {
    for flag in ["--include-project", "--exclude-project"] {
        let out = run(&["scan", ".", "--changed-since", "HEAD", flag, "contracts/*"]);
        assert_eq!(out.code, 2, "{flag}: {}", out.stderr);
        assert!(
            out.stderr.contains("cannot be used with"),
            "{flag}: {}",
            out.stderr
        );
    }
}

#[test]
fn changed_since_conflicts_with_stdin_filename() {
    let out = run_with_stdin(
        &[
            "scan",
            "--stdin-filename",
            "src/lib.rs",
            "--changed-since",
            "definitely-not-a-ref",
            "--quiet",
        ],
        "fn f() {}",
    );
    assert_eq!(out.code, 2, "stderr: {}", out.stderr);
    assert!(
        out.stderr.contains("cannot be used with"),
        "stderr: {}",
        out.stderr
    );
    assert!(
        !out.stderr.contains("git"),
        "stdin mode must not invoke git: {}",
        out.stderr
    );
}

#[test]
fn openapi_generates_and_checks_published_contract() {
    let out = run(&["openapi"]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);

    let doc: serde_json::Value =
        serde_json::from_str(&out.stdout).expect("openapi output must be valid JSON");
    assert_eq!(doc["openapi"], "3.1.0");
    assert!(doc["paths"].get("/v1/scans").is_some());
    assert!(doc["paths"].get("/v1/jobs/{id}").is_some());
    assert!(doc["paths"].get("/v1/health").is_none());
    assert!(doc["paths"].get("/v1/scan").is_none());
    assert!(doc["paths"].get("/v1/jobs").is_none());
    assert!(doc["paths"].get("/v1/rules").is_none());
    assert!(doc["paths"].get("/internal/metrics").is_none());

    let published = repo_root().join("docs/integration/openapi.json");
    let check = run(&["openapi", "--check", published.to_str().unwrap()]);
    assert_eq!(check.code, 0, "stderr: {}", check.stderr);

    let dir = std::env::temp_dir().join(format!("soroban-scan-cli-openapi-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let generated_file = dir.join("openapi.json");
    let write = run(&["openapi", "--output", generated_file.to_str().unwrap()]);
    assert_eq!(write.code, 0, "stderr: {}", write.stderr);
    let check_written = run(&["openapi", "--check", generated_file.to_str().unwrap()]);
    assert_eq!(check_written.code, 0, "stderr: {}", check_written.stderr);

    // A drifted document or one containing an internal route must fail --check.
    let mut drifted = doc;
    drifted["info"]["title"] = serde_json::json!("Drifted Title");
    let drifted_file = dir.join("drifted.json");
    std::fs::write(
        &drifted_file,
        serde_json::to_string_pretty(&drifted).unwrap(),
    )
    .unwrap();
    let check_drifted = run(&["openapi", "--check", drifted_file.to_str().unwrap()]);
    assert_eq!(check_drifted.code, 3, "stderr: {}", check_drifted.stderr);
    assert!(
        check_drifted.stderr.contains("drifted"),
        "got: {}",
        check_drifted.stderr
    );

    let _ = std::fs::remove_dir_all(&dir);
}

struct TestDir(std::path::PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl TestDir {
    fn new(name: &str) -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "soroban-scan-cli-sync-{name}-{}-{count}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

#[test]
fn baseline_push_and_pull_cli_round_trip() {
    let temp = TestDir::new("roundtrip");
    let store_dir = temp.path().join("store");
    let baseline_file = temp.path().join("baseline.json");
    let pulled_file = temp.path().join("pulled.json");

    // 1. Generate a real baseline from corpus fixture
    let scan_out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--write-baseline",
        baseline_file.to_str().unwrap(),
        "--fail-on",
        "none",
    ]);
    assert_eq!(scan_out.code, 0, "stderr: {}", scan_out.stderr);
    assert!(baseline_file.exists());

    // 2. Push to directory-backed store
    let push_out = run(&[
        "baseline",
        "push",
        "--key",
        "ss001-baseline",
        "--file",
        baseline_file.to_str().unwrap(),
        "--store-dir",
        store_dir.to_str().unwrap(),
    ]);
    assert_eq!(push_out.code, 0, "stderr: {}", push_out.stderr);
    assert!(push_out.stdout.contains("pushed baseline `ss001-baseline`"));

    // 3. Pull from store
    let pull_out = run(&[
        "baseline",
        "pull",
        "--key",
        "ss001-baseline",
        "--output",
        pulled_file.to_str().unwrap(),
        "--store-dir",
        store_dir.to_str().unwrap(),
    ]);
    assert_eq!(pull_out.code, 0, "stderr: {}", pull_out.stderr);
    assert!(pull_out.stdout.contains("pulled baseline `ss001-baseline`"));
    assert!(pulled_file.exists());

    let original = std::fs::read_to_string(&baseline_file).unwrap();
    let pulled = std::fs::read_to_string(&pulled_file).unwrap();
    assert_eq!(original, pulled);
}

#[test]
fn baseline_cli_rejects_invalid_keys() {
    let temp = TestDir::new("invalid-keys");
    let store_dir = temp.path().join("store");
    let baseline_file = temp.path().join("baseline.json");
    std::fs::write(&baseline_file, "{}").unwrap();

    let invalid_keys = ["bad/key", "../escape", "", "bad:key", "has spaces"];
    for key in invalid_keys {
        let push_out = run(&[
            "baseline",
            "push",
            "--key",
            key,
            "--file",
            baseline_file.to_str().unwrap(),
            "--store-dir",
            store_dir.to_str().unwrap(),
        ]);
        assert_eq!(
            push_out.code, 2,
            "key `{key}` should be rejected with usage error: {}",
            push_out.stderr
        );
        assert!(push_out.stderr.contains("invalid baseline key"));

        let pull_out = run(&[
            "baseline",
            "pull",
            "--key",
            key,
            "--output",
            temp.path().join("out.json").to_str().unwrap(),
            "--store-dir",
            store_dir.to_str().unwrap(),
        ]);
        assert_eq!(
            pull_out.code, 2,
            "key `{key}` should be rejected on pull with usage error: {}",
            pull_out.stderr
        );
    }
}

#[test]
fn baseline_cli_overwrite_protection() {
    let temp = TestDir::new("overwrite");
    let store_dir = temp.path().join("store");
    let baseline_file = temp.path().join("baseline.json");

    let scan_out = run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--write-baseline",
        baseline_file.to_str().unwrap(),
        "--fail-on",
        "none",
    ]);
    assert_eq!(scan_out.code, 0);

    // Initial push with revision 10
    let out1 = run(&[
        "baseline",
        "push",
        "--key",
        "rev-test",
        "--file",
        baseline_file.to_str().unwrap(),
        "--store-dir",
        store_dir.to_str().unwrap(),
        "--revision",
        "10",
    ]);
    assert_eq!(out1.code, 0);

    // Attempt push with lower revision 5 without force -> refused
    let out2 = run(&[
        "baseline",
        "push",
        "--key",
        "rev-test",
        "--file",
        baseline_file.to_str().unwrap(),
        "--store-dir",
        store_dir.to_str().unwrap(),
        "--revision",
        "5",
    ]);
    assert_eq!(out2.code, 3, "stderr: {}", out2.stderr);
    assert!(out2
        .stderr
        .contains("refusing to overwrite newer remote baseline"));

    // Overwrite with force -> allowed
    let out3 = run(&[
        "baseline",
        "push",
        "--key",
        "rev-test",
        "--file",
        baseline_file.to_str().unwrap(),
        "--store-dir",
        store_dir.to_str().unwrap(),
        "--revision",
        "5",
        "--force",
    ]);
    assert_eq!(out3.code, 0, "stderr: {}", out3.stderr);
}

#[test]
fn baseline_cli_pull_missing_reported_distinctly() {
    let temp = TestDir::new("missing");
    let store_dir = temp.path().join("store");
    let pulled_file = temp.path().join("pulled.json");

    let pull_out = run(&[
        "baseline",
        "pull",
        "--key",
        "missing-artifact-key",
        "--output",
        pulled_file.to_str().unwrap(),
        "--store-dir",
        store_dir.to_str().unwrap(),
    ]);
    assert_eq!(
        pull_out.code, 0,
        "missing baseline must exit 0, stderr: {}",
        pull_out.stderr
    );
    assert!(pull_out.stderr.contains("notice: no baseline found"));
    assert!(!pulled_file.exists());
}

#[test]
fn baseline_cli_tampered_envelope_rejected() {
    let temp = TestDir::new("tampered");
    let store_dir = temp.path().join("store");
    let baseline_file = temp.path().join("baseline.json");
    let pulled_file = temp.path().join("pulled.json");

    run(&[
        "scan",
        fixture("corpus/SS-001").to_str().unwrap(),
        "--write-baseline",
        baseline_file.to_str().unwrap(),
        "--fail-on",
        "none",
    ]);

    run(&[
        "baseline",
        "push",
        "--key",
        "tamper-test",
        "--file",
        baseline_file.to_str().unwrap(),
        "--store-dir",
        store_dir.to_str().unwrap(),
    ]);

    // Corrupt the stored envelope payload
    let envelope_path = store_dir.join("tamper-test.json");
    assert!(envelope_path.exists());
    let mut value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&envelope_path).unwrap()).unwrap();
    value["payload"] = serde_json::json!("{\"corrupted\": true}");
    std::fs::write(
        &envelope_path,
        serde_json::to_string_pretty(&value).unwrap(),
    )
    .unwrap();

    let pull_out = run(&[
        "baseline",
        "pull",
        "--key",
        "tamper-test",
        "--output",
        pulled_file.to_str().unwrap(),
        "--store-dir",
        store_dir.to_str().unwrap(),
    ]);
    assert_eq!(
        pull_out.code, 3,
        "tampered baseline must fail with exit code 3"
    );
    assert!(pull_out.stderr.contains("content hash mismatch"));
}

#[test]
fn feedback_records_offline_and_redacts_secrets_and_home_paths() {
    let temp = TestDir::new("feedback");
    let feedback_file = temp.path().join("feedback.jsonl");
    let token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    let reason =
        format!("false positive: C:\\Users\\alice\\contracts\\src\\lib.rs uses {token} as the key");

    let out = run_with_env(
        &[
            "feedback",
            "--rule-id",
            "SS-001",
            "--span-hash",
            "0123456789ABCDEF",
            "--reason",
            &reason,
            "--file",
            feedback_file.to_str().unwrap(),
        ],
        &[
            ("HTTP_PROXY", "http://127.0.0.1:9"),
            ("HTTPS_PROXY", "http://127.0.0.1:9"),
        ],
    );

    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("recorded false-positive feedback"));
    assert!(out.stdout.contains("rule_id: SS-001"));
    assert!(out.stdout.contains("span_hash: 0123456789abcdef"));
    assert!(out.stdout.contains("[REDACTED]"));
    assert!(out.stdout.contains("[HOME]"));
    assert!(out.stdout.contains("nothing was uploaded"));
    assert!(!out.stdout.contains(token));
    assert!(!out.stdout.contains("alice"));

    let stored = std::fs::read_to_string(&feedback_file).unwrap();
    assert!(!stored.contains(token));
    assert!(!stored.contains("alice"));
    let lines: Vec<&str> = stored.lines().collect();
    assert_eq!(lines.len(), 1);
    let record: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(record["schema_version"], 1);
    assert_eq!(record["rule_id"], "SS-001");
    assert_eq!(record["span_hash"], "0123456789abcdef");
    let stored_reason = record["reason"].as_str().unwrap();
    assert!(stored_reason.contains("[REDACTED]"), "{stored_reason}");
    assert!(stored_reason.contains("[HOME]"), "{stored_reason}");
}

#[test]
fn feedback_default_path_appends_bounded_records() {
    let temp = TestDir::new("feedback-default");
    let long_reason = "source snippet ".repeat(1_000);

    for _ in 0..2 {
        let out = run_in(
            temp.path(),
            &[
                "feedback",
                "--rule-id",
                "SS-001",
                "--span-hash",
                "abcdef0123456789",
                "--reason",
                &long_reason,
            ],
        );
        assert_eq!(out.code, 0, "stderr: {}", out.stderr);
        assert!(
            out.stdout.len() < 1_000,
            "feedback output must stay bounded: {} bytes",
            out.stdout.len()
        );
    }

    let feedback_file = temp.path().join(".soroban-scan/feedback.jsonl");
    let stored = std::fs::read_to_string(&feedback_file).unwrap();
    let lines: Vec<&str> = stored.lines().collect();
    assert_eq!(lines.len(), 2);
    for line in lines {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        let reason = record["reason"].as_str().unwrap();
        assert!(reason.len() <= 515, "stored reason must stay bounded");
        assert!(reason.ends_with("..."));
    }
}

#[test]
fn feedback_rejects_invalid_inputs_without_writing() {
    let temp = TestDir::new("feedback-invalid");
    let feedback_file = temp.path().join("feedback.jsonl");
    let path = feedback_file.to_str().unwrap();

    for args in [
        vec![
            "feedback",
            "--rule-id",
            "",
            "--span-hash",
            "abcdef01",
            "--reason",
            "x",
            "--file",
            path,
        ],
        vec![
            "feedback",
            "--rule-id",
            "SS 001",
            "--span-hash",
            "abcdef01",
            "--reason",
            "x",
            "--file",
            path,
        ],
        vec![
            "feedback",
            "--rule-id",
            "SS-001",
            "--span-hash",
            "not-hex",
            "--reason",
            "x",
            "--file",
            path,
        ],
        vec![
            "feedback",
            "--rule-id",
            "SS-001",
            "--span-hash",
            "abc",
            "--reason",
            "x",
            "--file",
            path,
        ],
        vec![
            "feedback",
            "--rule-id",
            "SS-001",
            "--span-hash",
            "abcdef01",
            "--reason",
            "   ",
            "--file",
            path,
        ],
    ] {
        let out = run(&args);
        assert_eq!(out.code, 2, "args {args:?}: stderr {}", out.stderr);
    }
    assert!(!feedback_file.exists());
}

#[test]
fn baseline_cli_redacts_tokens_in_errors() {
    let token = "ghp_supersecrettoken1234567890abcdef";
    let temp = TestDir::new("redact");
    let store_dir = temp.path().join("store");

    // Intentionally cause an error with a non-existent file path that includes the token
    let out = run_with_env(
        &[
            "baseline",
            "push",
            "--key",
            "token-test",
            "--file",
            &format!("nonexistent_{token}.json"),
            "--store-dir",
            store_dir.to_str().unwrap(),
        ],
        &[("GITHUB_TOKEN", token)],
    );
    assert_eq!(out.code, 3);
    assert!(
        !out.stderr.contains(token),
        "error must not leak token: {}",
        out.stderr
    );
    assert!(out.stderr.contains("[REDACTED]"));
}
