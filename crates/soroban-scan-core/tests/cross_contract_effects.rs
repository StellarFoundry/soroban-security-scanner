//! Cross-contract call effect summaries through helpers (#263).

use std::path::PathBuf;

use soroban_scan_core::analysis::effects::{
    summarize_entry_effects, ExternalTarget, StateOrdering,
};
use soroban_scan_core::config::ScanConfig;
use soroban_scan_core::engine;
use soroban_scan_core::registry::RuleRegistry;
use soroban_scan_core::rules::util::contract_entry_functions;

fn fixture_source() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/cross-contract-effects/nested_calls.rs");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

#[test]
fn summarizes_nested_helper_calls_and_early_returns() {
    let source = fixture_source();
    let file = syn::parse_file(&source).expect("fixture must parse");
    let entries = contract_entry_functions(&file);
    let withdraw = entries
        .iter()
        .find(|function| function.name == "withdraw")
        .expect("withdraw entry point");

    let summary = summarize_entry_effects(&file, withdraw);
    assert_eq!(summary.calls.len(), 1, "got: {summary:#?}");
    let call = &summary.calls[0];
    assert_eq!(
        call.target,
        ExternalTarget::Known("TokenClient".to_string())
    );
    assert_eq!(call.method, "transfer");
    assert!(call.via_helper);
    assert_eq!(
        call.helper_chain,
        vec!["authorize_and_send", "transfer_out"]
    );
    assert!(!call.state_mutated_before);
    assert!(call.state_mutated_after);
    assert_eq!(call.ordering(), StateOrdering::BeforeStateMutation);
    assert_eq!(summary.state_mutations.len(), 1, "got: {summary:#?}");
    assert_eq!(summary.state_mutations[0].method, "set");
    assert!(!summary.truncated);
}

#[test]
fn dynamic_client_targets_are_reported_as_unknown() {
    let source = fixture_source();
    let file = syn::parse_file(&source).expect("fixture must parse");
    let entries = contract_entry_functions(&file);
    let dynamic = entries
        .iter()
        .find(|function| function.name == "dynamic")
        .expect("dynamic entry point");

    let summary = summarize_entry_effects(&file, dynamic);
    assert_eq!(summary.calls.len(), 1, "got: {summary:#?}");
    assert_eq!(summary.calls[0].target, ExternalTarget::Unknown);
    assert_eq!(summary.calls[0].target_label(), "unknown");
    assert!(summary.has_unknown_targets());
    assert!(summary.calls[0].is_before_first_state_mutation());
}

#[test]
fn cross_contract_ordering_rule_uses_helper_summaries() {
    let source = fixture_source();
    let outcome = engine::scan_source_str(
        &source,
        "fixtures/cross-contract-effects/nested_calls.rs",
        &ScanConfig::default(),
        &RuleRegistry::with_default_rules(),
    );
    let findings: Vec<_> = outcome
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "SS-013")
        .collect();
    assert_eq!(findings.len(), 2, "got: {findings:#?}");
    assert!(findings.iter().any(|finding| finding
        .evidence
        .contains("via helper `authorize_and_send -> transfer_out`")));
}
