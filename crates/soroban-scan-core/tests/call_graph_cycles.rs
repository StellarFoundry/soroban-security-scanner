//! Recursive call cycle detection and bounded summary propagation (#264).

use std::path::PathBuf;

use soroban_scan_core::analysis::call_graph_cycles::{
    CallGraph, CallGraphLimits, MAX_CALL_GRAPH_DEPTH,
};
use soroban_scan_core::config::ScanConfig;
use soroban_scan_core::engine;
use soroban_scan_core::registry::RuleRegistry;
use soroban_scan_core::source::parse_source;

fn fixture(name: &str) -> (String, soroban_scan_core::source::ParsedSource) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/call-graph")
        .join(name);
    let source = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    let parsed = parse_source(
        std::path::Path::new(name),
        std::path::Path::new("."),
        &source,
    );
    assert!(parsed.syntax.is_some(), "{name} must parse");
    (source, parsed)
}

fn scan(source: &str, config: &ScanConfig) -> soroban_scan_core::engine::ScanOutcome {
    engine::scan_source_str(
        source,
        "src/lib.rs",
        config,
        &RuleRegistry::with_default_rules(),
    )
}

#[test]
fn detects_direct_recursion_fixture_without_looping() {
    let (source, parsed) = fixture("direct_recursion.rs");
    let graph = CallGraph::from_source(&parsed);
    assert_eq!(graph.cycles.len(), 1);
    assert_eq!(graph.cycles[0].functions, vec!["countdown"]);
    assert!(graph.is_recursive("countdown"));
    assert!(!graph.truncated);

    let outcome = scan(&source, &ScanConfig::default());
    assert_eq!(outcome.stats.recursive_call_cycles, 1);
    assert!(!outcome.stats.call_graph_truncated);
}

#[test]
fn detects_mutual_recursion_fixture() {
    let (source, parsed) = fixture("mutual_recursion.rs");
    let graph = CallGraph::from_source(&parsed);
    assert_eq!(graph.cycles.len(), 1);
    assert_eq!(graph.cycles[0].functions, vec!["is_even", "is_odd"]);

    let outcome = scan(&source, &ScanConfig::default());
    assert_eq!(outcome.stats.recursive_call_cycles, 1);
    assert!(!outcome.stats.call_graph_truncated);
}

#[test]
fn deep_recursion_is_bounded_and_truncation_is_reported_in_scan_statistics() {
    let (source, parsed) = fixture("deep_recursion.rs");
    let graph = CallGraph::from_source(&parsed);
    assert!(graph.cycles.is_empty());
    assert!(graph.truncated);
    assert!(graph.truncated_summaries > 0);
    let summary = graph.summary("entry").expect("entry summary");
    assert!(summary.truncated);
    assert_eq!(summary.reachable.len(), 8);

    let default_outcome = scan(&source, &ScanConfig::default());
    assert!(default_outcome.stats.call_graph_truncated);
    assert!(default_outcome.stats.call_graph_truncated_summaries > 0);

    let deep_config = ScanConfig {
        call_graph_max_depth: MAX_CALL_GRAPH_DEPTH,
        ..ScanConfig::default()
    };
    let full_outcome = scan(&source, &deep_config);
    assert!(!full_outcome.stats.call_graph_truncated);
    assert_eq!(full_outcome.stats.call_graph_truncated_summaries, 0);

    let shallow_config = ScanConfig {
        call_graph_max_depth: 2,
        ..ScanConfig::default()
    };
    let shallow_outcome = scan(&source, &shallow_config);
    assert!(
        shallow_outcome.stats.call_graph_truncated_summaries
            > default_outcome.stats.call_graph_truncated_summaries
    );
}

#[test]
fn traversal_is_deterministic_and_depth_is_hard_bounded() {
    let (_, parsed) = fixture("deep_recursion.rs");
    let first = CallGraph::from_source_with_limits(&parsed, CallGraphLimits::new(3));
    let second = CallGraph::from_source_with_limits(&parsed, CallGraphLimits::new(3));
    assert_eq!(first, second);
    assert_eq!(
        first.summary("entry").unwrap().reachable,
        vec!["step_01", "step_02", "step_03"]
    );
    assert_eq!(
        CallGraphLimits::new(usize::MAX).max_depth,
        MAX_CALL_GRAPH_DEPTH
    );
}

#[test]
fn hard_function_cap_truncates_a_pathological_file() {
    let mut source = String::new();
    for index in 0..(soroban_scan_core::analysis::call_graph_cycles::MAX_CALL_GRAPH_FUNCTIONS + 8) {
        source.push_str(&format!("fn f{index:04}() {{}}\n"));
    }
    let parsed = parse_source(
        std::path::Path::new("src/lib.rs"),
        std::path::Path::new("."),
        &source,
    );
    let graph = CallGraph::from_source(&parsed);
    assert_eq!(
        graph.functions.len(),
        soroban_scan_core::analysis::call_graph_cycles::MAX_CALL_GRAPH_FUNCTIONS
    );
    assert_eq!(graph.omitted_functions, 8);
    assert!(graph.truncated);
}
