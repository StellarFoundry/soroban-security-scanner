//! Re-export resolution fixtures for the crate-local call graph (#261).

use std::path::PathBuf;

use soroban_scan_core::analysis::call_graph::{
    build_call_graph, CallGraph, CallGraphIssueKind, UnresolvedReason,
};
use soroban_scan_core::config::{AnalysisMode, ScanConfig};
use soroban_scan_core::discovery::DiscoveryOptions;
use soroban_scan_core::engine;
use soroban_scan_core::model::DiagnosticCode;
use soroban_scan_core::project;
use soroban_scan_core::registry::RuleRegistry;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/reexports")
        .join(name)
}

fn fixture_graph(name: &str) -> CallGraph {
    let loaded = project::load(&fixture(name), &DiscoveryOptions::default())
        .unwrap_or_else(|error| panic!("cannot load reexport fixture {name}: {error}"));
    build_call_graph(&loaded.sources)
}

#[test]
fn simple_reexport_resolves_to_the_original_definition() {
    let graph = fixture_graph("simple");
    let run = graph.function_by_path("crate::run").expect("run entry");
    let target = graph
        .function_by_path("crate::inner::target")
        .expect("original target");
    let edge = graph.edges_from(run.id).next().expect("reexported call");
    assert_eq!(edge.call_path, "facade::alias");
    assert_eq!(edge.resolution.target(), Some(target.id));
    assert_eq!(edge.original_definition(), Some(target.id));
    assert!(edge.followed_reexports());
}

#[test]
fn chained_reexports_resolve_to_the_original_definition() {
    let graph = fixture_graph("chained");
    let run = graph.function_by_path("crate::run").expect("run entry");
    let target = graph
        .function_by_path("crate::inner::target")
        .expect("original target");
    let edge = graph
        .edges_from(run.id)
        .next()
        .expect("chained reexport call");
    assert_eq!(edge.call_path, "crate::facade_two::second");
    assert_eq!(edge.resolution.target(), Some(target.id));
    assert!(edge.reexport_hops >= 2);
}

#[test]
fn cyclic_reexports_are_reported_without_panicking() {
    let graph = fixture_graph("cyclic");
    let run = graph.function_by_path("crate::run").expect("run entry");
    let edge = graph.edges_from(run.id).next().expect("cyclic call");
    assert_eq!(
        edge.resolution.unresolved_reason(),
        Some(UnresolvedReason::ReexportCycle)
    );
    assert!(graph
        .issues()
        .iter()
        .any(|issue| issue.kind == CallGraphIssueKind::ReexportCycle));

    let config = ScanConfig {
        mode: AnalysisMode::Soroban,
        ..ScanConfig::default()
    };
    let outcome = engine::run_scan(
        &fixture("cyclic"),
        &config,
        &RuleRegistry::with_default_rules(),
    )
    .expect("fixture scan");
    assert!(outcome
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::ReexportCycle));
}
