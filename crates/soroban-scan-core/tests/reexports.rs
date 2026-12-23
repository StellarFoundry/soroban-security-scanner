//! Re-export resolution fixtures for the crate-local call graph (#261).

use std::path::{Path, PathBuf};

use soroban_scan_core::analysis::call_graph::{
    build_call_graph, CallGraph, CallGraphIssueKind, CallResolution, UnresolvedReason,
};
use soroban_scan_core::config::{AnalysisMode, ScanConfig};
use soroban_scan_core::discovery::DiscoveryOptions;
use soroban_scan_core::engine;
use soroban_scan_core::model::DiagnosticCode;
use soroban_scan_core::project;
use soroban_scan_core::registry::RuleRegistry;
use soroban_scan_core::source::parse_source;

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

fn call_graph_snapshot(graph: &CallGraph) -> String {
    let mut lines = vec!["functions:".to_string()];
    lines.extend(
        graph
            .functions()
            .iter()
            .map(|function| function.qualified_path.clone()),
    );
    lines.push("edges:".to_string());
    for edge in graph.edges() {
        let caller = &graph
            .function(edge.caller)
            .expect("caller node")
            .qualified_path;
        let resolution = match &edge.resolution {
            CallResolution::Resolved(target) => {
                format!(
                    "resolved:{}",
                    graph.function(*target).expect("target").qualified_path
                )
            }
            CallResolution::Ambiguous(targets) => format!(
                "ambiguous:{}",
                targets
                    .iter()
                    .map(|target| graph
                        .function(*target)
                        .expect("candidate")
                        .qualified_path
                        .as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            CallResolution::Unresolved(reason) => format!("unresolved:{}", reason.as_str()),
        };
        lines.push(format!("{caller} --{}--> {resolution}", edge.call_path));
    }
    lines.join("\n")
}

#[test]
fn multi_module_call_graph_fixture_has_stable_edges_and_ambiguity() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/call-graph");
    let loaded = project::load(&fixture, &DiscoveryOptions::default())
        .expect("load multi-module call graph fixture");
    let graph = build_call_graph(&loaded.sources);
    let second_loaded = project::load(&fixture, &DiscoveryOptions::default())
        .expect("reload multi-module call graph fixture");
    let mut reversed_sources = second_loaded.sources;
    reversed_sources.reverse();
    let reversed_graph = build_call_graph(&reversed_sources);

    assert_eq!(
        call_graph_snapshot(&graph),
        call_graph_snapshot(&reversed_graph)
    );
    assert_eq!(
        call_graph_snapshot(&graph),
        include_str!("snapshots/call-graph-fixture.txt")
            .replace("\r\n", "\n")
            .trim_end()
    );
    assert!(graph.cross_file_edges().count() >= 3);

    let recursive = graph
        .function_by_path("crate::ops::flow::recurse")
        .expect("recursive function");
    assert!(graph
        .edges_from(recursive.id)
        .any(|edge| edge.target() == Some(recursive.id)));

    let ambiguous_run = graph
        .function_by_path("crate::ambiguous::run")
        .expect("ambiguous caller");
    let ambiguous_edge = graph
        .edges_from(ambiguous_run.id)
        .find(|edge| edge.call_path == "helper")
        .expect("ambiguous helper call");
    assert!(matches!(
        &ambiguous_edge.resolution,
        CallResolution::Ambiguous(candidates) if candidates.len() == 2
    ));
}

#[test]
fn calls_are_not_resolved_across_crate_roots() {
    let sources = vec![
        parse_source(
            Path::new("workspace/contract/src/lib.rs"),
            Path::new("workspace/contract"),
            "pub fn caller() { crate::helper(); }",
        ),
        parse_source(
            Path::new("workspace/helper/src/lib.rs"),
            Path::new("workspace/helper"),
            "pub fn helper() {}",
        ),
    ];
    let graph = build_call_graph(&sources);
    let caller = graph.function_by_path("crate::caller").expect("caller");
    let edge = graph
        .edges_from(caller.id)
        .next()
        .expect("cross-crate call");
    assert_eq!(
        edge.resolution.unresolved_reason(),
        Some(UnresolvedReason::MissingDefinition)
    );
    assert!(graph
        .diagnostics(|path| path.to_path_buf())
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::CallGraphUnresolved));
}

#[test]
fn known_trait_receivers_resolve_and_dynamic_dispatch_stays_unknown() {
    let source = parse_source(
        Path::new("src/lib.rs"),
        Path::new("."),
        r#"
        struct Alpha;
        struct Beta;

        trait Work {
            fn perform(&self);
        }

        impl Work for Alpha {
            fn perform(&self) {}
        }

        impl Work for Beta {
            fn perform(&self) {}
        }

        pub fn run(alpha: Alpha, beta: Beta, worker: &dyn Work) {
            alpha.perform();
            beta.perform();
            worker.perform();
        }

        pub fn generic<T: Work>(worker: T) {
            worker.perform();
        }

        pub fn generic_shadow<Alpha>(worker: Alpha) {
            worker.perform();
        }

        pub fn run_qualified(alpha: crate::Alpha) {
            alpha.perform();
        }
        "#,
    );
    let graph = build_call_graph(&[source]);
    let alpha = graph
        .function_by_path("crate::<Alpha as Work>::perform")
        .expect("Alpha implementation");
    let beta = graph
        .function_by_path("crate::<Beta as Work>::perform")
        .expect("Beta implementation");
    let run = graph.function_by_path("crate::run").expect("caller");
    let edges: Vec<_> = graph.edges_from(run.id).collect();
    assert_eq!(
        edges
            .iter()
            .find(|edge| edge.call_path == "alpha.perform")
            .and_then(|edge| edge.target()),
        Some(alpha.id)
    );
    assert_eq!(
        edges
            .iter()
            .find(|edge| edge.call_path == "beta.perform")
            .and_then(|edge| edge.target()),
        Some(beta.id)
    );
    for call_path in ["worker.perform"] {
        let edge = edges
            .iter()
            .find(|edge| edge.call_path == call_path)
            .expect("dynamic trait-object call");
        assert_eq!(
            edge.resolution.unresolved_reason(),
            Some(UnresolvedReason::DynamicDispatch)
        );
    }

    let generic = graph
        .function_by_path("crate::generic")
        .expect("generic caller");
    let edge = graph
        .edges_from(generic.id)
        .next()
        .expect("generic method call");
    assert_eq!(
        edge.resolution.unresolved_reason(),
        Some(UnresolvedReason::DynamicDispatch)
    );

    let generic_shadow = graph
        .function_by_path("crate::generic_shadow")
        .expect("generic caller with a concrete-looking parameter name");
    let generic_shadow_edge = graph
        .edges_from(generic_shadow.id)
        .next()
        .expect("generic method call");
    assert_eq!(
        generic_shadow_edge.resolution.unresolved_reason(),
        Some(UnresolvedReason::DynamicDispatch)
    );

    let qualified = graph
        .function_by_path("crate::run_qualified")
        .expect("qualified concrete caller");
    assert_eq!(
        graph
            .edges_from(qualified.id)
            .next()
            .and_then(|edge| edge.target()),
        Some(alpha.id)
    );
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
