//! Early-return, `?`, and panic paths in the CFG (#292).
//!
//! The fixtures pin that every modelled early exit has a path to `Exit`, that
//! `?` keeps its success fall-through, and that ordering consumers see
//! `Unknown` instead of a proof when the graph is incomplete.

use std::path::PathBuf;

use soroban_scan_core::analysis::cfg::{
    build_function_cfg, ControlFlowGraph, ExitKind, NodeKind, Reachability,
};
use soroban_scan_core::config::ScanConfig;
use soroban_scan_core::engine;
use soroban_scan_core::registry::RuleRegistry;
use soroban_scan_core::rules::util::contract_entry_functions;

fn fixture_source(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/cfg")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn fixture_graph(name: &str) -> (String, ControlFlowGraph) {
    let source = fixture_source(name);
    let file =
        syn::parse_file(&source).unwrap_or_else(|error| panic!("{name} must parse: {error}"));
    let function = contract_entry_functions(&file)
        .into_iter()
        .find(|function| function.name == "run")
        .unwrap_or_else(|| panic!("{name} must define the `run` entry point"));
    (source, build_function_cfg(function.block))
}

fn ss042_findings(source: &str) -> usize {
    let outcome = engine::scan_source_str(
        source,
        "src/lib.rs",
        &ScanConfig::default(),
        &RuleRegistry::with_default_rules(),
    );
    outcome
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "SS-042")
        .count()
}

#[test]
fn early_return_fixture_models_exit_and_unreachable_check() {
    let (source, graph) = fixture_graph("early_return.rs");
    let ret = graph
        .nodes
        .iter()
        .find(|node| node.kind == NodeKind::Return)
        .expect("return node");
    assert!(graph.is_complete());
    assert!(graph.is_reachable(ret.id));
    assert!(graph
        .edges
        .iter()
        .any(|edge| edge.from == ret.id && edge.to == graph.exit));

    let check_line = 14;
    let context = graph.path_context_at(check_line);
    assert!(context.complete);
    assert_eq!(context.reachability, Reachability::Unreachable);
    assert_eq!(
        context.preceding_early_exit.map(|exit| exit.kind),
        Some(ExitKind::Return)
    );
    assert_eq!(ss042_findings(&source), 1);
}

#[test]
fn question_mark_fixture_models_error_exit_and_success_fall_through() {
    let (source, graph) = fixture_graph("question_mark.rs");
    let try_node = graph
        .nodes
        .iter()
        .find(|node| node.kind == NodeKind::Try)
        .expect("try node");
    assert!(graph.is_complete());
    assert!(graph.is_reachable(try_node.id));
    assert!(graph
        .edges
        .iter()
        .any(|edge| edge.from == try_node.id && edge.to == graph.exit));

    let check_line = 14;
    let context = graph.path_context_at(check_line);
    assert!(context.complete);
    assert_eq!(context.reachability, Reachability::Reachable);
    assert_eq!(
        context.preceding_early_exit.map(|exit| exit.kind),
        Some(ExitKind::Try)
    );
    assert_eq!(
        ss042_findings(&source),
        0,
        "`?` has a success fall-through path"
    );
}

#[test]
fn panic_fixture_models_diverging_panic_path() {
    let (source, graph) = fixture_graph("panic.rs");
    let panic = graph
        .nodes
        .iter()
        .find(|node| node.kind == NodeKind::Panic)
        .expect("panic node");
    assert!(graph.is_complete());
    assert!(graph.is_reachable(panic.id));
    assert!(graph
        .edges
        .iter()
        .any(|edge| edge.from == panic.id && edge.to == graph.exit));

    let check_line = 14;
    let context = graph.path_context_at(check_line);
    assert!(context.complete);
    assert_eq!(context.reachability, Reachability::Unreachable);
    assert_eq!(
        context.preceding_early_exit.map(|exit| exit.kind),
        Some(ExitKind::Panic)
    );
    assert_eq!(ss042_findings(&source), 1);
}

#[test]
fn incomplete_path_context_is_unknown_not_unreachable() {
    let source = r#"
#[contractimpl]
impl Vault {
    pub fn run(env: Env, admin: Address) {
        return;
        admin.require_auth();
        unknown_macro!();
    }
}
"#;
    let file = syn::parse_file(source).expect("source must parse");
    let function = contract_entry_functions(&file)
        .into_iter()
        .find(|function| function.name == "run")
        .expect("run entry point");
    let graph = build_function_cfg(function.block);

    assert!(!graph.is_complete());
    let context = graph.path_context_at(6);
    assert!(!context.complete);
    assert_eq!(context.reachability, Reachability::Unknown);
    assert_eq!(
        ss042_findings(source),
        0,
        "an incomplete graph must not produce a partial unreachability claim"
    );
}
