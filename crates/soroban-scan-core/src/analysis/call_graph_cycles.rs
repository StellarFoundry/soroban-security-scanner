//! Bounded, deterministic intra-file call graph and recursive cycle detection.
//!
//! The graph is derived from the parsed syntax tree only. Calls resolve to
//! functions defined in the same file by name, and method calls resolve only
//! through an explicit `self`/`Self` receiver, matching the helper-fact
//! resolution rules. Unknown or external calls never create edges.
//!
//! Strongly connected components are computed with a deterministic Tarjan
//! traversal over sorted function names and sorted adjacency lists. A component
//! is recursive when it contains more than one function or a self-call.
//!
//! Summary propagation starts from each function and follows call edges up to a
//! configurable depth, clamped to [`MAX_CALL_GRAPH_DEPTH`]. Reaching a cycle
//! already visited does not loop, and unexpanded callees beyond the depth or
//! hard function/edge caps set explicit truncation markers.

use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};

use crate::source::ParsedSource;

/// Hard upper bound on functions retained in one file call graph.
pub const MAX_CALL_GRAPH_FUNCTIONS: usize = 256;
/// Hard upper bound on call edges retained in one file call graph.
pub const MAX_CALL_GRAPH_EDGES: usize = 1024;
/// Hard upper bound on summary propagation depth.
pub const MAX_CALL_GRAPH_DEPTH: usize = 16;
/// Default summary propagation depth used by the scanner.
pub const DEFAULT_CALL_GRAPH_DEPTH: usize = 8;

/// Configurable bounds for call graph construction and summary propagation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallGraphLimits {
    /// Maximum number of call edges followed from one function summary.
    pub max_depth: usize,
}

impl Default for CallGraphLimits {
    fn default() -> Self {
        CallGraphLimits {
            max_depth: DEFAULT_CALL_GRAPH_DEPTH,
        }
    }
}

impl CallGraphLimits {
    /// Creates limits with `max_depth`, clamped to the hard bound.
    pub fn new(max_depth: usize) -> Self {
        CallGraphLimits {
            max_depth: max_depth.min(MAX_CALL_GRAPH_DEPTH),
        }
    }
}

/// One resolved intra-file call edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallEdge {
    /// Calling function.
    pub caller: String,
    /// Called function defined in the same file.
    pub callee: String,
}

/// A recursive strongly connected component of the call graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallCycle {
    /// Functions in the cycle, sorted by name.
    pub functions: Vec<String>,
}

/// Bounded reachable-callee summary for one function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSummary {
    /// Function this summary belongs to.
    pub function: String,
    /// Distinct functions reachable within the configured depth, sorted.
    pub reachable: Vec<String>,
    /// True when a callee beyond the configured depth was not expanded.
    pub truncated: bool,
}

/// Deterministic call graph for one source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallGraph {
    /// Function names retained in the graph, sorted.
    pub functions: Vec<String>,
    /// Resolved call edges, sorted by caller then callee.
    pub edges: Vec<CallEdge>,
    /// Recursive strongly connected components, sorted by member list.
    pub cycles: Vec<CallCycle>,
    /// Per-function summaries in `functions` order.
    pub summaries: Vec<CallSummary>,
    /// True when any function, edge, or summary bound was reached.
    pub truncated: bool,
    /// Number of per-function summaries that hit the depth bound.
    pub truncated_summaries: usize,
    /// Number of source functions omitted by the hard function cap.
    pub omitted_functions: usize,
}

impl CallGraph {
    /// Builds a call graph from a parsed source file using default limits.
    pub fn from_source(source: &ParsedSource) -> Self {
        Self::from_source_with_limits(source, CallGraphLimits::default())
    }

    /// Builds a call graph from a parsed source file with explicit limits.
    ///
    /// Unparsed sources produce an empty graph rather than an error or guess.
    pub fn from_source_with_limits(source: &ParsedSource, limits: CallGraphLimits) -> Self {
        match &source.syntax {
            Some(file) => Self::from_file_with_limits(file, limits),
            None => Self::empty(),
        }
    }

    /// Builds a call graph from a syntax tree using default limits.
    pub fn from_file(file: &syn::File) -> Self {
        Self::from_file_with_limits(file, CallGraphLimits::default())
    }

    /// Builds a call graph from a syntax tree with explicit limits.
    pub fn from_file_with_limits(file: &syn::File, limits: CallGraphLimits) -> Self {
        let max_depth = limits.max_depth.min(MAX_CALL_GRAPH_DEPTH);

        let mut bodies: BTreeMap<String, &syn::Block> = BTreeMap::new();
        collect_function_bodies(&file.items, &mut bodies);
        let total_functions = bodies.len();
        if total_functions > MAX_CALL_GRAPH_FUNCTIONS {
            let retained: BTreeSet<String> = bodies
                .keys()
                .take(MAX_CALL_GRAPH_FUNCTIONS)
                .cloned()
                .collect();
            bodies.retain(|name, _| retained.contains(name));
        }
        let omitted_functions = total_functions.saturating_sub(bodies.len());
        let functions: Vec<String> = bodies.keys().cloned().collect();
        let names: BTreeSet<String> = functions.iter().cloned().collect();

        let mut adjacency: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut edges: Vec<CallEdge> = Vec::new();
        let mut edge_cap_hit = false;
        for function in &functions {
            let Some(block) = bodies.get(function) else {
                continue;
            };
            let mut collector = CallCollector {
                names: &names,
                calls: BTreeSet::new(),
            };
            collector.visit_block(block);
            let calls: Vec<String> = collector.calls.into_iter().collect();
            for callee in calls {
                if edges.len() >= MAX_CALL_GRAPH_EDGES {
                    edge_cap_hit = true;
                    break;
                }
                edges.push(CallEdge {
                    caller: function.clone(),
                    callee: callee.clone(),
                });
                adjacency.entry(function.clone()).or_default().push(callee);
            }
            if edge_cap_hit {
                break;
            }
        }
        edges.sort();
        for callees in adjacency.values_mut() {
            callees.sort();
            callees.dedup();
        }

        let cycles = recursive_components(&functions, &adjacency);

        let mut summaries = Vec::with_capacity(functions.len());
        let mut truncated_summaries = 0;
        for function in &functions {
            let summary = summarize(function, &adjacency, max_depth);
            if summary.truncated {
                truncated_summaries += 1;
            }
            summaries.push(summary);
        }
        let truncated = omitted_functions > 0 || edge_cap_hit || truncated_summaries > 0;

        CallGraph {
            functions,
            edges,
            cycles,
            summaries,
            truncated,
            truncated_summaries,
            omitted_functions,
        }
    }

    fn empty() -> Self {
        CallGraph {
            functions: Vec::new(),
            edges: Vec::new(),
            cycles: Vec::new(),
            summaries: Vec::new(),
            truncated: false,
            truncated_summaries: 0,
            omitted_functions: 0,
        }
    }

    /// Whether `function` belongs to a recursive component.
    pub fn is_recursive(&self, function: &str) -> bool {
        self.cycles
            .iter()
            .any(|cycle| cycle.functions.iter().any(|name| name == function))
    }

    /// Returns the bounded summary for `function`, if present.
    pub fn summary(&self, function: &str) -> Option<&CallSummary> {
        self.summaries
            .iter()
            .find(|summary| summary.function == function)
    }
}

impl Default for CallGraph {
    fn default() -> Self {
        Self::empty()
    }
}

fn collect_function_bodies<'a>(items: &'a [syn::Item], out: &mut BTreeMap<String, &'a syn::Block>) {
    for item in items {
        match item {
            syn::Item::Fn(function) => {
                out.entry(function.sig.ident.to_string())
                    .or_insert(&function.block);
            }
            syn::Item::Impl(item) => {
                for impl_item in &item.items {
                    if let syn::ImplItem::Fn(function) = impl_item {
                        out.entry(function.sig.ident.to_string())
                            .or_insert(&function.block);
                    }
                }
            }
            syn::Item::Mod(module) => {
                if let Some((_, nested)) = &module.content {
                    collect_function_bodies(nested, out);
                }
            }
            _ => {}
        }
    }
}

struct CallCollector<'a> {
    names: &'a BTreeSet<String>,
    calls: BTreeSet<String>,
}

impl CallCollector<'_> {
    fn record(&mut self, name: &str) {
        if self.names.contains(name) {
            self.calls.insert(name.to_string());
        }
    }
}

impl<'ast> Visit<'ast> for CallCollector<'_> {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*node.func {
            if let Some(segment) = path.path.segments.last() {
                self.record(&segment.ident.to_string());
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if is_self_receiver(&node.receiver) {
            self.record(&node.method.to_string());
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn is_self_receiver(expr: &syn::Expr) -> bool {
    let syn::Expr::Path(path) = expr else {
        return false;
    };
    if path.qself.is_some() || path.path.segments.len() != 1 {
        return false;
    }
    matches!(
        path.path.segments[0].ident.to_string().as_str(),
        "self" | "Self"
    )
}

fn summarize(
    root: &str,
    adjacency: &BTreeMap<String, Vec<String>>,
    max_depth: usize,
) -> CallSummary {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(root.to_string());
    let mut frontier: BTreeSet<String> = BTreeSet::new();
    frontier.insert(root.to_string());
    let mut depth = 0usize;
    let mut truncated = false;

    while !frontier.is_empty() {
        let mut next: BTreeSet<String> = BTreeSet::new();
        for node in &frontier {
            let Some(callees) = adjacency.get(node) else {
                continue;
            };
            for callee in callees {
                if visited.contains(callee) {
                    continue;
                }
                if depth >= max_depth {
                    truncated = true;
                } else {
                    next.insert(callee.clone());
                }
            }
        }
        for callee in &next {
            visited.insert(callee.clone());
        }
        frontier = next;
        depth += 1;
    }

    visited.remove(root);
    CallSummary {
        function: root.to_string(),
        reachable: visited.into_iter().collect(),
        truncated,
    }
}

fn recursive_components(
    functions: &[String],
    adjacency: &BTreeMap<String, Vec<String>>,
) -> Vec<CallCycle> {
    struct Tarjan<'a> {
        adjacency: &'a BTreeMap<String, Vec<String>>,
        next_index: usize,
        indices: BTreeMap<String, usize>,
        lowlinks: BTreeMap<String, usize>,
        stack: Vec<String>,
        on_stack: BTreeSet<String>,
        components: Vec<Vec<String>>,
    }

    impl Tarjan<'_> {
        fn strong_connect(&mut self, function: &str) {
            let index = self.next_index;
            self.next_index += 1;
            self.indices.insert(function.to_string(), index);
            self.lowlinks.insert(function.to_string(), index);
            self.stack.push(function.to_string());
            self.on_stack.insert(function.to_string());

            let callees = self.adjacency.get(function).cloned().unwrap_or_default();
            for callee in &callees {
                if !self.indices.contains_key(callee) {
                    self.strong_connect(callee);
                    let callee_low = self.lowlinks[callee];
                    let low = self.lowlinks[function];
                    self.lowlinks
                        .insert(function.to_string(), low.min(callee_low));
                } else if self.on_stack.contains(callee) {
                    let callee_index = self.indices[callee];
                    let low = self.lowlinks[function];
                    self.lowlinks
                        .insert(function.to_string(), low.min(callee_index));
                }
            }

            if self.lowlinks[function] == self.indices[function] {
                let mut component = Vec::new();
                while let Some(member) = self.stack.pop() {
                    self.on_stack.remove(&member);
                    let done = member == function;
                    component.push(member);
                    if done {
                        break;
                    }
                }
                component.sort();
                self.components.push(component);
            }
        }
    }

    let mut tarjan = Tarjan {
        adjacency,
        next_index: 0,
        indices: BTreeMap::new(),
        lowlinks: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        components: Vec::new(),
    };
    for function in functions {
        if !tarjan.indices.contains_key(function) {
            tarjan.strong_connect(function);
        }
    }

    let mut cycles: Vec<CallCycle> = tarjan
        .components
        .into_iter()
        .filter(|component| {
            if component.len() > 1 {
                return true;
            }
            let member = &component[0];
            adjacency
                .get(member)
                .is_some_and(|callees| callees.contains(member))
        })
        .map(|functions| CallCycle { functions })
        .collect();
    cycles.sort_by(|left, right| left.functions.cmp(&right.functions));
    cycles
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn graph(source: &str) -> CallGraph {
        let parsed = crate::source::parse_source(Path::new("src/lib.rs"), Path::new("."), source);
        CallGraph::from_source(&parsed)
    }

    #[test]
    fn detects_direct_and_mutual_recursion() {
        let direct = graph("fn loop_forever() { loop_forever(); } fn leaf() {}");
        assert_eq!(direct.cycles.len(), 1);
        assert_eq!(direct.cycles[0].functions, vec!["loop_forever"]);
        assert!(direct.is_recursive("loop_forever"));
        assert!(!direct.is_recursive("leaf"));
        assert_eq!(direct.edges.len(), 1);

        let mutual = graph("fn a() { b(); } fn b() { a(); }");
        assert_eq!(mutual.cycles.len(), 1);
        assert_eq!(mutual.cycles[0].functions, vec!["a", "b"]);
    }

    #[test]
    fn external_and_non_self_method_calls_do_not_create_edges() {
        let graph = graph(
            "fn helper() {} fn caller(token: Token) { token.helper(); missing(); helper(); }",
        );
        assert_eq!(
            graph.edges,
            vec![CallEdge {
                caller: "caller".to_string(),
                callee: "helper".to_string()
            }]
        );
    }

    #[test]
    fn deep_chains_truncate_at_the_configured_depth() {
        let source = "fn f0() { f1(); } fn f1() { f2(); } fn f2() { f3(); } fn f3() {}";
        let parsed = crate::source::parse_source(Path::new("src/lib.rs"), Path::new("."), source);
        let shallow = CallGraph::from_source_with_limits(&parsed, CallGraphLimits::new(1));
        assert!(shallow.truncated);
        assert!(shallow.truncated_summaries > 0);
        assert!(shallow.summary("f0").unwrap().truncated);
        assert_eq!(shallow.summary("f0").unwrap().reachable, vec!["f1"]);

        let full = CallGraph::from_source_with_limits(&parsed, CallGraphLimits::new(8));
        assert!(!full.truncated);
        assert_eq!(
            full.summary("f0").unwrap().reachable,
            vec!["f1", "f2", "f3"]
        );
    }

    #[test]
    fn traversal_is_deterministic() {
        let source = "fn c() { a(); b(); } fn b() { c(); } fn a() { b(); }";
        let first = graph(source);
        let second = graph(source);
        assert_eq!(first, second);
        assert_eq!(first.cycles.len(), 1);
        assert_eq!(first.cycles[0].functions, vec!["a", "b", "c"]);
    }
}
