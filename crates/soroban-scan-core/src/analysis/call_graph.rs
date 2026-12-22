//! Crate-local call graph with explicit unresolved edges.
//!
//! The graph is built from parsed syntax trees only: it never executes,
//! compiles, or loads code beyond the already parsed sources. Functions in
//! every module of the same crate are indexed, calls are resolved against
//! module paths and `use` imports (including re-exports) best-effort, and any
//! call that cannot be resolved is recorded explicitly instead of being
//! guessed or dropped.
//!
//! Resolution is bounded by [`MAX_REEXPORT_DEPTH`] and each module path
//! lookup is cycle-safe. Edges carry the caller, the call path as written, and
//! the call-site span. Resolved edges point at the original definition node,
//! even when resolution crossed a re-export.
//!
//! See `docs/call-graph.md` for the API and limitations.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use quote::ToTokens;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

use super::taint::Span;
use super::type_env::{TypeEnvironment, TypeInfo};
use crate::model::{Diagnostic, DiagnosticCode};
use crate::source::ParsedSource;

/// Maximum number of call edges retained in one graph.
pub const MAX_CALL_GRAPH_EDGES: usize = 4096;
/// Maximum number of import/re-export hops followed for a single path.
pub const MAX_REEXPORT_DEPTH: usize = 16;
/// Maximum number of unresolved-edge diagnostics emitted before summarizing.
pub const MAX_CALL_GRAPH_DIAGNOSTICS: usize = 8;
/// Maximum rendered call path length stored on an edge.
pub const MAX_CALL_PATH_LEN: usize = 96;

/// Stable identifier for a function node in a [`CallGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FunctionId(pub usize);

/// A function definition indexed by the call graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionNode {
    /// Graph-local identifier.
    pub id: FunctionId,
    /// Unqualified function or method name.
    pub name: String,
    /// Canonical crate-local path, for example `crate::helpers::validate`.
    pub qualified_path: String,
    /// Source file containing the definition.
    pub file: PathBuf,
    /// Span of the definition in `file`.
    pub span: Span,
}

/// Why a call edge could not be resolved to a crate-local definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnresolvedReason {
    /// No matching symbol was found in the resolved scope.
    MissingDefinition,
    /// The path resolved to a module or type, not a function.
    NotAFunction,
    /// The path targets a known non-crate root such as `std` or `soroban_sdk`.
    External,
    /// Following imports or re-exports formed a cycle.
    ReexportCycle,
    /// Import or re-export resolution reached [`MAX_REEXPORT_DEPTH`].
    ReexportDepthLimit,
    /// The call used syntax the syntactic resolver does not model.
    UnsupportedPath,
    /// The call used a receiver whose concrete type is not known.
    DynamicDispatch,
}

impl UnresolvedReason {
    /// Stable lowercase label used in diagnostics and documentation.
    pub fn as_str(self) -> &'static str {
        match self {
            UnresolvedReason::MissingDefinition => "missing_definition",
            UnresolvedReason::NotAFunction => "not_a_function",
            UnresolvedReason::External => "external",
            UnresolvedReason::ReexportCycle => "reexport_cycle",
            UnresolvedReason::ReexportDepthLimit => "reexport_depth_limit",
            UnresolvedReason::UnsupportedPath => "unsupported_path",
            UnresolvedReason::DynamicDispatch => "dynamic_dispatch",
        }
    }
}

/// Resolution outcome of a single call edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallResolution {
    /// Exactly one crate-local definition matched.
    Resolved(FunctionId),
    /// More than one definition matched; no edge was guessed.
    Ambiguous(Vec<FunctionId>),
    /// No unique crate-local definition could be established.
    Unresolved(UnresolvedReason),
}

impl CallResolution {
    /// True only when exactly one definition was resolved.
    pub fn is_resolved(&self) -> bool {
        matches!(self, CallResolution::Resolved(_))
    }

    /// True when resolution found multiple candidates.
    pub fn is_ambiguous(&self) -> bool {
        matches!(self, CallResolution::Ambiguous(_))
    }

    /// True when the edge is ambiguous or unresolved.
    pub fn is_unresolved(&self) -> bool {
        !self.is_resolved()
    }

    /// The single resolved target, if any.
    pub fn target(&self) -> Option<FunctionId> {
        match self {
            CallResolution::Resolved(id) => Some(*id),
            CallResolution::Ambiguous(_) | CallResolution::Unresolved(_) => None,
        }
    }

    /// Every candidate target, in deterministic id order.
    pub fn targets(&self) -> Vec<FunctionId> {
        match self {
            CallResolution::Resolved(id) => vec![*id],
            CallResolution::Ambiguous(ids) => ids.clone(),
            CallResolution::Unresolved(_) => Vec::new(),
        }
    }

    /// The reason an edge is unresolved, if it is neither resolved nor
    /// ambiguous.
    pub fn unresolved_reason(&self) -> Option<UnresolvedReason> {
        match self {
            CallResolution::Unresolved(reason) => Some(*reason),
            CallResolution::Resolved(_) | CallResolution::Ambiguous(_) => None,
        }
    }
}

/// A directed call edge with its call-site span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallEdge {
    /// Caller function.
    pub caller: FunctionId,
    /// Call path as written (normalized spacing, bounded).
    pub call_path: String,
    /// Source span of the call expression.
    pub span: Span,
    /// Resolution outcome. Unresolved and ambiguous edges stay in the graph.
    pub resolution: CallResolution,
    /// Number of import/re-export hops followed while resolving this edge.
    pub reexport_hops: usize,
    /// Whether the call path plausibly targets a crate-local item.
    ///
    /// Only such unresolved edges are surfaced as diagnostics; unresolved
    /// external calls (for example `std::str::from_utf8`) remain visible on
    /// the edge but do not flood the report.
    pub crate_local_candidate: bool,
}

impl CallEdge {
    /// True only when the edge resolved to a crate-local function.
    pub fn is_resolved(&self) -> bool {
        self.resolution.is_resolved()
    }

    /// True when the edge is ambiguous or unresolved.
    pub fn is_unresolved(&self) -> bool {
        self.resolution.is_unresolved()
    }

    /// The resolved target, if any.
    pub fn target(&self) -> Option<FunctionId> {
        self.resolution.target()
    }

    /// The original defining function when resolution crossed a re-export.
    ///
    /// Re-export aliases resolve to their original definition node; they never
    /// create duplicate function nodes.
    pub fn original_definition(&self) -> Option<FunctionId> {
        self.target()
    }

    /// True when resolution followed at least one import or re-export hop.
    pub fn followed_reexports(&self) -> bool {
        self.reexport_hops > 0
    }

    /// True when this is a resolved edge between two different files.
    pub fn is_cross_file(&self, graph: &CallGraph) -> bool {
        let Some(target) = self.target() else {
            return false;
        };
        match (graph.function(self.caller), graph.function(target)) {
            (Some(caller), Some(callee)) => caller.file != callee.file,
            _ => false,
        }
    }
}

/// Kind of issue discovered while inspecting `pub use` re-exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CallGraphIssueKind {
    /// A public re-export targets a crate-local path that could not be resolved.
    UnresolvedReexport,
    /// Following re-exports formed a cycle.
    ReexportCycle,
    /// Re-export resolution reached [`MAX_REEXPORT_DEPTH`].
    ReexportDepthLimit,
}

impl CallGraphIssueKind {
    /// Stable lowercase label used in diagnostics and documentation.
    pub fn as_str(self) -> &'static str {
        match self {
            CallGraphIssueKind::UnresolvedReexport => "unresolved_reexport",
            CallGraphIssueKind::ReexportCycle => "reexport_cycle",
            CallGraphIssueKind::ReexportDepthLimit => "reexport_depth_limit",
        }
    }
}

/// One re-export issue recorded while building the call graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallGraphIssue {
    /// What went wrong.
    pub kind: CallGraphIssueKind,
    /// File containing the `pub use` declaration.
    pub file: PathBuf,
    /// Span of the `pub use` declaration.
    pub span: Span,
    /// Re-export target as written, truncated to a bounded length.
    pub target: String,
}

/// A bounded crate-local call graph.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallGraph {
    functions: Vec<FunctionNode>,
    edges: Vec<CallEdge>,
    issues: Vec<CallGraphIssue>,
    truncated: bool,
}

impl CallGraph {
    /// Every indexed function definition, in deterministic order.
    pub fn functions(&self) -> &[FunctionNode] {
        &self.functions
    }

    /// Every recorded call edge, in deterministic order.
    pub fn edges(&self) -> &[CallEdge] {
        &self.edges
    }

    /// Looks up a function node by id.
    pub fn function(&self, id: FunctionId) -> Option<&FunctionNode> {
        self.functions.get(id.0)
    }

    /// Looks up a function node by canonical qualified path.
    pub fn function_by_path(&self, qualified_path: &str) -> Option<&FunctionNode> {
        self.functions
            .iter()
            .find(|function| function.qualified_path == qualified_path)
    }

    /// All edges whose caller is `caller`.
    pub fn edges_from(&self, caller: FunctionId) -> impl Iterator<Item = &CallEdge> + '_ {
        self.edges.iter().filter(move |edge| edge.caller == caller)
    }

    /// Resolved edges that cross a file boundary.
    pub fn cross_file_edges(&self) -> impl Iterator<Item = &CallEdge> + '_ {
        self.edges
            .iter()
            .filter(move |edge| edge.is_cross_file(self))
    }

    /// Edges that are ambiguous or unresolved, including external calls.
    pub fn unresolved_edges(&self) -> impl Iterator<Item = &CallEdge> + '_ {
        self.edges.iter().filter(|edge| edge.is_unresolved())
    }

    /// Re-export issues detected while building the graph.
    pub fn issues(&self) -> &[CallGraphIssue] {
        &self.issues
    }

    /// Re-export cycles detected while building the graph.
    pub fn reexport_cycles(&self) -> impl Iterator<Item = &CallGraphIssue> + '_ {
        self.issues
            .iter()
            .filter(|issue| issue.kind == CallGraphIssueKind::ReexportCycle)
    }

    /// True when the edge cap stopped graph construction early.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Builds bounded diagnostics for unresolved call edges and re-exports.
    ///
    /// `relative_path` maps a source path to the scan-relative path used in
    /// diagnostics so absolute paths never leak into reports.
    pub fn diagnostics(&self, relative_path: impl Fn(&Path) -> PathBuf) -> Vec<Diagnostic> {
        let mut found = Vec::new();
        for edge in &self.edges {
            if !edge.crate_local_candidate {
                continue;
            }
            let Some(caller) = self.function(edge.caller) else {
                continue;
            };
            let (code, message) = match &edge.resolution {
                CallResolution::Resolved(_) => continue,
                CallResolution::Ambiguous(candidates) => (
                    DiagnosticCode::CallGraphUnresolved,
                    format!(
                        "ambiguous crate-local call to `{}`: {} candidate definition(s); \
                         no call-graph edge was guessed",
                        edge.call_path,
                        candidates.len()
                    ),
                ),
                CallResolution::Unresolved(UnresolvedReason::ReexportCycle) => (
                    DiagnosticCode::ReexportCycle,
                    format!(
                        "call to `{}` could not be resolved because re-export resolution \
                         formed a cycle; the call-graph edge was left unresolved",
                        edge.call_path
                    ),
                ),
                CallResolution::Unresolved(UnresolvedReason::ReexportDepthLimit) => (
                    DiagnosticCode::ReexportDepthLimit,
                    format!(
                        "call to `{}` could not be resolved because re-export resolution \
                         exceeded the depth cap of {}; the call-graph edge was left unresolved",
                        edge.call_path, MAX_REEXPORT_DEPTH
                    ),
                ),
                CallResolution::Unresolved(reason) => (
                    DiagnosticCode::CallGraphUnresolved,
                    format!(
                        "unresolved crate-local call to `{}` ({}); \
                         the call-graph edge was left unresolved",
                        edge.call_path,
                        reason.as_str()
                    ),
                ),
            };
            found.push(
                Diagnostic::warning(code, message, Some(relative_path(&caller.file)))
                    .with_span(edge.span.line.max(1), edge.span.column.max(1)),
            );
        }
        for issue in &self.issues {
            let (code, message) = match issue.kind {
                CallGraphIssueKind::UnresolvedReexport => (
                    DiagnosticCode::CallGraphUnresolved,
                    format!(
                        "unresolved crate-local re-export to `{}`; \
                         no re-export edge was guessed",
                        issue.target
                    ),
                ),
                CallGraphIssueKind::ReexportCycle => (
                    DiagnosticCode::ReexportCycle,
                    format!(
                        "re-export cycle detected while resolving `{}`; \
                         resolution stopped without guessing",
                        issue.target
                    ),
                ),
                CallGraphIssueKind::ReexportDepthLimit => (
                    DiagnosticCode::ReexportDepthLimit,
                    format!(
                        "re-export resolution for `{}` exceeded the depth cap of {}; \
                         resolution stopped without guessing",
                        issue.target, MAX_REEXPORT_DEPTH
                    ),
                ),
            };
            found.push(
                Diagnostic::warning(code, message, Some(relative_path(&issue.file)))
                    .with_span(issue.span.line.max(1), issue.span.column.max(1)),
            );
        }
        found.sort_by(|a, b| {
            (
                a.path
                    .as_ref()
                    .map(|path| path.to_string_lossy().replace('\\', "/")),
                a.line.unwrap_or(0),
                a.column.unwrap_or(0),
                a.message.as_str(),
            )
                .cmp(&(
                    b.path
                        .as_ref()
                        .map(|path| path.to_string_lossy().replace('\\', "/")),
                    b.line.unwrap_or(0),
                    b.column.unwrap_or(0),
                    b.message.as_str(),
                ))
        });
        if found.len() > MAX_CALL_GRAPH_DIAGNOSTICS {
            let omitted = found.len() - MAX_CALL_GRAPH_DIAGNOSTICS;
            found.truncate(MAX_CALL_GRAPH_DIAGNOSTICS);
            found.push(Diagnostic::info(
                DiagnosticCode::CallGraphUnresolved,
                format!("{omitted} additional unresolved call-graph edge diagnostic(s) omitted"),
                None,
            ));
        }
        found
    }
}

/// Builds a crate-local call graph for a parsed source set.
///
/// Sources from different crate roots are indexed separately; a call is only
/// resolved within the caller's crate. Unresolved and ambiguous call sites are
/// retained as explicit edges.
pub fn build_call_graph(sources: &[ParsedSource]) -> CallGraph {
    let mut builder = GraphBuilder::default();
    let mut order: Vec<usize> = (0..sources.len()).collect();
    order.sort_by(|&a, &b| source_sort_key(&sources[a]).cmp(&source_sort_key(&sources[b])));
    builder.index_sources(sources, &order);
    builder.resolve_calls()
}

fn source_sort_key(source: &ParsedSource) -> (String, String) {
    (
        normalize_path_text(&source.crate_root),
        normalize_path_text(&source.path),
    )
}

fn normalize_path_text(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn path_key(path: &Path) -> PathBuf {
    path.components().collect()
}

fn module_path_segments(module_path: &str) -> Vec<String> {
    let mut parts: Vec<String> = module_path
        .split("::")
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect();
    if parts.first().map(String::as_str) == Some("crate") {
        parts.remove(0);
    }
    parts
}

fn format_qualified_path(module_path: &[String], suffix: &[String]) -> String {
    let mut parts = Vec::with_capacity(module_path.len() + suffix.len() + 1);
    parts.push("crate".to_string());
    parts.extend(module_path.iter().cloned());
    parts.extend(suffix.iter().cloned());
    parts.join("::")
}

#[derive(Debug, Clone)]
struct ImportEntry {
    target: Vec<String>,
    is_public: bool,
    file: PathBuf,
    span: Span,
}

#[derive(Debug, Clone, Default)]
struct ModuleNode {
    root: usize,
    parent: Option<usize>,
    crate_key: PathBuf,
    path: Vec<String>,
    children: BTreeMap<String, usize>,
    functions: BTreeMap<String, Vec<FunctionId>>,
    impl_types: BTreeMap<String, BTreeMap<String, Vec<FunctionId>>>,
    trait_impl_types: BTreeMap<(String, String), Vec<FunctionId>>,
    explicit_imports: BTreeMap<String, Vec<ImportEntry>>,
    glob_imports: Vec<ImportEntry>,
}

#[derive(Debug, Clone)]
struct RawCall {
    caller: FunctionId,
    module: usize,
    impl_type: Option<String>,
    path: Vec<String>,
    call_path: String,
    span: Span,
    qself: bool,
    method_name: Option<String>,
    receiver_type: Option<String>,
}

#[derive(Debug, Default)]
struct GraphBuilder {
    modules: Vec<ModuleNode>,
    module_index: BTreeMap<(PathBuf, Vec<String>), usize>,
    functions: Vec<FunctionNode>,
    calls: Vec<RawCall>,
}

impl GraphBuilder {
    fn index_sources(&mut self, sources: &[ParsedSource], order: &[usize]) {
        for &source_index in order {
            let source = &sources[source_index];
            let segments = module_path_segments(&source.module_path);
            let module = self.ensure_module_chain(&source.crate_root, &segments);
            if let Some(file) = &source.syntax {
                let type_environment = TypeEnvironment::from_source(source);
                self.visit_items(&file.items, source, module, &type_environment);
            }
        }
    }

    fn ensure_module_chain(&mut self, crate_root: &Path, segments: &[String]) -> usize {
        let root = self.ensure_root(crate_root);
        let mut current = root;
        for segment in segments {
            current = self.ensure_child(current, segment);
        }
        current
    }

    fn ensure_root(&mut self, crate_root: &Path) -> usize {
        let crate_key = path_key(crate_root);
        let key = (crate_key.clone(), Vec::new());
        if let Some(&id) = self.module_index.get(&key) {
            return id;
        }
        let id = self.modules.len();
        self.modules.push(ModuleNode {
            root: id,
            parent: None,
            crate_key,
            path: Vec::new(),
            ..ModuleNode::default()
        });
        self.module_index.insert(key, id);
        id
    }

    fn ensure_child(&mut self, parent: usize, name: &str) -> usize {
        if let Some(&child) = self.modules[parent].children.get(name) {
            return child;
        }
        let root = self.modules[parent].root;
        let crate_key = self.modules[parent].crate_key.clone();
        let mut path = self.modules[parent].path.clone();
        path.push(name.to_string());
        let id = self.modules.len();
        self.modules.push(ModuleNode {
            root,
            parent: Some(parent),
            crate_key: crate_key.clone(),
            path: path.clone(),
            ..ModuleNode::default()
        });
        self.modules[parent].children.insert(name.to_string(), id);
        self.module_index.insert((crate_key, path), id);
        id
    }

    fn visit_items(
        &mut self,
        items: &[syn::Item],
        source: &ParsedSource,
        module: usize,
        type_environment: &TypeEnvironment,
    ) {
        for item in items {
            match item {
                syn::Item::Use(item_use) => self.add_use(module, item_use, &source.path),
                syn::Item::Mod(item_mod) => {
                    if let Some((_, nested)) = &item_mod.content {
                        let child = self.ensure_child(module, &item_mod.ident.to_string());
                        self.visit_items(nested, source, child, type_environment);
                    }
                }
                syn::Item::Fn(function) => {
                    let id = self.register_function(
                        module,
                        &function.sig.ident.to_string(),
                        fn_span(&function.sig, &function.block),
                        &source.path,
                        None,
                        None,
                    );
                    self.collect_calls(
                        id,
                        module,
                        None,
                        type_parameter_names(&function.sig.generics),
                        &function.block,
                        type_environment,
                    );
                }
                syn::Item::Impl(item_impl) => {
                    let type_name = render_type_name(&item_impl.self_ty);
                    let trait_path: Option<String> = item_impl.trait_.as_ref().map(|(path, _)| {
                        path.to_token_stream()
                            .to_string()
                            .split_whitespace()
                            .collect::<String>()
                    });
                    for impl_item in &item_impl.items {
                        if let syn::ImplItem::Fn(function) = impl_item {
                            let id = self.register_function(
                                module,
                                &function.sig.ident.to_string(),
                                fn_span(&function.sig, &function.block),
                                &source.path,
                                Some(&type_name),
                                trait_path.as_deref(),
                            );
                            self.collect_calls(
                                id,
                                module,
                                Some(type_name.clone()),
                                type_parameter_names(&item_impl.generics)
                                    .into_iter()
                                    .chain(type_parameter_names(&function.sig.generics))
                                    .collect(),
                                &function.block,
                                type_environment,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn add_use(&mut self, module: usize, item_use: &syn::ItemUse, file: &Path) {
        let is_public = !matches!(item_use.vis, syn::Visibility::Inherited);
        let span = span_from(item_use);
        let mut collected = CollectedUse::default();
        let mut prefix = Vec::new();
        collected.collect_tree(&item_use.tree, &mut prefix);
        let node = &mut self.modules[module];
        for (alias, target) in collected.aliases {
            node.explicit_imports
                .entry(alias)
                .or_default()
                .push(ImportEntry {
                    target,
                    is_public,
                    file: file.to_path_buf(),
                    span,
                });
        }
        for target in collected.globs {
            node.glob_imports.push(ImportEntry {
                target,
                is_public,
                file: file.to_path_buf(),
                span,
            });
        }
    }

    fn register_function(
        &mut self,
        module: usize,
        name: &str,
        span: Span,
        file: &Path,
        impl_type: Option<&str>,
        trait_path: Option<&str>,
    ) -> FunctionId {
        let module_path = self.modules[module].path.clone();
        let mut suffix = Vec::new();
        if let Some(impl_type) = impl_type {
            suffix.push(match trait_path {
                Some(trait_path) => format!("<{impl_type} as {trait_path}>"),
                None => impl_type.to_string(),
            });
        }
        suffix.push(name.to_string());
        let id = FunctionId(self.functions.len());
        self.functions.push(FunctionNode {
            id,
            name: name.to_string(),
            qualified_path: format_qualified_path(&module_path, &suffix),
            file: file.to_path_buf(),
            span,
        });
        if let (Some(impl_type), Some(_)) = (impl_type, trait_path) {
            self.modules[module]
                .trait_impl_types
                .entry((impl_type.to_string(), name.to_string()))
                .or_default()
                .push(id);
        } else if let Some(impl_type) = impl_type {
            self.modules[module]
                .impl_types
                .entry(impl_type.to_string())
                .or_default()
                .entry(name.to_string())
                .or_default()
                .push(id);
        } else {
            self.modules[module]
                .functions
                .entry(name.to_string())
                .or_default()
                .push(id);
        }
        id
    }

    fn collect_calls(
        &mut self,
        caller: FunctionId,
        module: usize,
        impl_type: Option<String>,
        generic_parameters: BTreeSet<String>,
        block: &syn::Block,
        type_environment: &TypeEnvironment,
    ) {
        let mut collector = CallCollector {
            caller,
            module,
            impl_type,
            generic_parameters,
            type_environment,
            calls: Vec::new(),
        };
        collector.visit_block(block);
        self.calls.extend(collector.calls);
    }

    fn is_local_candidate(&self, module: usize, segments: &[String]) -> bool {
        let Some(first) = segments.first() else {
            return false;
        };
        if matches!(first.as_str(), "crate" | "self" | "super" | "Self") {
            return true;
        }
        if let Some(entries) = self.modules[module].explicit_imports.get(first) {
            if entries
                .iter()
                .any(|entry| self.import_target_is_local(module, &entry.target, 0))
            {
                return true;
            }
        }
        if self.modules[module]
            .glob_imports
            .iter()
            .any(|entry| self.import_target_is_local(module, &entry.target, 0))
        {
            return true;
        }
        let module_node = &self.modules[module];
        if module_node.children.contains_key(first)
            || module_node.functions.contains_key(first)
            || module_node.impl_types.contains_key(first)
        {
            return true;
        }
        if is_external_root(first) {
            return false;
        }
        match first.chars().next() {
            Some(character) if character.is_ascii_uppercase() => false,
            Some(_) => true,
            None => false,
        }
    }

    fn import_target_is_local(&self, module: usize, target: &[String], depth: usize) -> bool {
        is_import_target_local(&self.modules, module, target, depth)
    }

    fn resolve_calls(self) -> CallGraph {
        let candidates: Vec<bool> = self
            .calls
            .iter()
            .map(|call| {
                if call.method_name.is_some() {
                    false
                } else {
                    self.is_local_candidate(call.module, &call.path)
                }
            })
            .collect();
        let mut edges = Vec::new();
        let mut truncated = false;
        let mut resolver = Resolver::new(&self.modules);
        for (call, crate_local_candidate) in self.calls.iter().zip(candidates) {
            if edges.len() >= MAX_CALL_GRAPH_EDGES {
                truncated = true;
                break;
            }
            let (resolution, reexport_hops) = if let Some(method_name) = &call.method_name {
                match &call.receiver_type {
                    Some(receiver_type) => {
                        let resolved =
                            resolver.resolve_method(call.module, receiver_type, method_name);
                        (resolved.to_call_resolution(), resolved.hops)
                    }
                    None => (
                        CallResolution::Unresolved(UnresolvedReason::DynamicDispatch),
                        0,
                    ),
                }
            } else if call.qself {
                (
                    CallResolution::Unresolved(UnresolvedReason::UnsupportedPath),
                    0,
                )
            } else {
                let resolved =
                    resolver.resolve_call(call.module, &call.path, call.impl_type.as_deref());
                (resolved.to_call_resolution(), resolved.hops)
            };
            edges.push(CallEdge {
                caller: call.caller,
                call_path: call.call_path.clone(),
                span: call.span,
                resolution,
                reexport_hops,
                crate_local_candidate,
            });
        }
        edges.sort_by_key(|edge| {
            (
                edge.caller,
                edge.span.line,
                edge.span.column,
                edge.call_path.clone(),
            )
        });
        drop(resolver);
        let issues = collect_reexport_issues(&self.modules);
        CallGraph {
            functions: self.functions,
            edges,
            issues,
            truncated,
        }
    }
}

fn collect_reexport_issues(modules: &[ModuleNode]) -> Vec<CallGraphIssue> {
    let mut resolver = Resolver::new(modules);
    let mut issues = Vec::new();
    let mut module_edges: Vec<ModuleReexportEdge> = Vec::new();
    for (module_id, module) in modules.iter().enumerate() {
        for entries in module.explicit_imports.values() {
            for entry in entries {
                if !entry.is_public {
                    continue;
                }
                let target = entry.target.join("::");
                let resolved = resolver.resolve_any(module_id, &entry.target, None, 0);
                match resolved.outcome {
                    LookupOutcome::Found(Target::Module(target_module)) => {
                        module_edges.push(ModuleReexportEdge {
                            from: module_id,
                            to: target_module,
                            file: entry.file.clone(),
                            span: entry.span,
                            target,
                        });
                    }
                    LookupOutcome::Found(Target::Function(_)) | LookupOutcome::Ambiguous(_) => {}
                    LookupOutcome::Unresolved(reason) => {
                        record_reexport_issue(
                            &mut issues,
                            modules,
                            module_id,
                            entry,
                            &target,
                            reason,
                        );
                    }
                }
            }
        }
        for entry in &module.glob_imports {
            if !entry.is_public {
                continue;
            }
            let target = format!("{}::*", entry.target.join("::"));
            let resolved = resolver.resolve_any(module_id, &entry.target, None, 0);
            match resolved.outcome {
                LookupOutcome::Found(Target::Module(target_module)) => {
                    module_edges.push(ModuleReexportEdge {
                        from: module_id,
                        to: target_module,
                        file: entry.file.clone(),
                        span: entry.span,
                        target,
                    });
                }
                LookupOutcome::Found(Target::Function(_)) | LookupOutcome::Ambiguous(_) => {}
                LookupOutcome::Unresolved(reason) => {
                    record_reexport_issue(&mut issues, modules, module_id, entry, &target, reason);
                }
            }
        }
    }
    detect_module_reexport_cycles(&module_edges, &mut issues);
    issues.sort_by(|a, b| {
        (
            normalize_path_text(&a.file),
            a.span.line,
            a.span.column,
            a.kind,
            a.target.as_str(),
        )
            .cmp(&(
                normalize_path_text(&b.file),
                b.span.line,
                b.span.column,
                b.kind,
                b.target.as_str(),
            ))
    });
    issues.dedup_by(|a, b| {
        a.kind == b.kind && a.file == b.file && a.span == b.span && a.target == b.target
    });
    issues
}

fn record_reexport_issue(
    issues: &mut Vec<CallGraphIssue>,
    modules: &[ModuleNode],
    module_id: usize,
    entry: &ImportEntry,
    target: &str,
    reason: UnresolvedReason,
) {
    let kind = match reason {
        UnresolvedReason::ReexportCycle => CallGraphIssueKind::ReexportCycle,
        UnresolvedReason::ReexportDepthLimit => CallGraphIssueKind::ReexportDepthLimit,
        UnresolvedReason::MissingDefinition | UnresolvedReason::NotAFunction => {
            if is_import_target_local(modules, module_id, &entry.target, 0) {
                CallGraphIssueKind::UnresolvedReexport
            } else {
                return;
            }
        }
        UnresolvedReason::External
        | UnresolvedReason::UnsupportedPath
        | UnresolvedReason::DynamicDispatch => return,
    };
    issues.push(CallGraphIssue {
        kind,
        file: entry.file.clone(),
        span: entry.span,
        target: truncate(target, MAX_CALL_PATH_LEN),
    });
}

#[derive(Debug, Clone)]
struct ModuleReexportEdge {
    from: usize,
    to: usize,
    file: PathBuf,
    span: Span,
    target: String,
}

fn detect_module_reexport_cycles(edges: &[ModuleReexportEdge], issues: &mut Vec<CallGraphIssue>) {
    if edges.is_empty() {
        return;
    }
    let mut adjacency: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for edge in edges {
        adjacency.entry(edge.from).or_default().insert(edge.to);
    }
    for edge in edges {
        if can_reach(&adjacency, edge.to, edge.from) {
            issues.push(CallGraphIssue {
                kind: CallGraphIssueKind::ReexportCycle,
                file: edge.file.clone(),
                span: edge.span,
                target: truncate(&edge.target, MAX_CALL_PATH_LEN),
            });
        }
    }
}

fn can_reach(adjacency: &BTreeMap<usize, BTreeSet<usize>>, start: usize, goal: usize) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(node) = stack.pop() {
        if !visited.insert(node) {
            continue;
        }
        let Some(next_nodes) = adjacency.get(&node) else {
            continue;
        };
        for &next in next_nodes {
            if next == goal {
                return true;
            }
            if !visited.contains(&next) {
                stack.push(next);
            }
        }
    }
    false
}

fn is_import_target_local(
    modules: &[ModuleNode],
    module: usize,
    target: &[String],
    depth: usize,
) -> bool {
    if depth > MAX_REEXPORT_DEPTH {
        return false;
    }
    let Some(first) = target.first() else {
        return false;
    };
    if matches!(first.as_str(), "crate" | "self" | "super" | "Self") {
        return true;
    }
    if is_external_root(first) {
        return false;
    }
    if let Some(entries) = modules[module].explicit_imports.get(first) {
        if entries
            .iter()
            .any(|entry| is_import_target_local(modules, module, &entry.target, depth + 1))
        {
            return true;
        }
    }
    let module_node = &modules[module];
    module_node.children.contains_key(first)
        || module_node.functions.contains_key(first)
        || module_node.impl_types.contains_key(first)
}

#[derive(Debug, Default)]
struct CollectedUse {
    aliases: Vec<(String, Vec<String>)>,
    globs: Vec<Vec<String>>,
}

impl CollectedUse {
    fn collect_tree(&mut self, tree: &syn::UseTree, prefix: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                self.collect_tree(&path.tree, prefix);
                prefix.pop();
            }
            syn::UseTree::Name(name) => {
                if name.ident == "self" {
                    if let Some(alias) = prefix.last() {
                        self.aliases.push((alias.clone(), prefix.clone()));
                    }
                } else {
                    let mut target = prefix.clone();
                    target.push(name.ident.to_string());
                    self.aliases.push((name.ident.to_string(), target));
                }
            }
            syn::UseTree::Rename(rename) => {
                if rename.ident == "self" {
                    if !prefix.is_empty() {
                        self.aliases
                            .push((rename.rename.to_string(), prefix.clone()));
                    }
                } else {
                    let mut target = prefix.clone();
                    target.push(rename.ident.to_string());
                    self.aliases.push((rename.rename.to_string(), target));
                }
            }
            syn::UseTree::Glob(_) => {
                if !prefix.is_empty() {
                    self.globs.push(prefix.clone());
                }
            }
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.collect_tree(item, prefix);
                }
            }
        }
    }
}

struct CallCollector<'a> {
    caller: FunctionId,
    module: usize,
    impl_type: Option<String>,
    generic_parameters: BTreeSet<String>,
    type_environment: &'a TypeEnvironment,
    calls: Vec<RawCall>,
}

impl<'ast> Visit<'ast> for CallCollector<'_> {
    fn visit_item(&mut self, _node: &'ast syn::Item) {}

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*node.func {
            let segments: Vec<String> = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            if !segments.is_empty() {
                let mut call_path = segments.join("::");
                if path.path.leading_colon.is_some() {
                    call_path = format!("::{call_path}");
                }
                self.calls.push(RawCall {
                    caller: self.caller,
                    module: self.module,
                    impl_type: self.impl_type.clone(),
                    path: segments,
                    call_path: truncate(&call_path, MAX_CALL_PATH_LEN),
                    span: span_from(node),
                    qself: path.qself.is_some(),
                    method_name: None,
                    receiver_type: None,
                });
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method_name = node.method.to_string();
        let receiver_type = receiver_type(
            &node.receiver,
            self.type_environment,
            self.impl_type.as_deref(),
            &self.generic_parameters,
        );
        let receiver = node
            .receiver
            .to_token_stream()
            .to_string()
            .split_whitespace()
            .collect::<String>();
        self.calls.push(RawCall {
            caller: self.caller,
            module: self.module,
            impl_type: self.impl_type.clone(),
            path: vec![method_name.clone()],
            call_path: truncate(&format!("{receiver}.{method_name}"), MAX_CALL_PATH_LEN),
            span: span_from(node),
            qself: false,
            method_name: Some(method_name),
            receiver_type,
        });
        visit::visit_expr_method_call(self, node);
    }
}

fn receiver_type(
    receiver: &syn::Expr,
    type_environment: &TypeEnvironment,
    impl_type: Option<&str>,
    generic_parameters: &BTreeSet<String>,
) -> Option<String> {
    match receiver {
        syn::Expr::Path(path) if path.qself.is_none() && path.path.segments.len() == 1 => {
            let name = path.path.segments.first()?.ident.to_string();
            if matches!(name.as_str(), "self" | "Self") {
                return impl_type
                    .and_then(|type_name| concrete_type_name(type_name, generic_parameters));
            }
            let start = receiver.span().start();
            match type_environment.lookup_at(&name, start.line, start.column + 1) {
                TypeInfo::Known(type_name) => concrete_type_name(&type_name, generic_parameters),
                TypeInfo::Unknown => None,
            }
        }
        syn::Expr::Reference(reference) => receiver_type(
            &reference.expr,
            type_environment,
            impl_type,
            generic_parameters,
        ),
        syn::Expr::Paren(paren) => {
            receiver_type(&paren.expr, type_environment, impl_type, generic_parameters)
        }
        syn::Expr::Group(group) => {
            receiver_type(&group.expr, type_environment, impl_type, generic_parameters)
        }
        _ => None,
    }
}

fn type_parameter_names(generics: &syn::Generics) -> BTreeSet<String> {
    generics
        .params
        .iter()
        .filter_map(|parameter| match parameter {
            syn::GenericParam::Type(type_parameter) => Some(type_parameter.ident.to_string()),
            syn::GenericParam::Lifetime(_) | syn::GenericParam::Const(_) => None,
        })
        .collect()
}

fn concrete_type_name(type_name: &str, generic_parameters: &BTreeSet<String>) -> Option<String> {
    fn path_type(ty: &syn::Type, generic_parameters: &BTreeSet<String>) -> Option<String> {
        match ty {
            syn::Type::Path(path) if path.qself.is_none() => {
                if path
                    .path
                    .segments
                    .iter()
                    .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
                {
                    return None;
                }
                if path.path.segments.len() == 1 {
                    let name = path.path.segments.first()?.ident.to_string();
                    if generic_parameters.contains(&name) {
                        return None;
                    }
                    let mut characters = name.chars();
                    if matches!(characters.next(), Some(first) if first.is_ascii_uppercase())
                        && characters.all(|character| character.is_ascii_digit())
                    {
                        return None;
                    }
                }
                Some(
                    path.to_token_stream()
                        .to_string()
                        .split_whitespace()
                        .collect(),
                )
            }
            syn::Type::Reference(reference) => path_type(&reference.elem, generic_parameters),
            syn::Type::Paren(paren) => path_type(&paren.elem, generic_parameters),
            syn::Type::Group(group) => path_type(&group.elem, generic_parameters),
            _ => None,
        }
    }

    path_type(&syn::parse_str(type_name).ok()?, generic_parameters)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    Function(FunctionId),
    Module(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LookupOutcome {
    Found(Target),
    Ambiguous(Vec<Target>),
    Unresolved(UnresolvedReason),
}

#[derive(Debug, Clone)]
struct ResolvedQuery {
    outcome: LookupOutcome,
    hops: usize,
}

impl ResolvedQuery {
    fn new(outcome: LookupOutcome, hops: usize) -> Self {
        ResolvedQuery { outcome, hops }
    }

    fn to_call_resolution(&self) -> CallResolution {
        match &self.outcome {
            LookupOutcome::Found(Target::Function(id)) => CallResolution::Resolved(*id),
            LookupOutcome::Found(Target::Module(_)) => {
                CallResolution::Unresolved(UnresolvedReason::NotAFunction)
            }
            LookupOutcome::Ambiguous(targets) => {
                let mut ids: BTreeSet<FunctionId> = BTreeSet::new();
                let mut has_non_function = false;
                for target in targets {
                    match target {
                        Target::Function(id) => {
                            ids.insert(*id);
                        }
                        Target::Module(_) => has_non_function = true,
                    }
                }
                if ids.is_empty() {
                    CallResolution::Unresolved(UnresolvedReason::NotAFunction)
                } else if ids.len() == 1 && !has_non_function {
                    CallResolution::Resolved(*ids.iter().next().unwrap_or(&FunctionId(0)))
                } else {
                    CallResolution::Ambiguous(ids.into_iter().collect())
                }
            }
            LookupOutcome::Unresolved(reason) => CallResolution::Unresolved(*reason),
        }
    }
}

struct Resolver<'a> {
    modules: &'a [ModuleNode],
    stack: Vec<(usize, Vec<String>)>,
}

impl<'a> Resolver<'a> {
    fn new(modules: &'a [ModuleNode]) -> Self {
        Resolver {
            modules,
            stack: Vec::new(),
        }
    }

    fn resolve_call(
        &mut self,
        scope: usize,
        segments: &[String],
        impl_type: Option<&str>,
    ) -> ResolvedQuery {
        self.resolve_any(scope, segments, impl_type, 0)
    }

    fn resolve_method(
        &self,
        scope: usize,
        receiver_type: &str,
        method_name: &str,
    ) -> ResolvedQuery {
        let root = self.modules[scope].root;
        let mut exact_inherent = BTreeSet::new();
        let mut exact_trait = BTreeSet::new();
        let mut fallback_inherent = BTreeSet::new();
        let mut fallback_trait = BTreeSet::new();
        let receiver_base = receiver_type.rsplit("::").next().unwrap_or(receiver_type);

        for module in self.modules.iter().filter(|module| module.root == root) {
            for (type_name, methods) in &module.impl_types {
                if let Some(ids) = methods.get(method_name) {
                    if type_name == receiver_type {
                        exact_inherent.extend(ids.iter().copied());
                    } else if type_name.rsplit("::").next() == Some(receiver_base) {
                        fallback_inherent.extend(ids.iter().copied());
                    }
                }
            }
            for ((type_name, name), ids) in &module.trait_impl_types {
                if name != method_name {
                    continue;
                }
                if type_name == receiver_type {
                    exact_trait.extend(ids.iter().copied());
                } else if type_name.rsplit("::").next() == Some(receiver_base) {
                    fallback_trait.extend(ids.iter().copied());
                }
            }
        }

        let inherent = if exact_inherent.is_empty() {
            fallback_inherent
        } else {
            exact_inherent
        };
        if !inherent.is_empty() {
            return resolved_functions(inherent.into_iter().collect(), 0);
        }

        let trait_methods = if exact_trait.is_empty() {
            fallback_trait
        } else {
            exact_trait
        };
        if trait_methods.is_empty() {
            ResolvedQuery::new(
                LookupOutcome::Unresolved(UnresolvedReason::MissingDefinition),
                0,
            )
        } else {
            resolved_functions(trait_methods.into_iter().collect(), 0)
        }
    }

    fn resolve_any(
        &mut self,
        scope: usize,
        segments: &[String],
        impl_type: Option<&str>,
        depth: usize,
    ) -> ResolvedQuery {
        if depth > MAX_REEXPORT_DEPTH {
            return ResolvedQuery::new(
                LookupOutcome::Unresolved(UnresolvedReason::ReexportDepthLimit),
                depth,
            );
        }
        let (scope, normalized, self_prefixed) = self.normalize_prefix(scope, segments, impl_type);
        let normalized = match normalized {
            Ok(normalized) => normalized,
            Err(reason) => return ResolvedQuery::new(LookupOutcome::Unresolved(reason), depth),
        };
        if normalized.is_empty() {
            return ResolvedQuery::new(LookupOutcome::Found(Target::Module(scope)), depth);
        }
        let key = (scope, normalized.clone());
        if self.stack.contains(&key) {
            return ResolvedQuery::new(
                LookupOutcome::Unresolved(UnresolvedReason::ReexportCycle),
                depth,
            );
        }
        self.stack.push(key);
        let mut result = self.resolve_in_scope(scope, &normalized, impl_type, depth);
        self.stack.pop();

        if self_prefixed
            && normalized.len() == 1
            && matches!(
                result.outcome,
                LookupOutcome::Unresolved(UnresolvedReason::MissingDefinition)
            )
        {
            if let Some(impl_type) = impl_type {
                if let Some(ids) = self.modules[scope]
                    .impl_types
                    .get(impl_type)
                    .and_then(|methods| methods.get(&normalized[0]))
                {
                    result = resolved_functions(ids.clone(), result.hops);
                }
            }
        }
        result
    }

    fn normalize_prefix(
        &self,
        mut scope: usize,
        segments: &[String],
        impl_type: Option<&str>,
    ) -> (usize, Result<Vec<String>, UnresolvedReason>, bool) {
        let mut remaining = segments.to_vec();
        if let Some(first) = remaining.first() {
            if first == "Self" {
                match impl_type {
                    Some(name) => remaining[0] = name.to_string(),
                    None => return (scope, Err(UnresolvedReason::UnsupportedPath), false),
                }
            }
        }
        let mut consumed = 0usize;
        let mut self_prefixed = false;
        loop {
            match remaining.get(consumed).map(String::as_str) {
                Some("crate") => {
                    scope = self.modules[scope].root;
                    consumed += 1;
                }
                Some("self") => {
                    self_prefixed = true;
                    consumed += 1;
                }
                Some("super") => {
                    let Some(parent) = self.modules[scope].parent else {
                        return (scope, Err(UnresolvedReason::MissingDefinition), false);
                    };
                    scope = parent;
                    consumed += 1;
                }
                _ => break,
            }
        }
        let normalized = remaining.split_off(consumed);
        (scope, Ok(normalized), self_prefixed)
    }

    fn resolve_in_scope(
        &mut self,
        scope: usize,
        segments: &[String],
        impl_type: Option<&str>,
        depth: usize,
    ) -> ResolvedQuery {
        let Some(first) = segments.first() else {
            return ResolvedQuery::new(LookupOutcome::Found(Target::Module(scope)), depth);
        };
        let rest = &segments[1..];

        if let Some(entries) = self.modules[scope].explicit_imports.get(first).cloned() {
            let mut outcomes = Vec::new();
            for entry in entries {
                let mut combined = entry.target.clone();
                combined.extend_from_slice(rest);
                outcomes.push(self.resolve_any(scope, &combined, impl_type, depth + 1));
            }
            return combine_explicit(outcomes);
        }

        if let Some(child) = self.modules[scope].children.get(first).copied() {
            return self.resolve_any(child, rest, impl_type, depth);
        }

        if let Some(ids) = self.modules[scope].functions.get(first).cloned() {
            if rest.is_empty() {
                return resolved_functions(ids, depth);
            }
            return ResolvedQuery::new(
                LookupOutcome::Unresolved(UnresolvedReason::NotAFunction),
                depth,
            );
        }

        if let Some(methods) = self.modules[scope].impl_types.get(first).cloned() {
            if rest.len() == 1 {
                if let Some(ids) = methods.get(&rest[0]) {
                    return resolved_functions(ids.clone(), depth);
                }
                return ResolvedQuery::new(
                    LookupOutcome::Unresolved(UnresolvedReason::MissingDefinition),
                    depth,
                );
            }
            return ResolvedQuery::new(
                LookupOutcome::Unresolved(UnresolvedReason::NotAFunction),
                depth,
            );
        }

        let globs = self.modules[scope].glob_imports.clone();
        if !globs.is_empty() {
            let mut outcomes = Vec::new();
            let mut fallback_reasons = Vec::new();
            for glob in globs {
                let prefix_result = self.resolve_any(scope, &glob.target, impl_type, depth + 1);
                match prefix_result.outcome {
                    LookupOutcome::Found(Target::Module(module_id)) => {
                        outcomes.push(self.resolve_any(module_id, segments, impl_type, depth + 1));
                    }
                    LookupOutcome::Unresolved(reason) => fallback_reasons.push(reason),
                    LookupOutcome::Found(Target::Function(_)) | LookupOutcome::Ambiguous(_) => {}
                }
            }
            if !outcomes.is_empty() {
                let combined = combine_globs(outcomes);
                if !matches!(
                    combined.outcome,
                    LookupOutcome::Unresolved(UnresolvedReason::MissingDefinition)
                ) {
                    return combined;
                }
            }
            if let Some(reason) = preferred_reason(fallback_reasons) {
                return ResolvedQuery::new(LookupOutcome::Unresolved(reason), depth);
            }
        }

        ResolvedQuery::new(
            LookupOutcome::Unresolved(UnresolvedReason::MissingDefinition),
            depth,
        )
    }
}

fn resolved_functions(ids: Vec<FunctionId>, hops: usize) -> ResolvedQuery {
    let unique: BTreeSet<FunctionId> = ids.into_iter().collect();
    match unique.len() {
        0 => ResolvedQuery::new(
            LookupOutcome::Unresolved(UnresolvedReason::MissingDefinition),
            hops,
        ),
        1 => ResolvedQuery::new(
            LookupOutcome::Found(Target::Function(
                *unique.iter().next().unwrap_or(&FunctionId(0)),
            )),
            hops,
        ),
        _ => ResolvedQuery::new(
            LookupOutcome::Ambiguous(unique.into_iter().map(Target::Function).collect()),
            hops,
        ),
    }
}

fn combine_explicit(outcomes: Vec<ResolvedQuery>) -> ResolvedQuery {
    let mut targets: BTreeSet<Target> = BTreeSet::new();
    let mut ambiguous = false;
    let mut reasons = Vec::new();
    let mut hops = 0usize;
    for outcome in outcomes {
        hops = hops.max(outcome.hops);
        match outcome.outcome {
            LookupOutcome::Found(target) => {
                targets.insert(target);
            }
            LookupOutcome::Ambiguous(found) => {
                ambiguous = true;
                targets.extend(found);
            }
            LookupOutcome::Unresolved(reason) => reasons.push(reason),
        }
    }
    if targets.len() > 1
        || (ambiguous && !targets.is_empty())
        || (!reasons.is_empty() && !targets.is_empty())
    {
        return ResolvedQuery::new(
            LookupOutcome::Ambiguous(targets.into_iter().collect()),
            hops,
        );
    }
    if let Some(target) = targets.into_iter().next() {
        return ResolvedQuery::new(LookupOutcome::Found(target), hops);
    }
    let reason = preferred_reason(reasons).unwrap_or(UnresolvedReason::MissingDefinition);
    ResolvedQuery::new(LookupOutcome::Unresolved(reason), hops)
}

fn combine_globs(outcomes: Vec<ResolvedQuery>) -> ResolvedQuery {
    let mut targets: BTreeSet<Target> = BTreeSet::new();
    let mut ambiguous = false;
    let mut reasons = Vec::new();
    let mut hops = 0usize;
    for outcome in outcomes {
        hops = hops.max(outcome.hops);
        match outcome.outcome {
            LookupOutcome::Found(target) => {
                targets.insert(target);
            }
            LookupOutcome::Ambiguous(found) => {
                ambiguous = true;
                targets.extend(found);
            }
            LookupOutcome::Unresolved(reason) => reasons.push(reason),
        }
    }
    if targets.len() > 1 || ambiguous {
        return ResolvedQuery::new(
            LookupOutcome::Ambiguous(targets.into_iter().collect()),
            hops,
        );
    }
    if let Some(target) = targets.into_iter().next() {
        return ResolvedQuery::new(LookupOutcome::Found(target), hops);
    }
    let reason = preferred_reason(reasons).unwrap_or(UnresolvedReason::MissingDefinition);
    ResolvedQuery::new(LookupOutcome::Unresolved(reason), hops)
}

fn preferred_reason(reasons: Vec<UnresolvedReason>) -> Option<UnresolvedReason> {
    if reasons.is_empty() {
        return None;
    }
    if reasons.contains(&UnresolvedReason::ReexportCycle) {
        return Some(UnresolvedReason::ReexportCycle);
    }
    if reasons.contains(&UnresolvedReason::ReexportDepthLimit) {
        return Some(UnresolvedReason::ReexportDepthLimit);
    }
    reasons.into_iter().next()
}

fn is_external_root(name: &str) -> bool {
    matches!(
        name,
        "std"
            | "core"
            | "alloc"
            | "proc_macro"
            | "soroban_sdk"
            | "serde"
            | "serde_json"
            | "toml"
            | "syn"
            | "quote"
            | "thiserror"
            | "anyhow"
            | "ureq"
            | "url"
            | "sha2"
            | "hex"
            | "ed25519_dalek"
            | "walkdir"
            | "globset"
    )
}

fn render_type_name(ty: &syn::Type) -> String {
    let rendered = ty.to_token_stream().to_string();
    rendered.split_whitespace().collect::<Vec<_>>().join("")
}

fn fn_span(sig: &syn::Signature, block: &syn::Block) -> Span {
    let start = sig.span().start();
    let end = block.span().end();
    Span {
        line: start.line,
        column: start.column + 1,
        end_line: end.line,
        end_column: end.column + 1,
    }
}

fn span_from<T: Spanned>(node: &T) -> Span {
    let span = node.span();
    let start = span.start();
    let end = span.end();
    Span {
        line: start.line,
        column: start.column + 1,
        end_line: end.line,
        end_column: end.column + 1,
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::parse_source;

    fn parsed(path: &str, crate_root: &str, source: &str) -> ParsedSource {
        parse_source(Path::new(path), Path::new(crate_root), source)
    }

    fn graph(sources: &[ParsedSource]) -> CallGraph {
        build_call_graph(sources)
    }

    fn resolved_edges(graph: &CallGraph) -> Vec<&CallEdge> {
        graph
            .edges
            .iter()
            .filter(|edge| edge.is_resolved())
            .collect()
    }

    #[test]
    fn resolves_cross_file_calls_with_spans() {
        let sources = vec![
            parsed(
                "src/lib.rs",
                ".",
                "mod helpers;\npub fn run() {\n    helpers::assist();\n}\n",
            ),
            parsed(
                "src/helpers.rs",
                ".",
                "pub fn assist() {\n    let _ = 1;\n}\n",
            ),
        ];
        let graph = graph(&sources);
        assert_eq!(graph.functions().len(), 2);
        let run = graph.function_by_path("crate::run").expect("entry");
        let assist = graph
            .function_by_path("crate::helpers::assist")
            .expect("helper");
        assert!(assist.span.line >= 1);
        assert!(run.span.end_line >= run.span.line);

        let edges = resolved_edges(&graph);
        assert_eq!(edges.len(), 1);
        let edge = edges[0];
        assert_eq!(edge.caller, run.id);
        assert_eq!(edge.target(), Some(assist.id));
        assert_eq!(edge.call_path, "helpers::assist");
        assert_eq!(edge.span.line, 3);
        assert_eq!(edge.span.column, 5);
        assert!(edge.is_cross_file(&graph));
        assert_eq!(graph.cross_file_edges().count(), 1);
    }

    #[test]
    fn resolves_calls_inside_nested_inline_and_file_modules() {
        let sources = vec![
            parsed(
                "src/lib.rs",
                ".",
                "mod outer {\n    pub mod inner {\n        pub fn deep() {}\n    }\n    pub fn call() {\n        inner::deep();\n    }\n}\npub fn top() {\n    outer::inner::deep();\n}\n",
            ),
            parsed(
                "src/outer/file_inner.rs",
                ".",
                "pub fn leaf() {}\npub fn call_leaf() { super::call(); }\n",
            ),
        ];
        let graph = graph(&sources);
        let deep = graph
            .function_by_path("crate::outer::inner::deep")
            .expect("deep helper");
        let call = graph
            .function_by_path("crate::outer::call")
            .expect("outer call");
        let top = graph.function_by_path("crate::top").expect("top");
        let targets_of = |caller: FunctionId| -> Vec<Option<FunctionId>> {
            graph.edges_from(caller).map(|edge| edge.target()).collect()
        };
        assert_eq!(targets_of(call.id), vec![Some(deep.id)]);
        assert_eq!(targets_of(top.id), vec![Some(deep.id)]);
        assert!(graph
            .function_by_path("crate::outer::file_inner::leaf")
            .is_some());
    }

    #[test]
    fn resolves_glob_imports_to_the_defining_module() {
        let sources = vec![
            parsed(
                "src/lib.rs",
                ".",
                "mod helpers;\nuse crate::helpers::*;\npub fn run() {\n    assist();\n}\n",
            ),
            parsed(
                "src/helpers.rs",
                ".",
                "pub fn assist() {}\npub fn other() {}\n",
            ),
        ];
        let graph = graph(&sources);
        let run = graph.function_by_path("crate::run").expect("entry");
        let assist = graph
            .function_by_path("crate::helpers::assist")
            .expect("helper");
        let edges: Vec<_> = graph.edges_from(run.id).collect();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].target(), Some(assist.id));
        assert!(edges[0].reexport_hops >= 1);
    }

    #[test]
    fn name_collisions_stay_resolved_per_module_and_globs_are_ambiguous() {
        let sources = vec![
            parsed(
                "src/lib.rs",
                ".",
                "mod a;\nmod b;\nuse crate::a::*;\nuse crate::b::*;\npub fn explicit() {\n    a::helper();\n    b::helper();\n}\npub fn collision() {\n    helper();\n}\n",
            ),
            parsed("src/a.rs", ".", "pub fn helper() {}\n"),
            parsed("src/b.rs", ".", "pub fn helper() {}\n"),
        ];
        let graph = graph(&sources);
        let a_helper = graph
            .function_by_path("crate::a::helper")
            .expect("a helper");
        let b_helper = graph
            .function_by_path("crate::b::helper")
            .expect("b helper");
        assert_ne!(a_helper.id, b_helper.id);

        let explicit = graph
            .function_by_path("crate::explicit")
            .expect("explicit caller");
        let explicit_targets: Vec<_> = graph
            .edges_from(explicit.id)
            .map(|edge| edge.target())
            .collect();
        assert_eq!(explicit_targets, vec![Some(a_helper.id), Some(b_helper.id)]);

        let collision = graph
            .function_by_path("crate::collision")
            .expect("collision caller");
        let edge = graph
            .edges_from(collision.id)
            .next()
            .expect("collision edge");
        assert!(edge.resolution.is_ambiguous());
        assert_eq!(edge.resolution.targets(), vec![a_helper.id, b_helper.id]);
        assert!(edge.is_unresolved());
    }

    #[test]
    fn unresolved_local_edges_are_reported_as_diagnostics() {
        let sources = vec![parsed(
            "src/lib.rs",
            ".",
            "pub fn run() {\n    crate::missing::ghost();\n    let _ = String::from_utf8(Vec::new());\n}\n",
        )];
        let graph = graph(&sources);
        let unresolved: Vec<_> = graph.unresolved_edges().collect();
        assert_eq!(unresolved.len(), 2);
        assert!(unresolved
            .iter()
            .any(|edge| edge.call_path == "crate::missing::ghost"
                && edge.resolution.unresolved_reason()
                    == Some(UnresolvedReason::MissingDefinition)));
        assert!(unresolved
            .iter()
            .any(|edge| edge.call_path == "String::from_utf8" && !edge.crate_local_candidate));

        let diagnostics = graph.diagnostics(|path| path.to_path_buf());
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, DiagnosticCode::CallGraphUnresolved);
        assert!(diagnostics[0]
            .message
            .contains("unresolved crate-local call to `crate::missing::ghost`"));
        assert_eq!(diagnostics[0].line, Some(2));
    }

    #[test]
    fn ambiguous_edges_are_reported_without_guessing() {
        let sources = vec![
            parsed(
                "src/lib.rs",
                ".",
                "mod a;\nmod b;\nuse crate::a::*;\nuse crate::b::*;\npub fn run() {\n    helper();\n}\n",
            ),
            parsed("src/a.rs", ".", "pub fn helper() {}\n"),
            parsed("src/b.rs", ".", "pub fn helper() {}\n"),
        ];
        let graph = graph(&sources);
        let diagnostics = graph.diagnostics(|path| path.to_path_buf());
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, DiagnosticCode::CallGraphUnresolved);
        assert!(diagnostics[0]
            .message
            .contains("ambiguous crate-local call"));
        assert!(diagnostics[0]
            .message
            .contains("no call-graph edge was guessed"));
    }

    #[test]
    fn simple_reexport_paths_resolve_to_the_original_definition() {
        let sources = vec![
            parsed(
                "src/lib.rs",
                ".",
                "mod inner;\nmod facade;\nuse crate::facade::alias;\npub fn run() {\n    alias();\n    facade::alias();\n}\n",
            ),
            parsed("src/inner.rs", ".", "pub fn target() {}\n"),
            parsed(
                "src/facade.rs",
                ".",
                "pub use crate::inner::target as alias;\n",
            ),
        ];
        let graph = graph(&sources);
        let target = graph
            .function_by_path("crate::inner::target")
            .expect("original definition");
        let run = graph.function_by_path("crate::run").expect("caller");
        let edges: Vec<_> = graph.edges_from(run.id).collect();
        assert_eq!(edges.len(), 2);
        assert!(edges
            .iter()
            .all(|edge| edge.target() == Some(target.id) && edge.reexport_hops >= 1));
        assert_eq!(graph.cross_file_edges().count(), 2);
    }

    #[test]
    fn reexport_chains_resolve_to_the_original_definition() {
        let sources = vec![
            parsed(
                "src/lib.rs",
                ".",
                "mod inner;\nmod first;\nmod second;\npub fn run() {\n    crate::second::alias();\n}\n",
            ),
            parsed("src/inner.rs", ".", "pub fn target() {}\n"),
            parsed(
                "src/first.rs",
                ".",
                "pub use crate::inner::target as middle;\n",
            ),
            parsed(
                "src/second.rs",
                ".",
                "pub use crate::first::middle as alias;\n",
            ),
        ];
        let graph = graph(&sources);
        let target = graph
            .function_by_path("crate::inner::target")
            .expect("original definition");
        let run = graph.function_by_path("crate::run").expect("caller");
        let edge = graph
            .edges_from(run.id)
            .next()
            .expect("reexported call edge");
        assert_eq!(edge.resolution.target(), Some(target.id));
        assert_eq!(edge.original_definition(), Some(target.id));
        assert!(edge.followed_reexports());
        assert_eq!(edge.reexport_hops, 2);
        assert!(graph.reexport_cycles().next().is_none());
    }

    #[test]
    fn cyclic_reexports_are_detected_and_reported_without_panicking() {
        let sources = vec![
            parsed(
                "src/lib.rs",
                ".",
                "mod a;\nmod b;\npub fn run() {\n    a::target();\n}\n",
            ),
            parsed("src/a.rs", ".", "pub use crate::b::target;\n"),
            parsed("src/b.rs", ".", "pub use crate::a::target;\n"),
        ];
        let graph = graph(&sources);
        let run = graph.function_by_path("crate::run").expect("caller");
        let edge = graph.edges_from(run.id).next().expect("cyclic edge");
        assert_eq!(
            edge.resolution.unresolved_reason(),
            Some(UnresolvedReason::ReexportCycle)
        );
        assert!(graph
            .issues()
            .iter()
            .any(|issue| issue.kind == CallGraphIssueKind::ReexportCycle));
        assert!(graph.reexport_cycles().next().is_some());
        let diagnostics = graph.diagnostics(|path| path.to_path_buf());
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == DiagnosticCode::ReexportCycle));
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message.contains("cycle")));
    }

    #[test]
    fn reexport_depth_cap_is_recorded_in_diagnostics() {
        let mut source = String::new();
        for index in 0..=MAX_REEXPORT_DEPTH {
            source.push_str(&format!(
                "mod m{index} {{ pub use crate::m{}::target; }}\n",
                index + 1
            ));
        }
        source.push_str(&format!(
            "mod m{} {{ pub fn target() {{}} }}\n",
            MAX_REEXPORT_DEPTH + 1
        ));
        source.push_str("pub fn run() { crate::m0::target(); }\n");
        let sources = vec![parsed("src/lib.rs", ".", &source)];
        let graph = graph(&sources);
        let diagnostics = graph.diagnostics(|path| path.to_path_buf());
        let depth_diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == DiagnosticCode::ReexportDepthLimit)
            .expect("depth cap diagnostic");
        assert!(depth_diagnostic
            .message
            .contains(&MAX_REEXPORT_DEPTH.to_string()));
    }

    #[test]
    fn unresolved_reexport_aliases_are_reported_without_panicking() {
        let sources = vec![
            parsed(
                "src/lib.rs",
                ".",
                "mod facade;\npub fn run() {\n    facade::alias();\n}\n",
            ),
            parsed(
                "src/facade.rs",
                ".",
                "pub use crate::missing::ghost as alias;\n",
            ),
        ];
        let graph = graph(&sources);
        let diagnostics = graph.diagnostics(|path| path.to_path_buf());
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.code == DiagnosticCode::CallGraphUnresolved
                && diagnostic
                    .message
                    .contains("unresolved crate-local re-export")
        }));
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message.contains("facade::alias")));
    }

    #[test]
    fn graph_is_deterministic_for_the_same_sources() {
        let sources = vec![
            parsed("src/lib.rs", ".", "mod h;\npub fn run() { h::assist(); }\n"),
            parsed("src/h.rs", ".", "pub fn assist() {}\n"),
        ];
        assert_eq!(graph(&sources), graph(&sources));
    }
}
