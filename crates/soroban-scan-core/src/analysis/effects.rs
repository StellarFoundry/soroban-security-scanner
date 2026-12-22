//! Bounded interprocedural summaries of cross-contract call effects.
//!
//! A summary follows same-file helper calls up to a fixed depth and records
//! external client calls, client constructions, and storage mutations in
//! effective source order. Every effect carries whether state was mutated
//! before or after it, so call-before-state-update checks can order calls made
//! through helpers against mutations in the entry point or in other helpers.
//!
//! Targets are never guessed: when the callee expression is dynamic or
//! ambiguous, the target is recorded as [`ExternalTarget::Unknown`]. Calls in
//! code the control-flow graph proves unreachable are omitted, and every
//! traversal is capped so adversarial call chains cannot cause unbounded work.

use std::collections::{BTreeMap, BTreeSet};

use quote::ToTokens;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

use crate::analysis::cfg::{build_function_cfg, Reachability};
use crate::imports::ImportMap;
use crate::rules::util::{facts_from_block_with_imports, ContractFn};

/// Maximum depth of same-file helper calls followed from an entry point.
pub const MAX_EFFECT_DEPTH: usize = 3;
/// Maximum number of raw events retained for one function.
pub const MAX_EFFECT_EVENTS: usize = 256;
/// Maximum number of events inspected while expanding one entry point.
pub const MAX_EFFECT_EXPANSIONS: usize = 1024;
/// Maximum length of rendered call text retained in an effect.
pub const MAX_EFFECT_TEXT_LEN: usize = 160;

/// Statically known or explicitly unknown external call target.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExternalTarget {
    /// A client target visible in the source (for example `TokenClient`).
    Known(String),
    /// The callee expression is dynamic or ambiguous; no target is inferred.
    Unknown,
}

impl ExternalTarget {
    /// Whether the target was resolved from the source.
    pub fn is_known(&self) -> bool {
        matches!(self, ExternalTarget::Known(_))
    }

    /// Whether the target is explicitly unknown.
    pub fn is_unknown(&self) -> bool {
        matches!(self, ExternalTarget::Unknown)
    }

    /// Stable label used in evidence and documentation.
    pub fn label(&self) -> String {
        match self {
            ExternalTarget::Known(target) => target.clone(),
            ExternalTarget::Unknown => "unknown".to_string(),
        }
    }
}

/// Ordering of an external call relative to contract state mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateOrdering {
    /// The call precedes every state mutation in the summarized path.
    BeforeStateMutation,
    /// A state mutation precedes the call and none follows it.
    AfterStateMutation,
    /// State mutations occur both before and after the call.
    BetweenMutations,
    /// No state mutation is visible in the summarized path.
    NoStateMutation,
}

impl StateOrdering {
    /// Stable lowercase label used in documentation.
    pub fn as_str(self) -> &'static str {
        match self {
            StateOrdering::BeforeStateMutation => "before_state_mutation",
            StateOrdering::AfterStateMutation => "after_state_mutation",
            StateOrdering::BetweenMutations => "between_mutations",
            StateOrdering::NoStateMutation => "no_state_mutation",
        }
    }
}

fn state_ordering(before: bool, after: bool) -> StateOrdering {
    match (before, after) {
        (false, false) => StateOrdering::NoStateMutation,
        (false, true) => StateOrdering::BeforeStateMutation,
        (true, false) => StateOrdering::AfterStateMutation,
        (true, true) => StateOrdering::BetweenMutations,
    }
}

/// A cross-contract client method call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCallEffect {
    /// Client target, or [`ExternalTarget::Unknown`] for dynamic callees.
    pub target: ExternalTarget,
    /// Method name.
    pub method: String,
    /// 1-based line of the call site.
    pub line: usize,
    /// 1-based column of the call site.
    pub column: usize,
    /// Start byte offset in the defining function.
    pub start_byte: usize,
    /// End byte offset in the defining function.
    pub end_byte: usize,
    /// Effective ordering key in the entry function.
    pub order: Vec<usize>,
    /// Whether the call was reached through a same-file helper.
    pub via_helper: bool,
    /// Helper names from the entry point to the call, in call order.
    pub helper_chain: Vec<String>,
    /// Whether a state mutation occurs before this call.
    pub state_mutated_before: bool,
    /// Whether a state mutation occurs after this call.
    pub state_mutated_after: bool,
    /// Rendered call text (bounded).
    pub text: String,
}

impl ExternalCallEffect {
    /// Ordering relative to state mutations.
    pub fn ordering(&self) -> StateOrdering {
        state_ordering(self.state_mutated_before, self.state_mutated_after)
    }

    /// True when the call precedes the first visible state mutation.
    pub fn is_before_first_state_mutation(&self) -> bool {
        !self.state_mutated_before && self.state_mutated_after
    }

    /// Stable target label (`unknown` when the target is dynamic).
    pub fn target_label(&self) -> String {
        self.target.label()
    }
}

/// A cross-contract client construction (`SomeClient::new(...)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConstructionEffect {
    /// Client target, or [`ExternalTarget::Unknown`] when ambiguous.
    pub target: ExternalTarget,
    /// 1-based line of the constructor call.
    pub line: usize,
    /// 1-based column of the constructor call.
    pub column: usize,
    /// Start byte offset in the defining function.
    pub start_byte: usize,
    /// End byte offset in the defining function.
    pub end_byte: usize,
    /// Effective ordering key in the entry function.
    pub order: Vec<usize>,
    /// Whether the construction was reached through a same-file helper.
    pub via_helper: bool,
    /// Helper names from the entry point to the construction, in call order.
    pub helper_chain: Vec<String>,
    /// Whether a state mutation occurs before this construction.
    pub state_mutated_before: bool,
    /// Whether a state mutation occurs after this construction.
    pub state_mutated_after: bool,
    /// Rendered constructor text (bounded).
    pub text: String,
}

impl ClientConstructionEffect {
    /// Ordering relative to state mutations.
    pub fn ordering(&self) -> StateOrdering {
        state_ordering(self.state_mutated_before, self.state_mutated_after)
    }

    /// True when the construction precedes the first visible state mutation.
    pub fn is_before_first_state_mutation(&self) -> bool {
        !self.state_mutated_before && self.state_mutated_after
    }
}

/// A storage mutation in effective source order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMutationEffect {
    /// Storage mutator name (`set`, `remove`, `update`, or a TTL method).
    pub method: String,
    /// 1-based line of the mutation.
    pub line: usize,
    /// 1-based column of the mutation.
    pub column: usize,
    /// Start byte offset in the defining function.
    pub start_byte: usize,
    /// End byte offset in the defining function.
    pub end_byte: usize,
    /// Effective ordering key in the entry function.
    pub order: Vec<usize>,
    /// Whether the mutation was reached through a same-file helper.
    pub via_helper: bool,
    /// Helper names from the entry point to the mutation, in call order.
    pub helper_chain: Vec<String>,
    /// Rendered call text (bounded).
    pub text: String,
}

/// Summary of external calls and state mutations for one entry point.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectSummary {
    /// External client calls in effective source order.
    pub calls: Vec<ExternalCallEffect>,
    /// Client constructions in effective source order.
    pub constructors: Vec<ClientConstructionEffect>,
    /// Storage mutations in effective source order.
    pub state_mutations: Vec<StateMutationEffect>,
    /// True when a bound stopped expansion before all effects were recorded.
    pub truncated: bool,
}

impl EffectSummary {
    /// External calls that precede the first state mutation.
    pub fn calls_before_first_state_update(&self) -> Vec<&ExternalCallEffect> {
        let Some(first) = self.state_mutations.first() else {
            return Vec::new();
        };
        self.calls
            .iter()
            .filter(|call| call.order < first.order)
            .collect()
    }

    /// Client constructions that precede the first state mutation.
    pub fn constructors_before_first_state_update(&self) -> Vec<&ClientConstructionEffect> {
        let Some(first) = self.state_mutations.first() else {
            return Vec::new();
        };
        self.constructors
            .iter()
            .filter(|construction| construction.order < first.order)
            .collect()
    }

    /// External calls whose callee target could not be inferred.
    pub fn unknown_target_calls(&self) -> impl Iterator<Item = &ExternalCallEffect> {
        self.calls.iter().filter(|call| call.target.is_unknown())
    }

    /// True when any external call has an unknown target.
    pub fn has_unknown_targets(&self) -> bool {
        self.calls.iter().any(|call| call.target.is_unknown())
    }
}

#[derive(Debug, Clone)]
enum ClientBinding {
    Known(String),
    Unknown,
    NotClient,
}

#[derive(Debug, Clone)]
enum RawKind {
    ExternalCall {
        target: ExternalTarget,
        method: String,
    },
    Constructor {
        target: ExternalTarget,
    },
    StateMutation {
        method: String,
    },
    HelperCall {
        name: String,
    },
}

impl RawKind {
    fn rank(&self) -> u8 {
        match self {
            RawKind::StateMutation { .. } => 0,
            RawKind::HelperCall { .. } => 1,
            RawKind::Constructor { .. } => 2,
            RawKind::ExternalCall { .. } => 3,
        }
    }

    fn key(&self) -> String {
        match self {
            RawKind::ExternalCall { target, method } => format!("{}::{method}", target.label()),
            RawKind::Constructor { target } => target.label(),
            RawKind::StateMutation { method } => method.clone(),
            RawKind::HelperCall { name } => name.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct RawEvent {
    kind: RawKind,
    line: usize,
    column: usize,
    start_byte: usize,
    end_byte: usize,
    text: String,
}

#[derive(Debug, Clone, Default)]
struct FunctionEvents {
    events: Vec<RawEvent>,
    truncated: bool,
}

/// Precomputed direct effects for every function in one parsed file.
#[derive(Debug, Clone, Default)]
pub struct EffectProgram {
    functions: BTreeMap<String, FunctionEvents>,
}

impl EffectProgram {
    /// Collects direct effects for every free function and impl method in a file.
    ///
    /// When a name is defined more than once, the first definition in source
    /// order wins, matching helper fact summarization elsewhere.
    pub fn from_file(file: &syn::File, imports: &ImportMap) -> Self {
        let mut functions = BTreeMap::new();
        collect_functions(&file.items, imports, &mut functions);
        EffectProgram { functions }
    }

    /// Summarizes an entry point and the same-file helpers it reaches.
    pub fn summarize_entry(&self, entry: &ContractFn<'_>, imports: &ImportMap) -> EffectSummary {
        let entry_events = collect_direct_events(entry.block, &entry.param_types, imports);
        let mut calls = Vec::new();
        let mut constructors = Vec::new();
        let mut mutations = Vec::new();
        let mut truncated = entry_events.truncated;
        let mut budget = MAX_EFFECT_EXPANSIONS;
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        visited.insert(entry.name.clone());
        expand_events(
            &entry_events,
            &[],
            &mut chain,
            &mut visited,
            0,
            self,
            &mut calls,
            &mut constructors,
            &mut mutations,
            &mut truncated,
            &mut budget,
        );
        finalize(calls, constructors, mutations, truncated)
    }
}

/// Builds an effect program for a parsed file.
pub fn effect_program(file: &syn::File, imports: &ImportMap) -> EffectProgram {
    EffectProgram::from_file(file, imports)
}

/// Summarizes an entry point and its same-file helpers.
pub fn summarize_entry_effects_with_imports(
    file: &syn::File,
    entry: &ContractFn<'_>,
    imports: &ImportMap,
) -> EffectSummary {
    EffectProgram::from_file(file, imports).summarize_entry(entry, imports)
}

/// Summarizes an entry point and its same-file helpers without an import map.
pub fn summarize_entry_effects(file: &syn::File, entry: &ContractFn<'_>) -> EffectSummary {
    summarize_entry_effects_with_imports(file, entry, &ImportMap::default())
}

fn collect_functions(
    items: &[syn::Item],
    imports: &ImportMap,
    out: &mut BTreeMap<String, FunctionEvents>,
) {
    for item in items {
        match item {
            syn::Item::Fn(function) => {
                out.entry(function.sig.ident.to_string())
                    .or_insert_with(|| {
                        let params = parameter_types(&function.sig);
                        collect_direct_events(&function.block, &params, imports)
                    });
            }
            syn::Item::Impl(imp) => {
                for impl_item in &imp.items {
                    if let syn::ImplItem::Fn(function) = impl_item {
                        out.entry(function.sig.ident.to_string())
                            .or_insert_with(|| {
                                let params = parameter_types(&function.sig);
                                collect_direct_events(&function.block, &params, imports)
                            });
                    }
                }
            }
            syn::Item::Mod(module) => {
                if let Some((_, nested)) = &module.content {
                    collect_functions(nested, imports, out);
                }
            }
            _ => {}
        }
    }
}

fn parameter_types(sig: &syn::Signature) -> Vec<(String, String)> {
    sig.inputs
        .iter()
        .filter_map(|arg| match arg {
            syn::FnArg::Typed(pat_type) => match &*pat_type.pat {
                syn::Pat::Ident(pat_ident) => Some((
                    pat_ident.ident.to_string(),
                    pat_type.ty.to_token_stream().to_string(),
                )),
                _ => None,
            },
            syn::FnArg::Receiver(_) => None,
        })
        .collect()
}

fn collect_direct_events(
    block: &syn::Block,
    param_types: &[(String, String)],
    imports: &ImportMap,
) -> FunctionEvents {
    let facts = facts_from_block_with_imports(block, imports);
    let graph = build_function_cfg(block);
    let reachable = |line: usize| graph.reachability_at(line) != Reachability::Unreachable;
    let mut events = Vec::new();

    for call in facts.storage_mutations() {
        if !reachable(call.line) {
            continue;
        }
        events.push(RawEvent {
            kind: RawKind::StateMutation {
                method: call.name.clone(),
            },
            line: call.line,
            column: call.column,
            start_byte: call.start_byte,
            end_byte: call.end_byte,
            text: truncate(&call.text),
        });
    }

    for call in &facts.function_calls {
        if call.name == "new" && call.context.contains("Client") {
            continue;
        }
        if !reachable(call.line) {
            continue;
        }
        events.push(RawEvent {
            kind: RawKind::HelperCall {
                name: call.name.clone(),
            },
            line: call.line,
            column: call.column,
            start_byte: call.start_byte,
            end_byte: call.end_byte,
            text: truncate(&call.text),
        });
    }

    for call in &facts.method_calls {
        if !is_self_receiver(&call.context) || !reachable(call.line) {
            continue;
        }
        events.push(RawEvent {
            kind: RawKind::HelperCall {
                name: call.name.clone(),
            },
            line: call.line,
            column: call.column,
            start_byte: call.start_byte,
            end_byte: call.end_byte,
            text: truncate(&call.text),
        });
    }

    let mut visitor = ExternalCallVisitor::new(imports, param_types);
    visitor.visit_block(block);
    for event in visitor.events {
        if reachable(event.line) {
            events.push(event);
        }
    }

    events.sort_by(|a, b| {
        (a.start_byte, a.line, a.column, a.kind.rank(), a.kind.key()).cmp(&(
            b.start_byte,
            b.line,
            b.column,
            b.kind.rank(),
            b.kind.key(),
        ))
    });

    let mut truncated = visitor.truncated;
    if events.len() > MAX_EFFECT_EVENTS {
        events.truncate(MAX_EFFECT_EVENTS);
        truncated = true;
    }
    FunctionEvents { events, truncated }
}

struct ExternalCallVisitor<'a> {
    imports: &'a ImportMap,
    scopes: Vec<BTreeMap<String, ClientBinding>>,
    events: Vec<RawEvent>,
    truncated: bool,
}

impl<'a> ExternalCallVisitor<'a> {
    fn new(imports: &'a ImportMap, param_types: &[(String, String)]) -> Self {
        let mut base = BTreeMap::new();
        for (name, ty) in param_types {
            if type_is_client(ty) {
                base.insert(name.clone(), ClientBinding::Unknown);
            }
        }
        ExternalCallVisitor {
            imports,
            scopes: vec![base],
            events: Vec::new(),
            truncated: false,
        }
    }

    fn lookup(&self, name: &str) -> Option<&ClientBinding> {
        self.scopes.iter().rev().find_map(|scope| scope.get(name))
    }

    fn lookup_mut(&mut self, name: &str) -> Option<&mut ClientBinding> {
        self.scopes
            .iter_mut()
            .rev()
            .find_map(|scope| scope.get_mut(name))
    }

    fn insert_binding(&mut self, name: String, binding: ClientBinding) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, binding);
        }
    }

    fn push(
        &mut self,
        kind: RawKind,
        line: usize,
        column: usize,
        start_byte: usize,
        end_byte: usize,
        text: &str,
    ) {
        if self.events.len() >= MAX_EFFECT_EVENTS {
            self.truncated = true;
            return;
        }
        self.events.push(RawEvent {
            kind,
            line,
            column,
            start_byte,
            end_byte,
            text: truncate(text),
        });
    }

    fn binding_for_init(
        &self,
        expr: &syn::Expr,
        explicit_type: Option<&str>,
    ) -> Option<ClientBinding> {
        let expr = unwrap_expr(expr);
        if let Some(client) = constructor_client_type_from_expr(expr, self.imports) {
            return Some(ClientBinding::Known(client));
        }
        if let syn::Expr::Path(path) = expr {
            if let Some(ident) = path.path.get_ident() {
                let name = ident.to_string();
                match self.lookup(&name) {
                    Some(ClientBinding::Known(client)) => {
                        return Some(ClientBinding::Known(client.clone()));
                    }
                    Some(ClientBinding::Unknown) => return Some(ClientBinding::Unknown),
                    Some(ClientBinding::NotClient) | None => {}
                }
                if looks_like_client_name(&name) {
                    return Some(ClientBinding::Unknown);
                }
            }
        }
        if explicit_type.is_some_and(type_is_client) {
            return Some(ClientBinding::Unknown);
        }
        let text = expr.to_token_stream().to_string();
        if text.contains("Client") {
            return Some(ClientBinding::Unknown);
        }
        if let syn::Expr::Call(call) = expr {
            if let syn::Expr::Path(path) = &*call.func {
                let rendered = normalize_path(
                    &self
                        .imports
                        .canonicalize(&path.path.to_token_stream().to_string()),
                );
                if rendered
                    .rsplit("::")
                    .next()
                    .is_some_and(looks_like_client_name)
                {
                    return Some(ClientBinding::Unknown);
                }
            }
        }
        None
    }

    fn classify_receiver(&self, expr: &syn::Expr) -> Option<ExternalTarget> {
        match unwrap_expr(expr) {
            syn::Expr::Path(path) => {
                if let Some(ident) = path.path.get_ident() {
                    let name = ident.to_string();
                    return match self.lookup(&name) {
                        Some(ClientBinding::Known(client)) => {
                            Some(ExternalTarget::Known(client.clone()))
                        }
                        Some(ClientBinding::Unknown) => Some(ExternalTarget::Unknown),
                        Some(ClientBinding::NotClient) | None => {
                            looks_like_client_name(&name).then_some(ExternalTarget::Unknown)
                        }
                    };
                }
                let rendered = normalize_path(
                    &self
                        .imports
                        .canonicalize(&path.path.to_token_stream().to_string()),
                );
                if rendered.split("::").any(looks_like_client_name) {
                    Some(ExternalTarget::Unknown)
                } else {
                    None
                }
            }
            syn::Expr::Call(call) => {
                if let syn::Expr::Path(path) = &*call.func {
                    if let Some(client) = constructor_client_type(&path.path, self.imports) {
                        return Some(ExternalTarget::Known(client));
                    }
                    let rendered = normalize_path(
                        &self
                            .imports
                            .canonicalize(&path.path.to_token_stream().to_string()),
                    );
                    if rendered.split("::").any(looks_like_client_name) {
                        return Some(ExternalTarget::Unknown);
                    }
                }
                let text = expr.to_token_stream().to_string();
                (text.contains("Client") || text.to_ascii_lowercase().contains("client"))
                    .then_some(ExternalTarget::Unknown)
            }
            syn::Expr::Field(field) => {
                let member = match &field.member {
                    syn::Member::Named(ident) => ident.to_string(),
                    syn::Member::Unnamed(index) => index.index.to_string(),
                };
                (looks_like_client_name(&member)
                    || expr.to_token_stream().to_string().contains("Client"))
                .then_some(ExternalTarget::Unknown)
            }
            syn::Expr::Index(index) => {
                if self.classify_receiver(&index.expr).is_some() {
                    return Some(ExternalTarget::Unknown);
                }
                let text = index.expr.to_token_stream().to_string();
                (text.contains("Client") || text.to_ascii_lowercase().contains("client"))
                    .then_some(ExternalTarget::Unknown)
            }
            syn::Expr::MethodCall(call) => {
                let method = call.method.to_string();
                looks_like_client_name(&method).then_some(ExternalTarget::Unknown)
            }
            syn::Expr::Try(inner) => self.classify_receiver(&inner.expr),
            syn::Expr::Await(inner) => self.classify_receiver(&inner.base),
            syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
                self.classify_receiver(&unary.expr)
            }
            other => other
                .to_token_stream()
                .to_string()
                .contains("Client")
                .then_some(ExternalTarget::Unknown),
        }
    }
}

fn unwrap_expr(expr: &syn::Expr) -> &syn::Expr {
    match expr {
        syn::Expr::Paren(inner) => unwrap_expr(&inner.expr),
        syn::Expr::Group(inner) => unwrap_expr(&inner.expr),
        syn::Expr::Reference(inner) => unwrap_expr(&inner.expr),
        syn::Expr::Try(inner) => unwrap_expr(&inner.expr),
        syn::Expr::Await(inner) => unwrap_expr(&inner.base),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            unwrap_expr(&unary.expr)
        }
        other => other,
    }
}

impl<'ast> Visit<'ast> for ExternalCallVisitor<'_> {
    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.scopes.push(BTreeMap::new());
        visit::visit_block(self, node);
        self.scopes.pop();
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        let binding = match &node.pat {
            syn::Pat::Ident(pattern) => Some((pattern.ident.to_string(), None)),
            syn::Pat::Type(typed) => match &*typed.pat {
                syn::Pat::Ident(pattern) => Some((
                    pattern.ident.to_string(),
                    Some(typed.ty.to_token_stream().to_string()),
                )),
                _ => None,
            },
            _ => None,
        };
        if let Some((name, explicit_type)) = binding {
            let value = node
                .init
                .as_ref()
                .and_then(|init| self.binding_for_init(&init.expr, explicit_type.as_deref()));
            match value {
                Some(value) => self.insert_binding(name, value),
                None => {
                    if matches!(
                        self.lookup(&name),
                        Some(ClientBinding::Known(_)) | Some(ClientBinding::Unknown)
                    ) {
                        self.insert_binding(name, ClientBinding::NotClient);
                    }
                }
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if let syn::Expr::Path(path) = &*node.left {
            if let Some(ident) = path.path.get_ident() {
                let name = ident.to_string();
                if let Some(binding) = self.lookup_mut(&name) {
                    *binding = ClientBinding::Unknown;
                }
            }
        }
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if is_assign_op(&node.op) {
            if let syn::Expr::Path(path) = &*node.left {
                if let Some(ident) = path.path.get_ident() {
                    let name = ident.to_string();
                    if let Some(binding) = self.lookup_mut(&name) {
                        *binding = ClientBinding::Unknown;
                    }
                }
            }
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if let Some(target) = self.classify_receiver(&node.receiver) {
            let start = node.span().start();
            let span = node.span().byte_range();
            self.push(
                RawKind::ExternalCall {
                    target,
                    method: node.method.to_string(),
                },
                start.line,
                start.column + 1,
                span.start,
                span.end,
                &node.to_token_stream().to_string(),
            );
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*node.func {
            if let Some(client) = constructor_client_type(&path.path, self.imports) {
                let start = node.span().start();
                let span = node.span().byte_range();
                self.push(
                    RawKind::Constructor {
                        target: ExternalTarget::Known(client),
                    },
                    start.line,
                    start.column + 1,
                    span.start,
                    span.end,
                    &node.to_token_stream().to_string(),
                );
            }
        }
        visit::visit_expr_call(self, node);
    }
}

fn constructor_client_type(path: &syn::Path, imports: &ImportMap) -> Option<String> {
    let rendered = path.to_token_stream().to_string();
    let canonical = normalize_path(&imports.canonicalize(&rendered));
    let segments: Vec<&str> = canonical.split("::").collect();
    if segments.last().copied() != Some("new") {
        return None;
    }
    let client_segments = &segments[..segments.len() - 1];
    if client_segments
        .iter()
        .any(|segment| segment.contains("Client"))
    {
        Some(client_segments.join("::"))
    } else {
        None
    }
}

fn constructor_client_type_from_expr(expr: &syn::Expr, imports: &ImportMap) -> Option<String> {
    match unwrap_expr(expr) {
        syn::Expr::Call(call) => match unwrap_expr(&call.func) {
            syn::Expr::Path(path) => constructor_client_type(&path.path, imports),
            _ => None,
        },
        _ => None,
    }
}

fn is_assign_op(op: &syn::BinOp) -> bool {
    matches!(
        op,
        syn::BinOp::AddAssign(_)
            | syn::BinOp::SubAssign(_)
            | syn::BinOp::MulAssign(_)
            | syn::BinOp::DivAssign(_)
            | syn::BinOp::RemAssign(_)
            | syn::BinOp::BitXorAssign(_)
            | syn::BinOp::BitAndAssign(_)
            | syn::BinOp::BitOrAssign(_)
            | syn::BinOp::ShlAssign(_)
            | syn::BinOp::ShrAssign(_)
    )
}

fn normalize_path(path: &str) -> String {
    path.split("::")
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join("::")
}

fn looks_like_client_name(name: &str) -> bool {
    name.to_ascii_lowercase().contains("client")
}

fn type_is_client(ty: &str) -> bool {
    looks_like_client_name(ty)
}

fn is_self_receiver(context: &str) -> bool {
    let compact: String = context.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "self" || compact == "Self"
}

fn truncate(text: &str) -> String {
    if text.len() <= MAX_EFFECT_TEXT_LEN {
        return text.to_string();
    }
    let mut end = MAX_EFFECT_TEXT_LEN;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

#[allow(clippy::too_many_arguments)]
fn expand_events(
    raw: &FunctionEvents,
    prefix: &[usize],
    chain: &mut Vec<String>,
    visited: &mut BTreeSet<String>,
    depth: usize,
    program: &EffectProgram,
    calls: &mut Vec<ExternalCallEffect>,
    constructors: &mut Vec<ClientConstructionEffect>,
    mutations: &mut Vec<StateMutationEffect>,
    truncated: &mut bool,
    budget: &mut usize,
) {
    if raw.truncated {
        *truncated = true;
    }
    for event in &raw.events {
        if *budget == 0 {
            *truncated = true;
            return;
        }
        *budget -= 1;
        match &event.kind {
            RawKind::HelperCall { name } => {
                if depth >= MAX_EFFECT_DEPTH || visited.contains(name) {
                    continue;
                }
                let Some(helper) = program.functions.get(name) else {
                    continue;
                };
                let mut next_prefix = prefix.to_vec();
                next_prefix.push(event.start_byte);
                chain.push(name.clone());
                visited.insert(name.clone());
                expand_events(
                    helper,
                    &next_prefix,
                    chain,
                    visited,
                    depth + 1,
                    program,
                    calls,
                    constructors,
                    mutations,
                    truncated,
                    budget,
                );
                visited.remove(name);
                chain.pop();
            }
            RawKind::ExternalCall { target, method } => {
                if calls.len() >= MAX_EFFECT_EVENTS {
                    *truncated = true;
                    return;
                }
                let mut order = prefix.to_vec();
                order.push(event.start_byte);
                calls.push(ExternalCallEffect {
                    target: target.clone(),
                    method: method.clone(),
                    line: event.line,
                    column: event.column,
                    start_byte: event.start_byte,
                    end_byte: event.end_byte,
                    order,
                    via_helper: !chain.is_empty(),
                    helper_chain: chain.clone(),
                    state_mutated_before: false,
                    state_mutated_after: false,
                    text: event.text.clone(),
                });
            }
            RawKind::Constructor { target } => {
                if constructors.len() >= MAX_EFFECT_EVENTS {
                    *truncated = true;
                    return;
                }
                let mut order = prefix.to_vec();
                order.push(event.start_byte);
                constructors.push(ClientConstructionEffect {
                    target: target.clone(),
                    line: event.line,
                    column: event.column,
                    start_byte: event.start_byte,
                    end_byte: event.end_byte,
                    order,
                    via_helper: !chain.is_empty(),
                    helper_chain: chain.clone(),
                    state_mutated_before: false,
                    state_mutated_after: false,
                    text: event.text.clone(),
                });
            }
            RawKind::StateMutation { method } => {
                if mutations.len() >= MAX_EFFECT_EVENTS {
                    *truncated = true;
                    return;
                }
                let mut order = prefix.to_vec();
                order.push(event.start_byte);
                mutations.push(StateMutationEffect {
                    method: method.clone(),
                    line: event.line,
                    column: event.column,
                    start_byte: event.start_byte,
                    end_byte: event.end_byte,
                    order,
                    via_helper: !chain.is_empty(),
                    helper_chain: chain.clone(),
                    text: event.text.clone(),
                });
            }
        }
    }
}

fn finalize(
    mut calls: Vec<ExternalCallEffect>,
    mut constructors: Vec<ClientConstructionEffect>,
    mut mutations: Vec<StateMutationEffect>,
    truncated: bool,
) -> EffectSummary {
    calls.sort_by(|a, b| {
        a.order
            .cmp(&b.order)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then_with(|| a.method.cmp(&b.method))
            .then_with(|| a.target.cmp(&b.target))
    });
    constructors.sort_by(|a, b| {
        a.order
            .cmp(&b.order)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then_with(|| a.target.cmp(&b.target))
    });
    mutations.sort_by(|a, b| {
        a.order
            .cmp(&b.order)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then_with(|| a.method.cmp(&b.method))
    });

    let mutation_orders: Vec<Vec<usize>> = mutations.iter().map(|m| m.order.clone()).collect();
    for call in &mut calls {
        call.state_mutated_before = mutation_orders.iter().any(|order| order < &call.order);
        call.state_mutated_after = mutation_orders.iter().any(|order| order > &call.order);
    }
    for construction in &mut constructors {
        construction.state_mutated_before = mutation_orders
            .iter()
            .any(|order| order < &construction.order);
        construction.state_mutated_after = mutation_orders
            .iter()
            .any(|order| order > &construction.order);
    }

    EffectSummary {
        calls,
        constructors,
        state_mutations: mutations,
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::util::contract_entry_functions;

    fn summary_of(source: &str, entry_name: &str) -> EffectSummary {
        let file = syn::parse_file(source).expect("test source must parse");
        let entry = contract_entry_functions(&file)
            .into_iter()
            .find(|function| function.name == entry_name)
            .expect("entry point must exist");
        summarize_entry_effects(&file, &entry)
    }

    #[test]
    fn summarizes_helper_mediated_calls_with_ordering() {
        let summary = summary_of(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn withdraw(env: Env, to: Address, amount: i128) {
                    Self::send(&env, &to, amount);
                    env.storage().persistent().set(&Key::Done, &true);
                }
                fn send(env: &Env, to: &Address, amount: i128) {
                    Self::transfer(env, to, amount);
                }
                fn transfer(env: &Env, to: &Address, amount: i128) {
                    let client = TokenClient::new(env, to);
                    client.transfer(&env.current_contract_address(), to, &amount);
                }
            }
            "#,
            "withdraw",
        );
        assert_eq!(summary.calls.len(), 1, "got: {summary:#?}");
        let call = &summary.calls[0];
        assert_eq!(
            call.target,
            ExternalTarget::Known("TokenClient".to_string())
        );
        assert_eq!(call.method, "transfer");
        assert!(call.via_helper);
        assert_eq!(call.helper_chain, vec!["send", "transfer"]);
        assert!(!call.state_mutated_before);
        assert!(call.state_mutated_after);
        assert_eq!(call.ordering(), StateOrdering::BeforeStateMutation);
        assert!(call.is_before_first_state_mutation());
        assert_eq!(summary.state_mutations.len(), 1);
        assert_eq!(summary.calls_before_first_state_update().len(), 1);
    }

    #[test]
    fn dynamic_targets_are_reported_as_unknown() {
        let summary = summary_of(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn run(env: Env, client: TokenClient, flag: bool, amount: i128) {
                    let chosen = if flag {
                        TokenClient::new(&env, &client)
                    } else {
                        TokenClient::new(&env, &client)
                    };
                    chosen.transfer(&client, &client, &amount);
                    env.storage().persistent().set(&Key::X, &amount);
                }
            }
            "#,
            "run",
        );
        assert_eq!(summary.calls.len(), 1, "got: {summary:#?}");
        assert_eq!(summary.calls[0].target, ExternalTarget::Unknown);
        assert_eq!(summary.calls[0].target_label(), "unknown");
        assert!(summary.has_unknown_targets());
        assert_eq!(summary.unknown_target_calls().count(), 1);
        assert!(summary.calls[0].is_before_first_state_mutation());
    }

    #[test]
    fn client_parameters_are_dynamic_targets() {
        let summary = summary_of(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn run(env: Env, client: TokenClient) {
                    client.transfer(&env.current_contract_address(), &env.current_contract_address(), &1);
                    env.storage().persistent().set(&Key::X, &true);
                }
            }
            "#,
            "run",
        );
        assert_eq!(summary.calls.len(), 1, "got: {summary:#?}");
        assert_eq!(summary.calls[0].target, ExternalTarget::Unknown);
        assert!(summary.calls[0].is_before_first_state_mutation());
    }

    #[test]
    fn early_returns_do_not_hide_reachable_calls_or_include_unreachable_writes() {
        let summary = summary_of(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn withdraw(env: Env, to: Address, amount: i128) {
                    if amount == 0 {
                        return;
                    }
                    Self::first(&env, &to, amount);
                    env.storage().persistent().set(&Key::Pending, &amount);
                }
                fn first(env: &Env, to: &Address, amount: i128) {
                    if amount < 0 {
                        return;
                    }
                    Self::second(env, to, amount);
                }
                fn second(env: &Env, to: &Address, amount: i128) {
                    let client = TokenClient::new(env, to);
                    client.transfer(&env.current_contract_address(), to, &amount);
                    return;
                    env.storage().persistent().set(&Key::Dead, &true);
                }
            }
            "#,
            "withdraw",
        );
        assert_eq!(summary.calls.len(), 1, "got: {summary:#?}");
        assert_eq!(summary.calls[0].helper_chain, vec!["first", "second"]);
        assert!(summary.calls[0].is_before_first_state_mutation());
        assert_eq!(summary.state_mutations.len(), 1, "got: {summary:#?}");
        assert_eq!(summary.state_mutations[0].method, "set");
        assert!(!summary.state_mutations[0].via_helper);
    }

    #[test]
    fn calls_after_state_updates_are_ordered_after_the_mutation() {
        let summary = summary_of(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn withdraw(env: Env, to: Address, amount: i128) {
                    env.storage().persistent().set(&Key::Pending, &amount);
                    Self::send(&env, &to, amount);
                }
                fn send(env: &Env, to: &Address, amount: i128) {
                    let client = TokenClient::new(env, to);
                    client.transfer(&env.current_contract_address(), to, &amount);
                }
            }
            "#,
            "withdraw",
        );
        assert_eq!(summary.calls.len(), 1, "got: {summary:#?}");
        assert!(summary.calls[0].state_mutated_before);
        assert!(!summary.calls[0].state_mutated_after);
        assert_eq!(
            summary.calls[0].ordering(),
            StateOrdering::AfterStateMutation
        );
        assert!(summary.calls_before_first_state_update().is_empty());
    }

    #[test]
    fn helper_cycles_terminate_without_inventing_calls() {
        let summary = summary_of(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn run(env: Env) {
                    Self::a(&env);
                    env.storage().persistent().set(&Key::X, &true);
                }
                fn a(env: &Env) { Self::b(env); }
                fn b(env: &Env) { Self::a(env); }
            }
            "#,
            "run",
        );
        assert!(summary.calls.is_empty(), "got: {summary:#?}");
        assert_eq!(summary.state_mutations.len(), 1);
    }
}
