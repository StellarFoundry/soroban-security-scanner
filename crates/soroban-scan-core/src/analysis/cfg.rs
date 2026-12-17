//! Bounded, deterministic control-flow graphs for function bodies.
//!
//! The graph is built from the parsed syntax tree only: it never executes or
//! compiles the scanned project. Nodes cover supported statements and
//! expressions, and every construct the builder cannot model becomes an
//! explicit [`NodeKind::Unknown`] node instead of an invented edge.
//!
//! Building is capped by [`MAX_CFG_NODES`], [`MAX_CFG_EDGES`], and
//! [`MAX_CFG_DEPTH`]. Node ids follow source order, edges are appended in
//! creation order, and reachability is a deterministic graph search from the
//! entry node, so the same body always produces the same graph.

use std::collections::BTreeMap;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, Stmt};

use super::taint::{span_of, Span};

/// Macro invocations whose expansion always diverges by panicking.
///
/// Conditional panic constructs (`assert!`, `unwrap`, `expect`) are not in this
/// list: their fall-through path exists, so treating them as unconditional
/// exits would fabricate edges. They remain unmodelled `Unknown` constructs.
const PANIC_MACROS: &[&str] = &["panic", "todo", "unimplemented", "unreachable"];

/// Maximum number of nodes in one function graph.
pub const MAX_CFG_NODES: usize = 256;
/// Maximum number of edges in one function graph.
pub const MAX_CFG_EDGES: usize = 512;
/// Maximum nesting depth of control-flow constructs the builder follows.
pub const MAX_CFG_DEPTH: usize = 32;
/// Maximum number of truncation diagnostics a scan reports before summarizing.
///
/// Truncated graphs are also skipped by consumers, so one diagnostic per
/// truncated function is enough to explain the gap; the cap keeps a pathological
/// file from flooding the report.
pub const MAX_CFG_DIAGNOSTICS: usize = 8;

/// What a node represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeKind {
    /// The single entry node of a function.
    Entry,
    /// The single exit node of a function.
    Exit,
    /// A straight-line statement or expression.
    Statement,
    /// A branch condition (`if`, or a `match` scrutinee).
    Branch,
    /// A loop header (`while`, `for`, or `loop`).
    Loop,
    /// A `match` expression.
    Match,
    /// A `return` expression.
    Return,
    /// A `?` expression; the error path exits and the success path continues.
    Try,
    /// A diverging panic path (`panic!`, `todo!`, `unimplemented!`,
    /// `unreachable!`).
    Panic,
    /// A construct the builder deliberately does not model.
    Unknown,
}

/// The kind of modelled early exit that can leave a function before its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExitKind {
    /// A `return` expression.
    Return,
    /// A `?` expression whose error path returns from the function.
    Try,
    /// A `panic!`-family macro that aborts the invocation.
    Panic,
}

impl ExitKind {
    /// Stable lowercase label used in diagnostics and evidence.
    pub fn as_str(self) -> &'static str {
        match self {
            ExitKind::Return => "return",
            ExitKind::Try => "try",
            ExitKind::Panic => "panic",
        }
    }

    /// Source-shaped label for rule evidence, for example `` `return` ``.
    pub fn label(self) -> &'static str {
        match self {
            ExitKind::Return => "`return`",
            ExitKind::Try => "`?`",
            ExitKind::Panic => "`panic!`",
        }
    }
}

/// A modelled early-exit path in a function graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EarlyExit {
    /// Node id of the exiting construct.
    pub node: usize,
    /// What kind of early exit it is.
    pub kind: ExitKind,
    /// Source span of the construct.
    pub span: Span,
}

/// A construct the control-flow builder does not model.
///
/// Unknown constructs are counted per kind so the engine can report what the
/// graph ignored without including source text or paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnmodelledKind {
    /// An item declared inside a function body.
    Item,
    /// A macro invocation that was not expanded.
    Macro,
    /// A `break` whose destination is not resolved.
    Break,
    /// A `continue` whose destination is not resolved.
    Continue,
    /// A closure expression.
    Closure,
    /// An `async` block.
    AsyncBlock,
    /// A bare `loop` continuation whose `break` target is not resolved.
    LoopExit,
}

impl UnmodelledKind {
    /// Stable lowercase label used in diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            UnmodelledKind::Item => "item",
            UnmodelledKind::Macro => "macro",
            UnmodelledKind::Break => "break",
            UnmodelledKind::Continue => "continue",
            UnmodelledKind::Closure => "closure",
            UnmodelledKind::AsyncBlock => "async",
            UnmodelledKind::LoopExit => "loop_exit",
        }
    }
}

/// One node in a control-flow graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfgNode {
    /// Stable node id, in source traversal order.
    pub id: usize,
    /// What the node represents.
    pub kind: NodeKind,
    /// Source span of the construct.
    pub span: Span,
}

/// A directed edge between two nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CfgEdge {
    /// Source node id.
    pub from: usize,
    /// Target node id.
    pub to: usize,
}

/// A bounded control-flow graph for one function body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlFlowGraph {
    /// Nodes in deterministic order.
    pub nodes: Vec<CfgNode>,
    /// Edges in deterministic order.
    pub edges: Vec<CfgEdge>,
    /// Id of the entry node (always `0`).
    pub entry: usize,
    /// Id of the exit node (always `1`).
    pub exit: usize,
    /// True when a cap stopped the builder early.
    pub truncated: bool,
    /// Counts of unmodelled constructs by kind, in stable kind order.
    pub unmodelled: BTreeMap<UnmodelledKind, usize>,
    reachable: Vec<bool>,
}

impl ControlFlowGraph {
    /// Whether a node id can be reached from the entry node.
    pub fn is_reachable(&self, id: usize) -> bool {
        self.reachable.get(id).copied().unwrap_or(false)
    }

    /// Whether the builder modelled the whole body without a cap or an
    /// unmodelled construct.
    ///
    /// A complete graph is the only evidence that can prove a line
    /// unreachable. Truncated graphs and graphs with [`NodeKind::Unknown`]
    /// nodes are incomplete.
    pub fn is_complete(&self) -> bool {
        !self.truncated && !self.nodes.iter().any(|node| node.kind == NodeKind::Unknown)
    }

    /// Modelled early-exit paths in node id order.
    pub fn early_exits(&self) -> impl Iterator<Item = EarlyExit> + '_ {
        self.nodes.iter().filter_map(|node| {
            let kind = match node.kind {
                NodeKind::Return => ExitKind::Return,
                NodeKind::Try => ExitKind::Try,
                NodeKind::Panic => ExitKind::Panic,
                _ => return None,
            };
            Some(EarlyExit {
                node: node.id,
                kind,
                span: node.span,
            })
        })
    }

    /// Nearest modelled early exit at or before a 1-based source line.
    ///
    /// Ties are broken by node id so the result is deterministic. This is
    /// evidence context only: it does not by itself prove that a later line is
    /// unreachable unless the graph is also [`complete`](Self::is_complete).
    pub fn preceding_early_exit(&self, line: usize) -> Option<EarlyExit> {
        self.early_exits()
            .filter(|exit| exit.span.line <= line)
            .max_by_key(|exit| (exit.span.line, exit.node))
    }

    /// Node ids reachable from the entry node, in id order.
    pub fn reachable_nodes(&self) -> impl Iterator<Item = usize> + '_ {
        self.reachable
            .iter()
            .enumerate()
            .filter(|(_, reachable)| **reachable)
            .map(|(id, _)| id)
    }

    /// Reachability of the statement(s) on a 1-based source line.
    ///
    /// A line covered by at least one reachable node is [`Reachability::Reachable`].
    /// When every node covering the line is unreachable the result is
    /// [`Reachability::Unreachable`]. A line the graph does not cover is
    /// [`Reachability::Unknown`], never a guess.
    ///
    /// Callers that need to treat `Unreachable` as proof of an impossible path
    /// must use [`path_context_at`](Self::path_context_at), which reports
    /// `Unknown` for an incomplete graph.
    pub fn reachability_at(&self, line: usize) -> Reachability {
        let mut covered = false;
        for node in &self.nodes {
            if node.span.line <= line && line <= node.span.end_line {
                covered = true;
                if self.is_reachable(node.id) {
                    return Reachability::Reachable;
                }
            }
        }
        if covered {
            Reachability::Unreachable
        } else {
            Reachability::Unknown
        }
    }

    /// Path context for a 1-based source line, used by ordering rules.
    ///
    /// An incomplete graph (`truncated` or containing an [`NodeKind::Unknown`]
    /// node) always yields [`Reachability::Unknown`], so no rule can claim a
    /// path is impossible without a complete graph. When the graph is complete
    /// the reachability is the same as [`reachability_at`](Self::reachability_at).
    /// The nearest preceding early exit is reported as context whether or not
    /// the line itself is reachable.
    pub fn path_context_at(&self, line: usize) -> PathContext {
        let complete = self.is_complete();
        PathContext {
            reachability: if complete {
                self.reachability_at(line)
            } else {
                Reachability::Unknown
            },
            complete,
            preceding_early_exit: self.preceding_early_exit(line),
        }
    }
}

/// Static path context for one source line.
///
/// Ordering rules use this to avoid making claims about paths the graph cannot
/// prove. An incomplete path is marked [`Reachability::Unknown`], never
/// guessed as reachable or unreachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathContext {
    /// Reachability label; `Unknown` when the graph is incomplete or does not
    /// cover the line.
    pub reachability: Reachability,
    /// True when the graph is complete (`!truncated` and no unknown nodes).
    pub complete: bool,
    /// Nearest modelled early exit at or before the line, if any.
    pub preceding_early_exit: Option<EarlyExit>,
}

/// Whether a source line is reachable from a function entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reachability {
    /// The line is not covered by any known graph node.
    #[default]
    Unknown,
    /// The line is covered only by nodes the graph cannot reach.
    Unreachable,
    /// The line is covered by a reachable node.
    Reachable,
}

impl Reachability {
    /// Numeric rank used by the finding ordering key.
    ///
    /// Reachable findings come first, then unknown ones, then findings proven
    /// unreachable. Unknown is ranked below reachable on purpose: it is
    /// actionable until proven otherwise.
    pub fn rank(self) -> u8 {
        match self {
            Reachability::Unreachable => 0,
            Reachability::Unknown => 1,
            Reachability::Reachable => 2,
        }
    }

    /// Stable lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            Reachability::Unknown => "unknown",
            Reachability::Unreachable => "unreachable",
            Reachability::Reachable => "reachable",
        }
    }
}

/// Builds the control-flow graph for a function body.
pub fn build_function_cfg(block: &Block) -> ControlFlowGraph {
    Builder::new(block).finish(block)
}

/// An index of the function bodies in one file.
///
/// Spans are computed once so ranking many findings in the same file does not
/// walk the syntax tree once per finding.
pub struct FunctionIndex<'a> {
    entries: Vec<(usize, usize, &'a syn::Block)>,
}

impl<'a> FunctionIndex<'a> {
    /// Builds the index from a parsed file.
    pub fn new(file: &'a syn::File) -> Self {
        fn walk<'a>(items: &'a [syn::Item], out: &mut Vec<(usize, usize, &'a syn::Block)>) {
            for item in items {
                match item {
                    syn::Item::Fn(function) => {
                        out.push((
                            function.sig.span().start().line,
                            function.block.span().end().line,
                            &function.block,
                        ));
                    }
                    syn::Item::Impl(imp) => {
                        for impl_item in &imp.items {
                            if let syn::ImplItem::Fn(function) = impl_item {
                                out.push((
                                    function.sig.span().start().line,
                                    function.block.span().end().line,
                                    &function.block,
                                ));
                            }
                        }
                    }
                    syn::Item::Mod(module) => {
                        if let Some((_, nested)) = &module.content {
                            walk(nested, out);
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut entries = Vec::new();
        walk(&file.items, &mut entries);
        entries.sort_by_key(|(start, _, _)| *start);
        FunctionIndex { entries }
    }

    /// Returns the innermost function body containing a 1-based line.
    pub fn find(&self, line: usize) -> Option<(&'a syn::Block, (usize, usize))> {
        let index = self.entries.partition_point(|(start, _, _)| *start <= line);
        let (start, end, block) = self.entries.get(index.checked_sub(1)?)?;
        (*start <= line && line <= *end).then_some((*block, (*start, *end)))
    }
}

/// Finds the function body containing a 1-based line.
///
/// Prefer [`FunctionIndex`] when looking up several lines in the same file.
pub fn function_for_line(file: &syn::File, line: usize) -> Option<(&syn::Block, (usize, usize))> {
    FunctionIndex::new(file).find(line)
}

struct Builder {
    nodes: Vec<CfgNode>,
    edges: Vec<CfgEdge>,
    truncated: bool,
    unmodelled: BTreeMap<UnmodelledKind, usize>,
}

impl Builder {
    fn new(block: &Block) -> Self {
        let start = block.brace_token.span.open().start();
        let end = block.span().end();
        let entry = CfgNode {
            id: 0,
            kind: NodeKind::Entry,
            span: Span::at(start.line, start.column + 1),
        };
        let exit = CfgNode {
            id: 1,
            kind: NodeKind::Exit,
            span: Span::at(end.line, end.column + 1),
        };
        Builder {
            nodes: vec![entry, exit],
            edges: Vec::new(),
            truncated: false,
            unmodelled: BTreeMap::new(),
        }
    }

    fn finish(mut self, block: &Block) -> ControlFlowGraph {
        let exits = self.build_block(block, vec![0], 0);
        for from in exits {
            self.edge(from, 1);
        }
        let reachable = reachable_from(&self.nodes, &self.edges);
        ControlFlowGraph {
            nodes: self.nodes,
            edges: self.edges,
            entry: 0,
            exit: 1,
            truncated: self.truncated,
            unmodelled: self.unmodelled,
            reachable,
        }
    }

    fn node(&mut self, kind: NodeKind, span: Span) -> Option<usize> {
        if self.nodes.len() >= MAX_CFG_NODES {
            self.truncated = true;
            return None;
        }
        let id = self.nodes.len();
        self.nodes.push(CfgNode { id, kind, span });
        Some(id)
    }

    fn edge(&mut self, from: usize, to: usize) {
        if from >= self.nodes.len() || to >= self.nodes.len() {
            return;
        }
        if self.edges.len() >= MAX_CFG_EDGES {
            self.truncated = true;
            return;
        }
        let edge = CfgEdge { from, to };
        if !self.edges.contains(&edge) {
            self.edges.push(edge);
        }
    }

    fn simple(
        &mut self,
        kind: NodeKind,
        span: Span,
        incoming: Vec<usize>,
        depth: usize,
    ) -> Vec<usize> {
        let Some(id) = self.node(kind, span) else {
            return incoming;
        };
        for from in incoming {
            self.edge(from, id);
        }
        let _ = depth;
        vec![id]
    }

    /// Records an unmodelled construct and emits its explicit `Unknown` node.
    fn unknown(
        &mut self,
        kind: UnmodelledKind,
        span: Span,
        incoming: Vec<usize>,
        depth: usize,
    ) -> Vec<usize> {
        *self.unmodelled.entry(kind).or_insert(0) += 1;
        self.simple(NodeKind::Unknown, span, incoming, depth)
    }

    fn build_block(&mut self, block: &Block, mut incoming: Vec<usize>, depth: usize) -> Vec<usize> {
        for stmt in &block.stmts {
            incoming = self.build_stmt(stmt, incoming, depth);
        }
        incoming
    }

    fn build_stmt(&mut self, stmt: &Stmt, incoming: Vec<usize>, depth: usize) -> Vec<usize> {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if is_control_flow(&init.expr) {
                        return self.build_expr(&init.expr, incoming, depth);
                    }
                    return self.build_simple(&init.expr, span_of(local), incoming, depth);
                }
                self.simple(NodeKind::Statement, span_of(local), incoming, depth)
            }
            Stmt::Expr(expr, _) => self.build_expr(expr, incoming, depth),
            Stmt::Item(item) => self.unknown(UnmodelledKind::Item, span_of(item), incoming, depth),
            Stmt::Macro(mac) => {
                if is_panic_macro(&mac.mac) {
                    self.emit_early_exit(ExitKind::Panic, span_of(mac), incoming, depth)
                } else {
                    self.unknown(UnmodelledKind::Macro, span_of(mac), incoming, depth)
                }
            }
        }
    }

    /// Builds a non-control-flow expression as a statement, adding explicit
    /// nodes for any `?` or panic path nested inside it.
    fn build_simple(
        &mut self,
        expr: &Expr,
        span: Span,
        incoming: Vec<usize>,
        depth: usize,
    ) -> Vec<usize> {
        let exits = collect_early_exits(expr);
        if exits.is_empty() {
            return self.simple(NodeKind::Statement, span, incoming, depth);
        }
        let current = self.emit_early_exits(&exits, incoming, depth);
        if current.is_empty() {
            // The enclosing statement cannot be reached on a fall-through path.
            // Keep a dead Statement node so its full span stays covered.
            let _ = self.simple(NodeKind::Statement, span, Vec::new(), depth);
            return Vec::new();
        }
        self.simple(NodeKind::Statement, span, current, depth)
    }

    fn emit_early_exit(
        &mut self,
        kind: ExitKind,
        span: Span,
        incoming: Vec<usize>,
        depth: usize,
    ) -> Vec<usize> {
        let node_kind = match kind {
            ExitKind::Return => NodeKind::Return,
            ExitKind::Try => NodeKind::Try,
            ExitKind::Panic => NodeKind::Panic,
        };
        let nodes = self.simple(node_kind, span, incoming, depth);
        for from in &nodes {
            self.edge(*from, 1);
        }
        match kind {
            // `?` continues on success and exits on error.
            ExitKind::Try => nodes,
            // `return` and panic macros leave no fall-through path.
            ExitKind::Return | ExitKind::Panic => Vec::new(),
        }
    }

    fn emit_early_exits(
        &mut self,
        exits: &[(ExitKind, Span)],
        mut current: Vec<usize>,
        depth: usize,
    ) -> Vec<usize> {
        for (kind, span) in exits {
            current = self.emit_early_exit(*kind, *span, current, depth);
            if current.is_empty() {
                break;
            }
        }
        current
    }

    fn build_condition(&mut self, expr: &Expr, incoming: Vec<usize>, depth: usize) -> Vec<usize> {
        let exits = collect_early_exits(expr);
        if exits.is_empty() {
            return incoming;
        }
        self.emit_early_exits(&exits, incoming, depth)
    }

    fn build_expr(&mut self, expr: &Expr, incoming: Vec<usize>, depth: usize) -> Vec<usize> {
        if depth >= MAX_CFG_DEPTH {
            // The nesting cap is a bound, not an unsupported construct: the
            // graph is truncated and CFG-001 explains the gap.
            self.truncated = true;
            return self.simple(NodeKind::Unknown, span_of(expr), incoming, depth);
        }
        match expr {
            Expr::If(node) => {
                // Header spans stay at the construct start so a line inside a
                // branch is decided by that branch's own statements.
                let incoming = self.build_condition(&node.cond, incoming, depth);
                let Some(cond) = self
                    .simple(NodeKind::Branch, point_span(expr), incoming, depth)
                    .first()
                    .copied()
                else {
                    return Vec::new();
                };
                let mut exits = self.build_block(&node.then_branch, vec![cond], depth + 1);
                match &node.else_branch {
                    Some((_, else_expr)) => {
                        exits.extend(self.build_expr(else_expr, vec![cond], depth + 1));
                    }
                    None => exits.push(cond),
                }
                exits
            }
            Expr::While(node) => {
                let incoming = self.build_condition(&node.cond, incoming, depth);
                self.build_loop(point_span(expr), &node.body, incoming, depth, true)
            }
            Expr::ForLoop(node) => {
                let incoming = self.build_condition(&node.expr, incoming, depth);
                self.build_loop(point_span(expr), &node.body, incoming, depth, true)
            }
            Expr::Loop(node) => {
                self.build_loop(point_span(expr), &node.body, incoming, depth, false)
            }
            Expr::Match(node) => {
                let incoming = self.build_condition(&node.expr, incoming, depth);
                let Some(header) = self
                    .simple(NodeKind::Match, point_span(expr), incoming, depth)
                    .first()
                    .copied()
                else {
                    return Vec::new();
                };
                let mut exits = Vec::new();
                for arm in &node.arms {
                    exits.extend(self.build_expr(&arm.body, vec![header], depth + 1));
                }
                if node.arms.is_empty() {
                    exits.push(header);
                }
                exits
            }
            Expr::Block(node) => self.build_block(&node.block, incoming, depth),
            Expr::Unsafe(node) => self.build_block(&node.block, incoming, depth),
            Expr::Return(_) => {
                self.emit_early_exit(ExitKind::Return, span_of(expr), incoming, depth)
            }
            Expr::Try(_) => self.emit_early_exit(ExitKind::Try, span_of(expr), incoming, depth),
            Expr::Break(_) => {
                // Break/continue targets are not modelled. The node stays
                // explicit so a reader knows the successor is not the source
                // order default.
                self.unknown(UnmodelledKind::Break, span_of(expr), incoming, depth)
            }
            Expr::Continue(_) => {
                self.unknown(UnmodelledKind::Continue, span_of(expr), incoming, depth)
            }
            Expr::Macro(node) if is_panic_macro(&node.mac) => {
                self.emit_early_exit(ExitKind::Panic, span_of(expr), incoming, depth)
            }
            Expr::Macro(_) => self.unknown(UnmodelledKind::Macro, span_of(expr), incoming, depth),
            Expr::Closure(_) => {
                self.unknown(UnmodelledKind::Closure, span_of(expr), incoming, depth)
            }
            Expr::Async(_) => {
                self.unknown(UnmodelledKind::AsyncBlock, span_of(expr), incoming, depth)
            }
            _ => self.build_simple(expr, span_of(expr), incoming, depth),
        }
    }

    fn build_loop(
        &mut self,
        span: Span,
        body: &Block,
        incoming: Vec<usize>,
        depth: usize,
        may_exit: bool,
    ) -> Vec<usize> {
        let header = self.simple(NodeKind::Loop, span, incoming, depth);
        let header = header.first().copied().unwrap_or(0);
        let body_exits = self.build_block(body, vec![header], depth + 1);
        for from in &body_exits {
            self.edge(*from, header);
        }
        if may_exit {
            // `while`/`for` can always skip the body.
            return vec![header];
        }
        // A bare `loop` only leaves through `break`, `return`, or a panic.
        // Those targets are not resolved, so the continuation is an explicit
        // Unknown node rather than an invented direct edge from the header.
        self.unknown(UnmodelledKind::LoopExit, span, vec![header], depth)
    }
}

fn point_span<T: Spanned>(node: &T) -> Span {
    let start = node.span().start();
    Span::at(start.line, start.column + 1)
}

fn macro_name(mac: &syn::Macro) -> Option<String> {
    mac.path
        .segments
        .last()
        .map(|segment| segment.ident.to_string())
}

fn is_panic_macro(mac: &syn::Macro) -> bool {
    macro_name(mac).is_some_and(|name| PANIC_MACROS.contains(&name.as_str()))
}

/// Collects nested early-exit constructs from one expression in source order.
///
/// Closures, `async` blocks, and nested items have their own return boundary,
/// so the visitor does not descend into them. Unknown macros are not early
/// exits; they stay explicit `Unknown` nodes.
struct EarlyExitCollector {
    sites: Vec<(ExitKind, Span)>,
}

impl EarlyExitCollector {
    fn record(&mut self, kind: ExitKind, span: Span) {
        self.sites.push((kind, span));
    }
}

impl<'ast> Visit<'ast> for EarlyExitCollector {
    fn visit_expr_try(&mut self, node: &'ast syn::ExprTry) {
        self.record(ExitKind::Try, span_of(node));
        visit::visit_expr_try(self, node);
    }

    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        self.record(ExitKind::Return, span_of(node));
        visit::visit_expr_return(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        if is_panic_macro(&node.mac) {
            self.record(ExitKind::Panic, span_of(node));
        } else {
            visit::visit_expr_macro(self, node);
        }
    }

    fn visit_expr_closure(&mut self, _node: &'ast syn::ExprClosure) {}

    fn visit_expr_async(&mut self, _node: &'ast syn::ExprAsync) {}

    fn visit_item(&mut self, _item: &'ast syn::Item) {}
}

fn collect_early_exits(expr: &Expr) -> Vec<(ExitKind, Span)> {
    let mut collector = EarlyExitCollector { sites: Vec::new() };
    collector.visit_expr(expr);
    collector
        .sites
        .sort_by_key(|(_, span)| (span.line, span.column));
    collector.sites
}

fn is_control_flow(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::If(_)
            | Expr::While(_)
            | Expr::ForLoop(_)
            | Expr::Loop(_)
            | Expr::Match(_)
            | Expr::Block(_)
            | Expr::Unsafe(_)
    )
}

fn reachable_from(nodes: &[CfgNode], edges: &[CfgEdge]) -> Vec<bool> {
    let mut adjacency: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for edge in edges {
        if edge.from < nodes.len() && edge.to < nodes.len() {
            adjacency[edge.from].push(edge.to);
        }
    }
    let mut reachable = vec![false; nodes.len()];
    if nodes.is_empty() {
        return reachable;
    }
    let mut stack = vec![0usize];
    while let Some(id) = stack.pop() {
        if reachable[id] {
            continue;
        }
        reachable[id] = true;
        for &next in &adjacency[id] {
            if !reachable[next] {
                stack.push(next);
            }
        }
    }
    reachable
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(body: &str) -> ControlFlowGraph {
        let block: Block = syn::parse_str(body).expect("test body must parse");
        build_function_cfg(&block)
    }

    fn kinds(cfg: &ControlFlowGraph) -> Vec<NodeKind> {
        cfg.nodes.iter().map(|node| node.kind).collect()
    }

    #[test]
    fn straight_line_body_has_entry_statement_and_exit() {
        let graph = cfg("{ let amount = 1; transfer(amount); }");
        assert_eq!(
            kinds(&graph),
            vec![
                NodeKind::Entry,
                NodeKind::Exit,
                NodeKind::Statement,
                NodeKind::Statement
            ]
        );
        assert_eq!(graph.nodes.len(), 4);
        assert_eq!(graph.edges.len(), 3);
        assert!(graph.is_reachable(graph.exit));
        assert!(!graph.truncated);
    }

    #[test]
    fn if_else_creates_branch_and_join_through_two_paths() {
        let graph = cfg("{ if ready { first(); } else { second(); } third(); }");
        let branch = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Branch)
            .expect("branch node");
        let outgoing: Vec<_> = graph
            .edges
            .iter()
            .filter(|edge| edge.from == branch.id)
            .collect();
        assert_eq!(outgoing.len(), 2, "if/else must fork into two paths");
        assert!(graph
            .nodes
            .iter()
            .filter(|node| node.kind == NodeKind::Statement)
            .all(|node| graph.is_reachable(node.id)));
    }

    #[test]
    fn while_loop_has_a_back_edge_to_the_header() {
        let graph = cfg("{ while more() { step(); } done(); }");
        let header = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Loop)
            .expect("loop header");
        let back_edge = graph
            .edges
            .iter()
            .any(|edge| edge.to == header.id && edge.from != graph.entry);
        assert!(back_edge, "loop body must edge back to its header");
        assert!(graph.is_reachable(graph.exit));
    }

    #[test]
    fn while_loop_shape_is_exact_and_deterministic() {
        let body = "{ while ready { step(); } done(); }";
        let graph = cfg(body);
        assert_eq!(
            kinds(&graph),
            vec![
                NodeKind::Entry,
                NodeKind::Exit,
                NodeKind::Loop,
                NodeKind::Statement,
                NodeKind::Statement,
            ]
        );
        assert_eq!(graph.edges.len(), 5, "edges: {:?}", graph.edges);
        assert!(graph.reachable_nodes().count() == graph.nodes.len());
        assert_eq!(graph, cfg(body));
    }

    #[test]
    fn for_loop_shape_matches_a_while_loop() {
        let body = "{ for item in items { step(); } done(); }";
        let graph = cfg(body);
        assert_eq!(
            kinds(&graph),
            vec![
                NodeKind::Entry,
                NodeKind::Exit,
                NodeKind::Loop,
                NodeKind::Statement,
                NodeKind::Statement,
            ]
        );
        assert_eq!(graph.edges.len(), 5, "edges: {:?}", graph.edges);
        let header = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Loop)
            .expect("for-loop header");
        assert!(graph
            .edges
            .iter()
            .any(|edge| edge.to == header.id && edge.from != graph.entry));
        assert_eq!(graph, cfg(body));
    }

    #[test]
    fn bare_loop_keeps_an_explicit_unknown_exit() {
        let body = "{ loop { step(); } done(); }";
        let graph = cfg(body);
        assert_eq!(
            kinds(&graph),
            vec![
                NodeKind::Entry,
                NodeKind::Exit,
                NodeKind::Loop,
                NodeKind::Statement,
                NodeKind::Unknown,
                NodeKind::Statement,
            ]
        );
        assert_eq!(graph.edges.len(), 6, "edges: {:?}", graph.edges);

        let unknown = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Unknown)
            .expect("unresolved loop exit");
        assert!(graph.is_reachable(unknown.id));
        assert!(graph.is_reachable(graph.exit));
        assert_eq!(graph.unmodelled.get(&UnmodelledKind::LoopExit), Some(&1));
        assert_eq!(graph, cfg(body));
    }

    #[test]
    fn match_arms_with_guards_keep_one_edge_per_arm() {
        let body = "{ match value { n if n > 0 && n < 10 => a(), _ => b(), } done(); }";
        let graph = cfg(body);
        assert_eq!(
            kinds(&graph),
            vec![
                NodeKind::Entry,
                NodeKind::Exit,
                NodeKind::Match,
                NodeKind::Statement,
                NodeKind::Statement,
                NodeKind::Statement,
            ],
            "a guard does not add a node of its own"
        );
        let header = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Match)
            .expect("match node");
        let arms = graph
            .edges
            .iter()
            .filter(|edge| edge.from == header.id)
            .count();
        assert_eq!(arms, 2, "one edge per arm, guard or not");
        assert_eq!(graph.edges.len(), 6, "edges: {:?}", graph.edges);
        assert!(graph.nodes.iter().all(|node| graph.is_reachable(node.id)));
        assert_eq!(graph, cfg(body));
    }

    #[test]
    fn bare_loop_exit_is_explicitly_unknown() {
        let graph = cfg("{\n loop {\n step();\n }\n after();\n}");
        assert!(graph
            .nodes
            .iter()
            .any(|node| node.kind == NodeKind::Unknown));
        let after = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Statement && node.span.line == 5)
            .expect("statement after loop");
        assert!(graph.is_reachable(after.id));
    }

    #[test]
    fn match_arms_all_stay_reachable() {
        let graph = cfg("{ match value { 0 => a(), _ => b(), } }");
        let header = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Match)
            .expect("match node");
        let arms = graph
            .edges
            .iter()
            .filter(|edge| edge.from == header.id)
            .count();
        assert_eq!(arms, 2, "one edge per match arm");
    }

    #[test]
    fn unsupported_constructs_become_unknown_nodes() {
        let graph = cfg("{ unknown_macro!(); break; }");
        assert!(graph
            .nodes
            .iter()
            .any(|node| node.kind == NodeKind::Unknown));
    }

    #[test]
    fn unmodelled_constructs_are_counted_by_kind() {
        let graph =
            cfg("{\n some_macro!();\n other_macro!();\n fn nested() {}\n loop { break; }\n}");
        assert_eq!(graph.unmodelled.get(&UnmodelledKind::Macro), Some(&2));
        assert_eq!(graph.unmodelled.get(&UnmodelledKind::Item), Some(&1));
        assert_eq!(graph.unmodelled.get(&UnmodelledKind::Break), Some(&1));
        assert_eq!(graph.unmodelled.get(&UnmodelledKind::LoopExit), Some(&1));
    }

    #[test]
    fn unmodelled_counts_are_deterministic() {
        let body = "{ some_macro!(); async { 1 }; loop { break; } }";
        assert_eq!(cfg(body).unmodelled, cfg(body).unmodelled);
    }

    #[test]
    fn statements_after_return_are_unreachable_not_hidden() {
        let graph = cfg("{\n return;\n cleanup();\n}");
        let cleanup = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Statement)
            .expect("statement after return");
        assert!(!graph.is_reachable(cleanup.id));
        assert_eq!(
            graph.reachability_at(cleanup.span.line),
            Reachability::Unreachable
        );
    }

    #[test]
    fn code_after_return_inside_a_branch_is_unreachable() {
        let graph = cfg("{\n if ready {\n return;\n cleanup();\n }\n done();\n}");
        let cleanup = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Statement && node.span.line == 4)
            .expect("statement after return");
        let done = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Statement && node.span.line == 6)
            .expect("statement after the branch");
        assert!(!graph.is_reachable(cleanup.id));
        assert!(graph.is_reachable(done.id));
    }

    #[test]
    fn reachability_unknown_for_lines_outside_the_body() {
        let graph = cfg("{ let value = 1; }");
        assert_eq!(graph.reachability_at(9999), Reachability::Unknown);
    }

    #[test]
    fn node_and_edge_caps_are_enforced() {
        let mut body = String::from("{");
        for index in 0..(MAX_CFG_NODES + 20) {
            body.push_str(&format!(" statement_{index}();"));
        }
        body.push('}');
        let graph = cfg(&body);
        assert!(graph.nodes.len() <= MAX_CFG_NODES);
        assert!(graph.edges.len() <= MAX_CFG_EDGES);
        assert!(graph.truncated);
    }

    #[test]
    fn output_is_deterministic() {
        let body = "{ if a { b(); } while c { d(); } match e { _ => f(), } }";
        let first = cfg(body);
        let second = cfg(body);
        assert_eq!(first, second);
    }

    #[test]
    fn question_mark_models_error_exit_and_success_fall_through() {
        let graph = cfg("{\n let value = load()?;\n use_value(value);\n}");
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
        let after = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Statement && node.span.line == 3)
            .expect("statement after try");
        assert!(graph.is_reachable(after.id), "success path falls through");
        let context = graph.path_context_at(after.span.line);
        assert_eq!(context.reachability, Reachability::Reachable);
        assert!(context.complete);
        let exit = context.preceding_early_exit.expect("try exit context");
        assert_eq!(exit.kind, ExitKind::Try);
    }

    #[test]
    fn panic_macro_models_diverging_panic_path() {
        let graph = cfg("{\n panic!(\"stop\");\n cleanup();\n}");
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
        assert!(!graph.unmodelled.contains_key(&UnmodelledKind::Macro));
        let cleanup = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Statement)
            .expect("statement after panic");
        assert!(!graph.is_reachable(cleanup.id));
        let context = graph.path_context_at(cleanup.span.line);
        assert_eq!(context.reachability, Reachability::Unreachable);
        assert_eq!(
            context.preceding_early_exit.map(|exit| exit.kind),
            Some(ExitKind::Panic)
        );
    }

    #[test]
    fn path_context_marks_incomplete_graphs_unknown() {
        let graph = cfg("{\n return;\n cleanup();\n unknown_macro!();\n}");
        assert!(!graph.is_complete());
        let cleanup = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Statement)
            .expect("statement after return");
        assert_eq!(
            graph.reachability_at(cleanup.span.line),
            Reachability::Unreachable
        );
        let context = graph.path_context_at(cleanup.span.line);
        assert!(!context.complete);
        assert_eq!(
            context.reachability,
            Reachability::Unknown,
            "an incomplete graph must not expose unreachability as proof"
        );
        assert_eq!(
            context.preceding_early_exit.map(|exit| exit.kind),
            Some(ExitKind::Return)
        );
    }

    #[test]
    fn panic_in_a_branch_makes_only_that_branch_unreachable() {
        let graph = cfg("{\n if stop { panic!(\"stop\"); }\n done();\n}");
        let panic = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Panic)
            .expect("panic node");
        assert!(graph.is_reachable(panic.id));
        let done = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Statement && node.span.line == 3)
            .expect("statement after branch");
        assert!(graph.is_reachable(done.id));
    }

    #[test]
    fn finds_the_enclosing_function_body() {
        let file = syn::parse_file(
            "fn helper() -> u32 { 1 }\n#[contractimpl] impl C { pub fn run() { let x = 1; } }",
        )
        .expect("source");
        let (body, range) = function_for_line(&file, 2).expect("contractimpl method");
        assert!(range.0 <= 2 && 2 <= range.1);
        assert!(body.stmts.len() == 1);
        assert!(function_for_line(&file, 99).is_none());
    }
}
