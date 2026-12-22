# Crate-local call graph

`analysis::call_graph` builds a small, deterministic call graph across the
modules of one crate. It is data-only: the builder walks already parsed syntax
trees and never compiles, executes, or loads code.

## API

- `AnalysisContext::call_graph()` returns a cached `Arc<CallGraph>` covering all
  parsed sources in the scan.
- `build_call_graph(sources)` builds a graph directly from parsed sources.
- `CallGraph::functions()` lists every indexed definition (`FunctionNode`) with
  its canonical crate-local path (`crate::module::function`) and definition
  span.
- `CallGraph::edges()` lists every call edge (`CallEdge`) with caller, call path
  as written, call-site span, resolution outcome, and re-export hop count.
- `CallGraph::cross_file_edges()` returns resolved edges whose caller and callee
  are in different files.
- `CallGraph::unresolved_edges()` returns ambiguous and unresolved edges.
- `CallGraph::diagnostics(...)` produces bounded `CALL-001` diagnostics for
  unresolved or ambiguous crate-local call edges.

## What is resolved

- Free functions in the same crate, including functions in nested inline and
  file modules.
- Inherent `impl` associated functions addressed as `Type::function`, plus
  `Self::function` inside an inherent impl.
- Paths rooted at `crate`, `self`, and `super`.
- `use` aliases, grouped imports, `self` imports, glob imports, and `pub use`
  re-export chains within the same crate (best-effort, bounded).
- Calls to functions in another file of the same crate are ordinary resolved
  edges marked by `CallEdge::is_cross_file`.

Each resolved edge points at the original definition node: importing or
re-exporting a function creates a resolution path, never a duplicate function
node.

## Unresolved and ambiguous edges

Resolution never guesses. When a path has no unique crate-local definition the
edge stays in the graph with an explicit `CallResolution`:

| Outcome | Meaning |
| ------- | ------- |
| `Resolved(id)` | Exactly one definition matched. |
| `Ambiguous(ids)` | Multiple definitions matched (for example two colliding glob imports); no edge was chosen. |
| `Unresolved(reason)` | No definition could be established. Reasons include `missing_definition`, `not_a_function`, `external`, `reexport_cycle`, `reexport_depth_limit`, and `unsupported_path`. |

`CallEdge::crate_local_candidate` marks edges whose path plausibly targets a
crate-local item. Every unresolved or ambiguous candidate edge becomes a
bounded `CALL-001` diagnostic with its file, line, and column, so a missing
edge is visible instead of silently dropped. Unresolved external calls (for
example `std::str::from_utf8`) remain visible as unresolved edges but do not
flood the report.

## Bounds and limitations

- Import and re-export resolution follows at most `MAX_REEXPORT_DEPTH` (16)
  hops per path. Exceeding the cap produces `reexport_depth_limit` rather than
  recursing further.
- Import and module resolution is cycle-safe; a cycle produces
  `reexport_cycle` and never panics or loops.
- The graph is capped at `MAX_CALL_GRAPH_EDGES` (4096) edges; when the cap is
  reached `CallGraph::truncated()` is true.
- Method calls on arbitrary receivers (`client.transfer(...)`,
  `env.storage().persistent().set(...)`) require type inference and are not
  resolved into the call graph.
- Trait methods, macro expansion, conditional compilation, generics, and
  cross-crate dependencies are not modeled. `#[cfg(...)]` is not evaluated.
- Code inside macro invocations is opaque; only parsed call expressions become
  edges.

The graph is exposed for analysis and future detector work. Existing
same-file helper summaries in rules remain bounded to their own file until a
detector opts into the graph.
