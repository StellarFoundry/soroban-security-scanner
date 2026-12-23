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
- `CallGraph::issues()` lists re-export issues; `CallGraph::reexport_cycles()`
  filters detected `pub use` cycles.
- `CallGraph::diagnostics(...)` produces bounded `CALL-001` (unresolved or
  ambiguous crate-local call/alias), `CALL-002` (re-export cycle), and
  `CALL-003` (re-export depth cap) diagnostics.

## What is resolved

- Free functions in the same crate, including functions in nested inline and
  file modules.
- Inherent `impl` associated functions addressed as `Type::function`, plus
  `Self::function` inside an inherent impl.
- Inherent and trait methods called on a receiver whose concrete type is
  syntactically known from a parameter, typed local, or `self`. A unique
  crate-local implementation is resolved; competing candidates stay ambiguous.
- Paths rooted at `crate`, `self`, and `super`.
- `use` aliases, grouped imports, `self` imports, glob imports, and `pub use`
  re-export chains within the same crate (best-effort, bounded).
- Calls to functions in another file of the same crate are ordinary resolved
  edges marked by `CallEdge::is_cross_file`.

Each resolved edge points at the original definition node: importing or
re-exporting a function creates a resolution path, never a duplicate function
node.

## Module re-exports

`pub use` chains within the crate are followed to the original definition:

- Simple re-exports (`pub use crate::inner::target as alias;`) resolve
  `alias()` to the `crate::inner::target` function node.
- Chained re-exports (`facade_two` -> `facade_one` -> `inner`) resolve to the
  same original node; `CallEdge::reexport_hops` records the number of hops and
  `CallEdge::original_definition()` returns the original function id.
- Glob re-exports (`pub use crate::inner::*;`) are followed through the target
  module, with multiple matching globs still reported as ambiguous.
- A cycle in a `pub use` chain (including glob re-export cycles) is detected
  safely, reported as `CALL-002` with the `pub use` span, and left unresolved;
  resolution never loops or panics.
- A chain deeper than `MAX_REEXPORT_DEPTH` (16) stops at the cap, is reported as
  `CALL-003` with the cap value in the message, and is left unresolved.
- A crate-local `pub use` target that does not resolve is reported as `CALL-001`
  with the `pub use` span instead of fabricating a target.

Fixtures for simple, chained, and cyclic re-exports live under
[`fixtures/reexports/`](../fixtures/reexports/).

## Unresolved and ambiguous edges

Resolution never guesses. When a path has no unique crate-local definition the
edge stays in the graph with an explicit `CallResolution`:

| Outcome | Meaning |
| ------- | ------- |
| `Resolved(id)` | Exactly one definition matched. |
| `Ambiguous(ids)` | Multiple definitions matched (for example two colliding glob imports); no edge was chosen. |
| `Unresolved(reason)` | No definition could be established. Reasons include `missing_definition`, `not_a_function`, `external`, `reexport_cycle`, `reexport_depth_limit`, `unsupported_path`, and `dynamic_dispatch`. |

`CallEdge::crate_local_candidate` marks edges whose path plausibly targets a
crate-local item. Every unresolved or ambiguous candidate edge becomes a
bounded `CALL-001` diagnostic with its file, line, and column, so a missing
edge is visible instead of silently dropped. Unresolved external calls (for
example `std::str::from_utf8`) remain visible as unresolved edges but do not
flood the report. Method calls whose receiver type is unknown remain visible
through `CallGraph::unresolved_edges()` with `dynamic_dispatch`; they are not
assigned a target or emitted as `CALL-001` diagnostics.

## Interprocedural analysis limits

- Import and re-export resolution follows at most `MAX_REEXPORT_DEPTH` (16)
  hops per path. Exceeding the cap produces `reexport_depth_limit` on the edge
  and a `CALL-003` diagnostic that names the cap, rather than recursing further.
- Import and module resolution is cycle-safe; a cycle produces
  `reexport_cycle` on the edge and a `CALL-002` diagnostic, and never panics or
  loops.
- The graph is capped at `MAX_CALL_GRAPH_EDGES` (4096) edges; when the cap is
  reached `CallGraph::truncated()` is true.
- Each crate root is analyzed independently. A call into a dependency or a
  sibling crate remains unresolved; module paths and re-exports are followed
  only within the caller's crate.
- A receiver with a known concrete type can resolve to a local trait
  implementation:

  ```rust
  fn run(worker: LocalWorker) {
      worker.perform(); // resolves to the unique LocalWorker implementation
  }
  ```

- Dynamic and generic receivers are not guessed:

  ```rust
  fn run(worker: &dyn Worker) {
      worker.perform(); // unresolved(dynamic_dispatch)
  }

  fn generic<T: Worker>(worker: T) {
      worker.perform(); // unresolved(dynamic_dispatch)
  }
  ```

- Method calls on expressions whose concrete type is not recorded, such as
  `client.transfer(...)` or `env.storage().persistent().set(...)`, also remain
  unresolved with `dynamic_dispatch`.
- Recursive calls are represented as ordinary edges, including self-edges.
  The graph does not inline recursive bodies, unroll recursion, or compute a
  fixed-point summary.
- Macro expansion and conditional compilation are not modeled.
  `#[cfg(...)]` is not evaluated; code inside macro invocations is opaque, and
  only parsed call expressions become edges.

The graph is exposed for analysis and future detector work. Existing
same-file helper summaries in rules remain bounded to their own file until a
detector opts into the graph.

The multi-module fixture and regression coverage for trait dispatch, ambiguity,
cross-crate calls, and recursion are in
[`crates/soroban-scan-core/tests/reexports.rs`](../crates/soroban-scan-core/tests/reexports.rs)
and [`fixtures/call-graph/`](../fixtures/call-graph/).

# Intra-file helper resolution

Helper-aware rules resolve calls against definitions in the same parsed file.
Definitions retain their lexical module, impl owner, trait-impl status, and
source span; duplicate method names never overwrite another definition.

Bare calls require a free function in the caller's module. `self.method()` and
`Self::method()` require the caller's impl owner. Explicit single-owner
associated calls require that owner in the same module. Multiple applicable
definitions are ambiguous. Arbitrary receiver types, cross-file calls, and
unsupported qualified paths remain unknown; a unique method name alone never
establishes an external receiver's type.
Ambiguous edges retain at most 64 candidate keys. This bounded list is not
exhaustive type inference; the cap never turns ambiguity into a unique target.

Shared helper facts expose unique, ambiguous, unresolved, and truncated edges.
Only unique edges contribute helper effects. Helper-dependent rules decline
ambiguous inferences. Taint helper lookup also excludes colliding names.

Expansion is cycle-safe and limited to three helper levels and 256 visited
definitions, including the entry. Edges excluded by these bounds are marked
truncated rather than silently treated as resolved effects.

## Diagnostics

`CALL-001` explains incomplete edges reachable from public contract entries.
External SDK methods without local candidates are outside this helper model
and do not produce these diagnostics.

Each file/status group reports a call-site count and earliest 1-based line and
column. Shared sites reached from several entries count once per status. The
scan emits at most 64 detailed groups plus one notice counting omitted sites.
Ordering follows normalized file path and source position. Messages contain
fixed labels and counts, not source snippets or candidate names. These
informational diagnostics do not themselves fail the security gate.

# Call graph and recursive cycles

`analysis::call_graph` builds a bounded, deterministic intra-file call graph.
It is syntactic and data-only: it never executes or compiles the scanned
project.

## Edges and cycles

- Functions are free functions and impl methods in the same file, keyed by
  name. Duplicate names keep the first definition in source order, matching
  helper-fact resolution.
- Free/associated calls resolve to a same-file function by the final path
  segment. Method calls resolve only through a `self` or `Self` receiver;
  external receivers such as `token.transfer(...)` never create edges.
- Unknown or external calls are ignored, never guessed.
- Strongly connected components are computed with a deterministic Tarjan
  traversal over sorted function names and sorted adjacency lists. A component
  is recursive when it has more than one function or a self-call.

Each function also gets a summary of distinct functions reachable within the
configured depth (`ScanConfig::call_graph_max_depth`, default 8). Traversal is
breadth-first with sorted frontiers; encountering a cycle that is already
visited stops without looping. A callee beyond the depth bound is not expanded
and marks the summary `truncated`.

## Hard bounds and scan statistics

- `MAX_CALL_GRAPH_FUNCTIONS` (256) caps retained functions; excess functions
  are reported as `omitted_functions`.
- `MAX_CALL_GRAPH_EDGES` (1024) caps retained edges.
- `MAX_CALL_GRAPH_DEPTH` (16) hard-caps the configured depth.

Truncation is recorded in `ScanStats` and JSON report `stats`:

- `recursive_call_cycles` — number of recursive strongly connected components.
- `call_graph_truncated` — true when any function, edge, or summary bound was
  reached.
- `call_graph_truncated_summaries` — number of function summaries that hit the
  depth bound.

Call-graph analysis does not create findings or diagnostics on its own.
