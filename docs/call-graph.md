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
