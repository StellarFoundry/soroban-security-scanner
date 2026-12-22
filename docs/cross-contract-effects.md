# Cross-contract call effects

`analysis::effects` summarizes cross-contract call effects across same-file
helpers. It is deterministic, data-only, and never executes or compiles scanned
code.

## API

- `AnalysisContext::effect_summary_for_function(source, function)` returns a
  cached `Arc<EffectSummary>` for an entry point.
- `EffectProgram::from_file(file, imports)` precomputes direct effects for every
  function in a file.
- `EffectProgram::summarize_entry(entry, imports)`, or the convenience wrappers
  `summarize_entry_effects` / `summarize_entry_effects_with_imports`, return an
  `EffectSummary` without shared caching.
- `EffectSummary` exposes `calls`, `constructors`, and `state_mutations` in
  effective source order, plus `calls_before_first_state_update()`,
  `constructors_before_first_state_update()`, `unknown_target_calls()`, and
  `truncated`.

Each `ExternalCallEffect` records its `target`, `method`, source location,
`helper_chain`, and whether state was mutated before or after it
(`state_mutated_before`, `state_mutated_after`, and `ordering()`). Ordering keys
place helper effects at their call site in the entry point and keep their
internal order within the helper.

## Targets and ambiguity

A target is `Known` when the callee resolves to a generated client constructor
or a client variable initialised unambiguously from one. When the callee
expression is dynamic or ambiguous (for example a client parameter, a
conditional initialisation, reassignment, or an indexed client value), the
target is recorded as `ExternalTarget::Unknown`; no target is inferred.

## Bounds and reachability

- `MAX_EFFECT_DEPTH` (3) bounds helper recursion depth. Cycles are skipped.
- `MAX_EFFECT_EVENTS` (256) bounds retained events per function and per effect
  kind; `MAX_EFFECT_EXPANSIONS` (1024) bounds helper expansion work. Hitting a
  bound sets `truncated = true`.
- Effects in code the per-function CFG proves unreachable are omitted. Unknown
  reachability is kept conservatively rather than treated as unreachable.

## Limitations

- Summaries stay within one file and a bounded helper depth.
- Lexical source order is used; branch conditions are not evaluated. An effect
  in an early-return branch remains visible, while code after an unconditional
  return is omitted.
- Only generated-client constructor patterns (`*Client::new`) and calls on
  variables derived from them are recognized as external client calls.
