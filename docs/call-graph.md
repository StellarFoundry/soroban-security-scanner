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
