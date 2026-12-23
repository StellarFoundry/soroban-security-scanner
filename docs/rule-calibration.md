# Rule severity and confidence calibration

Rule ratings are calibrated from the labeled corpus rather than adjusted by
intuition. The canonical per-rule report is produced by the
`rule_metrics` integration test, which evaluates every rule registered in
`RuleRegistry` against `fixtures/corpus`. Its JSON and Markdown renderers sort
rules by id and contain no timestamps, absolute paths, or environment data, so
the output is deterministic for a fixed corpus.

## Evidence and decisions

The report records true positives, false positives, false negatives, true
negatives, and ambiguous fixtures for every rule. Ambiguous fixtures are
reported separately and excluded from the totals; they are never treated as
positive or negative evidence. Precision and recall are available from the
`RuleMetrics` values when their denominators are non-zero.

This wave makes no severity or confidence changes. The current ratings remain
the documented rule-author baseline until a review identifies enough labeled
evidence to justify a specific change. Any future change must include the
generated report, the affected rule id, the before/after rating, and the
corpus evidence supporting the decision.

Generate the deterministic snapshots with:

```powershell
$env:UPDATE_SNAPSHOTS="1"
cargo test -p soroban-scan-core --test rule_metrics
```

The report test also asserts that every shipped rule is present, preventing a
new rule from silently bypassing calibration review.
