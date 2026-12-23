//! Conservative, intra-file call resolution shared by helper-aware rules.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::context::AnalysisContext;
use crate::model::{Diagnostic, DiagnosticCode};
use crate::rules::util::{CallFact, Facts};

/// Maximum detailed call-graph diagnostics per scan, plus one omitted-count notice.
pub const MAX_CALL_DIAGNOSTICS: usize = 64;
/// Candidate keys retained for one ambiguous edge; uniqueness is never inferred
/// from this limit. Two or more matches always remain ambiguous.
pub const MAX_CALL_CANDIDATES: usize = 64;

/// Syntactically visible identity of a function definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    pub name: String,
    pub module: String,
    pub owner: Option<String>,
    pub trait_impl: bool,
    pub line: usize,
    pub column: usize,
}

/// A unique helper key, ambiguous candidates, or an unknown target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Unique(String),
    /// Up to MAX_CALL_CANDIDATES applicable keys, not an exhaustive type inference.
    Ambiguous(Vec<String>),
    Unresolved,
    Truncated,
}

/// One call site and its conservative resolution result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallEdge {
    pub line: usize,
    pub column: usize,
    pub resolution: Resolution,
    /// False for external SDK calls outside the intra-file helper model.
    pub reportable: bool,
}

fn compact(value: &str) -> String {
    value.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Resolve a call using its lexical scope and receiver, never its name alone.
pub fn resolve(
    call: &CallFact,
    method: bool,
    caller: Option<&Definition>,
    summaries: &BTreeMap<String, Facts>,
) -> CallEdge {
    let context = compact(&call.context);
    let self_call = if method {
        context == "self" || context == "Self"
    } else {
        call.receiver_segments.as_slice() == ["Self"]
    };
    let candidates: Vec<_> = summaries
        .iter()
        .filter(|(_, facts)| {
            let Some(definition) = &facts.definition else {
                return false;
            };
            if definition.name != call.name {
                return false;
            }
            let Some(caller) = caller else {
                return true;
            };
            if method && !self_call {
                return true;
            }
            if definition.module != caller.module {
                return false;
            }
            if self_call {
                caller.owner.is_some() && definition.owner == caller.owner
            } else if call.receiver_segments.is_empty() {
                definition.owner.is_none() && !definition.trait_impl
            } else if call.receiver_segments.len() == 1 {
                definition
                    .owner
                    .as_ref()
                    .is_some_and(|owner| compact(owner) == call.receiver_segments[0])
            } else {
                false
            }
        })
        .map(|(key, _)| key.clone())
        .take(MAX_CALL_CANDIDATES)
        .collect();
    let receiver_unknown = method && !self_call || caller.is_none();
    let resolution = match candidates.as_slice() {
        [key] if !receiver_unknown => Resolution::Unique(key.clone()),
        [] | [_] => Resolution::Unresolved,
        _ => Resolution::Ambiguous(candidates.clone()),
    };
    CallEdge {
        line: call.line,
        column: call.column,
        resolution,
        reportable: self_call
            || (!method && call.receiver_segments.is_empty())
            || !candidates.is_empty(),
    }
}

/// Resolve the calls in a single function body in source order.
pub fn edges(facts: &Facts, summaries: &BTreeMap<String, Facts>) -> Vec<CallEdge> {
    let mut edges: Vec<_> = facts
        .function_calls
        .iter()
        .map(|call| resolve(call, false, facts.definition.as_ref(), summaries))
        .chain(
            facts
                .method_calls
                .iter()
                .map(|call| resolve(call, true, facts.definition.as_ref(), summaries)),
        )
        .collect();
    edges.sort_by_key(|edge| (edge.line, edge.column));
    edges
}

#[derive(Default)]
struct DiagnosticGroups {
    groups: BTreeMap<(PathBuf, &'static str), (usize, usize, usize)>,
}

impl DiagnosticGroups {
    fn add(&mut self, path: &Path, edge: &CallEdge) {
        if !edge.reportable {
            return;
        }
        let kind = match edge.resolution {
            Resolution::Unique(_) => return,
            Resolution::Ambiguous(_) => "ambiguous",
            Resolution::Unresolved => "unresolved",
            Resolution::Truncated => "truncated",
        };
        let group =
            self.groups
                .entry((path.to_path_buf(), kind))
                .or_insert((0, edge.line, edge.column));
        group.0 += 1;
        if (edge.line, edge.column) < (group.1, group.2) {
            group.1 = edge.line;
            group.2 = edge.column;
        }
    }

    fn finish(self) -> Vec<Diagnostic> {
        let mut groups: Vec<_> = self.groups.into_iter().collect();
        groups.sort_by_key(|((path, kind), (_, line, column))| {
            (
                path.to_string_lossy().replace('\\', "/"),
                *line,
                *column,
                *kind,
            )
        });
        let omitted: usize = groups
            .iter()
            .skip(MAX_CALL_DIAGNOSTICS)
            .map(|(_, (count, _, _))| *count)
            .sum();
        let mut diagnostics: Vec<_> = groups
            .into_iter()
            .take(MAX_CALL_DIAGNOSTICS)
            .map(|((path, kind), (count, line, column))| {
                Diagnostic::info(
                    DiagnosticCode::CallGraphIncomplete,
                    format!("{count} {kind} helper call site(s); helper effects are incomplete"),
                    Some(path),
                )
                .with_span(line, column)
            })
            .collect();
        if omitted > 0 {
            diagnostics.push(Diagnostic::info(
                DiagnosticCode::CallGraphIncomplete,
                format!("{omitted} additional helper call site(s) omitted"),
                None,
            ));
        }
        diagnostics
    }
}

/// Explain incomplete helper effects without source text or an unbounded report.
pub fn diagnostics(ctx: &AnalysisContext<'_>) -> Vec<Diagnostic> {
    let mut groups = DiagnosticGroups::default();
    for source in ctx.sources() {
        let Some(file) = &source.syntax else {
            continue;
        };
        let path = ctx.relative_path(&source.path);
        let mut seen = BTreeSet::new();
        for function in crate::rules::util::contract_entry_functions(file) {
            if !function.is_public {
                continue;
            }
            for edge in &ctx.helper_facts_for_function(source, &function).call_edges {
                let kind = match edge.resolution {
                    Resolution::Ambiguous(_) => 1,
                    Resolution::Unresolved => 2,
                    Resolution::Truncated => 3,
                    Resolution::Unique(_) => continue,
                };
                if seen.insert((edge.line, edge.column, kind)) {
                    groups.add(&path, edge);
                }
            }
        }
    }
    groups.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::util::{contract_entry_functions, facts_with_helpers};

    #[test]
    fn candidate_storage_is_bounded_without_turning_ambiguity_into_uniqueness() {
        let mut source = String::from(
            "#[contractimpl] impl Contract { pub fn run(value: Unknown) { value.check(); } }",
        );
        for index in 0..MAX_CALL_CANDIDATES + 5 {
            source.push_str(&format!("impl Type{index} {{ fn check(&self) {{}} }}"));
        }
        let file = syn::parse_file(&source).unwrap();
        let entry = contract_entry_functions(&file).remove(0);
        let facts = facts_with_helpers(&file, &entry);
        assert!(
            matches!(&facts.call_edges[0].resolution, Resolution::Ambiguous(keys) if keys.len() == MAX_CALL_CANDIDATES)
        );
    }

    #[test]
    fn diagnostic_groups_aggregate_counts_and_keep_the_first_source_span() {
        let mut groups = DiagnosticGroups::default();
        let path = Path::new("src/lib.rs");
        groups.add(
            path,
            &CallEdge {
                line: 9,
                column: 8,
                resolution: Resolution::Unresolved,
                reportable: true,
            },
        );
        groups.add(
            path,
            &CallEdge {
                line: 3,
                column: 4,
                resolution: Resolution::Unresolved,
                reportable: true,
            },
        );
        groups.add(
            path,
            &CallEdge {
                line: 1,
                column: 1,
                resolution: Resolution::Unique("known".into()),
                reportable: true,
            },
        );
        let diagnostics = groups.finish();
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].line, Some(3));
        assert_eq!(diagnostics[0].column, Some(4));
        assert_eq!(diagnostics[0].path.as_deref(), Some(path));
        assert!(diagnostics[0].message.starts_with("2 unresolved"));
    }

    #[test]
    fn global_diagnostic_cap_reports_the_omitted_call_site_count() {
        let mut groups = DiagnosticGroups::default();
        for index in 0..MAX_CALL_DIAGNOSTICS + 5 {
            let path = PathBuf::from(format!("src/{index:03}.rs"));
            for line in [1, 2] {
                groups.add(
                    &path,
                    &CallEdge {
                        line,
                        column: 1,
                        resolution: Resolution::Unresolved,
                        reportable: true,
                    },
                );
            }
        }
        let diagnostics = groups.finish();
        assert_eq!(diagnostics.len(), MAX_CALL_DIAGNOSTICS + 1);
        assert!(diagnostics
            .last()
            .unwrap()
            .message
            .starts_with("10 additional"));
        assert!(diagnostics.last().unwrap().path.is_none());
    }

    #[test]
    fn helper_depth_limit_is_visible_on_the_edge_that_was_not_followed() {
        let file = syn::parse_file(
            r#"
            #[contractimpl] impl Contract { pub fn run() { a(); } }
            fn a() { b(); }
            fn b() { c(); }
            fn c() { d(); }
            fn d() { admin().require_auth(); }
        "#,
        )
        .unwrap();
        let entry = contract_entry_functions(&file).remove(0);
        let facts = facts_with_helpers(&file, &entry);
        assert!(!facts.has_require_auth());
        assert!(facts
            .call_edges
            .iter()
            .any(|edge| edge.line == 5 && matches!(edge.resolution, Resolution::Truncated)));
    }

    #[test]
    fn duplicate_free_functions_are_resolved_in_the_callers_module() {
        let file = syn::parse_file(
            r#"
            fn check() { admin().require_auth(); }
            mod inner {
                fn check() {}
                #[contractimpl] impl Contract { pub fn run() { check(); } }
            }
        "#,
        )
        .unwrap();
        let entry = contract_entry_functions(&file).remove(0);
        let facts = facts_with_helpers(&file, &entry);
        assert!(!facts.has_require_auth());
        assert!(!facts.has_ambiguous_calls());
        assert!(matches!(
            facts.call_edges[0].resolution,
            Resolution::Unique(_)
        ));
    }

    #[test]
    fn same_named_methods_are_scoped_to_the_receiver_owner() {
        let file = syn::parse_file(
            r#"
            impl Other { fn check(&self) { self.admin.require_auth(); } }
            #[contractimpl] impl Contract {
                pub fn run(&self) { self.check(); }
                fn check(&self) { self.log(); }
            }
        "#,
        )
        .unwrap();
        let entry = contract_entry_functions(&file)
            .into_iter()
            .find(|f| f.name == "run")
            .unwrap();
        let facts = facts_with_helpers(&file, &entry);
        assert!(!facts.has_require_auth());
        assert!(!facts.has_ambiguous_calls());
        assert!(facts
            .call_edges
            .iter()
            .any(|edge| matches!(edge.resolution, Resolution::Unique(_))));
    }

    #[test]
    fn trait_and_inherent_candidates_are_ambiguous_without_merging_either() {
        let file = syn::parse_file(
            r#"
            trait Check { fn check(&self); }
            impl Check for Contract { fn check(&self) { self.admin.require_auth(); } }
            #[contractimpl] impl Contract {
                pub fn run(&self) { self.check(); }
                fn check(&self) { self.log(); }
            }
        "#,
        )
        .unwrap();
        let entry = contract_entry_functions(&file)
            .into_iter()
            .find(|f| f.name == "run")
            .unwrap();
        let facts = facts_with_helpers(&file, &entry);
        assert!(facts.has_ambiguous_calls());
        assert!(!facts.has_require_auth());
        assert!(
            matches!(&facts.call_edges[0].resolution, Resolution::Ambiguous(keys) if keys.len() == 2)
        );
    }

    #[test]
    fn a_unique_name_does_not_infer_an_external_receiver_type() {
        let file = syn::parse_file(
            r#"
            impl Other { fn check(&self) { self.admin.require_auth(); } }
            #[contractimpl] impl Contract { pub fn run(value: Unknown) { value.check(); } }
        "#,
        )
        .unwrap();
        let entry = contract_entry_functions(&file).remove(0);
        let facts = facts_with_helpers(&file, &entry);
        assert!(!facts.has_require_auth());
        assert!(matches!(
            facts.call_edges[0].resolution,
            Resolution::Unresolved
        ));
    }
}
