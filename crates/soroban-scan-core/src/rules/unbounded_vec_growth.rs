//! SS-012: unbounded collection growth in an entry point.

use quote::ToTokens;
use syn::parse::Parser;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

use crate::category::Category;
use crate::confidence::Confidence;
use crate::context::AnalysisContext;
use crate::finding::Finding;
use crate::rule::{Rule, RuleMetadata};
use crate::severity::Severity;

use super::util::{contract_entry_functions, location_for, CallFact, Facts};

const GROWTH_METHODS: &[&str] = &["push", "push_back", "push_front"];

/// Rule metadata.
pub const METADATA: RuleMetadata = RuleMetadata {
    id: "SS-012",
    title: "Unbounded collection growth in an entry point",
    description: "A contract entry point grows a collection that was read from \
storage without checking a length or capacity limit. Repeated calls can grow the \
ledger entry without bound, increasing rent and eventually making reads or \
iteration fail, a denial of service.",
    category: Category::ResourceUsage,
    default_severity: Severity::Medium,
    default_confidence: Confidence::Low,
    remediation: "Cap the collection size before growing it: read the current \
length and reject the operation at a documented maximum, or store a bounded \
aggregate instead. Return a typed contract error when the cap is reached.",
    references: &[
        "https://developers.stellar.org/docs/learn/encyclopedia/security/resource-limits",
    ],
};

/// Detects unbounded collection growth inside contract entry points.
pub struct UnboundedVecGrowth;

impl Rule for UnboundedVecGrowth {
    fn metadata(&self) -> &RuleMetadata {
        &METADATA
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>, out: &mut Vec<Finding>) {
        if !ctx.is_confirmed_soroban() {
            return;
        }
        for source in ctx.sources() {
            let Some(file) = &source.syntax else {
                continue;
            };
            for func in contract_entry_functions(file) {
                if !func.is_public {
                    continue;
                }
                let facts = ctx.facts_for_function(source, &func);
                if facts.storage_mutations().is_empty() {
                    continue;
                }
                let reads_storage = facts.method_calls.iter().any(|call| {
                    call.name == "get" && call.context.to_ascii_lowercase().contains("storage")
                });
                if !reads_storage {
                    continue;
                }
                for growth in facts
                    .method_calls
                    .iter()
                    .filter(|call| GROWTH_METHODS.contains(&call.name.as_str()))
                    .filter(|growth| !has_length_guard_before(&facts, growth, &func.block))
                {
                    let location = location_for(ctx, source, growth.line, growth.column);
                    let evidence = format!(
                        "unbounded collection growth in `{}`: {}",
                        func.name, growth.text
                    );
                    out.push(Finding::new(&METADATA, location, evidence));
                }
            }
        }
    }
}

/// True when an ordered comparison of this collection's `len()` appears before
/// the growth call. Bare `.len()` calls, equality checks, and other receivers
/// do not cap the collection. Comparisons inside `assert!`-family macros are
/// parsed from macro arguments and treated the same way.
fn has_length_guard_before(facts: &Facts, growth: &CallFact, block: &syn::Block) -> bool {
    let receiver: String = growth
        .context
        .rsplit("::")
        .next()
        .unwrap_or(&growth.context)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if receiver.is_empty() {
        return false;
    }
    let needle = format!("{receiver}.len()");
    let guarded_by_comparison = facts.comparisons.iter().any(|comparison| {
        matches!(comparison.op.as_str(), "<" | "<=" | ">" | ">=")
            && (comparison.line, comparison.column) < (growth.line, growth.column)
            && comparison
                .text
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .contains(&needle)
    });
    guarded_by_comparison
        || has_macro_length_guard_before(block, &needle, (growth.line, growth.column))
}

fn has_macro_length_guard_before(
    block: &syn::Block,
    needle: &str,
    growth: (usize, usize),
) -> bool {
    let mut visitor = MacroLengthGuardVisitor {
        needle,
        growth,
        found: false,
    };
    visitor.visit_block(block);
    visitor.found
}

struct MacroLengthGuardVisitor<'a> {
    needle: &'a str,
    growth: (usize, usize),
    found: bool,
}

impl<'ast> Visit<'ast> for MacroLengthGuardVisitor<'_> {
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if !self.found && is_assert_macro(&node.path) {
            let start = node.span().start();
            if (start.line, start.column) < self.growth {
                // Macro arguments are token streams rather than `syn::Expr`
                // nodes, so parse the comma-separated expressions explicitly
                // (as SS-014 does) and look for an ordered length comparison.
                let parser =
                    syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
                if let Ok(expressions) = parser.parse2(node.tokens.clone()) {
                    if expressions
                        .iter()
                        .any(|expression| expr_has_capped_len_comparison(expression, self.needle))
                    {
                        self.found = true;
                    }
                }
            }
        }
        visit::visit_macro(self, node);
    }
}

fn is_assert_macro(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|segment| segment.ident.to_string().contains("assert"))
}

fn expr_has_capped_len_comparison(expr: &syn::Expr, needle: &str) -> bool {
    struct CappedLenVisitor<'a> {
        needle: &'a str,
        found: bool,
    }

    impl<'ast> Visit<'ast> for CappedLenVisitor<'_> {
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if !self.found
                && matches!(
                    node.op,
                    syn::BinOp::Lt(_) | syn::BinOp::Le(_) | syn::BinOp::Gt(_) | syn::BinOp::Ge(_)
                )
            {
                let text: String = node
                    .to_token_stream()
                    .to_string()
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if text.contains(self.needle) {
                    self.found = true;
                }
            }
            visit::visit_expr_binary(self, node);
        }
    }

    let mut visitor = CappedLenVisitor {
        needle,
        found: false,
    };
    visitor.visit_expr(expr);
    visitor.found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::test_support::scan_rule;

    #[test]
    fn flags_unbounded_push_after_storage_read() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn add(env: Env, item: u32) {
                    let mut items: Vec<u32> = env
                        .storage()
                        .persistent()
                        .get(&DataKey::Items)
                        .unwrap_or(Vec::new(&env));
                    items.push_back(item);
                    env.storage().persistent().set(&DataKey::Items, &items);
                }
            }
            "#,
            Box::new(UnboundedVecGrowth),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-012");
        assert!(findings[0].evidence.contains("unbounded collection growth"));
    }

    #[test]
    fn does_not_flag_a_capped_collection() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn add(env: Env, item: u32) {
                    let mut items: Vec<u32> = env
                        .storage()
                        .persistent()
                        .get(&DataKey::Items)
                        .unwrap_or(Vec::new(&env));
                    if items.len() >= 100 {
                        panic!("cap reached");
                    }
                    items.push_back(item);
                    env.storage().persistent().set(&DataKey::Items, &items);
                }
            }
            "#,
            Box::new(UnboundedVecGrowth),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn does_not_flag_a_capped_collection_with_assert_macro() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn add(env: Env, item: u32) {
                    let mut items: Vec<u32> = env
                        .storage()
                        .persistent()
                        .get(&DataKey::Items)
                        .unwrap_or(Vec::new(&env));
                    assert!(items.len() < MAX_ITEMS);
                    items.push_back(item);
                    env.storage().persistent().set(&DataKey::Items, &items);
                }
            }
            "#,
            Box::new(UnboundedVecGrowth),
        );
        assert!(findings.is_empty(), "got: {findings:#?}");
    }

    #[test]
    fn flags_ufcs_storage_write_like_a_dot_call_write() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn add(env: Env, store: Persistent, item: u32) {
                    let mut items: Vec<u32> = env
                        .storage()
                        .persistent()
                        .get(&DataKey::Items)
                        .unwrap_or(Vec::new(&env));
                    items.push_back(item);
                    Persistent::set(&store, &DataKey::Items, &items);
                }
            }
            "#,
            Box::new(UnboundedVecGrowth),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-012");
    }

    #[test]
    fn does_not_flag_a_local_collection() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn build(env: Env) -> Vec<u32> {
                    let mut items = Vec::new(&env);
                    items.push_back(1);
                    items
                }
            }
            "#,
            Box::new(UnboundedVecGrowth),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn unused_len_call_does_not_suppress_finding() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn add(env: Env, item: u32) {
                    let mut items: Vec<u32> = env
                        .storage()
                        .persistent()
                        .get(&DataKey::Items)
                        .unwrap_or(Vec::new(&env));
                    let _ = items.len();
                    items.push_back(item);
                    env.storage().persistent().set(&DataKey::Items, &items);
                }
            }
            "#,
            Box::new(UnboundedVecGrowth),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-012");
    }

    #[test]
    fn unrelated_receiver_length_comparison_does_not_suppress_finding() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn add(env: Env, item: u32, label: String) {
                    let mut items: Vec<u32> = env
                        .storage()
                        .persistent()
                        .get(&DataKey::Items)
                        .unwrap_or(Vec::new(&env));
                    if label.len() >= 100 {
                        panic!("label too long");
                    }
                    items.push_back(item);
                    env.storage().persistent().set(&DataKey::Items, &items);
                }
            }
            "#,
            Box::new(UnboundedVecGrowth),
        );
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn equality_length_check_does_not_suppress_finding() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn add(env: Env, item: u32) {
                    let mut items: Vec<u32> = env
                        .storage()
                        .persistent()
                        .get(&DataKey::Items)
                        .unwrap_or(Vec::new(&env));
                    if items.len() == 0 {
                        panic!("empty");
                    }
                    items.push_back(item);
                    env.storage().persistent().set(&DataKey::Items, &items);
                }
            }
            "#,
            Box::new(UnboundedVecGrowth),
        );
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn length_guard_after_growth_does_not_suppress_finding() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn add(env: Env, item: u32) {
                    let mut items: Vec<u32> = env
                        .storage()
                        .persistent()
                        .get(&DataKey::Items)
                        .unwrap_or(Vec::new(&env));
                    items.push_back(item);
                    if items.len() >= 100 {
                        panic!("cap reached");
                    }
                    env.storage().persistent().set(&DataKey::Items, &items);
                }
            }
            "#,
            Box::new(UnboundedVecGrowth),
        );
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn accepts_in_branch_length_cap_before_growth() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn add(env: Env, item: u32) {
                    let mut items: Vec<u32> = env
                        .storage()
                        .persistent()
                        .get(&DataKey::Items)
                        .unwrap_or(Vec::new(&env));
                    if items.len() < 100 {
                        items.push_back(item);
                    }
                    env.storage().persistent().set(&DataKey::Items, &items);
                }
            }
            "#,
            Box::new(UnboundedVecGrowth),
        );
        assert!(findings.is_empty(), "got: {findings:#?}");
    }
}
