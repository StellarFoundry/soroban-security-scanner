//! SS-001: state-changing entry point without caller authorization.

use crate::category::Category;
use crate::confidence::Confidence;
use crate::context::AnalysisContext;
use crate::finding::Finding;
use crate::rule::{Rule, RuleMetadata};
use crate::severity::Severity;

use super::util::{contract_entry_functions, location_for};

/// Rule metadata.
pub const METADATA: RuleMetadata = RuleMetadata {
    id: "SS-001",
    title: "State-changing entry point without caller authorization",
    description: "A public contract function mutates storage but does not call \
require_auth or require_auth_for_args anywhere in its body or in the intra-file \
helper functions it calls. Without an \
authorization check, any account can invoke the function and change contract \
state, which may allow theft, privilege escalation, or corruption of contract \
data. This is a heuristic: authorization may legitimately be enforced by a \
callee or be intentionally absent for permissionless operations.",
    category: Category::Authorization,
    default_severity: Severity::High,
    default_confidence: Confidence::Medium,
    remediation: "Call `address.require_auth()` (or `require_auth_for_args`) for \
the account that must approve the operation before mutating state. Prefer \
authorizing a specific argument that binds the approval to the operation rather \
than authorizing a stored admin address unconditionally. If the function is \
intentionally permissionless, document that and suppress this rule for the \
function.",
    references: &["https://developers.stellar.org/docs/learn/encyclopedia/security/authorization"],
};

/// Detects storage-mutating entry points without authorization.
pub struct MissingAuthorization;

impl Rule for MissingAuthorization {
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
                let facts = ctx.helper_facts_for_function(source, &func);
                if facts.has_ambiguous_calls() {
                    continue;
                }
                if facts.has_require_auth() {
                    continue;
                }
                for mutation in facts.value_mutations() {
                    let location = location_for(ctx, source, mutation.line, mutation.column);
                    let evidence = format!(
                        "`{}` storage mutation with no authorization in `{}`: {}",
                        mutation.name, func.name, mutation.text
                    );
                    out.push(Finding::new(&METADATA, location, evidence));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::test_support::scan_rule;

    #[test]
    fn ambiguous_helper_calls_do_not_produce_an_authorization_finding() {
        let findings = scan_rule(
            r#"
            trait Check { fn check(&self); }
            impl Check for Contract { fn check(&self) { self.admin.require_auth(); } }
            #[contractimpl]
            impl Contract {
                pub fn set(&self, env: Env) {
                    self.check();
                    env.storage().persistent().set(&Key::Value, &1);
                }
                fn check(&self) {}
            }
            "#,
            Box::new(MissingAuthorization),
        );
        assert!(
            findings.is_empty(),
            "ambiguous effects must not become fabricated findings"
        );
    }

    #[test]
    fn flags_storage_write_without_auth() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn set_value(env: Env, v: u32) {
                    env.storage().persistent().set(&Key::V, &v);
                }
            }
            "#,
            Box::new(MissingAuthorization),
        );
        assert_eq!(findings[0].rule_id, "SS-001");
        assert!(findings[0].evidence.contains("storage mutation"));
    }

    #[test]
    fn does_not_flag_when_auth_present() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn set_value(env: Env, admin: Address, v: u32) {
                    admin.require_auth();
                    env.storage().persistent().set(&Key::V, &v);
                }
            }
            "#,
            Box::new(MissingAuthorization),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn does_not_flag_when_helper_authorizes() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn set_value(env: Env, v: u32) {
                    Self::check_auth(&env);
                    env.storage().persistent().set(&Key::V, &v);
                }
                fn check_auth(env: &Env) {
                    let admin = get_admin(env);
                    admin.require_auth();
                }
            }
            "#,
            Box::new(MissingAuthorization),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn does_not_flag_read_only_entry_point() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn get_value(env: Env) -> u32 {
                    env.storage().persistent().get(&Key::V).unwrap_or(0)
                }
            }
            "#,
            Box::new(MissingAuthorization),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn does_not_flag_ttl_only_entry_points_from_examples() {
        for file in ["ttl-guard.rs", "extend-ttl.rs"] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples/contracts/storage-ttl")
                .join(file);
            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
            let findings = scan_rule(&source, Box::new(MissingAuthorization));
            assert!(findings.is_empty(), "{file} produced: {findings:#?}");
        }
    }

    #[test]
    fn flags_value_write_alongside_ttl_refresh_without_auth() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn store_and_refresh(env: Env, key: u32, value: u32) {
                    env.storage().persistent().set(&key, &value);
                    env.storage().persistent().extend_ttl(&key, 5_000, 100_000);
                }
            }
            "#,
            Box::new(MissingAuthorization),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-001");
        assert!(findings[0].evidence.contains("storage mutation"));
    }
}
