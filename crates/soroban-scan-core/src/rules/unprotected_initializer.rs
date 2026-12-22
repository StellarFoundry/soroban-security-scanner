//! SS-011: initialization entry point without a re-initialization guard.

use crate::category::Category;
use crate::confidence::Confidence;
use crate::context::AnalysisContext;
use crate::finding::Finding;
use crate::rule::{Rule, RuleMetadata};
use crate::severity::Severity;

use super::util::{contract_entry_functions, location_for, CallFact, Facts, STORAGE_MUTATORS};

/// Rule metadata.
pub const METADATA: RuleMetadata = RuleMetadata {
    id: "SS-011",
    title: "Initialization entry point without a re-initialization guard",
    description: "An initialization-style entry point (for example `initialize` \
or `init`) writes contract storage without first checking whether the contract \
has already been initialized. If the function stays callable after deployment, \
anyone can call it again to overwrite configuration or take over privileged \
state. This is a heuristic based on the function name and the absence of an \
authorization check or a storage existence read in the function or its \
same-file helpers.",
    category: Category::AccessControl,
    default_severity: Severity::High,
    default_confidence: Confidence::Low,
    remediation: "Guard initialization by checking that the contract is not \
already initialized before writing (for example \
`if env.storage().instance().has(&KEY) { return Err(Error::AlreadyInitialized) }`), \
or perform initialization in a constructor (`__constructor`) so it runs only at \
deploy time.",
    references: &["https://developers.stellar.org/docs/learn/encyclopedia/security"],
};

/// Detects initialization entry points that lack a re-initialization guard.
pub struct UnprotectedInitializer;

/// Name segments that indicate an initialization entry point.
const INIT_SEGMENTS: &[&str] = &["initialize", "initialise", "init", "setup", "configure"];

fn is_initializer(name: &str) -> bool {
    name.to_ascii_lowercase()
        .split('_')
        .any(|segment| INIT_SEGMENTS.contains(&segment))
}

impl Rule for UnprotectedInitializer {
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
                if !func.is_public || !is_initializer(&func.name) {
                    continue;
                }
                let facts = ctx.helper_facts_for_function(source, &func);
                if facts.has_ambiguous_calls() {
                    continue;
                }
                // Authorization indicates a guard; otherwise require a storage
                // existence read on the written key before the first write.
                if facts.has_require_auth() {
                    continue;
                }
                let writes = storage_writes(&facts);
                let Some(first) = writes.iter().min_by_key(|write| {
                    (write.call.start_byte, write.call.line, write.call.column)
                }) else {
                    continue;
                };
                let Some(first_key) = first.key.as_deref() else {
                    // Without a recognizable key we cannot verify a guard.
                    report_writes(ctx, source, out, &func.name, &writes);
                    continue;
                };
                if has_storage_guard(&facts, first_key, first.call) {
                    continue;
                }
                report_writes(ctx, source, out, &func.name, &writes);
            }
        }
    }
}

struct StorageWrite<'a> {
    call: &'a CallFact,
    key: Option<String>,
}

fn report_writes(
    ctx: &AnalysisContext<'_>,
    source: &crate::source::ParsedSource,
    out: &mut Vec<Finding>,
    function: &str,
    writes: &[StorageWrite<'_>],
) {
    for write in writes {
        let location = location_for(ctx, source, write.call.line, write.call.column);
        let evidence = format!(
            "initializer `{function}` writes storage without a re-initialization guard: {}",
            write.call.text
        );
        out.push(Finding::new(&METADATA, location, evidence));
    }
}

fn is_storage_mutator(call: &CallFact) -> bool {
    STORAGE_MUTATORS.contains(&call.name.as_str()) && is_storage_context(&call.context)
}

fn is_storage_context(context: &str) -> bool {
    let lowered = context.to_ascii_lowercase();
    lowered.contains("storage")
        || lowered.contains("persistent")
        || lowered.contains("instance")
        || lowered.contains("temporary")
}

fn storage_writes(facts: &Facts) -> Vec<StorageWrite<'_>> {
    let mut writes = Vec::new();
    for call in &facts.method_calls {
        if is_storage_mutator(call) {
            let key = call.args.first().map(|key| normalize_key(key));
            writes.push(StorageWrite { call, key });
        }
    }
    for call in &facts.function_calls {
        if is_storage_mutator(call) {
            let key = ufcs_key(call).map(normalize_key);
            writes.push(StorageWrite { call, key });
        }
    }
    writes.sort_by_key(|write| (write.call.start_byte, write.call.line, write.call.column));
    writes
}

/// Key argument of a UFCS storage mutation (`Persistent::set(&store, &KEY, &val)`).
fn ufcs_key(call: &CallFact) -> Option<&str> {
    let len = call.args.len();
    let index = match call.name.as_str() {
        "set" | "update" | "set_ttl" => len.checked_sub(2)?,
        "extend_ttl" => len.checked_sub(3)?,
        _ => len.checked_sub(1)?,
    };
    call.args.get(index).map(String::as_str)
}

/// Whether a storage `has`/`get` on `key` appears before `mutation`.
fn has_storage_guard(facts: &Facts, key: &str, mutation: &CallFact) -> bool {
    let before = |call: &CallFact| {
        (call.start_byte, call.line, call.column)
            < (mutation.start_byte, mutation.line, mutation.column)
    };
    let method_guard = facts.method_calls.iter().any(|call| {
        is_guard_name(&call.name)
            && is_storage_context(&call.context)
            && before(call)
            && call
                .argument(0)
                .is_some_and(|arg| normalize_key(arg) == key)
    });
    if method_guard {
        return true;
    }
    facts.function_calls.iter().any(|call| {
        is_guard_name(&call.name)
            && is_storage_context(&call.context)
            && before(call)
            && call
                .args
                .last()
                .is_some_and(|arg| normalize_key(arg) == key)
    })
}

fn is_guard_name(name: &str) -> bool {
    name == "has" || name == "get"
}

fn normalize_key(text: &str) -> String {
    let mut key: String = text
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    loop {
        if let Some(stripped) = key.strip_prefix('&') {
            key = stripped.to_string();
            continue;
        }
        if key.starts_with('(') && key.ends_with(')') && key.len() >= 2 {
            key = key[1..key.len() - 1].to_string();
            continue;
        }
        break;
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::test_support::scan_rule;

    #[test]
    fn flags_unprotected_initialize() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn initialize(env: Env, admin: Address) {
                    env.storage().persistent().set(&ADMIN, &admin);
                }
            }
            "#,
            Box::new(UnprotectedInitializer),
        );
        assert_eq!(findings[0].rule_id, "SS-011");
        assert!(findings[0].evidence.contains("initialize"));
    }

    #[test]
    fn flags_ufcs_initializer_write() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn initialize(env: Env, admin: Address, store: Persistent) {
                    Persistent::set(&store, &ADMIN, &admin);
                }
            }
            "#,
            Box::new(UnprotectedInitializer),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-011");
    }

    #[test]
    fn does_not_flag_when_guard_reads_storage() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn initialize(env: Env, admin: Address) {
                    if env.storage().instance().has(&ADMIN) {
                        return;
                    }
                    env.storage().persistent().set(&ADMIN, &admin);
                }
            }
            "#,
            Box::new(UnprotectedInitializer),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn does_not_flag_when_authorized() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn initialize(env: Env, admin: Address) {
                    admin.require_auth();
                    env.storage().persistent().set(&ADMIN, &admin);
                }
            }
            "#,
            Box::new(UnprotectedInitializer),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn does_not_flag_storage_get_on_same_key_before_write() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn initialize(env: Env, admin: Address) {
                    if env.storage().instance().get(&ADMIN).is_some() {
                        return;
                    }
                    env.storage().persistent().set(&ADMIN, &admin);
                }
            }
            "#,
            Box::new(UnprotectedInitializer),
        );
        assert!(findings.is_empty(), "got: {findings:#?}");
    }

    #[test]
    fn flags_unrelated_receiver_get_as_guard() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn initialize(env: Env, admin: Address, items: Vec<u32>) {
                    if items.get(0).is_some() {
                        return;
                    }
                    env.storage().persistent().set(&ADMIN, &admin);
                }
            }
            "#,
            Box::new(UnprotectedInitializer),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-011");
    }

    #[test]
    fn flags_storage_get_on_unrelated_key_as_guard() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn initialize(env: Env, admin: Address) {
                    if env.storage().instance().get(&OTHER).is_some() {
                        return;
                    }
                    env.storage().persistent().set(&ADMIN, &admin);
                }
            }
            "#,
            Box::new(UnprotectedInitializer),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-011");
    }

    #[test]
    fn flags_guard_after_write() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn initialize(env: Env, admin: Address) {
                    env.storage().persistent().set(&ADMIN, &admin);
                    if env.storage().instance().has(&ADMIN) {
                        panic!("already initialized");
                    }
                }
            }
            "#,
            Box::new(UnprotectedInitializer),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-011");
    }

    #[test]
    fn does_not_flag_non_initializer() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn set_admin(env: Env, a: Address) {
                    env.storage().persistent().set(&ADMIN, &a);
                }
            }
            "#,
            Box::new(UnprotectedInitializer),
        );
        assert!(findings.is_empty());
    }
}
