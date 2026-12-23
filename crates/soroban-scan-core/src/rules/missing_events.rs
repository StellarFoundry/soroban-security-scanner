//! SS-010: privileged storage change without an event.

use crate::category::Category;
use crate::confidence::Confidence;
use crate::context::AnalysisContext;
use crate::finding::Finding;
use crate::rule::{Rule, RuleMetadata};
use crate::severity::Severity;

use super::util::{contract_entry_functions, location_for, CallFact, Facts};

/// Storage-key substrings that usually identify privileged configuration.
pub const PRIVILEGED_KEY_HINTS: &[&str] = &[
    "admin",
    "owner",
    "pause",
    "param",
    "config",
    "fee",
    "oracle",
    "governor",
    "role",
    "authority",
    "operator",
    "treasury",
];

/// Rule metadata.
pub const METADATA: RuleMetadata = RuleMetadata {
    id: "SS-010",
    title: "Privileged state change without an event",
    description: "A contract entry point mutates a storage key that looks like \
privileged configuration (for example admin, owner, pause, params, fees, or \
oracle) without publishing an event. Off-chain indexers and users rely on events \
to observe critical changes; without one, the change is invisible to monitoring \
and incident response.",
    category: Category::Events,
    default_severity: Severity::Low,
    default_confidence: Confidence::Low,
    remediation: "Publish an event with `env.events().publish(...)` for every \
privileged state change, including the old and new values where practical. Keep \
the event schema stable so indexers can rely on it.",
    references: &["https://developers.stellar.org/docs/learn/encyclopedia/events"],
};

/// Detects privileged storage mutations without an event.
pub struct MissingEvents;

impl Rule for MissingEvents {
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
                let event_topics: Vec<String> = facts
                    .method_calls
                    .iter()
                    .filter(|call| {
                        call.name == "publish"
                            && call.context.to_ascii_lowercase().contains("event")
                    })
                    .filter_map(|call| call.args.first())
                    .map(|topic| topic.to_ascii_lowercase())
                    .collect();
                for mutation in facts.storage_mutations() {
                    let Some(key) = storage_key(mutation, &facts) else {
                        continue;
                    };
                    let hints = privileged_hints(key);
                    if hints.is_empty() {
                        continue;
                    }
                    let published = event_topics
                        .iter()
                        .any(|topic| hints.iter().any(|hint| topic.contains(hint)));
                    if published {
                        continue;
                    }
                    let location = location_for(ctx, source, mutation.line, mutation.column);
                    let evidence = format!(
                        "privileged storage change without an event in `{}`: {}",
                        func.name, mutation.text
                    );
                    out.push(Finding::new(&METADATA, location, evidence));
                }
            }
        }
    }
}

fn privileged_hints(text: &str) -> Vec<&'static str> {
    let lower = text.to_ascii_lowercase();
    PRIVILEGED_KEY_HINTS
        .iter()
        .copied()
        .filter(|hint| lower.contains(hint))
        .collect()
}

/// The storage-key argument of a mutation call, excluding value arguments.
fn storage_key<'a>(mutation: &'a CallFact, facts: &Facts) -> Option<&'a str> {
    let is_function_call = facts
        .function_calls
        .iter()
        .any(|call| std::ptr::eq(call, mutation));
    if is_function_call {
        let len = mutation.args.len();
        let index = match mutation.name.as_str() {
            "set" | "update" | "set_ttl" => len.checked_sub(2)?,
            "extend_ttl" => len.checked_sub(3)?,
            _ => len.checked_sub(1)?,
        };
        mutation.args.get(index).map(String::as_str)
    } else {
        mutation.args.first().map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::test_support::scan_rule;

    #[test]
    fn flags_privileged_write_without_event() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn set_admin(env: Env, admin: Address) {
                    env.storage().persistent().set(&DataKey::Admin, &admin);
                }
            }
            "#,
            Box::new(MissingEvents),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-010");
        assert!(findings[0].evidence.contains("without an event"));
    }

    #[test]
    fn does_not_flag_when_event_is_published() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn set_admin(env: Env, admin: Address) {
                    env.storage().persistent().set(&DataKey::Admin, &admin);
                    env.events().publish((symbol_short!("admin"),), admin);
                }
            }
            "#,
            Box::new(MissingEvents),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn unrelated_event_does_not_suppress_privileged_write() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn set_admin_and_deposit(env: Env, admin: Address, amount: i128) {
                    env.storage().persistent().set(&DataKey::Admin, &admin);
                    env.events().publish((symbol_short!("deposit"),), amount);
                }
            }
            "#,
            Box::new(MissingEvents),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-010");
        assert!(findings[0].evidence.contains("DataKey :: Admin"));
    }

    #[test]
    fn ignores_privileged_words_in_value_arguments() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn set_counter(env: Env, fee: u32) {
                    env.storage().persistent().set(&DataKey::Counter, &fee);
                }
            }
            "#,
            Box::new(MissingEvents),
        );
        assert!(findings.is_empty(), "got: {findings:#?}");
    }

    #[test]
    fn ignores_non_privileged_keys() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl C {
                pub fn put(env: Env, value: u32) {
                    env.storage().persistent().set(&DataKey::Value, &value);
                }
            }
            "#,
            Box::new(MissingEvents),
        );
        assert!(findings.is_empty());
    }
}
