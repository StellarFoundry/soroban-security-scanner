//! SS-038: token transfer recipient without address validation.

use crate::analysis::taint::{address_argument_flows, is_transfer_recipient_sink, TaintPath};
use crate::category::Category;
use crate::confidence::Confidence;
use crate::context::AnalysisContext;
use crate::finding::Finding;
use crate::rule::{Rule, RuleMetadata};
use crate::severity::Severity;

use super::util::{contract_entry_functions, location_for};

/// Rule metadata.
pub const METADATA: RuleMetadata = RuleMetadata {
    id: "SS-038",
    title: "Token transfer recipient is not validated",
    description: "A public contract entry point passes caller-controlled data \
to the recipient position of a token `transfer` or `transfer_from` call without \
recognized address validation. The analysis follows bounded intra-file data \
flows and skips ambiguous origins or conditional validation.",
    category: Category::Token,
    default_severity: Severity::Medium,
    default_confidence: Confidence::Low,
    remediation: "Validate the recipient on every path before transferring. \
Compare it with configured state or use a documented fail-closed address \
validation helper.",
    references: &[
        "https://developers.stellar.org/docs/tokens/token-interface",
        "https://developers.stellar.org/docs/learn/encyclopedia/security",
    ],
};

/// Detects unvalidated caller-controlled recipients in token transfer calls.
pub struct UncheckedTransferRecipient;

impl Rule for UncheckedTransferRecipient {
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
                for flow in address_argument_flows(file, &func) {
                    if !is_transfer_recipient_sink(&flow.sink)
                        || matches!(flow.path, TaintPath::Unknown { .. })
                    {
                        continue;
                    }
                    let location =
                        location_for(ctx, source, flow.sink.span.line, flow.sink.span.column);
                    let argument = flow.sink.argument.unwrap_or_default() + 1;
                    let evidence = format!(
                        "`{}` passes caller-controlled data to recipient argument {} \
                         without recognized validation in `{}` via {}",
                        flow.sink.name,
                        argument,
                        func.name,
                        flow.path.description()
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
    fn flags_unvalidated_transfer_recipient() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn payout(env: Env, token_id: Address, to: Address, amount: i128) {
                    let client = token::Client::new(&env, &token_id);
                    client.transfer(&env.current_contract_address(), &to, &amount);
                }
            }
            "#,
            Box::new(UncheckedTransferRecipient),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-038");
        assert!(findings[0].evidence.contains("recipient argument 2"));
    }

    #[test]
    fn flags_transfer_from_recipient_but_not_sender() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn payout(env: Env, token_id: Address, spender: Address, from: Address, to: Address, amount: i128) {
                    let client = token::Client::new(&env, &token_id);
                    client.transfer_from(&spender, &from, &to, &amount);
                }
            }
            "#,
            Box::new(UncheckedTransferRecipient),
        );
        assert_eq!(findings.len(), 1);
        assert!(findings[0].evidence.contains("recipient argument 3"));
    }

    #[test]
    fn ignores_validated_or_stored_recipients() {
        for source in [
            r#"
            #[contractimpl]
            impl Vault {
                pub fn payout(env: Env, token_id: Address, to: Address, amount: i128) {
                    let recipient = validate_address(&env, to);
                    token::Client::new(&env, &token_id)
                        .transfer(&env.current_contract_address(), &recipient, &amount);
                }
            }
            fn validate_address(env: &Env, candidate: Address) -> Address { candidate }
            "#,
            r#"
            #[contractimpl]
            impl Vault {
                pub fn payout(env: Env, token_id: Address, amount: i128) {
                    let recipient: Address = env.storage().instance().get(&0).unwrap();
                    token::Client::new(&env, &token_id)
                        .transfer(&env.current_contract_address(), &recipient, &amount);
                }
            }
            "#,
        ] {
            let findings = scan_rule(source, Box::new(UncheckedTransferRecipient));
            assert!(findings.is_empty(), "unexpected findings: {findings:#?}");
        }
    }

    #[test]
    fn skips_conditionally_validated_recipients() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn payout(env: Env, token_id: Address, to: Address, trusted: bool, amount: i128) {
                    let mut recipient = to;
                    if trusted {
                        recipient = validate_address(&env, to);
                    }
                    token::Client::new(&env, &token_id)
                        .transfer(&env.current_contract_address(), &recipient, &amount);
                }
            }
            fn validate_address(env: &Env, candidate: Address) -> Address { candidate }
            "#,
            Box::new(UncheckedTransferRecipient),
        );
        assert!(
            findings.is_empty(),
            "ambiguous flow must not fire: {findings:#?}"
        );
    }
}
