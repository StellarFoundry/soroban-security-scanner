//! SS-030: a token client is built from an unvalidated caller address.

use crate::category::Category;
use crate::confidence::Confidence;
use crate::context::AnalysisContext;
use crate::finding::Finding;
use crate::rule::{Rule, RuleMetadata};
use crate::severity::Severity;

use std::collections::BTreeMap;

use quote::ToTokens;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

use super::util::{contract_entry_functions, location_for};

/// Rule metadata.
pub const METADATA: RuleMetadata = RuleMetadata {
    id: "SS-030",
    title: "Token client built from an unvalidated caller address",
    description: "A `token::Client` is constructed from a caller-supplied \
address without comparing it to configuration stored by the contract. An \
attacker can substitute a malicious token contract and change balances or \
transfer semantics. The detector looks for a storage read and comparison that \
guards the construction.",
    category: Category::Token,
    default_severity: Severity::High,
    default_confidence: Confidence::Low,
    remediation: "Compare the supplied token address with the address stored \
when the contract was configured, and reject mismatches with a typed error before \
constructing the client.",
    references: &[
        "https://developers.stellar.org/docs/tokens/token-interface",
        "https://developers.stellar.org/docs/learn/encyclopedia/security",
    ],
};

/// Detects token clients built from unvalidated parameter addresses.
pub struct UnvalidatedTokenAddress;

impl Rule for UnvalidatedTokenAddress {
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
                for call in &facts.function_calls {
                    if call.name != "new" || !is_token_client(&call.context) {
                        continue;
                    }
                    let Some(address) = call.args.last() else {
                        continue;
                    };
                    let Some(param) = func
                        .params
                        .iter()
                        .find(|param| contains_ident(address, param))
                    else {
                        continue;
                    };
                    if has_address_check(func.block, param, call.line, call.column) {
                        continue;
                    }
                    let location = location_for(ctx, source, call.line, call.column);
                    let evidence = format!(
                        "token client constructed from caller-supplied address `{param}` \
                         without a stored-configuration check in `{}`: {}",
                        func.name, call.text
                    );
                    out.push(Finding::new(&METADATA, location, evidence));
                }
            }
        }
    }
}

fn is_token_client(context: &str) -> bool {
    let lowered = context.to_ascii_lowercase();
    lowered.contains("token") && lowered.contains("client")
}

type Position = (usize, usize);

fn span_position<T: Spanned>(node: &T) -> Position {
    let start = node.span().start();
    (start.line, start.column + 1)
}

/// Whether a comparison involving `param` and a value read from storage before
/// the constructor precedes it.
fn has_address_check(block: &syn::Block, param: &str, line: usize, column: usize) -> bool {
    let mut visitor = AddressCheckVisitor {
        param,
        constructor: (line, column),
        storage_locals: BTreeMap::new(),
        found: false,
    };
    visitor.visit_block(block);
    visitor.found
}

struct AddressCheckVisitor<'a> {
    param: &'a str,
    constructor: Position,
    storage_locals: BTreeMap<String, Position>,
    found: bool,
}

impl AddressCheckVisitor<'_> {
    fn traces_to_storage(&self, expression: &syn::Expr, comparison: Position) -> bool {
        if contains_storage_get_before(expression, self.constructor) {
            return true;
        }
        let rendered = expression.to_token_stream().to_string();
        self.storage_locals.iter().any(|(name, read)| {
            *read < comparison && *read < self.constructor && contains_ident(&rendered, name)
        })
    }
}

impl<'ast> Visit<'ast> for AddressCheckVisitor<'_> {
    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init {
            let binding = match &node.pat {
                syn::Pat::Ident(pattern) => Some(pattern.ident.to_string()),
                syn::Pat::Type(typed) => match &*typed.pat {
                    syn::Pat::Ident(pattern) => Some(pattern.ident.to_string()),
                    _ => None,
                },
                _ => None,
            };
            if let Some(name) = binding {
                if let Some(read) = storage_get_before(&init.expr, self.constructor) {
                    self.storage_locals.insert(name, read);
                }
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if !self.found && is_comparison(&node.op) {
            let position = span_position(node);
            if position < self.constructor {
                let left = node.left.to_token_stream().to_string();
                let right = node.right.to_token_stream().to_string();
                let left_has_param = contains_ident(&left, self.param);
                let right_has_param = contains_ident(&right, self.param);
                let matched = (left_has_param && self.traces_to_storage(&node.right, position))
                    || (right_has_param && self.traces_to_storage(&node.left, position));
                if matched {
                    self.found = true;
                }
            }
        }
        visit::visit_expr_binary(self, node);
    }
}

fn is_comparison(op: &syn::BinOp) -> bool {
    matches!(
        op,
        syn::BinOp::Eq(_)
            | syn::BinOp::Ne(_)
            | syn::BinOp::Lt(_)
            | syn::BinOp::Le(_)
            | syn::BinOp::Gt(_)
            | syn::BinOp::Ge(_)
    )
}

fn is_storage_context(context: &str) -> bool {
    let lowered = context.to_ascii_lowercase();
    lowered.contains("storage")
        || lowered.contains("persistent")
        || lowered.contains("instance")
        || lowered.contains("temporary")
}

fn storage_get_before(expression: &syn::Expr, limit: Position) -> Option<Position> {
    struct GetVisitor {
        limit: Position,
        found: Option<Position>,
    }

    impl<'ast> Visit<'ast> for GetVisitor {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if self.found.is_none() && is_read_name(&node.method.to_string()) {
                let receiver = node.receiver.to_token_stream().to_string();
                let position = span_position(node);
                if is_storage_context(&receiver) && position < self.limit {
                    self.found = Some(position);
                }
            }
            if self.found.is_none() {
                visit::visit_expr_method_call(self, node);
            }
        }

        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if self.found.is_none() {
                if let syn::Expr::Path(path) = &*node.func {
                    let name = path
                        .path
                        .segments
                        .last()
                        .map(|segment| segment.ident.to_string())
                        .unwrap_or_default();
                    let context = path.path.to_token_stream().to_string();
                    let position = span_position(node);
                    if is_read_name(&name) && is_storage_context(&context) && position < self.limit
                    {
                        self.found = Some(position);
                    }
                }
            }
            if self.found.is_none() {
                visit::visit_expr_call(self, node);
            }
        }
    }

    let mut visitor = GetVisitor { limit, found: None };
    visitor.visit_expr(expression);
    visitor.found
}

fn contains_storage_get_before(expression: &syn::Expr, limit: Position) -> bool {
    storage_get_before(expression, limit).is_some()
}

fn is_read_name(name: &str) -> bool {
    name == "get" || name == "get_unchecked"
}

/// Whether `needle` appears in `haystack` as a whole identifier.
fn contains_ident(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(needle) {
        let index = start + offset;
        let end = index + needle.len();
        let before = index == 0 || !is_ident_byte(bytes[index - 1]);
        let after = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if before && after {
            return true;
        }
        start = end;
    }
    false
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::test_support::scan_rule;

    #[test]
    fn flags_token_client_from_parameter() {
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
            Box::new(UnvalidatedTokenAddress),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-030");
        assert!(findings[0].evidence.contains("token_id"));
    }

    #[test]
    fn does_not_flag_when_compared_to_stored_configuration() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn payout(env: Env, token_id: Address, to: Address, amount: i128) {
                    let configured: Address = env.storage().persistent().get(&Key::Token).unwrap();
                    if token_id != configured {
                        panic!("unexpected token");
                    }
                    let client = token::Client::new(&env, &token_id);
                    client.transfer(&env.current_contract_address(), &to, &amount);
                }
            }
            "#,
            Box::new(UnvalidatedTokenAddress),
        );
        assert!(findings.is_empty(), "got: {findings:#?}");
    }

    #[test]
    fn does_not_flag_direct_storage_get_in_comparison() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn payout(env: Env, token_id: Address, to: Address, amount: i128) {
                    if env.storage().persistent().get(&Key::Token).unwrap() != token_id {
                        panic!("unexpected token");
                    }
                    let client = token::Client::new(&env, &token_id);
                    client.transfer(&env.current_contract_address(), &to, &amount);
                }
            }
            "#,
            Box::new(UnvalidatedTokenAddress),
        );
        assert!(findings.is_empty(), "got: {findings:#?}");
    }

    #[test]
    fn flags_self_transfer_comparison_with_later_storage_read() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn payout(env: Env, token_id: Address, to: Address, amount: i128) {
                    if token_id == to {
                        panic!("self transfer");
                    }
                    let configured: Address = env.storage().persistent().get(&Key::Token).unwrap();
                    let client = token::Client::new(&env, &token_id);
                    client.transfer(&env.current_contract_address(), &to, &amount);
                }
            }
            "#,
            Box::new(UnvalidatedTokenAddress),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-030");
    }

    #[test]
    fn flags_storage_read_after_constructor() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn payout(env: Env, token_id: Address, to: Address, amount: i128) {
                    if token_id != configured {
                        panic!("unexpected token");
                    }
                    let client = token::Client::new(&env, &token_id);
                    let configured: Address = env.storage().persistent().get(&Key::Token).unwrap();
                    client.transfer(&env.current_contract_address(), &to, &amount);
                }
            }
            "#,
            Box::new(UnvalidatedTokenAddress),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SS-030");
    }

    #[test]
    fn does_not_flag_a_stored_token_address() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl Vault {
                pub fn payout(env: Env, to: Address, amount: i128) {
                    let token: Address = env.storage().persistent().get(&Key::Token).unwrap();
                    let client = token::Client::new(&env, &token);
                    client.transfer(&env.current_contract_address(), &to, &amount);
                }
            }
            "#,
            Box::new(UnvalidatedTokenAddress),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn does_not_flag_private_helpers() {
        let findings = scan_rule(
            r#"
            #[contractimpl]
            impl Vault {
                fn payout(env: Env, token_id: Address) {
                    let client = token::Client::new(&env, &token_id);
                    client.balance(&token_id);
                }
            }
            "#,
            Box::new(UnvalidatedTokenAddress),
        );
        assert!(findings.is_empty());
    }
}
