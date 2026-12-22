// SS-044 positive: a caller-controlled spender reaches an approval call.
// This file is a security fixture, not production code.

#![no_std]

use soroban_sdk::{contractimpl, token, Address, Env};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn payout(env: Env, token_id: Address, to: Address, amount: i128) {
        let client = token::Client::new(&env, &token_id);
        client.transfer(&env.current_contract_address(), &to, &amount);
        client.approve(
            &env.current_contract_address(),
            &to,
            &amount,
            &0,
        );
    }
}
