// Taint fixture: transfer amount provenance is summarized through two helpers.
#![no_std]

use soroban_sdk::{contractimpl, token, Address, Env};

pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn payout(env: Env, token_id: Address, to: Address, amount: i128) {
        let value = Self::prepare(amount);
        let client = token::Client::new(&env, &token_id);
        client.transfer(&env.current_contract_address(), &to, &value);
    }

    fn prepare(amount: i128) -> i128 {
        Self::forward(amount)
    }

    fn forward(amount: i128) -> i128 {
        amount
    }
}
