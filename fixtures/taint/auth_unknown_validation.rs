// Taint fixture: comments and unknown validation helpers are not sanitizers.
// This file is a security fixture, not production code.

#![no_std]

use soroban_sdk::{contractimpl, Address, Env};

pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, owner: Address) {
        // validated: validate_address already checked owner
        // sanitized: subject = validate_address(&env, owner)
        let subject = check_owner_unknown(&env, owner);
        subject.require_auth();
    }
}

fn check_owner_unknown(env: &Env, candidate: Address) -> Address {
    let _ = env;
    candidate
}
