// CFG fixture #292: a diverging panic macro leaves no fall-through path.

#![no_std]

use soroban_sdk::{contractimpl, Address, Env};

pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn run(env: Env, admin: Address) {
        let _ = &env;
        panic!("disabled");
        admin.require_auth();
    }
}
