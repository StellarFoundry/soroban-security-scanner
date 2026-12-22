// Enum match fixture: tuple variant patterns.

#![no_std]

use soroban_sdk::{contractimpl, Address, Env};

pub struct Vault;

pub enum Action {
    Transfer(Address, i128),
    Amount(u64),
}

#[contractimpl]
impl Vault {
    pub fn apply(env: Env, action: Action) -> u32 {
        let _ = env;
        match action {
            Action::Transfer(to, amount) => {
                let _ = (to, amount);
                1
            }
            Action::Amount(value) => value as u32,
        }
    }
}
