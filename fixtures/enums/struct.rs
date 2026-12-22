// Enum match fixture: struct variant patterns.

#![no_std]

use soroban_sdk::{contractimpl, Address, Env, Symbol};

pub struct Vault;

pub enum Action {
    SetLimit { admin: Address, limit: i128 },
    Rename { name: Symbol },
}

#[contractimpl]
impl Vault {
    pub fn apply(env: Env, action: Action) -> u32 {
        let _ = env;
        match action {
            Action::SetLimit { admin, limit } => {
                let _ = (admin, limit);
                1
            }
            Action::Rename { name } => {
                let _ = name;
                0
            }
        }
    }
}
