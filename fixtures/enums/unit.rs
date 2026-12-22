// Enum match fixture: unit variant patterns.

#![no_std]

use soroban_sdk::{contractimpl, Env};

pub struct Vault;

pub enum Action {
    Ping,
    Reset,
}

#[contractimpl]
impl Vault {
    pub fn apply(env: Env, action: Action) -> u32 {
        let _ = env;
        match action {
            Action::Ping => 1,
            Action::Reset => 0,
        }
    }
}
