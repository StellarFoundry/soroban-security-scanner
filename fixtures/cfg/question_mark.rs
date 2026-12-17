// CFG fixture #292: `?` returns early on error; the success path continues.

#![no_std]

use soroban_sdk::{contractimpl, Address, Env};

pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn run(env: Env, admin: Address) -> Result<(), Error> {
        let value = load(&env)?;
        let _ = value;
        admin.require_auth();
        Ok(())
    }
}
