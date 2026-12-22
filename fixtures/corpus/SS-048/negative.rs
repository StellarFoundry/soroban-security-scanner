// SS-048 negative fixture: the payload length is bounded before publishing.
#![no_std]

use soroban_sdk::{contractimpl, symbol_short, Address, Env, Vec};

pub struct Contract;

#[contractimpl]
impl Contract {
    pub fn record(env: Env, items: Vec<Address>) {
        // This detector models literal numeric bounds, not constant evaluation.
        if items.len() > 32 {
            panic!("too many items");
        }
        env.events().publish((symbol_short!("record"),), items);
    }
}
