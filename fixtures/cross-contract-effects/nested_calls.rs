// Cross-contract call effects fixture: nested helpers with early returns.

#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        if amount == 0 {
            return;
        }
        Self::authorize_and_send(&env, &to, amount);
        env.storage().persistent().set(&Key::Pending, &amount);
    }

    fn authorize_and_send(env: &Env, to: &Address, amount: i128) {
        if amount < 0 {
            return;
        }
        Self::transfer_out(env, to, amount);
    }

    fn transfer_out(env: &Env, to: &Address, amount: i128) {
        let client = TokenClient::new(env, to);
        client.transfer(&env.current_contract_address(), to, &amount);
        return;
        env.storage().persistent().set(&Key::Unreachable, &true);
    }

    pub fn dynamic(env: Env, token_id: Address, flag: bool, amount: i128) {
        let client = if flag {
            TokenClient::new(&env, &token_id)
        } else {
            TokenClient::new(&env, &token_id)
        };
        client.approve(&env.current_contract_address(), &token_id, &amount);
        env.storage().persistent().set(&Key::Approved, &amount);
    }
}
