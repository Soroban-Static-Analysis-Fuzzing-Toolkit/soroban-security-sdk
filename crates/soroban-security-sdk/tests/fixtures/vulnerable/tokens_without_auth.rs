//! Tokens leave with no signature and no storage write. Expected: SSDK001 on every
//! entrypoint.

use soroban_sdk::{contractimpl, token, Address, Env};

#[contractimpl]
impl C {
    pub fn sweep(env: Env, to: Address, amount: i128) {
        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);
    }

    pub fn rescue(env: Env, token: Address, to: Address) {
        pay(&env, &token, &to, 1);
    }

    /// Approving a stranger is as good as paying them.
    pub fn allow(env: Env, token: Address, spender: Address) {
        let this = env.current_contract_address();
        token::Client::new(&env, &token).approve(&this, &spender, &1, &100);
    }
}

fn pay(env: &Env, token: &Address, recipient: &Address, amount: i128) {
    let client = token::Client::new(env, token);
    client.transfer(&env.current_contract_address(), recipient, &amount);
}
