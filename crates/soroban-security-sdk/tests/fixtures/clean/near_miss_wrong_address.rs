//! Near-miss for SSDK027: an address other than the signer is affected, and that is
//! correct. Expected: no findings.

use soroban_sdk::{contractimpl, token, Address, Env};

#[contractimpl]
impl C {
    /// The spender signs, but `from` approved it: the allowance is keyed by both.
    pub fn transfer_from(env: Env, spender: Address, from: Address, to: Address, amount: i128) {
        spender.require_auth();
        assert!(amount > 0);
        let key = DataKey::Allowance(from.clone(), spender);
        let allowed: i128 = env.storage().temporary().get(&key).unwrap_or(0);
        assert!(allowed >= amount);
        env.storage()
            .temporary()
            .set(&key, &allowed.checked_sub(amount).unwrap());
        let left = balance(&env, &from).checked_sub(amount).unwrap();
        set_balance(&env, &from, left);
        let total = balance(&env, &to).checked_add(amount).unwrap();
        set_balance(&env, &to, total);
    }

    /// Crediting someone needs no permission from them.
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        authorize(&env, &from);
        assert!(amount > 0);
        let left = balance(&env, &from).checked_sub(amount).unwrap();
        set_balance(&env, &from, left);
        let total = balance(&env, &to).checked_add(amount).unwrap();
        set_balance(&env, &to, total);
    }

    /// The token itself requires `from` to sign.
    pub fn pay(env: Env, caller: Address, from: Address, token: Address, amount: i128) {
        caller.require_auth();
        token::Client::new(&env, &token).transfer(&from, &caller, &amount);
    }

    /// The stored admin may act on anyone.
    pub fn clawback(env: Env, from: Address, amount: i128) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        let left = balance(&env, &from).checked_sub(amount).unwrap();
        set_balance(&env, &from, left);
    }
}

fn authorize(_env: &Env, who: &Address) {
    who.require_auth();
}

fn balance(env: &Env, id: &Address) -> i128 {
    env.storage()
        .persistent()
        .get(&DataKey::Balance(id.clone()))
        .unwrap_or(0)
}

fn set_balance(env: &Env, id: &Address, value: i128) {
    let key = DataKey::Balance(id.clone());
    env.storage().persistent().set(&key, &value);
    env.storage().persistent().extend_ttl(&key, 100, 1000);
}
