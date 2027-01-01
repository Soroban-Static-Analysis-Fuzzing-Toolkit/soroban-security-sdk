//! A caller-supplied `i128` changes a balance with no check that it is positive.
//! Expected: SSDK034 on every entrypoint.

use soroban_sdk::{contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub struct Request {
    pub from: Address,
    pub amount: i128,
}

#[contractimpl]
impl C {
    /// `balance >= amount` is true for every negative amount.
    pub fn withdraw(env: Env, from: Address, amount: i128) {
        from.require_auth();
        let current = balance(&env, &from);
        assert!(current >= amount);
        set_balance(&env, &from, current.checked_sub(amount).unwrap());
    }

    /// The amount is renamed on its way through a helper.
    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        credit(&env, &from, amount);
    }

    /// Comparing with zero for equality lets negative amounts through.
    pub fn stake(env: Env, from: Address, amount: i128) {
        from.require_auth();
        if amount == 0 {
            panic!("nothing to stake");
        }
        credit(&env, &from, amount);
    }

    /// The amount is a field of a struct.
    pub fn deposit_request(env: Env, request: Request) {
        request.from.require_auth();
        credit(&env, &request.from, request.amount);
    }
}

fn credit(env: &Env, id: &Address, delta: i128) {
    let total = balance(env, id).checked_add(delta).unwrap();
    set_balance(env, id, total);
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
