use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Price,
}

#[contract]
pub struct Oracle;

#[contractimpl]
impl Oracle {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    pub fn set_price(env: Env, price: i128) {
        stored_admin(&env).require_auth();
        assert!(price > 0, "price must be positive");
        env.storage().instance().set(&DataKey::Price, &price);
    }

    pub fn price(env: Env) -> i128 {
        env.storage().instance().get(&DataKey::Price).unwrap_or(0)
    }
}

fn stored_admin(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
}
