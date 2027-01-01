use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Fee,
}

#[contract]
pub struct Market;

#[contractimpl]
impl Market {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    pub fn set_fee(env: Env, caller: Address, fee: u32) {
        caller.require_auth();
        assert!(is_admin(&env, &caller), "not the admin");
        env.storage().instance().set(&DataKey::Fee, &fee);
    }

    pub fn fee(env: Env) -> u32 {
        env.storage().instance().get(&DataKey::Fee).unwrap_or(0)
    }
}

fn is_admin(env: &Env, caller: &Address) -> bool {
    *caller == stored_admin(env)
}

fn stored_admin(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
}
