use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Role(Address),
}

#[contract]
pub struct Roles;

#[contractimpl]
impl Roles {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    pub fn grant(env: Env, caller: Address, account: Address) {
        caller.require_auth();
        assert!(caller == stored_admin(&env), "not the admin");
        let key = DataKey::Role(account);
        env.storage().persistent().set(&key, &true);
        env.storage().persistent().extend_ttl(&key, 1_000, 10_000);
    }

    pub fn has_role(env: Env, account: Address) -> bool {
        env.storage().persistent().has(&DataKey::Role(account))
    }
}

fn stored_admin(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
}
