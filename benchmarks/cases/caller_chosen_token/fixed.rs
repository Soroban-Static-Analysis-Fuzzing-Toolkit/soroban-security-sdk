use soroban_sdk::{contract, contractimpl, contracttype, token, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Token,
    Balance(Address),
}

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn __constructor(env: Env, token: Address) {
        env.storage().instance().set(&DataKey::Token, &token);
    }

    pub fn deposit(env: Env, from: Address, token: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0, "amount must be positive");
        let accepted: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        assert!(token == accepted, "unsupported token");
        token::Client::new(&env, &token).transfer(&from, &env.current_contract_address(), &amount);
        write(&env, &from, read(&env, &from).checked_add(amount).unwrap());
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        read(&env, &id)
    }
}

fn read(env: &Env, id: &Address) -> i128 {
    let key = DataKey::Balance(id.clone());
    env.storage().persistent().get(&key).unwrap_or(0)
}

fn write(env: &Env, id: &Address, value: i128) {
    let key = DataKey::Balance(id.clone());
    env.storage().persistent().set(&key, &value);
    env.storage().persistent().extend_ttl(&key, 1_000, 10_000);
}
