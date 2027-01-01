use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Balance(Address),
}

#[contract]
pub struct Token;

#[contractimpl]
impl Token {
    pub fn __constructor(env: Env, holder: Address, amount: i128) {
        write(&env, &holder, amount);
    }

    pub fn burn(env: Env, operator: Address, owner: Address, amount: i128) {
        authorize(&operator, &owner);
        assert!(amount > 0, "amount must be positive");
        debit(&env, &owner, amount);
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        read(&env, &id)
    }
}

fn authorize(operator: &Address, owner: &Address) {
    assert!(operator == owner, "not the owner");
    owner.require_auth();
}

fn debit(env: &Env, id: &Address, amount: i128) {
    let balance = read(env, id);
    assert!(balance >= amount, "insufficient balance");
    write(env, id, balance - amount);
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
