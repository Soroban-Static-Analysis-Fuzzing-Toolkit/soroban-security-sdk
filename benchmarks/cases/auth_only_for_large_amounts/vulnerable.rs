use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Balance(Address),
}

#[contract]
pub struct Bank;

#[contractimpl]
impl Bank {
    pub fn __constructor(env: Env, holder: Address, amount: i128) {
        write(&env, &holder, amount);
    }

    pub fn withdraw(env: Env, owner: Address, amount: i128) {
        assert!(amount > 0, "amount must be positive");
        if amount > 50 {
            owner.require_auth();
        }
        let balance = read(&env, &owner);
        assert!(balance >= amount, "insufficient balance");
        write(&env, &owner, balance - amount);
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
