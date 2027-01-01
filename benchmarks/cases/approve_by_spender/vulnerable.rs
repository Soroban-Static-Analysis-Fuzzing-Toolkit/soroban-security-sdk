use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Balance(Address),
    Allowance(Address, Address),
}

#[contract]
pub struct Token;

#[contractimpl]
impl Token {
    pub fn __constructor(env: Env, holder: Address, amount: i128) {
        write(&env, &holder, amount);
    }

    pub fn approve(env: Env, from: Address, spender: Address, amount: i128) {
        spender.require_auth();
        assert!(amount >= 0, "amount must not be negative");
        write_allowance(&env, &from, &spender, amount);
    }

    pub fn allowance(env: Env, from: Address, spender: Address) -> i128 {
        read_allowance(&env, &from, &spender)
    }

    pub fn transfer_from(env: Env, spender: Address, from: Address, to: Address, amount: i128) {
        spender.require_auth();
        assert!(amount > 0, "amount must be positive");
        let allowed = read_allowance(&env, &from, &spender);
        assert!(allowed >= amount, "insufficient allowance");
        write_allowance(&env, &from, &spender, allowed - amount);
        let from_balance = read(&env, &from);
        assert!(from_balance >= amount, "insufficient balance");
        write(&env, &from, from_balance - amount);
        write(&env, &to, read(&env, &to).checked_add(amount).unwrap());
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

fn read_allowance(env: &Env, from: &Address, spender: &Address) -> i128 {
    let key = DataKey::Allowance(from.clone(), spender.clone());
    env.storage().persistent().get(&key).unwrap_or(0)
}

fn write_allowance(env: &Env, from: &Address, spender: &Address, value: i128) {
    let key = DataKey::Allowance(from.clone(), spender.clone());
    env.storage().persistent().set(&key, &value);
    env.storage().persistent().extend_ttl(&key, 1_000, 10_000);
}
