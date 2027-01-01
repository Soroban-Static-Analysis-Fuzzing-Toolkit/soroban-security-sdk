use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Frozen(Address),
    Balance(Address),
}

#[contract]
pub struct Token;

#[contractimpl]
impl Token {
    pub fn __constructor(env: Env, admin: Address, holder: Address, amount: i128) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        write(&env, &holder, amount);
    }

    pub fn freeze(env: Env, account: Address) {
        stored_admin(&env).require_auth();
        let key = DataKey::Frozen(account);
        env.storage().persistent().set(&key, &true);
        env.storage().persistent().extend_ttl(&key, 1_000, 10_000);
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0, "amount must be positive");
        let frozen = env
            .storage()
            .persistent()
            .has(&DataKey::Frozen(from.clone()));
        assert!(!frozen, "account is frozen");
        let from_balance = read(&env, &from);
        assert!(from_balance >= amount, "insufficient balance");
        write(&env, &from, from_balance - amount);
        write(&env, &to, read(&env, &to).checked_add(amount).unwrap());
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        read(&env, &id)
    }
}

fn stored_admin(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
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
