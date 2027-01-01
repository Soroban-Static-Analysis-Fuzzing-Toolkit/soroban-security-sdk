use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Balance(Address),
    Shares(Address),
}

#[contract]
pub struct Shop;

#[contractimpl]
impl Shop {
    pub fn __constructor(env: Env, holder: Address, amount: i128) {
        write(&env, &holder, amount);
    }

    pub fn buy(env: Env, buyer: Address, amount: i128) {
        buyer.require_auth();
        assert!(amount > 0, "amount must be positive");
        let cost = amount.checked_mul(4).unwrap();
        let balance = read(&env, &buyer);
        assert!(balance >= cost, "insufficient balance");
        write(&env, &buyer, balance.checked_sub(cost).unwrap());
        let key = DataKey::Shares(buyer);
        let shares: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage()
            .persistent()
            .set(&key, &shares.checked_add(amount).unwrap());
        env.storage().persistent().extend_ttl(&key, 1_000, 10_000);
    }

    pub fn shares(env: Env, id: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Shares(id))
            .unwrap_or(0)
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
