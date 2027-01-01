use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Balance(Address),
    Redeemed(Address),
}

#[contract]
pub struct Desk;

#[contractimpl]
impl Desk {
    pub fn __constructor(env: Env, holder: Address, amount: i128) {
        write(&env, &holder, amount);
    }

    pub fn redeem(env: Env, owner: Address, amount: i128) {
        owner.require_auth();
        assert!(amount > 0, "amount must be positive");
        let debit = u64::try_from(amount).unwrap();
        let balance = read(&env, &owner);
        assert!(balance >= i128::from(debit), "insufficient balance");
        write(
            &env,
            &owner,
            balance.checked_sub(i128::from(debit)).unwrap(),
        );
        let key = DataKey::Redeemed(owner);
        let total: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage()
            .persistent()
            .set(&key, &total.checked_add(amount).unwrap());
        env.storage().persistent().extend_ttl(&key, 1_000, 10_000);
    }

    pub fn redeemed(env: Env, id: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Redeemed(id))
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
