use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Assets,
    Supply,
    Balance(Address),
}

#[contract]
pub struct Pool;

#[contractimpl]
impl Pool {
    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0, "amount must be positive");
        let (assets, supply) = totals(&env);
        let shares = if supply == 0 {
            amount
        } else {
            amount.checked_mul(supply).unwrap() / assets
        };
        assert!(shares > 0, "deposit too small");
        set_totals(
            &env,
            assets.checked_add(amount).unwrap(),
            supply.checked_add(shares).unwrap(),
        );
        write(&env, &from, read(&env, &from).checked_add(shares).unwrap());
    }

    pub fn donate(env: Env, from: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0, "amount must be positive");
        let (assets, supply) = totals(&env);
        set_totals(&env, assets.checked_add(amount).unwrap(), supply);
    }

    /// What the caller's shares are worth.
    pub fn value(env: Env, id: Address) -> i128 {
        let (assets, supply) = totals(&env);
        if supply == 0 {
            return 0;
        }
        read(&env, &id).checked_mul(assets).unwrap() / supply
    }
}

fn totals(env: &Env) -> (i128, i128) {
    let storage = env.storage().instance();
    (
        storage.get(&DataKey::Assets).unwrap_or(0),
        storage.get(&DataKey::Supply).unwrap_or(0),
    )
}

fn set_totals(env: &Env, assets: i128, supply: i128) {
    env.storage().instance().set(&DataKey::Assets, &assets);
    env.storage().instance().set(&DataKey::Supply, &supply);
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
