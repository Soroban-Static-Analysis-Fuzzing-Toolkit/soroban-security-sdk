//! Every balance is in one stored `Map`, and the wrong address signs.
//! Expected: SSDK027 on every entrypoint.

use soroban_sdk::{contractimpl, Address, Env, Map};

#[contractimpl]
impl C {
    /// A helper changes the map.
    pub fn burn_in_helper(env: Env, caller: Address, from: Address, amount: i128) {
        caller.require_auth();
        assert!(amount > 0);
        let mut balances = load(&env);
        debit(&mut balances, &from, amount);
        save(&env, &balances);
    }

    pub fn burn(env: Env, caller: Address, from: Address, amount: i128) {
        caller.require_auth();
        assert!(amount > 0);
        let mut balances = load(&env);
        let left = balances
            .get(from.clone())
            .unwrap_or(0)
            .checked_sub(amount)
            .unwrap_or(0);
        balances.set(from.clone(), left);
        save(&env, &balances);
    }

    pub fn close(env: Env, caller: Address, account: Address) {
        caller.require_auth();
        let mut balances = load(&env);
        balances.remove(account);
        save(&env, &balances);
    }
}

fn load(env: &Env) -> Map<Address, i128> {
    env.storage()
        .persistent()
        .get(&DataKey::Balances)
        .unwrap_or(Map::new(env))
}

fn save(env: &Env, balances: &Map<Address, i128>) {
    env.storage().persistent().set(&DataKey::Balances, balances);
    env.storage()
        .persistent()
        .extend_ttl(&DataKey::Balances, 100, 1_000);
}

fn debit(balances: &mut Map<Address, i128>, who: &Address, amount: i128) {
    let left = balances
        .get(who.clone())
        .unwrap_or(0)
        .checked_sub(amount)
        .unwrap_or(0);
    balances.set(who.clone(), left);
}
