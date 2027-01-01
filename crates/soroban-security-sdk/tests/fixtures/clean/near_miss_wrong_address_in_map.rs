//! Near-miss for SSDK027: balances in one stored `Map`, changed by someone entitled to.
//! Expected: no findings.

use soroban_sdk::{contractimpl, Address, Env, Map};

#[contractimpl]
impl C {
    /// A helper changes the map.
    pub fn burn_in_helper(env: Env, from: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0);
        let mut balances = load(&env);
        debit(&mut balances, &from, amount);
        save(&env, &balances);
    }

    pub fn burn(env: Env, from: Address, amount: i128) {
        from.require_auth();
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

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0);
        let mut balances = load(&env);
        let left = balances
            .get(from.clone())
            .unwrap_or(0)
            .checked_sub(amount)
            .unwrap_or(0);
        balances.set(from, left);
        let total = balances
            .get(to.clone())
            .unwrap_or(0)
            .checked_add(amount)
            .unwrap_or(0);
        balances.set(to, total);
        save(&env, &balances);
    }

    /// The allowance map is keyed by both addresses.
    pub fn burn_from(env: Env, spender: Address, from: Address, amount: i128) {
        spender.require_auth();
        assert!(amount > 0);
        let allowances: Map<(Address, Address), i128> = env
            .storage()
            .instance()
            .get(&DataKey::Allowances)
            .unwrap_or(Map::new(&env));
        let allowed = allowances.get((from.clone(), spender)).unwrap_or(0);
        assert!(allowed >= amount);
        let mut balances = load(&env);
        let left = balances
            .get(from.clone())
            .unwrap_or(0)
            .checked_sub(amount)
            .unwrap_or(0);
        balances.set(from.clone(), left);
        save(&env, &balances);
    }

    pub fn clawback(env: Env, from: Address, amount: i128) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        let mut balances = load(&env);
        let left = balances
            .get(from.clone())
            .unwrap_or(0)
            .checked_sub(amount)
            .unwrap_or(0);
        balances.set(from.clone(), left);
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
