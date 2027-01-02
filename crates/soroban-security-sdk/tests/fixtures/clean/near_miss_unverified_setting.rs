//! Near-miss for SSDK033: settings only the admin changes, and prices, rates and limits
//! that are not settings. Expected: no findings.

use soroban_sdk::{contractimpl, symbol_short, Address, Env, Symbol};

const RATE: Symbol = symbol_short!("RATE");

#[contractimpl]
impl C {
    pub fn set_rate(env: Env, caller: Address, value: i128) {
        caller.require_auth();
        assert!(caller == stored_admin(&env));
        env.storage().instance().set(&RATE, &value);
    }

    pub fn set_price(env: Env, caller: Address, value: i128) {
        caller.require_auth();
        assert!(caller == stored_admin(&env));
        env.storage().instance().set(&DataKey::MintPrice, &value);
    }

    pub fn set_oracle(env: Env, caller: Address, value: Address) {
        caller.require_auth();
        assert!(caller == stored_admin(&env));
        env.storage().instance().set(&DataKey::Oracle, &value);
    }

    pub fn set_limit(env: Env, caller: Address, value: i128) {
        caller.require_auth();
        assert!(caller == stored_admin(&env));
        env.storage().instance().set(&DataKey::DailyLimit, &value);
    }

    pub fn set_treasury(env: Env, caller: Address, value: Address) {
        caller.require_auth();
        assert!(caller == stored_admin(&env));
        env.storage().instance().set(&DataKey::Treasury, &value);
    }

    /// The seller prices a new listing.
    pub fn list(env: Env, seller: Address, listing: u32, price: i128) {
        seller.require_auth();
        env.storage()
            .instance()
            .set(&DataKey::Price(listing), &price);
    }

    /// Everyone sets their own limit.
    pub fn set_my_limit(env: Env, user: Address, limit: i128) {
        user.require_auth();
        let key = DataKey::SpendLimit(user);
        env.storage().persistent().set(&key, &limit);
        env.storage().persistent().extend_ttl(&key, 100, 10_000);
    }

    /// The last price follows from the reserves.
    pub fn sync(env: Env, caller: Address) {
        caller.require_auth();
        let reserve: i128 = env.storage().instance().get(&DataKey::Reserve).unwrap();
        env.storage().instance().set(&DataKey::LastPrice, &reserve);
    }
}

fn stored_admin(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
}
