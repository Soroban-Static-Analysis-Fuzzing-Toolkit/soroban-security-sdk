//! Settings that any signer can change. Expected: SSDK033 on every entrypoint, and
//! SSDK035 on the price feed, which also adds an instance key for each asset.

use soroban_sdk::{contractimpl, symbol_short, Address, Env, Symbol};

const RATE: Symbol = symbol_short!("RATE");

#[contractimpl]
impl C {
    pub fn set_rate(env: Env, caller: Address, value: i128) {
        caller.require_auth();
        env.storage().instance().set(&RATE, &value);
    }

    pub fn set_price(env: Env, caller: Address, value: i128) {
        caller.require_auth();
        env.storage().instance().set(&DataKey::MintPrice, &value);
    }

    pub fn set_oracle(env: Env, caller: Address, value: Address) {
        caller.require_auth();
        env.storage().instance().set(&DataKey::Oracle, &value);
    }

    pub fn set_limit(env: Env, caller: Address, value: i128) {
        caller.require_auth();
        env.storage().instance().set(&DataKey::DailyLimit, &value);
    }

    pub fn set_treasury(env: Env, caller: Address, value: Address) {
        caller.require_auth();
        env.storage().instance().set(&DataKey::Treasury, &value);
    }

    /// A price feed: one entry per asset, set by anyone.
    pub fn set_asset_price(env: Env, caller: Address, asset: Address, value: i128) {
        caller.require_auth();
        env.storage().instance().set(&DataKey::Price(asset), &value);
    }
}
