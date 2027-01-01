//! Five authorization bugs that the 0.2.0 catalogue missed, one per entrypoint.
//!
//! Reconstructed from the written audit notes of 31 Dec 2026, not copied from the
//! audited contract. The expected rule for every function is listed in
//! `tests/corpus.rs`.

#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, token, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Token,
    Paused,
    Balance(Address),
}

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    /// Has no "already initialised" guard, so anyone can become admin later.
    pub fn init(env: Env, admin: Address, token: Address) {
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Token, &token);
    }

    /// Authorizes the recipient instead of the sender.
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        to.require_auth();
        assert!(amount > 0, "amount must be positive");
        let from_balance = Self::balance(env.clone(), from.clone());
        let to_balance = Self::balance(env.clone(), to.clone());
        assert!(from_balance >= amount, "insufficient balance");
        write_balance(&env, &from, from_balance.checked_sub(amount).unwrap());
        write_balance(&env, &to, to_balance.checked_add(amount).unwrap());
    }

    /// Any caller can sign for itself; it is never compared with the admin.
    pub fn pause(env: Env, caller: Address) {
        caller.require_auth();
        env.storage().instance().set(&DataKey::Paused, &true);
    }

    /// Sends the contract's own tokens to anyone, writing no storage.
    pub fn sweep(env: Env, to: Address) {
        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let client = token::Client::new(&env, &token);
        let this = env.current_contract_address();
        client.transfer(&this, &to, &client.balance(&this));
    }

    /// Accepts a negative amount, which lowers the balance below zero.
    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        let balance = Self::balance(env.clone(), from.clone());
        write_balance(&env, &from, balance.checked_add(amount).unwrap());
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Balance(id))
            .unwrap_or(0)
    }

    pub fn admin(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::Admin)
    }

    pub fn paused(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::Paused)
            .unwrap_or(false)
    }
}

fn write_balance(env: &Env, id: &Address, value: i128) {
    let key = DataKey::Balance(id.clone());
    env.storage().persistent().set(&key, &value);
    env.storage().persistent().extend_ttl(&key, 100, 1000);
}
