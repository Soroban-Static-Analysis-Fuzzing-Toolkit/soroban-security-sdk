//! `vulnerable/audit_misses.rs` with each of its five bugs fixed by the smallest
//! change. Expected: no findings.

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
    /// Can only run once.
    pub fn init(env: Env, admin: Address, token: Address) {
        assert!(
            !env.storage().instance().has(&DataKey::Admin),
            "already initialised"
        );
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Token, &token);
    }

    /// Authorizes the address that pays.
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0, "amount must be positive");
        let from_balance = Self::balance(env.clone(), from.clone());
        let to_balance = Self::balance(env.clone(), to.clone());
        assert!(from_balance >= amount, "insufficient balance");
        write_balance(&env, &from, from_balance.checked_sub(amount).unwrap());
        write_balance(&env, &to, to_balance.checked_add(amount).unwrap());
    }

    /// The signer must be the stored admin.
    pub fn pause(env: Env, caller: Address) {
        caller.require_auth();
        assert!(Self::admin(env.clone()) == Some(caller), "not the admin");
        env.storage().instance().set(&DataKey::Paused, &true);
    }

    /// Only the stored admin can move the contract's tokens.
    pub fn sweep(env: Env, to: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let client = token::Client::new(&env, &token);
        let this = env.current_contract_address();
        client.transfer(&this, &to, &client.balance(&this));
    }

    /// Rejects zero and negative amounts.
    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0, "amount must be positive");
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
