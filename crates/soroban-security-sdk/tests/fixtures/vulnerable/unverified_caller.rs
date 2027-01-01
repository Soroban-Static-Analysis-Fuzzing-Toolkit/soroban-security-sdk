//! A privileged action that accepts any signer. Expected: SSDK033 on every
//! entrypoint.

use soroban_sdk::{contractimpl, token, Address, BytesN, Env};

#[contractimpl]
impl C {
    pub fn pause(env: Env, caller: Address) {
        caller.require_auth();
        env.storage().instance().set(&DataKey::Paused, &true);
    }

    pub fn upgrade(env: Env, admin: Address, new_wasm_hash: BytesN<32>) {
        admin.require_auth();
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    /// Hands over the admin role on the word of whoever calls.
    pub fn set_admin(env: Env, caller: Address, new_admin: Address) {
        caller.require_auth();
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }

    /// The helper is called `only_admin` but never looks the admin up.
    pub fn set_fee(env: Env, caller: Address, fee: u32) {
        only_admin(&caller);
        write_fee(&env, fee);
    }

    /// Takes over an item that already has an owner.
    pub fn register(env: Env, owner: Address, id: u32) {
        owner.require_auth();
        env.storage().instance().set(&DataKey::Owner(id), &owner);
    }

    /// Any signer is paid from the contract's own tokens.
    pub fn collect(env: Env, caller: Address) {
        caller.require_auth();
        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        token::Client::new(&env, &token).transfer(
            &env.current_contract_address(),
            &caller,
            &100,
        );
    }
}

fn only_admin(who: &Address) {
    who.require_auth();
}

fn write_fee(env: &Env, fee: u32) {
    env.storage().instance().set(&DataKey::Fee, &fee);
}
