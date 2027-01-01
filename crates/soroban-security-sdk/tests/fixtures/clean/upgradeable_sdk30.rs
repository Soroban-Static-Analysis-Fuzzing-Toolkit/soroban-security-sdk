//! The same calls as `vulnerable/upgrade_sdk30.rs`, signed by the stored admin.

use soroban_sdk::{contractimpl, Address, BytesN, ContractExecutable, Env};

#[contractimpl]
impl Vault {
    pub fn upgrade(env: Env, wasm_hash: BytesN<32>) {
        stored_admin(&env).require_auth();
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(wasm_hash));
    }

    pub fn upgrade_as(env: Env, operator: Address, wasm_hash: BytesN<32>) {
        operator.require_auth();
        assert!(operator == stored_admin(&env), "not the admin");
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(wasm_hash));
    }

    pub fn launch(env: Env, salt: BytesN<32>, wasm_hash: BytesN<32>) {
        stored_admin(&env).require_auth();
        env.deployer()
            .with_current_contract(salt)
            .deploy_contract(ContractExecutable::Wasm(wasm_hash), ());
    }

    /// The helper does not authorize anyone, but its only caller does.
    pub fn upgrade_in_helper(env: Env, wasm_hash: BytesN<32>) {
        stored_admin(&env).require_auth();
        replace_code(&env, wasm_hash);
    }
}

fn replace_code(env: &Env, wasm_hash: BytesN<32>) {
    env.deployer()
        .update_current_contract(ContractExecutable::Wasm(wasm_hash));
}

/// Library code that no entrypoint here calls; its callers must authorize.
pub fn deploy_child(env: &Env, salt: BytesN<32>, wasm_hash: BytesN<32>) -> Address {
    env.deployer()
        .with_current_contract(salt)
        .deploy_contract(ContractExecutable::Wasm(wasm_hash), ())
}

fn stored_admin(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
}
