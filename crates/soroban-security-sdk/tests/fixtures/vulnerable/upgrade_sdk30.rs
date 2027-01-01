//! Upgrades and a deployment written with the method names of `soroban-sdk` 30.
//! Expected: SSDK012, SSDK024 and SSDK033, one per function; the upgrade in
//! `migrate` is reported in its helper.

use soroban_sdk::{contractimpl, Address, BytesN, ContractExecutable, Env};

#[contractimpl]
impl Vault {
    /// Nobody signs.
    pub fn upgrade(env: Env, wasm_hash: BytesN<32>) {
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(wasm_hash));
    }

    /// Anybody can sign.
    pub fn upgrade_as(env: Env, operator: Address, wasm_hash: BytesN<32>) {
        operator.require_auth();
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(wasm_hash));
    }

    /// Nobody signs.
    pub fn launch(env: Env, salt: BytesN<32>, wasm_hash: BytesN<32>) {
        env.deployer()
            .with_current_contract(salt)
            .deploy_contract(ContractExecutable::Wasm(wasm_hash), ());
    }

    /// Nobody signs, and the upgrade is in a helper.
    pub fn migrate(env: Env, wasm_hash: BytesN<32>) {
        replace_code(&env, wasm_hash);
    }
}

fn replace_code(env: &Env, wasm_hash: BytesN<32>) {
    env.deployer()
        .update_current_contract(ContractExecutable::Wasm(wasm_hash));
}
