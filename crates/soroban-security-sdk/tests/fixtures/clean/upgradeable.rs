//! An upgradeable contract that gates the upgrade on the stored admin.

use soroban_sdk::{contractimpl, Address, BytesN, Env};

#[contractimpl]
impl Vault {
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage().instance().set(&DataKey::WasmHash, &new_wasm_hash);
        env.deployer()
            .update_current_contract_wasm(new_wasm_hash);
    }
}
