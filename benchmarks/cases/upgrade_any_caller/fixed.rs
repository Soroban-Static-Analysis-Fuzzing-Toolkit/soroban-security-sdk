use soroban_sdk::{contract, contractimpl, contracttype, Address, BytesN, ContractExecutable, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    pub fn upgrade(env: Env, operator: Address, wasm_hash: BytesN<32>) {
        operator.require_auth();
        assert!(operator == stored_admin(&env), "not the admin");
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(wasm_hash));
    }
}

fn stored_admin(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
}
