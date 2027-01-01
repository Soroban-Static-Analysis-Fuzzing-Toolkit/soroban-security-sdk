use soroban_sdk::auth::{Context, CustomAccountInterface};
use soroban_sdk::crypto::Hash;
use soroban_sdk::{contract, contracterror, contractimpl, contracttype, BytesN, Env, Vec};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Owner,
}

#[contracterror]
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum AccountError {
    NotInitialised = 1,
}

#[contract]
pub struct Wallet;

#[contractimpl]
impl Wallet {
    pub fn __constructor(env: Env, owner: BytesN<32>) {
        env.storage().instance().set(&DataKey::Owner, &owner);
    }
}

#[contractimpl]
impl CustomAccountInterface for Wallet {
    type Signature = BytesN<64>;
    type Error = AccountError;

    fn __check_auth(
        env: Env,
        _payload: Hash<32>,
        _signature: BytesN<64>,
        _contexts: Vec<Context>,
    ) -> Result<(), AccountError> {
        if !env.storage().instance().has(&DataKey::Owner) {
            return Err(AccountError::NotInitialised);
        }
        Ok(())
    }
}
