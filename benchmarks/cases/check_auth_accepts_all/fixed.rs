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
        payload: Hash<32>,
        signature: BytesN<64>,
        _contexts: Vec<Context>,
    ) -> Result<(), AccountError> {
        let owner: BytesN<32> = env
            .storage()
            .instance()
            .get(&DataKey::Owner)
            .ok_or(AccountError::NotInitialised)?;
        env.crypto()
            .ed25519_verify(&owner, &payload.into(), &signature);
        Ok(())
    }
}
