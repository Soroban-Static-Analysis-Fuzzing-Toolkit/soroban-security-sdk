//! The admin key is stored in `temporary`, so it is deleted forever on expiry.
//! Expected: SSDK008.

use soroban_sdk::{contractimpl, Address, Env};

#[contractimpl]
impl Token {
    pub fn remember_admin(env: Env, admin: Address) {
        let owner: Address = env.storage().instance().get(&DataKey::Owner).unwrap();
        owner.require_auth();
        env.storage().temporary().set(&DataKey::Admin, &admin);
    }
}
