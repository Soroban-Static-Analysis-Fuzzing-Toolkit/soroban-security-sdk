//! Near-miss: a state-changing entrypoint that never calls `require_auth`
//! directly. The check is factored into a helper, which the detector must follow
//! through the call graph. Expected: no findings.

use soroban_sdk::{contractimpl, Address, Env};

fn require_admin(env: &Env) {
    let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
    admin.require_auth();
}

#[contractimpl]
impl Vault {
    pub fn set_fee(env: Env, fee: i128) {
        require_admin(&env);
        env.storage().instance().set(&DataKey::Fee, &fee);
    }
}
