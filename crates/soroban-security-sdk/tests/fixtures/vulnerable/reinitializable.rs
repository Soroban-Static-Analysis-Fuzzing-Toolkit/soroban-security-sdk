//! An initializer that can run again. Expected: SSDK030 on both entrypoints.

use soroban_sdk::{contractimpl, Address, Env};

#[contractimpl]
impl C {
    pub fn init(env: Env, admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    /// The write is two helpers down, and the admin is a field of a struct.
    pub fn setup(env: Env, deployer: Address, fee: u32) {
        deployer.require_auth();
        configure(&env, &deployer, fee);
    }
}

fn configure(env: &Env, who: &Address, fee: u32) {
    store(
        env,
        Config {
            owner: who.clone(),
            fee,
        },
    );
}

fn store(env: &Env, config: Config) {
    env.storage().instance().set(&DataKey::Config, &config);
}
