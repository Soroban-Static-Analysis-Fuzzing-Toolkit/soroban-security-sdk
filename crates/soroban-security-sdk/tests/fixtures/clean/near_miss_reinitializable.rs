//! Near-miss for SSDK030: every way of setting the admin that can only happen once,
//! or only with permission. Expected: no findings.

use soroban_sdk::{contractimpl, Address, Env};

#[contractimpl]
impl C {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    pub fn init(env: Env, admin: Address) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic!("already initialised");
        }
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    /// The guard is in a helper and uses a separate flag.
    pub fn initialize(env: Env, owner: Address) {
        assert!(!is_initialized(&env));
        env.storage().instance().set(&DataKey::Initialized, &true);
        env.storage().instance().set(&DataKey::Owner, &owner);
    }

    /// Handing over needs the current admin.
    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }

    /// The owner of one item is not the owner of the contract, and an item that is
    /// taken stays taken.
    pub fn register(env: Env, owner: Address, id: u32) {
        owner.require_auth();
        assert!(!env.storage().instance().has(&DataKey::Owner(id)));
        env.storage().instance().set(&DataKey::Owner(id), &owner);
    }
}

fn is_initialized(env: &Env) -> bool {
    env.storage()
        .instance()
        .get(&DataKey::Initialized)
        .unwrap_or(false)
}
