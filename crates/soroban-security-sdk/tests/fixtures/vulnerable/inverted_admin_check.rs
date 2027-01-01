//! The admin check is the wrong way round: it turns the admin away and lets everyone
//! else in. Expected: SSDK033 on every entrypoint.

use soroban_sdk::{contractimpl, Address, Env, Vec};

#[contractimpl]
impl C {
    pub fn pause(env: Env, caller: Address) {
        caller.require_auth();
        if caller == stored_admin(&env) {
            panic!("not allowed");
        }
        env.storage().instance().set(&DataKey::Paused, &true);
    }

    pub fn set_admin(env: Env, caller: Address, new_admin: Address) {
        caller.require_auth();
        assert!(caller != stored_admin(&env));
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }

    pub fn set_fee(env: Env, caller: Address, fee: u32) -> Result<(), Error> {
        caller.require_auth();
        if !(caller != stored_admin(&env)) {
            return Err(Error::NotAllowed);
        }
        env.storage().instance().set(&DataKey::Fee, &fee);
        Ok(())
    }

    pub fn set_threshold(env: Env, caller: Address, value: u32) {
        caller.require_auth();
        if caller != stored_admin(&env) {
            env.storage().instance().set(&DataKey::Threshold, &value);
        } else {
            panic!("not allowed");
        }
    }

    pub fn set_oracle(env: Env, caller: Address, oracle: Address) {
        caller.require_auth();
        let admins: Vec<Address> = env.storage().instance().get(&DataKey::Admins).unwrap();
        if admins.contains(&caller) {
            panic!("not allowed");
        }
        env.storage().instance().set(&DataKey::Oracle, &oracle);
    }
}

fn stored_admin(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
}
