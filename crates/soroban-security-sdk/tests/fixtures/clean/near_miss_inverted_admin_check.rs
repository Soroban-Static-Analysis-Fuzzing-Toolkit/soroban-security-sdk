//! Near-miss for SSDK033: the calls of `vulnerable/inverted_admin_check.rs` with the
//! check the right way round. Expected: no findings.

use soroban_sdk::{contractimpl, Address, Env, Vec};

#[contractimpl]
impl C {
    pub fn pause(env: Env, caller: Address) {
        caller.require_auth();
        if caller != stored_admin(&env) {
            panic!("not allowed");
        }
        env.storage().instance().set(&DataKey::Paused, &true);
    }

    pub fn set_admin(env: Env, caller: Address, new_admin: Address) {
        caller.require_auth();
        assert!(caller == stored_admin(&env));
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }

    pub fn set_fee(env: Env, caller: Address, fee: u32) -> Result<(), Error> {
        caller.require_auth();
        if !(caller == stored_admin(&env)) {
            return Err(Error::NotAllowed);
        }
        env.storage().instance().set(&DataKey::Fee, &fee);
        Ok(())
    }

    pub fn set_threshold(env: Env, caller: Address, value: u32) {
        caller.require_auth();
        if caller == stored_admin(&env) {
            env.storage().instance().set(&DataKey::Threshold, &value);
        } else {
            panic!("not allowed");
        }
    }

    pub fn set_oracle(env: Env, caller: Address, oracle: Address) {
        caller.require_auth();
        let admins: Vec<Address> = env.storage().instance().get(&DataKey::Admins).unwrap();
        if !admins.contains(&caller) {
            panic!("not allowed");
        }
        env.storage().instance().set(&DataKey::Oracle, &oracle);
    }

    /// The admin has nothing to gain here, so it is turned away after the real check.
    pub fn set_guardian(env: Env, caller: Address, guardian: Address) {
        caller.require_auth();
        assert!(env.storage().instance().has(&DataKey::Role(caller.clone())));
        if caller == stored_admin(&env) {
            panic!("use set_admin");
        }
        env.storage().instance().set(&DataKey::Guardian, &guardian);
    }

    /// Both outcomes go on, so the comparison chooses a path and rejects nobody.
    pub fn unpause(env: Env, caller: Address) {
        caller.require_auth();
        if caller == stored_admin(&env) {
            env.storage().instance().set(&DataKey::Paused, &false);
            return;
        }
    }
}

fn stored_admin(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
}
