//! Near-miss for SSDK033: a caller-chosen signer that is checked before the
//! privileged action, or an action that needs no privilege. Expected: no findings.

use soroban_sdk::{contractimpl, token, Address, BytesN, Env};

#[contractimpl]
impl C {
    pub fn pause(env: Env, caller: Address) {
        caller.require_auth();
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        if caller != admin {
            panic!("not the admin");
        }
        env.storage().instance().set(&DataKey::Paused, &true);
    }

    /// The comparison is in a helper.
    pub fn set_fee(env: Env, caller: Address, fee: u32) {
        only_admin(&env, &caller);
        env.storage().instance().set(&DataKey::Fee, &fee);
    }

    /// Role membership is an entry keyed by the caller.
    pub fn unpause(env: Env, caller: Address) {
        caller.require_auth();
        assert!(env
            .storage()
            .instance()
            .has(&DataKey::Role(caller.clone())));
        env.storage().instance().set(&DataKey::Paused, &false);
    }

    /// Collected fees are bookkeeping, not configuration.
    pub fn tip(env: Env, caller: Address) {
        caller.require_auth();
        let fees: u64 = env.storage().instance().get(&DataKey::Fees).unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::Fees, &fees.checked_add(1).unwrap());
    }

    /// The owner of a balance manages its own operator.
    pub fn set_operator(env: Env, owner: Address, operator: Address) {
        owner.require_auth();
        let key = DataKey::Operator(owner);
        env.storage().persistent().set(&key, &operator);
        env.storage().persistent().extend_ttl(&key, 100, 10_000);
    }

    /// `admin` is the admin of the new pool, not of this factory.
    pub fn deploy(env: Env, admin: Address, salt: BytesN<32>, wasm_hash: BytesN<32>) {
        admin.require_auth();
        let pool = env
            .deployer()
            .with_current_contract(salt)
            .deploy_v2(wasm_hash, (admin,));
        env.storage().instance().set(&DataKey::Pool, &pool);
    }

    /// A proof checked by another contract entitles the caller to the payout.
    pub fn redeem(env: Env, to: Address, proof: BytesN<32>) {
        to.require_auth();
        let verifier: Address = env.storage().instance().get(&DataKey::Verifier).unwrap();
        assert!(verifier::Client::new(&env, &verifier).verify_proof(&proof));
        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &100);
    }

    /// A swap pays out, but only after it was paid.
    pub fn swap(env: Env, user: Address, amount: i128) {
        user.require_auth();
        let (sell, buy): (Address, Address) =
            env.storage().instance().get(&DataKey::Pair).unwrap();
        let this = env.current_contract_address();
        token::Client::new(&env, &sell).transfer(&user, &this, &amount);
        token::Client::new(&env, &buy).transfer(&this, &user, &amount);
    }
}

fn only_admin(env: &Env, who: &Address) {
    let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
    assert_eq!(who, &admin);
    who.require_auth();
}
