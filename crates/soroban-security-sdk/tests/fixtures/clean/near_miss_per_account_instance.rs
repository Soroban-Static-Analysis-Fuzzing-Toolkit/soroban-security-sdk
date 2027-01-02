//! Near-miss: instance writes that users cannot multiply, and per-account writes
//! in the right tier. Expected: no findings.

use soroban_sdk::{contractimpl, Address, Env};

#[contractimpl]
impl Club {
    /// Only the admin adds operators, so there are as many as the admin wants.
    pub fn add_operator(env: Env, operator: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage()
            .instance()
            .set(&DataKey::Operator(operator), &true);
    }

    /// One entry, whoever calls: the address is the value, not the key.
    pub fn check_in(env: Env, member: Address) {
        member.require_auth();
        env.storage().instance().set(&DataKey::LastSeen, &member);
    }

    /// Leaving makes the entry smaller.
    pub fn leave(env: Env, member: Address) {
        member.require_auth();
        env.storage().instance().remove(&DataKey::Member(member));
    }

    pub fn join(env: Env, member: Address) {
        member.require_auth();
        let key = DataKey::Joined(member);
        env.storage().persistent().set(&key, &true);
        env.storage().persistent().extend_ttl(&key, 100, 10_000);
    }
}
