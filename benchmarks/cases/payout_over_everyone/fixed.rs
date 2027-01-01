use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Count,
    Member(u32),
    Paid(Address),
}

#[contract]
pub struct Club;

#[contractimpl]
impl Club {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    pub fn join(env: Env, member: Address) {
        member.require_auth();
        let count: u32 = env.storage().instance().get(&DataKey::Count).unwrap_or(0);
        assert!(count < 50, "the club is full");
        let key = DataKey::Member(count);
        env.storage().persistent().set(&key, &member);
        env.storage().persistent().extend_ttl(&key, 1_000, 10_000);
        env.storage().instance().set(&DataKey::Count, &(count + 1));
    }

    pub fn payout(env: Env) {
        stored_admin(&env).require_auth();
        let count: u32 = env.storage().instance().get(&DataKey::Count).unwrap_or(0);
        for index in 0..count {
            let member: Address = env
                .storage()
                .persistent()
                .get(&DataKey::Member(index))
                .unwrap();
            let key = DataKey::Paid(member);
            env.storage().persistent().set(&key, &true);
            env.storage().persistent().extend_ttl(&key, 1_000, 10_000);
        }
    }
}

fn stored_admin(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
}
