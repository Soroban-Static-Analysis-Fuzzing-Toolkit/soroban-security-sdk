//! Anyone can add an entry to instance storage, which every call has to load.
//! Expected: SSDK035.

use soroban_sdk::{contractimpl, Address, Env};

#[contractimpl]
impl Club {
    pub fn join(env: Env, member: Address) {
        member.require_auth();
        let key = DataKey::Member(member);
        env.storage().instance().set(&key, &true);
    }

    pub fn set_nickname(env: Env, member: Address, name: Symbol) {
        member.require_auth();
        store_nickname(&env, &member, &name);
    }
}

fn store_nickname(env: &Env, who: &Address, name: &Symbol) {
    env.storage()
        .instance()
        .set(&DataKey::Nickname(who.clone()), name);
}
