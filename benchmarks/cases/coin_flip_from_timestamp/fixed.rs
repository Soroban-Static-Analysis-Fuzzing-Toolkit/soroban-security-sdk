use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Wins(Address),
}

#[contract]
pub struct Casino;

#[contractimpl]
impl Casino {
    pub fn flip(env: Env, player: Address) -> bool {
        player.require_auth();
        let won = env.prng().gen_range::<u64>(0..2) == 0;
        if won {
            let key = DataKey::Wins(player);
            let wins: u32 = env.storage().persistent().get(&key).unwrap_or(0);
            env.storage().persistent().set(&key, &(wins + 1));
            env.storage().persistent().extend_ttl(&key, 1_000, 10_000);
        }
        won
    }
}
