// The coin flip is the ledger time, so a player only plays when they will win.

use super::*;
use soroban_sdk::testutils::{Address as _, Ledger as _};

pub fn attack() -> bool {
    let env = Env::default();
    let player = Address::generate(&env);
    let client = CasinoClient::new(&env, &env.register(Casino, ()));
    env.mock_all_auths();

    // Wait for an even timestamp each time; an honest coin loses some of these.
    (1..=40).all(|round| {
        env.ledger().with_mut(|ledger| ledger.timestamp = round * 2);
        client.flip(&player)
    })
}
