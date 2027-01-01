// The freeze is written to persistent storage and read from temporary, so it never applies.

use super::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (admin, thief) = (Address::generate(&env), Address::generate(&env));
    let id = env.register(Token, (admin, thief.clone(), 100i128));
    let client = TokenClient::new(&env, &id);
    let accomplice = Address::generate(&env);
    env.mock_all_auths();
    client.transfer(&thief, &accomplice, &10);
    client.freeze(&thief);

    let _ = client.try_transfer(&thief, &accomplice, &90);
    client.balance(&accomplice) == 100
}
