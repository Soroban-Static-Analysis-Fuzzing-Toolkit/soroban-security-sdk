// A negative amount is accepted, so a balance goes below zero.

use super::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let user = Address::generate(&env);
    let client = LedgerClient::new(&env, &env.register(Ledger, ()));
    env.mock_all_auths();
    client.deposit(&user, &10);
    assert_eq!(client.balance(&user), 10);

    let _ = client.try_deposit(&user, &-50);
    client.balance(&user) < 0
}
