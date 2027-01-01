// Anyone can set the oracle price.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let admin = Address::generate(&env);
    let client = OracleClient::new(&env, &env.register(Oracle, (admin,)));
    env.mock_all_auths();
    client.set_price(&500);

    no_signer(&env);
    let _ = client.try_set_price(&1);
    client.price() == 1
}
