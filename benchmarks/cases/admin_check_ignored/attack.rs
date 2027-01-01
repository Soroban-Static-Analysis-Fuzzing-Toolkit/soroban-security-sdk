// The admin comparison is computed but its result is never used.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (admin, stranger) = (Address::generate(&env), Address::generate(&env));
    let id = env.register(Market, (admin.clone(),));
    let client = MarketClient::new(&env, &id);
    env.mock_all_auths();
    client.set_fee(&admin, &30);

    only_signer(
        &env,
        &stranger,
        &id,
        "set_fee",
        (stranger.clone(), 10_000u32),
    );
    let _ = client.try_set_fee(&stranger, &10_000);
    client.fee() == 10_000
}
