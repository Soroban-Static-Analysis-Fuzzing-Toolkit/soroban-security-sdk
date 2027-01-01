// Whoever signs as `minter` can mint; the stored minter is never consulted.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (minter, stranger) = (Address::generate(&env), Address::generate(&env));
    let id = env.register(Token, (minter.clone(),));
    let client = TokenClient::new(&env, &id);
    env.mock_all_auths();
    client.mint(&minter, &minter, &10);

    only_signer(
        &env,
        &stranger,
        &id,
        "mint",
        (stranger.clone(), stranger.clone(), 1_000i128),
    );
    let _ = client.try_mint(&stranger, &stranger, &1_000);
    client.balance(&stranger) == 1_000
}
