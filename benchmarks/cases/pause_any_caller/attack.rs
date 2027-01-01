// The caller signs for itself and is never compared with the admin, so a stranger pauses the contract.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (admin, stranger) = (Address::generate(&env), Address::generate(&env));
    env.mock_all_auths();
    let trial = SwitchClient::new(&env, &env.register(Switch, (admin.clone(),)));
    trial.pause(&admin);
    assert!(trial.paused());

    let id = env.register(Switch, (admin,));
    let client = SwitchClient::new(&env, &id);
    only_signer(&env, &stranger, &id, "pause", (stranger.clone(),));
    let _ = client.try_pause(&stranger);
    client.paused()
}
