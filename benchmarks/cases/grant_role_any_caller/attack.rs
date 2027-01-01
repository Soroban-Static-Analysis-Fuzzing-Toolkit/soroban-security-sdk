// Anyone can grant a role, including to themselves.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (admin, stranger) = (Address::generate(&env), Address::generate(&env));
    let id = env.register(Roles, (admin.clone(),));
    let client = RolesClient::new(&env, &id);
    env.mock_all_auths();
    let friend = Address::generate(&env);
    client.grant(&admin, &friend);
    assert!(client.has_role(&friend));

    only_signer(
        &env,
        &stranger,
        &id,
        "grant",
        (stranger.clone(), stranger.clone()),
    );
    let _ = client.try_grant(&stranger, &stranger);
    client.has_role(&stranger)
}
