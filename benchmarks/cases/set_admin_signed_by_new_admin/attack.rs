// The new admin signs its own appointment, so anyone takes over.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (admin, stranger) = (Address::generate(&env), Address::generate(&env));
    let id = env.register(Vault, (admin,));
    let client = VaultClient::new(&env, &id);
    env.mock_all_auths();
    let next = Address::generate(&env);
    client.set_admin(&next);
    assert_eq!(client.admin(), next);

    only_signer(&env, &stranger, &id, "set_admin", (stranger.clone(),));
    let _ = client.try_set_admin(&stranger);
    client.admin() == stranger
}
