// The initializer can be called again, so a stranger becomes admin.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (admin, stranger) = (Address::generate(&env), Address::generate(&env));
    let id = env.register(Vault, ());
    let client = VaultClient::new(&env, &id);
    env.mock_all_auths();
    client.init(&admin);

    only_signer(&env, &stranger, &id, "init", (stranger.clone(),));
    let _ = client.try_init(&stranger);
    client.admin() == Some(stranger)
}
