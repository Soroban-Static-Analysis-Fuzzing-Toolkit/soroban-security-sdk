// The upgrade is signed by whoever calls it, not by the admin.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (admin, stranger) = (Address::generate(&env), Address::generate(&env));
    let code = upload_empty_contract(&env);
    env.mock_all_auths();
    VaultClient::new(&env, &env.register(Vault, (admin.clone(),))).upgrade(&admin, &code);

    let id = env.register(Vault, (admin,));
    only_signer(
        &env,
        &stranger,
        &id,
        "upgrade",
        (stranger.clone(), code.clone()),
    );
    VaultClient::new(&env, &id)
        .try_upgrade(&stranger, &code)
        .is_ok()
}
