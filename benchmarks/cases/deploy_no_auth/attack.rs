// Anyone can make the factory deploy code of their choice under its own address.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let admin = Address::generate(&env);
    let code = upload_empty_contract(&env);
    let client = FactoryClient::new(&env, &env.register(Factory, (admin,)));
    env.mock_all_auths();
    client.launch(&code, &BytesN::from_array(&env, &[1; 32]));

    no_signer(&env);
    client
        .try_launch(&code, &BytesN::from_array(&env, &[2; 32]))
        .is_ok()
}
