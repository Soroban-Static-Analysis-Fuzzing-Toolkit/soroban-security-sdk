// A custom account never verifies the signature, so anyone can act for it.

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use soroban_sdk::IntoVal;

pub fn attack() -> bool {
    let env = Env::default();
    let key = SigningKey::from_bytes(&[7; 32]);
    let owner = BytesN::from_array(&env, &key.verifying_key().to_bytes());
    let id = env.register(Wallet, (owner,));
    let payload = [9; 32];
    let check = |signature: [u8; 64]| {
        env.try_invoke_contract_check_auth::<AccountError>(
            &id,
            &BytesN::from_array(&env, &payload),
            BytesN::from_array(&env, &signature).into_val(&env),
            &Vec::new(&env),
        )
        .is_ok()
    };
    assert!(
        check(key.sign(&payload).to_bytes()),
        "the owner is accepted"
    );

    check([0; 64])
}
