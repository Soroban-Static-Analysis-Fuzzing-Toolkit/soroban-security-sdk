// A deposit can round to zero shares, so an early depositor takes a later one's money.

use super::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let (thief, victim) = (Address::generate(&env), Address::generate(&env));
    let client = PoolClient::new(&env, &env.register(Pool, ()));
    env.mock_all_auths();
    client.deposit(&thief, &1);
    client.donate(&thief, &1_000);

    // The thief has put in 1,001; anything above that is the victim's.
    let _ = client.try_deposit(&victim, &1_000);
    client.value(&thief) > 1_001
}
