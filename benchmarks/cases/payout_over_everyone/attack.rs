// Anyone can join, and the payout visits every member, so enough members make it impossible.

use super::*;
use soroban_env_host::InvocationResourceLimits;
use soroban_sdk::testutils::cost_estimate::NetworkInvocationResourceLimits;
use soroban_sdk::testutils::Address as _;
use std::panic::{catch_unwind, AssertUnwindSafe};

pub fn attack() -> bool {
    let env = Env::default();
    let admin = Address::generate(&env);
    let client = ClubClient::new(&env, &env.register(Club, (admin,)));
    env.mock_all_auths();
    env.cost_estimate()
        .enforce_resource_limits(InvocationResourceLimits::mainnet());
    client.join(&Address::generate(&env));
    client.payout();

    for _ in 0..250 {
        let _ = client.try_join(&Address::generate(&env));
    }
    // Exceeding a network limit panics in the test environment.
    catch_unwind(AssertUnwindSafe(|| client.payout())).is_err()
}
