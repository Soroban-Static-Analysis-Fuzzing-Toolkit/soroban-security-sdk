// Every note goes into one entry that anyone can fill, after which nobody can write.

use super::*;
use soroban_env_host::InvocationResourceLimits;
use soroban_sdk::testutils::cost_estimate::NetworkInvocationResourceLimits;
use soroban_sdk::testutils::Address as _;
use std::panic::{catch_unwind, AssertUnwindSafe};

pub fn attack() -> bool {
    let env = Env::default();
    let (user, vandal) = (Address::generate(&env), Address::generate(&env));
    let client = GuestbookClient::new(&env, &env.register(Guestbook, ()));
    env.mock_all_auths();
    env.cost_estimate()
        .enforce_resource_limits(InvocationResourceLimits::mainnet());
    let hello = Bytes::from_slice(&env, b"hello");
    client.sign(&user, &hello);

    let filler = Bytes::from_slice(&env, &[0; 4_000]);
    for _ in 0..20 {
        // Exceeding a network limit panics in the test environment.
        let _ = catch_unwind(AssertUnwindSafe(|| client.try_sign(&vandal, &filler)));
    }
    let top_up = Bytes::from_slice(&env, &[0; 1_500]);
    let _ = catch_unwind(AssertUnwindSafe(|| client.try_sign(&vandal, &top_up)));
    let note = Bytes::from_slice(&env, &[1; 4_000]);
    catch_unwind(AssertUnwindSafe(|| client.sign(&user, &note))).is_err()
}
