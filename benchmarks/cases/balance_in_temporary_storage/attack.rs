// Balances live in temporary storage, so they are deleted when they expire.

use super::*;
use soroban_sdk::testutils::{Address as _, Ledger as _};

pub fn attack() -> bool {
    let env = Env::default();
    let user = Address::generate(&env);
    let client = BankClient::new(&env, &env.register(Bank, ()));
    env.mock_all_auths();
    client.deposit(&user, &100);
    assert_eq!(client.balance(&user), 100);

    // No attacker is needed: time passes.
    client.env.as_contract(&client.address, || {
        env.storage().instance().extend_ttl(50_000, 50_000)
    });
    env.ledger()
        .with_mut(|ledger| ledger.sequence_number += 20_000);
    client.balance(&user) == 0
}
