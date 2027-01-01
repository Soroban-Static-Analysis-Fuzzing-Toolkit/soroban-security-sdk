//! Near-miss for the token half of SSDK001: tokens move with no `require_auth` in this
//! contract, and nobody is harmed. Expected: no findings.

use soroban_sdk::{contractimpl, token, Address, BytesN, Env};

#[contractimpl]
impl C {
    /// Anyone may trigger the payout, but it always goes to the stored beneficiary.
    pub fn release(env: Env, amount: i128) {
        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let to: Address = env
            .storage()
            .instance()
            .get(&DataKey::Beneficiary)
            .unwrap();
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);
    }

    /// The token requires `from` to sign.
    pub fn donate(env: Env, from: Address, token: Address, amount: i128) {
        token::Client::new(&env, &token).transfer(&from, &env.current_contract_address(), &amount);
    }

    /// The payout is authorized by a proof that another crate checks.
    pub fn claim(env: Env, to: Address, amount: i128, proof: BytesN<32>) {
        distributor::verify_claim(&env, &to, amount, &proof);
        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);
    }
}
