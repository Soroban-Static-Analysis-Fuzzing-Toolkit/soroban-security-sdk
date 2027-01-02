//! Near-miss for SSDK034: every way an amount is known to be positive. Expected: no
//! findings.

use soroban_sdk::{contractimpl, contracttype, token, Address, BytesN, Env};

#[contracttype]
#[derive(Clone)]
pub struct Request {
    pub from: Address,
    pub amount: i128,
}

#[contractimpl]
impl C {
    /// Checked in a helper that calls it something else.
    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        require_positive(amount);
        credit(&env, &from, amount);
    }

    /// A minimum is a lower bound too.
    pub fn stake(env: Env, from: Address, amount: i128) {
        from.require_auth();
        assert!(amount >= MIN_STAKE);
        credit(&env, &from, amount);
    }

    /// The token rejects a negative amount, which reverts the whole call.
    pub fn fund(env: Env, from: Address, token: Address, amount: i128) {
        from.require_auth();
        let this = env.current_contract_address();
        token::Client::new(&env, &token).transfer(&from, &this, &amount);
        credit(&env, &from, amount);
    }

    /// The amount is a field of a struct.
    pub fn deposit_request(env: Env, request: Request) {
        request.from.require_auth();
        assert!(request.amount > 0);
        credit(&env, &request.from, request.amount);
    }

    /// A proof checked in another crate covers the whole request.
    pub fn claim(env: Env, request: Request, proof: BytesN<32>) {
        Distributor::verify_and_set_claimed(&env, request.clone(), proof);
        request.from.require_auth();
        credit(&env, &request.from, request.amount);
    }

    /// Unsigned amounts cannot be negative.
    pub fn earn(env: Env, from: Address, points: u64) {
        from.require_auth();
        let key = DataKey::Points(from);
        let total: u64 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage()
            .persistent()
            .set(&key, &total.checked_add(points).unwrap());
    }
}

fn require_positive(value: i128) {
    if value <= 0 {
        panic!("amount must be positive");
    }
}

fn credit(env: &Env, id: &Address, delta: i128) {
    let total = balance(env, id).checked_add(delta).unwrap();
    set_balance(env, id, total);
}

fn balance(env: &Env, id: &Address) -> i128 {
    env.storage()
        .persistent()
        .get(&DataKey::Balance(id.clone()))
        .unwrap_or(0)
}

fn set_balance(env: &Env, id: &Address, value: i128) {
    let key = DataKey::Balance(id.clone());
    env.storage().persistent().set(&key, &value);
    env.storage().persistent().extend_ttl(&key, 100, 1000);
}
