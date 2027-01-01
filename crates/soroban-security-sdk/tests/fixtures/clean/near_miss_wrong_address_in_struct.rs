//! Near-miss for SSDK027: the same calls as `vulnerable/wrong_address_in_struct.rs`, but
//! the sender signs. Expected: no findings.

use soroban_sdk::{contractimpl, contracttype, Address, Env, Vec};

#[contracttype]
#[derive(Clone)]
pub struct Request {
    pub from: Address,
    pub to: Address,
    pub amount: i128,
}

#[contracttype]
#[derive(Clone)]
pub struct Allowance {
    pub amount: i128,
    pub until: u32,
}

#[contractimpl]
impl C {
    pub fn send(env: Env, request: Request) {
        request.from.require_auth();
        move_balance(&env, &request.from, &request.to, request.amount);
    }

    pub fn send_unpacked(env: Env, request: Request) {
        let Request { from, to, amount } = request;
        from.require_auth();
        move_balance(&env, &from, &to, amount);
    }

    pub fn send_packed(env: Env, from: Address, to: Address, amount: i128) {
        let request = Request { from, to, amount };
        request.from.require_auth();
        move_balance(&env, &request.from, &request.to, request.amount);
    }

    pub fn send_batch(env: Env, requests: Vec<Request>) {
        assert!(requests.len() <= 10);
        for request in requests.iter() {
            request.from.require_auth();
            move_balance(&env, &request.from, &request.to, request.amount);
        }
    }

    /// The allowance is keyed by both addresses, and read from either of two structs.
    pub fn send_from(env: Env, spender: Address, from: Address, to: Address, amount: i128) {
        spender.require_auth();
        let key = DataKey::Allowance(from.clone(), spender);
        let stored: Option<Allowance> = env.storage().temporary().get(&key);
        let allowance = if stored.is_none() {
            Allowance {
                amount: 0,
                until: 0,
            }
        } else {
            stored.unwrap_or(Allowance::none())
        };
        assert!(allowance.amount >= amount);
        let left = Allowance {
            amount: allowance.amount.checked_sub(amount).unwrap_or(0),
            until: allowance.until,
        };
        env.storage().temporary().set(&key, &left);
        move_balance(&env, &from, &to, amount);
    }
}

fn move_balance(env: &Env, from: &Address, to: &Address, amount: i128) {
    assert!(amount > 0);
    let left = balance(env, from).checked_sub(amount).unwrap_or(0);
    set_balance(env, from, left);
    let total = balance(env, to).checked_add(amount).unwrap_or(0);
    set_balance(env, to, total);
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
    env.storage().persistent().extend_ttl(&key, 100, 1_000);
}
