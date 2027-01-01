//! The addresses and the amount are grouped in a struct, and the recipient signs
//! instead of the sender. Expected: SSDK027 on every entrypoint.

use soroban_sdk::{contractimpl, contracttype, Address, Env, Vec};

#[contracttype]
#[derive(Clone)]
pub struct Request {
    pub from: Address,
    pub to: Address,
    pub amount: i128,
}

#[contractimpl]
impl C {
    pub fn send(env: Env, request: Request) {
        request.to.require_auth();
        move_balance(&env, &request.from, &request.to, request.amount);
    }

    pub fn send_unpacked(env: Env, request: Request) {
        let Request { from, to, amount } = request;
        to.require_auth();
        move_balance(&env, &from, &to, amount);
    }

    pub fn send_packed(env: Env, from: Address, to: Address, amount: i128) {
        let request = Request { from, to, amount };
        request.to.require_auth();
        move_balance(&env, &request.from, &request.to, request.amount);
    }

    pub fn send_batch(env: Env, requests: Vec<Request>) {
        assert!(requests.len() <= 10);
        for request in requests.iter() {
            request.to.require_auth();
            move_balance(&env, &request.from, &request.to, request.amount);
        }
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
