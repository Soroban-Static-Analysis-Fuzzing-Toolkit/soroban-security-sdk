//! One address signs, another one pays. Expected: SSDK027 on every entrypoint.

use soroban_sdk::{contractimpl, token, Address, Env};

#[contractimpl]
impl C {
    pub fn burn(env: Env, from: Address, caller: Address, amount: i128) {
        caller.require_auth();
        assert!(amount > 0);
        let left = balance(&env, &from).checked_sub(amount).unwrap();
        set_balance(&env, &from, left);
    }

    /// The signature is in a helper whose parameter is also called `from`, but it
    /// receives the recipient.
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        authorize(&to);
        assert!(amount > 0);
        move_balance(&env, &from, &to, amount);
    }

    /// The spender grants itself an allowance over someone else's tokens.
    pub fn approve(env: Env, from: Address, spender: Address, amount: i128) {
        spender.require_auth();
        assert!(amount >= 0);
        env.storage()
            .temporary()
            .set(&DataKey::Allowance(from, spender), &amount);
    }

    /// Spends the allowance `from` gave this contract on a stranger's request.
    pub fn pull(env: Env, caller: Address, from: Address, token: Address, amount: i128) {
        caller.require_auth();
        token::Client::new(&env, &token).transfer_from(
            &env.current_contract_address(),
            &from,
            &caller,
            &amount,
        );
    }
}

fn authorize(from: &Address) {
    from.require_auth();
}

fn move_balance(env: &Env, from: &Address, to: &Address, amount: i128) {
    let left = balance(env, from).checked_sub(amount).unwrap();
    set_balance(env, from, left);
    let total = balance(env, to).checked_add(amount).unwrap();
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
    env.storage().persistent().extend_ttl(&key, 100, 1000);
}
