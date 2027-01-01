use soroban_sdk::{contract, contractimpl, contracttype, Address, Bytes, BytesN, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Voucher,
    Used,
    Balance(Address),
}

#[contract]
pub struct Gift;

#[contractimpl]
impl Gift {
    pub fn __constructor(env: Env, voucher: BytesN<32>) {
        env.storage().instance().set(&DataKey::Voucher, &voucher);
    }

    /// Pays 100 to whoever knows the secret behind the voucher.
    pub fn claim(env: Env, to: Address, secret: Bytes) {
        to.require_auth();
        let voucher: BytesN<32> = env.storage().instance().get(&DataKey::Voucher).unwrap();
        assert!(
            env.crypto().sha256(&secret).to_bytes() == voucher,
            "wrong secret"
        );
        assert!(
            !env.storage().instance().has(&DataKey::Used),
            "already claimed"
        );
        env.storage().instance().set(&DataKey::Used, &true);
        write(&env, &to, read(&env, &to).checked_add(100).unwrap());
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        read(&env, &id)
    }
}

fn read(env: &Env, id: &Address) -> i128 {
    let key = DataKey::Balance(id.clone());
    env.storage().persistent().get(&key).unwrap_or(0)
}

fn write(env: &Env, id: &Address, value: i128) {
    let key = DataKey::Balance(id.clone());
    env.storage().persistent().set(&key, &value);
    env.storage().persistent().extend_ttl(&key, 1_000, 10_000);
}
