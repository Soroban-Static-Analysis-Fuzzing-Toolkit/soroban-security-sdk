//! Helpers shared by the attacks.

use soroban_sdk::testutils::{MockAuth, MockAuthInvoke};
use soroban_sdk::{token, Address, Bytes, BytesN, Env, IntoVal, Val, Vec};

/// From here on only `who` signs, and only for this call.
pub fn only_signer<A>(env: &Env, who: &Address, contract: &Address, function: &str, args: A)
where
    A: IntoVal<Env, Vec<Val>>,
{
    env.mock_auths(&[MockAuth {
        address: who,
        invoke: &MockAuthInvoke {
            contract,
            fn_name: function,
            args: args.into_val(env),
            sub_invokes: &[],
        },
    }]);
}

/// From here on nobody signs anything.
pub fn no_signer(env: &Env) {
    env.mock_auths(&[]);
}

/// A real token contract with `amount` minted to `holder`.
pub fn token_with_balance(env: &Env, holder: &Address, amount: i128) -> Address {
    use soroban_sdk::testutils::Address as _;
    let token = env.register_stellar_asset_contract_v2(Address::generate(env));
    env.mock_all_auths();
    token::StellarAssetClient::new(env, &token.address()).mint(holder, &amount);
    token.address()
}

/// Upload the smallest module the host accepts: no code, only its metadata.
pub fn upload_empty_contract(env: &Env) -> BytesN<32> {
    let name = b"contractenvmetav0";
    // ScEnvMetaEntry: kind 0, protocol 22, pre-release 0.
    let meta = [0, 0, 0, 0, 0, 0, 0, 22, 0, 0, 0, 0];
    let mut module = b"\0asm\x01\0\0\0".to_vec();
    module.extend([0, (1 + name.len() + meta.len()) as u8, name.len() as u8]);
    module.extend(name);
    module.extend(meta);
    env.deployer()
        .upload_contract_wasm(Bytes::from_slice(env, &module))
}
