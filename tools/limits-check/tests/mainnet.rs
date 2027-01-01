use soroban_env_host::InvocationResourceLimits;
use soroban_sdk::testutils::cost_estimate::NetworkInvocationResourceLimits;
use soroban_security_sdk::config::NetworkLimits;

/// If this fails, the network limits changed: check
/// <https://developers.stellar.org/docs/networks/resource-limits-fees>, then update
/// `NetworkLimits::mainnet` and the date in its documentation.
#[test]
fn limits_match_the_soroban_sdk() {
    let sdk = InvocationResourceLimits::mainnet();
    let expected = NetworkLimits {
        max_instructions_per_tx: sdk.instructions as u64,
        max_memory_bytes: sdk.mem_bytes as u64,
        max_footprint_entries: sdk.ledger_entries,
        max_read_entries: sdk.disk_read_entries,
        max_write_entries: sdk.write_entries,
        max_read_bytes: sdk.disk_read_bytes,
        max_write_bytes: sdk.write_bytes,
        max_entry_size_bytes: sdk.max_contract_data_entry_size_bytes,
        max_ledger_key_bytes: sdk.max_contract_data_key_size_bytes,
        max_event_bytes: sdk.contract_events_size_bytes,
    };
    assert_eq!(NetworkLimits::mainnet(), expected);
}
