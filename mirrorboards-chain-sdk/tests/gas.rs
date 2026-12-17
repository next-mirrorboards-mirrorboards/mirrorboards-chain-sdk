use mirrorboards_chain_sdk::gas;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    create_account_gas: u64,
    identity_gas_limit: u64,
}

#[test]
fn the_gas_constants_match_the_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/gas/vectors.json");
    let vectors: Vectors = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();

    assert_eq!(gas::CREATE_ACCOUNT_GAS, vectors.create_account_gas);
    assert_eq!(gas::IDENTITY_GAS_LIMIT, vectors.identity_gas_limit);
}
