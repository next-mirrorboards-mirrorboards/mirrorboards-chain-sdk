//! Reguły wpisu instalacji na wspólnych wektorach `testdata/installation/vectors.json`.

use mirrorboards_chain_sdk::installation;
use mirrorboards_chain_sdk::proto::cosmos::base::v1beta1::DecCoin;
use mirrorboards_chain_sdk::proto::mirrorboards::installation::v1::Installation;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    description: String,
    fee_ceiling: FeeCeiling,
    endpoints: Vec<Endpoint>,
    installations: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeeCeiling {
    denom: String,
    most_gas_price: String,
    most_gas: u64,
    most_fee: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    input: String,
    valid: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    installation: Fields,
    valid: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    chain_id: String,
    aura: String,
    fee_granter: String,
    gas_price: Option<Price>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Price {
    denom: String,
    amount: String,
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/installation/vectors.json"
    );
    let data = std::fs::read(path).expect("wektory instalacji");
    let vectors: Vectors =
        serde_json::from_slice(&data).expect("wektory instalacji w ścisłym kształcie");
    assert!(
        !vectors.endpoints.is_empty() && !vectors.installations.is_empty(),
        "wektory instalacji są puste"
    );
    vectors
}

#[test]
fn endpoints_follow_the_vectors() {
    for case in vectors().endpoints {
        assert_eq!(
            installation::is_endpoint(&case.input),
            case.valid,
            "is_endpoint({:?})",
            case.input
        );
    }
}

#[test]
fn installations_follow_the_vectors() {
    for case in vectors().installations {
        let entry = Installation {
            chain_id: case.installation.chain_id.clone(),
            aura: case.installation.aura.clone(),
            fee_granter: case.installation.fee_granter.clone(),
            gas_price: case
                .installation
                .gas_price
                .clone()
                .map(|price| DecCoin {
                    denom: price.denom,
                    amount: price.amount,
                    ..Default::default()
                })
                .into(),
            ..Default::default()
        };
        assert_eq!(
            installation::is_installation(&entry),
            case.valid,
            "is_installation({:?}, {:?})",
            case.installation.chain_id,
            case.installation.aura
        );
    }
}

#[test]
fn a_gas_price_is_read_in_its_wire_form() {
    let price = |amount: &str| {
        installation::gas_price(&DecCoin {
            denom: "uakt".to_owned(),
            amount: amount.to_owned(),
            ..Default::default()
        })
    };
    assert_eq!(
        price("25000000000000000"),
        Some(installation::GasPrice {
            denom: "uakt".to_owned(),
            atto: 25_000_000_000_000_000,
        })
    );
    assert_eq!(
        price(&u128::MAX.to_string()).map(|p| p.atto),
        Some(u128::MAX)
    );
    for amount in [
        "",
        "0",
        "025",
        "-1",
        "+1",
        "0.025",
        "1e18",
        "340282366920938463463374607431768211456",
    ] {
        assert_eq!(price(amount), None, "{amount:?}");
    }
}

/// Sufit opłat transakcji aury (FW-301) to te same liczby co w wektorze, który czyta też Go,
/// a najwyższa opłata to ⌈cena × gaz / 10^18⌉ z tych stałych.
#[test]
fn the_fee_ceiling_follows_the_vector() {
    let ceiling = vectors().fee_ceiling;
    assert_eq!(installation::FEE_DENOM, ceiling.denom);
    assert_eq!(
        installation::MOST_GAS_PRICE.to_string(),
        ceiling.most_gas_price
    );
    assert_eq!(installation::MOST_GAS, ceiling.most_gas);
    let atto = 1_000_000_000_000_000_000u128;
    let most_fee =
        (installation::MOST_GAS_PRICE * u128::from(installation::MOST_GAS)).div_ceil(atto);
    assert_eq!(most_fee.to_string(), ceiling.most_fee);
}
