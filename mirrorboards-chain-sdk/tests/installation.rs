//! Reguły wpisu instalacji na wspólnych wektorach `testdata/installation/vectors.json`.

use mirrorboards_chain_sdk::installation;
use mirrorboards_chain_sdk::proto::mirrorboards::installation::v1::Installation;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    description: String,
    endpoints: Vec<Endpoint>,
    installations: Vec<Entry>,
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
