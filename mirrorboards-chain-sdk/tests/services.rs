//! Reguły wpisu usługi na wspólnych wektorach `testdata/services/vectors.json`.

use mirrorboards_chain_sdk::services;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    installations: Vec<Validity>,
    types: Vec<Validity>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Validity {
    input: String,
    valid: bool,
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/services/vectors.json"
    );
    let data = std::fs::read(path).expect("wektory usług");
    let vectors: Vectors =
        serde_json::from_slice(&data).expect("wektory usług w ścisłym kształcie");
    assert!(
        !vectors.installations.is_empty() && !vectors.types.is_empty(),
        "wektory usług są puste"
    );
    vectors
}

#[test]
fn installations_follow_the_vectors() {
    for case in vectors().installations {
        assert_eq!(
            services::is_installation(&case.input),
            case.valid,
            "is_installation({:?})",
            case.input
        );
    }
}

#[test]
fn types_follow_the_vectors() {
    for case in vectors().types {
        assert_eq!(
            services::is_type(&case.input),
            case.valid,
            "is_type({:?})",
            case.input
        );
    }
}
