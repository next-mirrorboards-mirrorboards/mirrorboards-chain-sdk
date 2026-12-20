//! Dowody wpisów magazynu na wspólnych wektorach `testdata/proof/vectors.json` (prawdziwe
//! dowody magazynu Cosmos SDK, zapisane przez `go test -run TestProofVectors -update` w `proof`).

use mirrorboards_chain_sdk::identity;
use mirrorboards_chain_sdk::proof::{self, Op};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    description: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    store: String,
    root: String,
    ops: Vec<VectorOp>,
    key: String,
    value: Option<String>,
    valid: bool,
    /// Powód odrzucenia; nie ma go przy dowodzie, który przechodzi.
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorOp {
    #[serde(rename = "type")]
    kind: String,
    key: String,
    data: String,
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex w wektorach")
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/proof/vectors.json"
    );
    let data = std::fs::read(path).expect("wektory dowodów");
    serde_json::from_slice(&data).expect("wektory dowodów w ścisłym kształcie")
}

#[test]
fn verify_follows_the_vectors() {
    let vectors = vectors();
    assert!(!vectors.cases.is_empty());
    // Wpisy magazynu identity (klucze z Go, jak w `keys_are_the_keys_of_the_go_sdk`), magazyn
    // pusty i drugi magazyn łańcucha z magazynem pustym.
    assert!(
        vectors
            .cases
            .iter()
            .all(|case| [identity::STORE_KEY, "empty", "acc"].contains(&case.store.as_str()))
    );
    assert!(
        vectors
            .cases
            .iter()
            .any(|case| case.store == "empty" && case.valid)
    );

    for case in &vectors.cases {
        let ops: Vec<Op> = case
            .ops
            .iter()
            .map(|op| Op {
                kind: op.kind.clone(),
                key: unhex(&op.key),
                data: unhex(&op.data),
            })
            .collect();
        let root = unhex(&case.root);
        let key = unhex(&case.key);

        let result = match &case.value {
            Some(value) => proof::verify_membership(&root, &case.store, &ops, &key, &unhex(value)),
            None => proof::verify_non_membership(&root, &case.store, &ops, &key),
        };

        assert_eq!(
            result.is_ok(),
            case.valid,
            "{}: {:?}",
            case.name,
            result.err()
        );
        assert_eq!(
            result.err().map(|invalid| invalid.reason.as_str()),
            case.reason.as_deref(),
            "{}: the reason of the refusal",
            case.name
        );
    }
}

#[test]
fn keys_are_the_keys_of_the_go_sdk() {
    assert_eq!(identity::identity_key(7), unhex("010000000000000007"));
    assert_eq!(identity::name_key("mania/echo"), b"\x02mania/echo");
    assert_eq!(
        identity::revocation_key(7, &[3, 3]),
        unhex("0300000000000000070303")
    );
    assert_eq!(identity::number_value(21), [0, 0, 0, 0, 0, 0, 0, 21]);
    assert_eq!(identity::REVOKED_VALUE, [1]);
}
