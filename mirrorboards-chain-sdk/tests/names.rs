//! Reguły nazw na wspólnych wektorach `testdata/names/vectors.json`.

use mirrorboards_chain_sdk::names::{self, Name};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    labels: Vec<LabelCase>,
    names: Vec<NameCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelCase {
    input: String,
    valid: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameCase {
    input: String,
    split: Option<Split>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Split {
    owner: Option<String>,
    label: String,
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/names/vectors.json"
    );
    let data = std::fs::read(path).expect("wektory nazw");
    let vectors: Vectors = serde_json::from_slice(&data).expect("wektory nazw w ścisłym kształcie");
    assert!(
        !vectors.labels.is_empty() && !vectors.names.is_empty(),
        "wektory nazw są puste"
    );
    vectors
}

#[test]
fn labels_follow_the_vectors() {
    for case in vectors().labels {
        assert_eq!(
            names::is_label(&case.input),
            case.valid,
            "is_label({:?})",
            case.input
        );
    }
}

#[test]
fn names_follow_the_vectors() {
    for case in vectors().names {
        let got = names::split(&case.input);
        let Some(want) = case.split else {
            assert_eq!(got, None, "split({:?})", case.input);
            continue;
        };
        let want_name = Name {
            owner: want.owner.as_deref(),
            label: &want.label,
        };
        assert_eq!(got, Some(want_name), "split({:?})", case.input);
        assert_eq!(
            want_name.to_string(),
            case.input,
            "to_string({:?})",
            case.input
        );
        assert_eq!(
            names::is_top_level(&case.input),
            want.owner.is_none(),
            "is_top_level({:?})",
            case.input
        );
    }
}
