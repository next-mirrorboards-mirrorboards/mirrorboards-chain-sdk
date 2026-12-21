//! Nagłówek koperty (FW-208, FW-209, FW-210) na wektorach `testdata/envelope/vectors.json`
//! z niezależnego generatora.

use std::collections::BTreeMap;

use mirrorboards_chain_sdk::envelope::{
    self, EnvelopeError, FIRST_FORMAT_KEY, Format, Header, Suite, cbor,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    description: String,
    format: VectorFormat,
    suites: BTreeMap<String, String>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorFormat {
    version: u64,
    most_bytes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    hex: String,
    suite: Option<u64>,
    epoch: Option<u64>,
    body: Option<String>,
    error: Option<String>,
}

const BODY: u64 = FIRST_FORMAT_KEY;

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/envelope/vectors.json"
    );
    let data = std::fs::read(path).expect("wektory koperty");
    let vectors: Vectors =
        serde_json::from_slice(&data).expect("wektory koperty w ścisłym kształcie");
    assert!(!vectors.cases.is_empty(), "wektory koperty są puste");
    vectors
}

fn format(vectors: &Vectors) -> Format {
    Format {
        version: vectors.format.version,
        most_bytes: vectors.format.most_bytes,
    }
}

/// Koperta testowego formatu: jeden ciąg bajtów pod kluczem 4 i nic więcej.
fn read(format: Format, bytes: &[u8]) -> Result<(Header, Vec<u8>), EnvelopeError> {
    let opened = envelope::decode(format, bytes)?.only(&[BODY])?;
    let body = cbor::as_bytes(opened.required(BODY)?)?.to_vec();
    Ok((opened.header, body))
}

#[test]
fn every_vector_is_read_or_refused_as_the_generator_says() {
    let vectors = vectors();
    let format = format(&vectors);

    for case in &vectors.cases {
        let bytes = hex::decode(&case.hex).expect("hex wektora");
        let got = read(format, &bytes);
        match (&case.suite, &case.epoch, &case.body, &case.error) {
            (Some(suite), Some(epoch), Some(body), None) => {
                let (header, read_body) =
                    got.unwrap_or_else(|e| panic!("{}: odmowa {e:?}", case.name));
                assert_eq!(header.suite.number(), *suite, "{}", case.name);
                assert_eq!(header.epoch, *epoch, "{}", case.name);
                assert_eq!(hex::encode(&read_body), *body, "{}", case.name);

                let written =
                    envelope::encode(format, header, vec![(BODY, cbor::bytes(&read_body))]);
                assert_eq!(written, bytes, "{}: zapis różni się od wektora", case.name);
            }
            (None, None, None, Some(error)) => {
                let refused = got.expect_err(&case.name);
                assert_eq!(format!("{refused:?}"), *error, "{}", case.name);
            }
            _ => panic!("{}: wektor ani przeczytany, ani odrzucony", case.name),
        }
    }
}

#[test]
fn the_registry_is_the_one_of_the_vectors() {
    let vectors = vectors();
    for number in vectors.suites.keys() {
        let number: u64 = number.parse().expect("numer zestawu");
        assert_eq!(Suite::from_number(number).map(Suite::number), Ok(number));
    }
    assert_eq!(vectors.suites.len(), 1, "rejestr zna dziś jeden zestaw");
    for unknown in [0, 2, u64::MAX] {
        assert_eq!(
            Suite::from_number(unknown),
            Err(EnvelopeError::UnknownSuite(unknown))
        );
    }
}

#[test]
#[should_panic(expected = "rise strictly")]
fn a_format_cannot_write_a_header_key() {
    let format = Format {
        version: 1,
        most_bytes: 256,
    };
    let header = Header {
        suite: Suite::One,
        epoch: 0,
    };
    envelope::encode(format, header, vec![(3, cbor::uint(0))]);
}

#[test]
#[should_panic(expected = "rise strictly")]
fn a_format_cannot_write_its_keys_out_of_order() {
    let format = Format {
        version: 1,
        most_bytes: 256,
    };
    let header = Header {
        suite: Suite::One,
        epoch: 0,
    };
    envelope::encode(format, header, vec![(5, cbor::uint(0)), (4, cbor::uint(0))]);
}

#[test]
fn the_vectors_come_from_the_generator() {
    let sdk = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let status = std::process::Command::new("python3")
        .args(["-B", "testdata/gen/envelope.py", "--check"])
        .current_dir(sdk)
        .status()
        .expect("python3 uruchamia generator wektorów");
    assert!(
        status.success(),
        "testdata/envelope/vectors.json różni się od generatora"
    );
}
