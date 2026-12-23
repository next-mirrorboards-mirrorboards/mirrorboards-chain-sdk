//! Podpisy wywołań na wektorach `testdata/call/vectors.json` z niezależnego generatora.

use buffa::Message;
use mirrorboards_chain_sdk::at::At;
use mirrorboards_chain_sdk::call::{self, CallError, Guard, Request};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::CallContent;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    domain: String,
    chain_id: String,
    target: String,
    lease: String,
    place: String,
    service_type: String,
    catalog_version: u64,
    guard_instance: String,
    method: String,
    delegation: String,
    past_ms: u64,
    future_ms: u64,
    nonce_length: usize,
    instance_length: usize,
    key: String,
    signing: Signing,
    headers: Vec<Header>,
    cases: Vec<Case>,
    placed_cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signing {
    private_key: String,
    content: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    name: String,
    value: String,
    bytes: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    now_ms: u64,
    body: String,
    signature: String,
    screen: String,
    result: Outcome,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, untagged)]
enum Outcome {
    Accepted {
        nonce: String,
        time_ms: u64,
        expires_ms: u64,
    },
    Refused {
        error: String,
    },
}

fn vectors() -> Vectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/call/vectors.json");
    let data = std::fs::read(path).expect("wektory podpisów wywołań");
    let vectors: Vectors =
        serde_json::from_slice(&data).expect("wektory podpisów wywołań w ścisłym kształcie");
    assert!(
        !vectors.cases.is_empty() && !vectors.placed_cases.is_empty(),
        "wektory podpisów wywołań są puste"
    );
    vectors
}

impl Vectors {
    fn guard(&self) -> Guard {
        Guard {
            catalog_version: self.catalog_version,
            instance: hex::decode(&self.guard_instance)
                .unwrap()
                .try_into()
                .unwrap(),
        }
    }
}

fn error_name(error: CallError) -> &'static str {
    match error {
        CallError::Signature => "signature",
        CallError::Decode => "decode",
        CallError::ChainId => "chain_id",
        CallError::Target => "target",
        CallError::Lease => "lease",
        CallError::Place => "place",
        CallError::ServiceType => "service_type",
        CallError::Guard => "guard",
        CallError::Method => "method",
        CallError::Delegation => "delegation",
        CallError::Body => "body",
        CallError::Nonce => "nonce",
        CallError::Time => "time",
    }
}

#[test]
fn the_vectors_use_the_constants_of_the_sdk() {
    let vectors = vectors();
    assert_eq!(vectors.domain.as_bytes(), call::DOMAIN);
    assert_eq!(vectors.past_ms, call::PAST_MS);
    assert_eq!(vectors.future_ms, call::FUTURE_MS);
    assert_eq!(vectors.nonce_length, call::NONCE_LENGTH);
    assert_eq!(vectors.instance_length, call::INSTANCE_LENGTH);
}

#[test]
fn calls_follow_the_vectors() {
    let vectors = vectors();
    follow(&vectors, At::Lease(&vectors.lease), &vectors.cases);
    follow(&vectors, At::Place(&vectors.place), &vectors.placed_cases);
}

/// Przypadki `cases` u strażnika usługi, która działa w miejscu `at`.
fn follow(vectors: &Vectors, at: At<'_>, cases: &[Case]) {
    let key = hex::decode(&vectors.key).unwrap();

    let delegation = hex::decode(&vectors.delegation).unwrap();
    let request = Request {
        chain_id: &vectors.chain_id,
        target: &vectors.target,
        at,
        service_type: &vectors.service_type,
        guard: vectors.guard(),
        method: &vectors.method,
        delegation: &delegation,
    };

    for case in cases {
        let body = hex::decode(&case.body).unwrap();
        let signature = hex::decode(&case.signature).unwrap();
        let now = case.now_ms;

        let screened = call::screen(&signature, &request, now);
        assert_eq!(
            screened
                .as_ref()
                .map_or_else(|error| error_name(*error), |_| "ok"),
            case.screen,
            "{}: screening",
            case.name
        );

        let got = call::verify(&signature, &key, &request, now)
            .and_then(|verified| verified.check_body(&body).map(|()| verified));

        match &case.result {
            Outcome::Accepted {
                nonce,
                time_ms,
                expires_ms,
            } => {
                let verified =
                    got.unwrap_or_else(|error| panic!("{}: refused with {error}", case.name));
                assert_eq!(hex::encode(verified.nonce()), *nonce, "{}", case.name);
                assert_eq!(
                    hex::encode(screened.unwrap().nonce()),
                    *nonce,
                    "{}: screened nonce",
                    case.name
                );
                assert_eq!(verified.time_ms(), *time_ms, "{}", case.name);
                assert_eq!(verified.expires_ms(), *expires_ms, "{}", case.name);
            }
            Outcome::Refused { error } => match got {
                Ok(_) => panic!("{}: accepted, want {error}", case.name),
                Err(got) => assert_eq!(error_name(got), error, "{}", case.name),
            },
        }
    }
}

#[test]
fn headers_follow_the_vectors() {
    for header in vectors().headers {
        let got = call::decode_header(&header.value).ok().map(hex::encode);
        assert_eq!(got, header.bytes, "{}", header.name);

        if let Some(bytes) = &header.bytes {
            assert_eq!(
                call::encode_header(&hex::decode(bytes).unwrap()),
                header.value,
                "{}",
                header.name
            );
        }
    }
}

#[test]
fn signing_gives_the_bytes_of_the_generator() {
    let vectors = vectors();
    let content =
        CallContent::decode_from_slice(&hex::decode(&vectors.signing.content).unwrap()).unwrap();
    let private_key = hex::decode(&vectors.signing.private_key).unwrap();

    let signed = call::sign(&content, &private_key).unwrap();
    assert_eq!(hex::encode(signed), vectors.signing.signature);
}

#[test]
fn content_hashes_the_body_and_a_signed_call_verifies() {
    let vectors = vectors();
    let private_key = hex::decode(&vectors.signing.private_key).unwrap();
    let key = hex::decode(&vectors.key).unwrap();
    let now = 1_800_000_000_000;
    let nonce = [7u8; call::NONCE_LENGTH];
    let body = b"body";

    let request = Request {
        chain_id: &vectors.chain_id,
        target: "mania/echo",
        at: At::Lease(&vectors.lease),
        service_type: &vectors.service_type,
        guard: vectors.guard(),
        method: &vectors.method,
        delegation: b"delegation",
    };
    let content = call::content(&request, body, now, &nonce);
    let signed = call::sign(&content, &private_key).unwrap();
    assert_eq!(
        call::screen(&signed, &request, now).unwrap().nonce(),
        &nonce
    );
    let verified = call::verify(&signed, &key, &request, now).unwrap();
    verified.check_body(body).unwrap();
    assert_eq!(verified.check_body(b"other"), Err(CallError::Body));
    assert_eq!(verified.nonce(), &nonce);
    assert_eq!(verified.time_ms(), now);
    assert_eq!(verified.expires_ms(), now + call::PAST_MS);

    let other = Request {
        delegation: b"another delegation",
        ..request
    };
    assert_eq!(
        call::verify(&signed, &key, &other, now),
        Err(CallError::Delegation)
    );
    // Ten sam podpis u innego procesu strażnika: inna instancja to odmowa przed podpisem.
    let restarted = Request {
        guard: Guard {
            instance: [0; call::INSTANCE_LENGTH],
            ..request.guard
        },
        ..request
    };
    assert_eq!(
        call::screen(&signed, &restarted, now),
        Err(CallError::Guard)
    );
    // Ten sam podpis u strażnika innego najmu tej samej usługi: odmowa przed podpisem.
    let moved = vectors.lease.replacen("/7/", "/8/", 1);
    let elsewhere = Request {
        at: At::Lease(&moved),
        ..request
    };
    assert_eq!(
        call::screen(&signed, &elsewhere, now),
        Err(CallError::Lease)
    );
    assert_eq!(
        call::verify(&signed, &key, &elsewhere, now),
        Err(CallError::Lease)
    );

    // Strażnik, który nie zna swojego miejsca, nie przyjmuje nic, także podpisu dla pustego miejsca.
    for (at, error) in [
        (At::Lease(""), CallError::Lease),
        (At::Place(""), CallError::Place),
    ] {
        let nowhere = Request { at, ..request };
        let empty = call::sign(&call::content(&nowhere, body, now, &nonce), &private_key).unwrap();
        assert_eq!(call::screen(&empty, &nowhere, now), Err(error));
        assert_eq!(call::verify(&empty, &key, &nowhere, now), Err(error));
    }
}

#[test]
fn signing_refuses_a_key_that_is_not_secp256k1() {
    let content = CallContent::default();
    assert!(call::sign(&content, &[0u8; 32]).is_err());
    assert!(call::sign(&content, &[1u8; 31]).is_err());
}

#[test]
fn the_vectors_come_from_the_generator() {
    let sdk = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let status = std::process::Command::new("python3")
        .args(["-B", "testdata/gen/call.py", "--check"])
        .current_dir(sdk)
        .status()
        .expect("python3 uruchamia generator wektorów");
    assert!(
        status.success(),
        "testdata/call/vectors.json różni się od generatora"
    );
}
