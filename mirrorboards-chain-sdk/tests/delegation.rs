//! Delegacje na wektorach `testdata/delegation/vectors.json` z niezależnego generatora.

use buffa::Message;
use buffa_types::google::protobuf::Timestamp;
use mirrorboards_chain_sdk::delegation::{
    self, AuthorizedDelegation, DelegationError, Issuer, Revocation,
};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::{
    DelegationContent, DelegationKind,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    domain: String,
    chain_id: String,
    issuer: VectorIssuer,
    signing: Signing,
    cases: Vec<Case>,
    claims: Vec<Claim>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    name: String,
    delegation: String,
    #[serde(default)]
    identity: Option<u64>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorIssuer {
    identity: u64,
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signing {
    private_key: String,
    content: String,
    delegation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    now: Time,
    revoked: bool,
    delegation: String,
    result: Outcome,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Time {
    seconds: i64,
    nanos: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, untagged)]
enum Outcome {
    Accepted {
        kind: String,
        key: String,
        not_before: Time,
        not_after: Time,
    },
    Refused {
        error: String,
    },
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/delegation/vectors.json"
    );
    let data = std::fs::read(path).expect("wektory delegacji");
    let vectors: Vectors =
        serde_json::from_slice(&data).expect("wektory delegacji w ścisłym kształcie");
    assert!(!vectors.cases.is_empty(), "wektory delegacji są puste");
    vectors
}

fn timestamp(time: &Time) -> Timestamp {
    Timestamp {
        seconds: time.seconds,
        nanos: time.nanos,
        ..Default::default()
    }
}

fn error_name(error: DelegationError) -> &'static str {
    match error {
        DelegationError::Signature => "signature",
        DelegationError::Decode => "decode",
        DelegationError::ChainId => "chain_id",
        DelegationError::Identity => "identity",
        DelegationError::Kind => "kind",
        DelegationError::Key => "key",
        DelegationError::Window => "window",
        DelegationError::Lifetime => "lifetime",
        DelegationError::NotYetValid => "not_yet_valid",
        DelegationError::Expired => "expired",
        DelegationError::Revoked => "revoked",
    }
}

fn kind_name(kind: DelegationKind) -> &'static str {
    match kind {
        DelegationKind::DELEGATION_KIND_UNSPECIFIED => "DELEGATION_KIND_UNSPECIFIED",
        DelegationKind::DELEGATION_KIND_CLIENT => "DELEGATION_KIND_CLIENT",
    }
}

#[test]
fn the_vectors_use_the_domain_of_the_sdk() {
    assert_eq!(vectors().domain.as_bytes(), delegation::DOMAIN);
}

#[test]
fn delegations_follow_the_vectors() {
    let vectors = vectors();
    let key = hex::decode(&vectors.issuer.key).unwrap();
    let issuer = Issuer {
        chain_id: &vectors.chain_id,
        identity: vectors.issuer.identity,
        key: &key,
    };

    for case in &vectors.cases {
        let bytes = hex::decode(&case.delegation).unwrap();
        let revocation = if case.revoked {
            Revocation::Revoked
        } else {
            Revocation::NotRevoked
        };
        let got = delegation::verify(&bytes, &issuer, &timestamp(&case.now)).and_then(|verified| {
            assert_eq!(verified.key().len(), 33, "{}", case.name);
            verified.unrevoked(revocation, &timestamp(&case.now))
        });
        match &case.result {
            Outcome::Accepted {
                kind,
                key,
                not_before,
                not_after,
            } => {
                let authorized: AuthorizedDelegation =
                    got.unwrap_or_else(|error| panic!("{}: refused with {error}", case.name));
                assert_eq!(kind_name(authorized.kind()), kind, "{}", case.name);
                assert_eq!(hex::encode(authorized.key()), *key, "{}", case.name);
                assert_eq!(
                    *authorized.not_before(),
                    timestamp(not_before),
                    "{}",
                    case.name
                );
                assert_eq!(
                    *authorized.not_after(),
                    timestamp(not_after),
                    "{}",
                    case.name
                );
            }
            Outcome::Refused { error } => match got {
                Ok(_) => panic!("{}: accepted, want {error}", case.name),
                Err(got) => assert_eq!(error_name(got), error, "{}", case.name),
            },
        }
    }
}

#[test]
fn claims_follow_the_vectors() {
    for claim in vectors().claims {
        let got = delegation::claimed_identity(&hex::decode(&claim.delegation).unwrap());
        match (&claim.identity, &claim.error) {
            (Some(identity), None) => assert_eq!(got, Ok(*identity), "{}", claim.name),
            (None, Some(error)) => match got {
                Ok(identity) => panic!("{}: identity {identity}, want {error}", claim.name),
                Err(got) => assert_eq!(error_name(got), error, "{}", claim.name),
            },
            _ => panic!("{}: a claim has an identity or an error", claim.name),
        }
    }
}

#[test]
fn signing_gives_the_bytes_of_the_generator() {
    let vectors = vectors();
    let content =
        DelegationContent::decode_from_slice(&hex::decode(&vectors.signing.content).unwrap())
            .unwrap();
    let private_key = hex::decode(&vectors.signing.private_key).unwrap();

    let signed = delegation::sign(&content, &private_key).unwrap();
    assert_eq!(hex::encode(signed), vectors.signing.delegation);
}

#[test]
fn a_signed_delegation_verifies() {
    let vectors = vectors();
    let content =
        DelegationContent::decode_from_slice(&hex::decode(&vectors.signing.content).unwrap())
            .unwrap();
    let private_key = hex::decode(&vectors.signing.private_key).unwrap();
    let key = hex::decode(&vectors.issuer.key).unwrap();
    let issuer = Issuer {
        chain_id: &vectors.chain_id,
        identity: vectors.issuer.identity,
        key: &key,
    };

    let signed = delegation::sign(&content, &private_key).unwrap();
    let now = content.not_before.as_option().unwrap().clone();
    let verified = delegation::verify(&signed, &issuer, &now).unwrap();
    assert_eq!(verified.key(), content.key.as_slice());

    let authorized = verified.unrevoked(Revocation::NotRevoked, &now).unwrap();
    assert_eq!(authorized.key(), content.key.as_slice());

    let verify_again = || delegation::verify(&signed, &issuer, &now).unwrap();
    assert_eq!(
        verify_again().unrevoked(Revocation::Revoked, &now),
        Err(DelegationError::Revoked)
    );

    // Okres ważności liczy się jeszcze raz w drugim etapie: delegacja, która wygasła po
    // pierwszym, nie autoryzuje, nawet gdy nie jest odwołana.
    let later = Timestamp {
        seconds: content.not_after.as_option().unwrap().seconds,
        ..Default::default()
    };
    assert_eq!(
        verify_again().unrevoked(Revocation::NotRevoked, &later),
        Err(DelegationError::Expired)
    );
}

#[test]
fn signing_refuses_a_key_that_is_not_secp256k1() {
    let content = DelegationContent::default();
    assert!(delegation::sign(&content, &[0u8; 32]).is_err());
    assert!(delegation::sign(&content, &[1u8; 31]).is_err());
}

#[test]
fn the_vectors_come_from_the_generator() {
    let sdk = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let status = std::process::Command::new("python3")
        .args(["-B", "testdata/gen/delegation.py", "--check"])
        .current_dir(sdk)
        .status()
        .expect("python3 uruchamia generator wektorów");
    assert!(
        status.success(),
        "testdata/delegation/vectors.json różni się od generatora"
    );
}
