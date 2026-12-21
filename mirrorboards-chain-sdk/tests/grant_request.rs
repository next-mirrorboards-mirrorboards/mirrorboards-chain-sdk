//! Prośby o grant opłat aury na wektorach `testdata/grant_request/vectors.json` z niezależnego
//! generatora.

use mirrorboards_chain_sdk::delegation::Issuer;
use mirrorboards_chain_sdk::grant_request::{self, GrantRequestError};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    identity_domain: String,
    account_domain: String,
    lifetime_seconds: i64,
    clock_skew_seconds: i64,
    mirrorboards_chain_id: String,
    aura_chain_id: String,
    issuer: VectorIssuer,
    signing: Signing,
    cases: Vec<Case>,
    claims: Vec<Claim>,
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
    identity_private_key: String,
    account_private_key: String,
    account: String,
    account_key: String,
    issued_at: i64,
    content: String,
    request: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    now: i64,
    request: String,
    result: Outcome,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, untagged)]
enum Outcome {
    Accepted {
        identity: u64,
        aura_chain_id: String,
        account: String,
        account_key: String,
        issued_at: i64,
        not_after: i64,
        hash: String,
    },
    Refused {
        error: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    name: String,
    request: String,
    #[serde(default)]
    identity: Option<u64>,
    #[serde(default)]
    error: Option<String>,
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/grant_request/vectors.json"
    );
    let data = std::fs::read(path).expect("wektory prośby o grant");
    let vectors: Vectors =
        serde_json::from_slice(&data).expect("wektory prośby o grant w ścisłym kształcie");
    assert!(!vectors.cases.is_empty(), "wektory prośby o grant są puste");
    vectors
}

fn error_name(error: GrantRequestError) -> &'static str {
    match error {
        GrantRequestError::Decode => "decode",
        GrantRequestError::IdentitySignature => "identity_signature",
        GrantRequestError::ChainId => "chain_id",
        GrantRequestError::Identity => "identity",
        GrantRequestError::AuraChainId => "aura_chain_id",
        GrantRequestError::Key => "key",
        GrantRequestError::Account => "account",
        GrantRequestError::AccountSignature => "account_signature",
        GrantRequestError::Window => "window",
        GrantRequestError::NotYetValid => "not_yet_valid",
        GrantRequestError::Expired => "expired",
    }
}

#[test]
fn the_vectors_use_the_constants_of_the_sdk() {
    let vectors = vectors();
    assert_eq!(
        vectors.identity_domain.as_bytes(),
        grant_request::IDENTITY_DOMAIN
    );
    assert_eq!(
        vectors.account_domain.as_bytes(),
        grant_request::ACCOUNT_DOMAIN
    );
    assert_eq!(vectors.lifetime_seconds, grant_request::LIFETIME_SECONDS);
    assert_eq!(
        vectors.clock_skew_seconds,
        grant_request::CLOCK_SKEW_SECONDS
    );
}

#[test]
fn grant_requests_follow_the_vectors() {
    let vectors = vectors();
    let key = hex::decode(&vectors.issuer.key).unwrap();
    let issuer = Issuer {
        chain_id: &vectors.mirrorboards_chain_id,
        identity: vectors.issuer.identity,
        key: &key,
    };

    for case in &vectors.cases {
        let bytes = hex::decode(&case.request).unwrap();
        let got = grant_request::verify(&bytes, &issuer, &vectors.aura_chain_id, case.now);
        match &case.result {
            Outcome::Accepted {
                identity,
                aura_chain_id,
                account,
                account_key,
                issued_at,
                not_after,
                hash,
            } => {
                let verified =
                    got.unwrap_or_else(|error| panic!("{}: refused with {error}", case.name));
                assert_eq!(verified.identity(), *identity, "{}", case.name);
                assert_eq!(verified.aura_chain_id(), aura_chain_id, "{}", case.name);
                assert_eq!(verified.account(), account, "{}", case.name);
                assert_eq!(
                    hex::encode(verified.account_key()),
                    *account_key,
                    "{}",
                    case.name
                );
                assert_eq!(verified.issued_at(), *issued_at, "{}", case.name);
                assert_eq!(verified.not_after(), *not_after, "{}", case.name);
                assert_eq!(hex::encode(verified.hash()), *hash, "{}", case.name);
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
        let got = grant_request::claimed_identity(&hex::decode(&claim.request).unwrap());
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
    let signing = &vectors.signing;

    let content = grant_request::content(
        &vectors.mirrorboards_chain_id,
        vectors.issuer.identity,
        &vectors.aura_chain_id,
        &signing.account,
        &hex::decode(&signing.account_key).unwrap(),
        signing.issued_at,
    );
    assert_eq!(hex::encode(&content), signing.content);

    let identity_signature = grant_request::identity_signature(
        &content,
        &hex::decode(&signing.identity_private_key).unwrap(),
    )
    .unwrap();
    let account_signature = grant_request::account_signature(
        &content,
        &hex::decode(&signing.account_private_key).unwrap(),
    )
    .unwrap();
    let request = grant_request::envelope(content, identity_signature, account_signature);
    assert_eq!(hex::encode(&request), signing.request);

    let key = hex::decode(&vectors.issuer.key).unwrap();
    let issuer = Issuer {
        chain_id: &vectors.mirrorboards_chain_id,
        identity: vectors.issuer.identity,
        key: &key,
    };
    let verified =
        grant_request::verify(&request, &issuer, &vectors.aura_chain_id, signing.issued_at)
            .unwrap();
    assert_eq!(
        verified.not_after(),
        signing.issued_at + grant_request::LIFETIME_SECONDS
    );
}

#[test]
fn signing_refuses_a_key_that_is_not_secp256k1() {
    assert!(grant_request::identity_signature(b"", &[0u8; 32]).is_err());
    assert!(grant_request::identity_signature(b"", &[1u8; 31]).is_err());
    assert!(grant_request::account_signature(b"", &[0u8; 32]).is_err());
    assert!(grant_request::account_signature(b"", &[1u8; 33]).is_err());
}

#[test]
fn the_vectors_come_from_the_generator() {
    let sdk = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let status = std::process::Command::new("python3")
        .args(["-B", "testdata/gen/grant_request.py", "--check"])
        .current_dir(sdk)
        .status()
        .expect("python3 uruchamia generator wektorów");
    assert!(
        status.success(),
        "testdata/grant_request/vectors.json różni się od generatora"
    );
}
