//! Transakcje i adresy na wektorach `testdata/tx/vectors.json`, które buduje i podpisuje Cosmos
//! SDK w Go (`x/auth/tx`).

use buffa::Message;
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::{
    MsgCreateIdentityRequest, MsgCreateOwnedIdentityRequest,
};
use mirrorboards_chain_sdk::{address, tx};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    address_prefix: String,
    private_key: String,
    public_key: String,
    address: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    chain_id: String,
    account_number: u64,
    sequence: u64,
    gas_limit: u64,
    timeout_height: u64,
    fee: Option<Fee>,
    type_url: String,
    message: String,
    body_bytes: String,
    auth_info_bytes: String,
    sign_doc: String,
    signature: String,
    tx: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fee {
    denom: String,
    amount: String,
    granter: Option<String>,
}

fn vectors() -> Vectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/tx/vectors.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn bytes(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

/// Wiadomość przypadku zdekodowana do swojego typu i spakowana przez `tx::message`.
fn packed(case: &Case) -> buffa_types::google::protobuf::Any {
    let value = bytes(&case.message);
    match case.type_url.as_str() {
        "/mirrorboards.identity.v1.MsgCreateIdentityRequest" => {
            tx::message(&MsgCreateIdentityRequest::decode_from_slice(&value).unwrap())
        }
        "/mirrorboards.identity.v1.MsgCreateOwnedIdentityRequest" => {
            tx::message(&MsgCreateOwnedIdentityRequest::decode_from_slice(&value).unwrap())
        }
        other => panic!("{}: no type {other}", case.name),
    }
}

#[test]
fn the_address_of_a_key_is_the_one_of_the_cosmos_sdk() {
    let vectors = vectors();

    assert_eq!(vectors.address_prefix, address::PREFIX);
    assert_eq!(
        address::of_key(&bytes(&vectors.public_key)).unwrap(),
        vectors.address
    );
}

#[test]
fn an_account_address_and_its_bytes_are_only_the_spelling_of_a_key_address() {
    use bech32::{Bech32, Bech32m, Hrp};

    let vectors = vectors();
    let prefix = address::PREFIX;
    assert!(address::is_account_with(prefix, &vectors.address));

    let (_, data) = bech32::decode(&vectors.address).unwrap();
    assert_eq!(
        address::account_bytes_with(prefix, &vectors.address).map(|bytes| bytes.to_vec()),
        Some(data.clone())
    );
    let hrp = Hrp::parse(prefix).unwrap();
    let other = Hrp::parse("akash").unwrap();
    for (text, why) in [
        (vectors.address.to_uppercase(), "upper case"),
        (
            bech32::encode::<Bech32>(other, &data).unwrap(),
            "another prefix",
        ),
        (bech32::encode::<Bech32m>(hrp, &data).unwrap(), "bech32m"),
        (bech32::encode::<Bech32>(hrp, &[0; 32]).unwrap(), "32 bytes"),
        (
            bech32::encode::<Bech32>(hrp, &data[1..]).unwrap(),
            "19 bytes",
        ),
        (
            vectors.address[..vectors.address.len() - 1].to_owned(),
            "a broken checksum",
        ),
        (String::new(), "empty"),
    ] {
        assert!(!address::is_account_with(prefix, &text), "{why}: {text}");
        assert_eq!(
            address::account_bytes_with(prefix, &text),
            None,
            "{why}: {text}"
        );
    }
    assert!(!address::is_account_with("Not A Prefix", &vectors.address));
    assert_eq!(
        address::account_bytes_with("Not A Prefix", &vectors.address),
        None
    );
}

#[test]
fn a_response_unpacks_only_from_its_own_type() {
    let request = MsgCreateIdentityRequest {
        name: "mania".to_owned(),
        ..Default::default()
    };
    let packed = tx::message(&request);
    assert_eq!(
        tx::response::<MsgCreateIdentityRequest>(&packed),
        Some(request)
    );
    assert_eq!(tx::response::<MsgCreateOwnedIdentityRequest>(&packed), None);
    let mut broken = packed.clone();
    broken.value = vec![0xff].into();
    assert_eq!(tx::response::<MsgCreateIdentityRequest>(&broken), None);
}

#[test]
fn an_address_needs_a_compressed_secp256k1_key() {
    let key = bytes(&vectors().public_key);

    assert!(address::of_key(&key[1..]).is_err());
    assert!(address::of_key(&[&[0x04], &key[1..]].concat()).is_err());
    // x = 2^256 - 1 jest większe niż p ciała, więc to nie punkt krzywej.
    assert!(address::of_key(&[&[0x02][..], &[0xff; 32]].concat()).is_err());
}

#[test]
fn transactions_are_the_bytes_of_the_cosmos_sdk() {
    let vectors = vectors();
    let public_key = bytes(&vectors.public_key);

    for case in &vectors.cases {
        let message = packed(case);
        assert_eq!(message.type_url, case.type_url, "{}", case.name);
        assert_eq!(message.value, bytes(&case.message), "{}", case.name);

        let signer = tx::Signer {
            public_key: &public_key,
            account_number: case.account_number,
            sequence: case.sequence,
        };
        let unsigned = tx::prepare(
            &case.chain_id,
            vec![message],
            signer,
            case.gas_limit,
            case.fee
                .as_ref()
                .map(|fee| tx::Payment {
                    denom: &fee.denom,
                    amount: fee.amount.parse().unwrap(),
                    granter: fee.granter.as_deref(),
                })
                .as_ref(),
            case.timeout_height,
        );
        assert_eq!(
            hex::encode(unsigned.sign_doc()),
            case.sign_doc,
            "{}",
            case.name
        );

        let signature: [u8; 64] = bytes(&case.signature).try_into().unwrap();
        assert_eq!(
            hex::encode(unsigned.clone().with_signature(&signature)),
            case.tx,
            "{}",
            case.name
        );

        let signed = unsigned.sign(&bytes(&vectors.private_key)).unwrap();
        assert_eq!(hex::encode(&signed), case.tx, "{}: signature", case.name);

        let raw =
            mirrorboards_chain_sdk::proto::cosmos::tx::v1beta1::TxRaw::decode_from_slice(&signed)
                .unwrap();
        assert_eq!(
            hex::encode(&raw.body_bytes),
            case.body_bytes,
            "{}",
            case.name
        );
        assert_eq!(
            hex::encode(&raw.auth_info_bytes),
            case.auth_info_bytes,
            "{}",
            case.name
        );
    }
}

#[test]
fn signing_refuses_a_key_that_is_not_secp256k1() {
    let vectors = vectors();
    let public_key = bytes(&vectors.public_key);
    let unsigned = tx::prepare(
        "mirrorboards-localnet",
        Vec::new(),
        tx::Signer {
            public_key: &public_key,
            account_number: 0,
            sequence: 0,
        },
        1,
        None,
        0,
    );

    assert!(unsigned.clone().sign(&[0u8; 32]).is_err());
    assert!(unsigned.sign(&[1u8; 31]).is_err());
}
