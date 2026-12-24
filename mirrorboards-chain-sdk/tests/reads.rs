//! Granice odczytów węzła: największa uczciwa odpowiedź każdego odczytu jest w granicy i się
//! dekoduje, a rekord więcej albo wpis pola ponad granicę to odmowa przed dekodowaniem.

use buffa::Message as _;
use buffa_types::google::protobuf::Any;
use mirrorboards_chain_sdk::chain::{
    ACCOUNT_ANSWER_RECORDS, AccountAnswer, BASE_ACCOUNT_RECORDS, BaseAccountEntry,
};
use mirrorboards_chain_sdk::proto::cosmos::auth::v1beta1::__buffa::view::QueryAccountResponseView;
use mirrorboards_chain_sdk::proto::cosmos::auth::v1beta1::{BaseAccount, QueryAccountResponse};
use mirrorboards_chain_sdk::wire::{self, Bounded, Exceeded, Refusal};

/// Rekord pola spoza każdego kształtu (pole 1000, varint 0): 3 bajty.
const UNKNOWN: [u8; 3] = [0xc0, 0x3e, 0x00];

/// Odpowiedź `honest` ma `records` rekordów i dekoduje się w granicy `B`; z rekordami dołożonymi
/// do granicy i jednym więcej jest odmową przed dekodowaniem.
fn holds<V, B>(honest: &[u8], records: usize)
where
    V: buffa::MessageView<'static>,
    B: Bounded,
{
    let most = B::BOUND.records;
    assert!(records <= most, "{records} > {most}");
    assert_eq!(wire::count(honest, &B::BOUND), Ok(records));
    wire::decode::<V, B>(honest.to_vec().into()).unwrap();
    let full = [honest, &UNKNOWN.repeat(most - records)].concat();
    assert_eq!(wire::count(&full, &B::BOUND), Ok(most));
    let over = [full.as_slice(), &UNKNOWN].concat();
    let exceeded = Exceeded::Records {
        most,
        read: most + 1,
    };
    assert_eq!(wire::count(&over, &B::BOUND), Err(exceeded));
    assert!(matches!(
        wire::decode::<V, B>(over.into()),
        Err(Refusal::Bound(refused)) if refused == exceeded
    ));
}

/// Pole `number` z treścią `payload` (rodzaj 2).
fn field(number: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tag = u64::from(number) << 3 | 2;
    let mut length = payload.len() as u64;
    for value in [&mut tag, &mut length] {
        while *value >= 0x80 {
            out.push((*value as u8) | 0x80);
            *value >>= 7;
        }
        out.push(*value as u8);
    }
    out.extend_from_slice(payload);
    out
}

#[test]
fn an_account_answer_and_its_account_have_bounds() {
    let account = BaseAccount {
        address: "mirrorboards1".repeat(4),
        pub_key: Any {
            type_url: "/cosmos.crypto.secp256k1.PubKey".to_owned(),
            value: vec![7; 35].into(),
            ..Default::default()
        }
        .into(),
        account_number: u64::MAX,
        sequence: u64::MAX,
        ..Default::default()
    }
    .encode_to_vec();
    let answer = QueryAccountResponse {
        account: Any {
            type_url: "/cosmos.auth.v1beta1.BaseAccount".to_owned(),
            value: account.clone().into(),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    }
    .encode_to_vec();
    holds::<QueryAccountResponseView<'static>, AccountAnswer>(&answer, 3);
    assert_eq!(wire::count(&account, &BaseAccountEntry::BOUND), Ok(6));
    assert_eq!(BASE_ACCOUNT_RECORDS, 12);
    assert_eq!(ACCOUNT_ANSWER_RECORDS, 6);

    // Konto i klucz konta są w odpowiedzi raz.
    let twice = [answer.clone(), field(1, &[])].concat();
    assert_eq!(
        wire::count(&twice, &AccountAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 1,
            most: 1,
            read: 4,
        })
    );
    let keys = [account.clone(), field(2, &[])].concat();
    assert_eq!(
        wire::count(&keys, &BaseAccountEntry::BOUND),
        Err(Exceeded::Entries {
            number: 2,
            most: 1,
            read: 7,
        })
    );
    let over = [account, UNKNOWN.repeat(BASE_ACCOUNT_RECORDS - 6 + 1)].concat();
    assert_eq!(
        wire::count(&over, &BaseAccountEntry::BOUND),
        Err(Exceeded::Records {
            most: BASE_ACCOUNT_RECORDS,
            read: BASE_ACCOUNT_RECORDS + 1,
        })
    );
}
