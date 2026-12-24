//! Liczenie rekordów odpowiedzi przed dekodowaniem (`wire`): rekordy całego drzewa, wystąpienia
//! pól-wiadomości i bajty, które nie są protobufem, na odpowiedzi ABCI o wpis z dowodem.

use std::cell::Cell;

use buffa::{DEFAULT_UNKNOWN_FIELD_LIMIT, DecodeContext, DecodeError, Message as _, MessageView};
use mirrorboards_chain_sdk::chain::{STORE_ANSWER_RECORDS, StoreAnswer};
use mirrorboards_chain_sdk::proof::MAX_DEPTH;
use mirrorboards_chain_sdk::proto::cosmos::base::tendermint::v1beta1::__buffa::view::{
    ABCIQueryResponseView, ProofOpView,
};
use mirrorboards_chain_sdk::proto::cosmos::base::tendermint::v1beta1::{
    ABCIQueryResponse, ProofOp, ProofOps,
};
use mirrorboards_chain_sdk::wire::{
    self, Bound, Bounded as _, Counted, Exceeded, FLAT, Field, Shape,
};

/// Najwięcej bajtów odpowiedzi węzła Mirrorboards, z którą pyta strażnik.
const MESSAGE_LIMIT: usize = 64 * 1024;

/// Uczciwa odpowiedź ABCI o wpis z dowodem: wszystkie pola i `ops` operacji z trzema polami.
fn answer(ops: usize) -> Vec<u8> {
    ABCIQueryResponse {
        code: 1,
        log: "log".to_owned(),
        info: "info".to_owned(),
        index: 2,
        key: vec![1],
        value: vec![2],
        proof_ops: ProofOps {
            ops: vec![
                ProofOp {
                    r#type: "ics23:iavl".to_owned(),
                    key: vec![1],
                    data: vec![3],
                    ..Default::default()
                };
                ops
            ],
            ..Default::default()
        }
        .into(),
        height: 3,
        codespace: "sdk".to_owned(),
        ..Default::default()
    }
    .encode_to_vec()
}

/// Odpowiedź tuż pod limitem bajtów z największą liczbą operacji: pole `proof_ops` z samymi
/// pustymi operacjami (2 bajty każda).
fn empty_ops() -> (Vec<u8>, usize) {
    // Znacznik pola 8 i trzy bajty długości.
    let ops = (MESSAGE_LIMIT - 4) / 2;
    let mut answer = vec![0x42];
    let mut length = ops * 2;
    while length >= 0x80 {
        answer.push(u8::try_from(length & 0x7f).unwrap() | 0x80);
        length >>= 7;
    }
    answer.push(u8::try_from(length).unwrap());
    answer.extend([0x0a, 0x00].repeat(ops));
    assert!(answer.len() <= MESSAGE_LIMIT);
    (answer, ops)
}

/// Bajty pamięci elementów, które dekodowanie widoku `V` z `buf` naliczyło (buffa liczy na każdy
/// element pola `repeated` jego rozmiar w pamięci, zanim go utworzy), i wynik dekodowania.
fn charged<'a, V: MessageView<'a>>(buf: &'a [u8]) -> (usize, Result<(), DecodeError>) {
    let unknown = Cell::new(DEFAULT_UNKNOWN_FIELD_LIMIT);
    let elements = Cell::new(usize::MAX);
    let decoded = V::decode_view_with_ctx(
        buf,
        DecodeContext::new(buffa::RECURSION_LIMIT, &unknown).with_element_memory(&elements),
    );
    (usize::MAX - elements.get(), decoded.map(|_| ()))
}

#[test]
fn an_honest_answer_counts_every_record_and_decodes() {
    let honest = answer(MAX_DEPTH);
    let records = 9 + MAX_DEPTH * 4;
    assert!(records <= STORE_ANSWER_RECORDS);
    assert_eq!(wire::count(&honest, &StoreAnswer::BOUND), Ok(records));
    assert_eq!(
        charged::<Counted<ABCIQueryResponseView<'_>, StoreAnswer>>(&honest),
        (MAX_DEPTH * size_of::<ProofOpView<'_>>(), Ok(()))
    );
}

#[test]
fn one_operation_past_the_bound_stops_the_count_at_it() {
    assert_eq!(
        wire::count(&answer(MAX_DEPTH + 1), &StoreAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 1,
            most: MAX_DEPTH,
            // Osiem pól przed `proof_ops`, samo pole i operacje z trzema polami.
            read: 6 + 1 + MAX_DEPTH * 4 + 1,
        })
    );
}

/// Odpowiedź tuż pod limitem bajtów z samymi pustymi operacjami: dekodowanie bez liczenia tworzy
/// każdą z nich, a liczenie odmawia na pierwszej ponad granicę i nie tworzy żadnej.
#[test]
fn an_answer_of_empty_operations_is_refused_before_any_is_made() {
    let (empty, ops) = empty_ops();
    assert_eq!(
        wire::count(&empty, &StoreAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 1,
            most: MAX_DEPTH,
            read: 1 + MAX_DEPTH + 1,
        })
    );
    assert_eq!(
        charged::<ABCIQueryResponseView<'_>>(&empty),
        (ops * size_of::<ProofOpView<'_>>(), Ok(()))
    );
    assert_eq!(
        charged::<Counted<ABCIQueryResponseView<'_>, StoreAnswer>>(&empty),
        (0, Err(DecodeError::Custom(wire::OVER_BOUND)))
    );
    assert_eq!(
        Counted::<ABCIQueryResponseView<'_>, StoreAnswer>::decode_view(&empty).err(),
        Some(DecodeError::Custom(wire::OVER_BOUND))
    );
}

/// Nieznane pola też są rekordami: po dekodowaniu każde jest osobnym polem w pamięci.
#[test]
fn unknown_fields_count_against_the_records() {
    let unknown = [0x78, 0x00].repeat(STORE_ANSWER_RECORDS + 1);
    assert_eq!(
        wire::count(&unknown, &StoreAnswer::BOUND),
        Err(Exceeded::Records {
            most: STORE_ANSWER_RECORDS,
            read: STORE_ANSWER_RECORDS + 1,
        })
    );
    assert_eq!(
        wire::count(&unknown[2..], &StoreAnswer::BOUND),
        Ok(STORE_ANSWER_RECORDS)
    );
}

/// Rekordy liczą się w całym drzewie, także w polach-wiadomościach.
#[test]
fn the_records_of_nested_messages_count_too() {
    const INNER: Shape = Shape::new(&[]);
    const OUTER: Shape = Shape::new(&[Field {
        number: 1,
        most: 2,
        shape: &INNER,
    }]);
    let bound = Bound {
        shape: &OUTER,
        records: 4,
    };
    // Dwa wpisy pola 1, każdy z jednym polem: cztery rekordy.
    let two = [0x0a, 0x02, 0x08, 0x01, 0x0a, 0x02, 0x08, 0x01];
    assert_eq!(wire::count(&two, &bound), Ok(4));
    // Trzecie pole w drugim wpisie to piąty rekord.
    let more = [0x0a, 0x02, 0x08, 0x01, 0x0a, 0x04, 0x08, 0x01, 0x10, 0x01];
    assert_eq!(
        wire::count(&more, &bound),
        Err(Exceeded::Records { most: 4, read: 5 })
    );
}

#[test]
fn bytes_that_are_not_protobuf_are_refused() {
    let bound = Bound {
        shape: &FLAT,
        records: 16,
    };
    for (bytes, read) in [
        // Pole 0.
        (vec![0x00, 0x00], 1),
        // Grupa.
        (vec![0x0b, 0x0c], 1),
        // Rodzaj 6.
        (vec![0x0e], 1),
        // Varint urwany i za długi.
        (vec![0x08, 0x80], 1),
        (
            vec![
                0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
            ],
            1,
        ),
        // Długość ponad bajty i liczby stałe urwane.
        (vec![0x08, 0x01, 0x12, 0x02, 0x00], 2),
        (vec![0x09, 0, 0, 0, 0, 0, 0, 0], 1),
        (vec![0x0d, 0, 0, 0], 1),
        // Numer pola ponad 32 bity.
        (vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x01], 1),
    ] {
        assert_eq!(
            wire::count(&bytes, &bound),
            Err(Exceeded::Malformed { read }),
            "{bytes:02x?}"
        );
    }
    // Te same rodzaje w całości przechodzą.
    let whole = [
        0x08, 0x01, 0x12, 0x01, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0x0d, 0, 0, 0, 0,
    ];
    assert_eq!(wire::count(&whole, &bound), Ok(4));
}

#[test]
#[should_panic(expected = "a shape of too many fields")]
fn a_shape_holds_at_most_its_fields() {
    let fields: &'static [Field] = Box::leak(
        (1..=u32::try_from(wire::MOST_FIELDS).unwrap() + 1)
            .map(|number| Field {
                number,
                most: 1,
                shape: &FLAT,
            })
            .collect(),
    );
    let _ = Shape::new(fields);
}
