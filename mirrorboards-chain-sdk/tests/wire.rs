//! Granica odpowiedzi (`wire`): rekordy całego drzewa, wpisy pól każdego rodzaju i bajty, które
//! nie są protobufem, sprawdzane przed dekodowaniem, na odpowiedzi ABCI o wpis z dowodem.

use buffa::Message as _;
use buffa::bytes::Bytes;
use mirrorboards_chain_sdk::chain::{STORE_ANSWER_RECORDS, StoreAnswer};
use mirrorboards_chain_sdk::proof::MAX_DEPTH;
use mirrorboards_chain_sdk::proto::cosmos::base::tendermint::v1beta1::__buffa::view::ABCIQueryResponseView;
use mirrorboards_chain_sdk::proto::cosmos::base::tendermint::v1beta1::{
    ABCIQueryResponse, ProofOp, ProofOps,
};
use mirrorboards_chain_sdk::wire::{
    self, Bound, Bounded as _, Exceeded, FLAT, Field, Kind, Refusal, Shape, Width,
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

/// Odpowiedź w limicie bajtów z największą liczbą operacji: pole `proof_ops` z samymi pustymi
/// operacjami.
fn empty_ops() -> Vec<u8> {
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
    answer
}

/// Odpowiedź `bytes` przez granicę odpowiedzi ABCI: wpis albo odmowa.
fn decoded(bytes: Vec<u8>) -> Result<ABCIQueryResponse, Refusal> {
    wire::decode::<ABCIQueryResponseView<'static>, StoreAnswer>(Bytes::from(bytes))
        .map(|view| view.to_owned_message())
}

#[test]
fn an_honest_answer_counts_every_record_and_decodes() {
    let honest = answer(MAX_DEPTH);
    let records = 9 + MAX_DEPTH * 4;
    assert!(records <= STORE_ANSWER_RECORDS);
    assert_eq!(wire::count(&honest, &StoreAnswer::BOUND), Ok(records));
    let answer = decoded(honest).unwrap();
    assert_eq!(answer.proof_ops.ops.len(), MAX_DEPTH);
}

#[test]
fn one_operation_past_the_bound_stops_the_count_at_it() {
    assert_eq!(
        wire::count(&answer(MAX_DEPTH + 1), &StoreAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 1,
            most: MAX_DEPTH,
            // Sześć pól przed `proof_ops`, samo pole i operacje z trzema polami.
            read: 6 + 1 + MAX_DEPTH * 4 + 1,
        })
    );
}

/// Dowód (`proof_ops`, pole 8) jest w odpowiedzi najwyżej raz.
#[test]
fn the_proof_comes_at_most_once() {
    assert_eq!(wire::count(&[0x42, 0x00], &StoreAnswer::BOUND), Ok(1));
    assert_eq!(
        wire::count(&[0x42, 0x00, 0x42, 0x00], &StoreAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 8,
            most: 1,
            read: 2,
        })
    );
}

/// Odpowiedź w limicie bajtów z największą liczbą operacji odpada na pierwszej operacji ponad
/// granicę, przed dekodowaniem.
#[test]
fn an_answer_of_the_most_operations_is_refused_at_the_first_past_the_bound() {
    let exceeded = Exceeded::Entries {
        number: 1,
        most: MAX_DEPTH,
        read: 1 + MAX_DEPTH + 1,
    };
    assert_eq!(
        wire::count(&empty_ops(), &StoreAnswer::BOUND),
        Err(exceeded)
    );
    assert!(matches!(decoded(empty_ops()), Err(Refusal::Bound(refused)) if refused == exceeded));
}

/// Nieznane pola też są rekordami.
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
        kind: Kind::Message(&INNER),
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
                kind: Kind::Bytes,
            })
            .collect(),
    );
    let _ = Shape::new(fields);
}

/// Napisy i liczby `repeated`: wpisem jest każde wystąpienie napisu i każda liczba, także w
/// spakowanym rekordzie, a każda liczba jest też rekordem.
#[test]
fn every_string_and_every_number_is_an_entry() {
    const SHAPE: Shape = Shape::new(&[
        Field {
            number: 1,
            most: 2,
            kind: Kind::Bytes,
        },
        Field {
            number: 2,
            most: 3,
            kind: Kind::Numbers(Width::Varint),
        },
        Field {
            number: 3,
            most: 2,
            kind: Kind::Numbers(Width::Fixed32),
        },
        Field {
            number: 4,
            most: 1,
            kind: Kind::Numbers(Width::Fixed64),
        },
    ]);
    let bound = Bound {
        shape: &SHAPE,
        records: 16,
    };
    // Dwa napisy, trzy varinty (dwa spakowane, jeden nie), dwie liczby 4-bajtowe i jedna
    // 8-bajtowa, obie spakowane.
    let full = [
        vec![0x0a, 0x00, 0x0a, 0x01, 0x61],
        vec![0x12, 0x03, 0x01, 0x80, 0x01, 0x10, 0x05],
        vec![0x1a, 0x08, 1, 0, 0, 0, 2, 0, 0, 0],
        vec![0x22, 0x08, 1, 0, 0, 0, 0, 0, 0, 0],
    ]
    .concat();
    assert_eq!(wire::count(&full, &bound), Ok(8));
    for (more, number, most, read) in [
        (vec![0x0a, 0x00], 1, 2, 9),
        (vec![0x10, 0x07], 2, 3, 9),
        (vec![0x12, 0x01, 0x07], 2, 3, 9),
        (vec![0x1d, 3, 0, 0, 0], 3, 2, 9),
        (vec![0x21, 0, 0, 0, 0, 0, 0, 0, 0], 4, 1, 9),
    ] {
        assert_eq!(
            wire::count(&[full.clone(), more.clone()].concat(), &bound),
            Err(Exceeded::Entries { number, most, read }),
            "{more:02x?}"
        );
    }
    // Spakowane liczby liczą się też jako rekordy.
    let records = Bound {
        shape: &SHAPE,
        records: 2,
    };
    assert_eq!(
        wire::count(&[0x12, 0x03, 0x01, 0x02, 0x03], &records),
        Err(Exceeded::Records { most: 2, read: 3 })
    );
    // Rodzaj na drucie inny niż rodzaj pola i spakowane liczby urwane.
    for (bytes, read) in [
        (vec![0x08, 0x01], 1),
        (vec![0x15, 0, 0, 0, 0], 1),
        (vec![0x1a, 0x03, 1, 0, 0], 1),
        (vec![0x22, 0x04, 1, 0, 0, 0], 1),
        (vec![0x12, 0x02, 0x01, 0x80], 2),
    ] {
        assert_eq!(
            wire::count(&bytes, &bound),
            Err(Exceeded::Malformed { read }),
            "{bytes:02x?}"
        );
    }
}

/// Widok-sonda: zapisuje, że ktoś go zdekodował.
mod probe {
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Czy sonda została zdekodowana.
    pub static DECODED: AtomicBool = AtomicBool::new(false);

    #[derive(Debug, Default)]
    pub struct Probe<'a>(core::marker::PhantomData<&'a ()>);

    impl<'a> buffa::MessageView<'a> for Probe<'a> {
        type Owned = buffa_types::google::protobuf::Empty;

        fn decode_view(_: &'a [u8]) -> Result<Self, buffa::DecodeError> {
            DECODED.store(true, Ordering::SeqCst);
            Ok(Self::default())
        }

        fn decode_view_with_ctx(
            _: &'a [u8],
            _: buffa::DecodeContext<'_>,
        ) -> Result<Self, buffa::DecodeError> {
            DECODED.store(true, Ordering::SeqCst);
            Ok(Self::default())
        }

        fn merge_view_field(
            &mut self,
            _: buffa::encoding::Tag,
            cur: &'a [u8],
            _: &'a [u8],
            _: buffa::DecodeContext<'_>,
        ) -> Result<&'a [u8], buffa::DecodeError> {
            DECODED.store(true, Ordering::SeqCst);
            Ok(cur)
        }

        fn to_owned_message(&self) -> Result<Self::Owned, buffa::DecodeError> {
            Ok(Self::Owned::default())
        }
    }

    /// Czy sonda została zdekodowana od ostatniego pytania.
    pub fn decoded() -> bool {
        DECODED.swap(false, Ordering::SeqCst)
    }
}

/// Transport, który na każde żądanie odpowiada bajtami `0` w protokole Connect.
#[derive(Clone)]
struct Answering(Bytes);

impl connectrpc::client::ClientTransport for Answering {
    type ResponseBody = connectrpc::client::ClientBody;
    type Error = std::io::Error;

    fn send(
        &self,
        _: connectrpc::http::Request<connectrpc::client::ClientBody>,
    ) -> connectrpc::client::BoxFuture<
        'static,
        Result<connectrpc::http::Response<Self::ResponseBody>, Self::Error>,
    > {
        let body = self.0.clone();
        Box::pin(async move {
            Ok(connectrpc::http::Response::builder()
                .status(200)
                .header("content-type", "application/proto")
                .body(connectrpc::client::full_body(body))
                .unwrap())
        })
    }
}

/// Odpowiedź `bytes` przez [`wire::call`] z transportem [`Answering`] i konfiguracją `config`.
async fn called(bytes: Vec<u8>, config: &connectrpc::client::ClientConfig) -> Result<(), Refusal> {
    use mirrorboards_chain_sdk::proto::cosmos::base::tendermint::v1beta1::{
        ABCIQueryRequest, SERVICE_ABCI_QUERY_SPEC,
    };
    wire::call::<_, _, probe::Probe<'static>, StoreAnswer>(
        &Answering(Bytes::from(bytes)),
        config,
        SERVICE_ABCI_QUERY_SPEC.with_origin(connectrpc::SpecOrigin::Client),
        ABCIQueryRequest::default(),
        connectrpc::client::CallOptions::default(),
    )
    .await
    .map(|_| ())
}

/// Odpowiedź ponad granicę jest odmową, zanim cokolwiek ją zdekoduje: przez [`wire::decode`]
/// i przez [`wire::call`]; odpowiedź w granicy dekoduje się raz.
#[tokio::test]
async fn an_answer_over_its_bound_is_never_decoded() {
    let config = connectrpc::client::ClientConfig::new("http://node".parse().unwrap())
        .with_protocol(connectrpc::Protocol::Connect);
    let over = answer(MAX_DEPTH + 1);
    let within = answer(MAX_DEPTH);
    let _ = probe::decoded();

    assert!(matches!(
        wire::decode::<probe::Probe<'static>, StoreAnswer>(Bytes::from(over.clone())),
        Err(Refusal::Bound(Exceeded::Entries { number: 1, .. }))
    ));
    assert!(!probe::decoded());
    assert!(matches!(
        called(over, &config).await,
        Err(Refusal::Bound(Exceeded::Entries { number: 1, .. }))
    ));
    assert!(!probe::decoded());

    wire::decode::<probe::Probe<'static>, StoreAnswer>(Bytes::from(within.clone())).unwrap();
    assert!(probe::decoded());
    called(within.clone(), &config).await.unwrap();
    assert!(probe::decoded());

    // Odczyt z granicą bierze tylko kodowanie proto.
    let json = config.with_codec_format(connectrpc::CodecFormat::Json);
    assert!(matches!(
        called(within, &json).await,
        Err(Refusal::Call(error)) if error.code == connectrpc::ErrorCode::Unimplemented
    ));
    assert!(!probe::decoded());
}
