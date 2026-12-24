//! Granice odczytów węzła: największa uczciwa odpowiedź każdego odczytu jest w granicy i się
//! dekoduje, a rekord więcej albo wpis pola ponad granicę to odmowa przed dekodowaniem.

use buffa::Message as _;
use buffa_types::google::protobuf::Any;
use connectrpc::client::{BoxFuture, ClientBody, ClientConfig, ClientTransport, full_body};
use mirrorboards_chain_sdk::chain::{
    ACCOUNT_ANSWER_RECORDS, AccountAnswer, BASE_ACCOUNT_RECORDS, BaseAccountEntry, BroadcastAnswer,
    Chain, ChainError, IDENTITY_ANSWER_RECORDS, INSTALLATION_ANSWER_RECORDS, IdentityAnswer,
    InstallationAnswer, LISTED_RECORDS, MESSAGE_LIMIT, Node, NodeInfoAnswer,
    PAGE_OF_INSTALLATIONS_RECORDS, PageOfInstallations, REVOCATION_ANSWER_RECORDS,
    RevocationAnswer, SimulateAnswer, TX_SIG_LIMIT, Transactions, TxAnswer, TxData,
};
use mirrorboards_chain_sdk::proto::cosmos::auth::v1beta1::__buffa::view::QueryAccountResponseView;
use mirrorboards_chain_sdk::proto::cosmos::auth::v1beta1::{BaseAccount, QueryAccountResponse};
use mirrorboards_chain_sdk::proto::cosmos::base::abci::v1beta1::{
    ABCIMessageLog, Attribute, GasInfo, Result as Execution, StringEvent, TxMsgData, TxResponse,
};
use mirrorboards_chain_sdk::proto::cosmos::base::query::v1beta1::PageResponse;
use mirrorboards_chain_sdk::proto::cosmos::base::tendermint::v1beta1::__buffa::view::GetNodeInfoResponseView;
use mirrorboards_chain_sdk::proto::cosmos::base::tendermint::v1beta1::{
    GetNodeInfoResponse, Module, VersionInfo,
};
use mirrorboards_chain_sdk::proto::cosmos::base::v1beta1::Coin;
use mirrorboards_chain_sdk::proto::cosmos::base::v1beta1::DecCoin;
use mirrorboards_chain_sdk::proto::cosmos::tx::v1beta1::__buffa::view::{
    BroadcastTxResponseView, GetTxResponseView, SimulateResponseView,
};
use mirrorboards_chain_sdk::proto::cosmos::tx::v1beta1::{
    AuthInfo, BroadcastTxResponse, Fee, GetTxResponse, ModeInfo, SignerInfo, SimulateResponse, Tx,
    TxBody, mode_info,
};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::__buffa::view::{
    QueryIdentityByNameResponseView, QueryIdentityResponseView, QueryRevocationResponseView,
};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::{
    Identity, PublicService, QueryIdentityResponse, QueryRevocationResponse, Service,
};
use mirrorboards_chain_sdk::proto::mirrorboards::installation::v1::__buffa::view::{
    QueryInstallationResponseView, QueryInstallationsResponseView,
};
use mirrorboards_chain_sdk::proto::mirrorboards::installation::v1::{
    Installation, QueryInstallationResponse, QueryInstallationsResponse,
};
use mirrorboards_chain_sdk::proto::tendermint::abci::{Event, EventAttribute};
use mirrorboards_chain_sdk::proto::tendermint::p2p::{
    DefaultNodeInfo, DefaultNodeInfoOther, ProtocolVersion,
};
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

/// Zdarzenie Cosmos SDK o przelewie: typ i trzy atrybuty z adresami i kwotą, każdy z indeksem.
fn transfer() -> Event {
    let attribute = |key: &str, value: &str| EventAttribute {
        key: key.to_owned(),
        value: value.to_owned(),
        index: true,
        ..Default::default()
    };
    Event {
        r#type: "transfer".to_owned(),
        attributes: vec![
            attribute("recipient", &format!("mirrorboards1{}", "q".repeat(38))),
            attribute("sender", &format!("mirrorboards1{}", "p".repeat(38))),
            attribute("amount", "1000umb"),
        ],
        ..Default::default()
    }
}

/// Rekordy zdarzenia [`transfer`]: wpis, typ i po 4 rekordy na atrybut.
const TRANSFER_RECORDS: usize = 2 + 3 * 4;

/// Wynik wykonania z `events` zdarzeniami [`transfer`] i jedną odpowiedzią wiadomości.
fn execution(events: usize) -> Execution {
    Execution {
        data: vec![1; 8],
        log: "ok".to_owned(),
        events: vec![transfer(); events],
        msg_responses: vec![Any {
            type_url: "/mirrorboards.identity.v1.MsgCreateIdentityResponse".to_owned(),
            value: vec![8, 1].into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// Rekordy wyniku [`execution`] bez zdarzeń: dane, dziennik i odpowiedź z dwoma polami.
const EXECUTION_RECORDS: usize = 2 + 3;

#[test]
fn a_simulation_answer_has_a_bound() {
    let simulation = |events: usize| {
        SimulateResponse {
            gas_info: GasInfo {
                gas_wanted: u64::MAX,
                gas_used: u64::MAX,
                ..Default::default()
            }
            .into(),
            result: execution(events).into(),
            ..Default::default()
        }
        .encode_to_vec()
    };
    // Największa uczciwa odpowiedź: zdarzenia przelewu do limitu bajtów.
    let one = simulation(1).len() - simulation(0).len();
    let events = (MESSAGE_LIMIT - simulation(0).len()) / one;
    let honest = simulation(events);
    assert!(honest.len() <= MESSAGE_LIMIT);
    let records = 3 + 1 + EXECUTION_RECORDS + events * TRANSFER_RECORDS;
    assert!(honest.len() > records * 8, "{records}");
    assert!(records <= LISTED_RECORDS / 2, "{records}");
    holds::<SimulateResponseView<'static>, SimulateAnswer>(&honest, records);
}

/// Wynik transakcji z `events` zdarzeniami [`transfer`], tyloma samymi zdarzeniami w dzienniku
/// jednej wiadomości i transakcją `tx`.
fn tx_response(events: usize, tx: Option<Any>) -> TxResponse {
    let logged = StringEvent {
        r#type: "transfer".to_owned(),
        attributes: vec![
            Attribute {
                key: "amount".to_owned(),
                value: "1000umb".to_owned(),
                ..Default::default()
            };
            3
        ],
        ..Default::default()
    };
    TxResponse {
        height: i64::MAX,
        txhash: "A".repeat(64),
        codespace: "identity".to_owned(),
        code: u32::MAX,
        data: "0A".repeat(16),
        raw_log: "ok".to_owned(),
        logs: vec![ABCIMessageLog {
            msg_index: 1,
            log: "ok".to_owned(),
            events: vec![logged; events],
            ..Default::default()
        }],
        info: "ok".to_owned(),
        gas_wanted: i64::MAX,
        gas_used: i64::MAX,
        tx: tx.into(),
        timestamp: "2026-12-24T12:00:00Z".to_owned(),
        events: vec![transfer(); events],
        ..Default::default()
    }
}

/// Rekordy wyniku [`tx_response`] bez zdarzeń i bez transakcji: 10 pól, dziennik i jego 2 pola.
const TX_RESPONSE_RECORDS: usize = 10 + 1 + 2;

/// Rekordy zdarzenia w dzienniku z [`tx_response`]: wpis, typ i po 3 rekordy na atrybut.
const LOGGED_RECORDS: usize = 2 + 3 * 3;

#[test]
fn a_broadcast_answer_has_a_bound() {
    let broadcast = |events: usize| {
        BroadcastTxResponse {
            tx_response: tx_response(events, None).into(),
            ..Default::default()
        }
        .encode_to_vec()
    };
    let one = broadcast(1).len() - broadcast(0).len();
    let events = (MESSAGE_LIMIT - broadcast(0).len()) / one;
    let honest = broadcast(events);
    assert!(honest.len() <= MESSAGE_LIMIT);
    let records = 1 + TX_RESPONSE_RECORDS + events * (TRANSFER_RECORDS + LOGGED_RECORDS);
    assert!(honest.len() > records * 8, "{records}");
    assert!(records <= LISTED_RECORDS / 2, "{records}");
    holds::<BroadcastTxResponseView<'static>, BroadcastAnswer>(&honest, records);

    // Transakcja jest w wyniku raz.
    let twice = field(1, &[field(11, &[]), field(11, &[])].concat());
    assert_eq!(
        wire::count(&twice, &BroadcastAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 11,
            most: 1,
            read: 3,
        })
    );
}

/// Transakcja z wiadomością, opłatą i [`TX_SIG_LIMIT`] podpisującymi z podpisami.
fn tx() -> Tx {
    let any = |type_url: &str, value: Vec<u8>| Any {
        type_url: type_url.to_owned(),
        value: value.into(),
        ..Default::default()
    };
    Tx {
        body: TxBody {
            messages: vec![any(
                "/mirrorboards.identity.v1.MsgCreateIdentity",
                vec![7; 120],
            )],
            memo: "x".to_owned(),
            timeout_height: u64::MAX,
            ..Default::default()
        }
        .into(),
        auth_info: AuthInfo {
            signer_infos: vec![
                SignerInfo {
                    public_key: any("/cosmos.crypto.secp256k1.PubKey", vec![7; 35]).into(),
                    mode_info: ModeInfo {
                        sum: mode_info::Single::default().into(),
                        ..Default::default()
                    }
                    .into(),
                    sequence: u64::MAX,
                    ..Default::default()
                };
                TX_SIG_LIMIT
            ],
            fee: Fee {
                amount: vec![Coin {
                    denom: "umb".to_owned(),
                    amount: "1000".to_owned(),
                    ..Default::default()
                }],
                gas_limit: u64::MAX,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
        .into(),
        signatures: vec![vec![7; 64]; TX_SIG_LIMIT],
        ..Default::default()
    }
}

#[test]
fn a_transaction_answer_and_its_data_have_bounds() {
    let tx = tx();
    let bytes = tx.encode_to_vec();
    let answer = |events: usize| {
        GetTxResponse {
            tx: tx.clone().into(),
            tx_response: tx_response(
                events,
                Some(Any {
                    type_url: "/cosmos.tx.v1beta1.Tx".to_owned(),
                    value: bytes.clone().into(),
                    ..Default::default()
                }),
            )
            .into(),
            ..Default::default()
        }
        .encode_to_vec()
    };
    let one = answer(1).len() - answer(0).len();
    let events = (MESSAGE_LIMIT - answer(0).len()) / one;
    let honest = answer(events);
    assert!(honest.len() <= MESSAGE_LIMIT);
    let records = wire::count(&honest, &TxAnswer::BOUND).unwrap();
    assert!(honest.len() > records * 8, "{records}");
    assert!(records <= LISTED_RECORDS / 2, "{records}");
    holds::<GetTxResponseView<'static>, TxAnswer>(&honest, records);

    // Podpisujących i podpisów najwyżej `TX_SIG_LIMIT`, wielopodpis jednego poziomu.
    let signer = field(1, &field(2, &field(1, &[])));
    let multi = |inner: &[u8]| field(1, &field(2, &field(2, &field(2, inner))));
    for (more, number, most) in [
        (field(2, &signer.repeat(TX_SIG_LIMIT + 1)), 1, TX_SIG_LIMIT),
        (field(3, &[]).repeat(TX_SIG_LIMIT + 1), 3, TX_SIG_LIMIT),
        (field(2, &multi(&field(2, &[]))), 2, 0),
    ] {
        assert!(
            matches!(
                wire::count(&field(1, &more), &TxAnswer::BOUND),
                Err(Exceeded::Entries { number: n, most: m, .. }) if n == number && m == most
            ),
            "{number}"
        );
    }
    assert!(
        wire::count(
            &field(1, &field(2, &multi(&field(1, &[])))),
            &TxAnswer::BOUND
        )
        .is_ok()
    );

    // Dane wiadomości: odpowiedzi do granicy przechodzą, rekord więcej nie.
    let data = TxMsgData {
        msg_responses: vec![Any::default(); LISTED_RECORDS],
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(wire::count(&data, &TxData::BOUND), Ok(LISTED_RECORDS));
    let over = [data, field(2, &[])].concat();
    assert_eq!(
        wire::count(&over, &TxData::BOUND),
        Err(Exceeded::Records {
            most: LISTED_RECORDS,
            read: LISTED_RECORDS + 1,
        })
    );
}

#[test]
fn an_identity_answer_has_a_bound() {
    let answer = QueryIdentityResponse {
        identity: Identity {
            number: u64::MAX,
            name: "n".repeat(64),
            owner: u64::MAX,
            key: vec![7; 33],
            service: Service {
                entry: PublicService {
                    installation: "aura-1".to_owned(),
                    r#type: "kbs".to_owned(),
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(IDENTITY_ANSWER_RECORDS, 18);
    holds::<QueryIdentityResponseView<'static>, IdentityAnswer>(&answer, 9);
    holds::<QueryIdentityByNameResponseView<'static>, IdentityAnswer>(&answer, 9);

    // Wpisu zapieczętowanego łańcuch nie przyjmuje.
    let sealed = field(1, &field(5, &field(2, &[])));
    assert_eq!(
        wire::count(&sealed, &IdentityAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 2,
            most: 0,
            read: 3,
        })
    );
}

#[test]
fn a_revocation_answer_has_a_bound() {
    let answer = QueryRevocationResponse {
        revoked: true,
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(REVOCATION_ANSWER_RECORDS, 2);
    holds::<QueryRevocationResponseView<'static>, RevocationAnswer>(&answer, 1);
}

/// Instalacja z wszystkimi polami.
fn installation() -> Installation {
    Installation {
        chain_id: "aura-1".to_owned(),
        aura: format!("aura1{}", "q".repeat(58)),
        fee_granter: format!("mirrorboards1{}", "q".repeat(38)),
        gas_price: DecCoin {
            denom: "uaura".to_owned(),
            amount: "0.025".to_owned(),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    }
}

#[test]
fn an_installation_answer_has_a_bound() {
    let answer = QueryInstallationResponse {
        installation: installation().into(),
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(INSTALLATION_ANSWER_RECORDS, 14);
    holds::<QueryInstallationResponseView<'static>, InstallationAnswer>(&answer, 7);

    // Cena gazu jest w instalacji raz.
    let twice = field(1, &[field(4, &[]), field(4, &[])].concat());
    assert_eq!(
        wire::count(&twice, &InstallationAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 4,
            most: 1,
            read: 3,
        })
    );
}

#[test]
fn a_page_of_installations_has_a_bound() {
    let page = |installations: usize| {
        QueryInstallationsResponse {
            installations: vec![installation(); installations],
            pagination: PageResponse {
                next_key: vec![7; 64],
                total: u64::MAX,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
        .encode_to_vec()
    };
    let honest = page(100);
    assert!(honest.len() <= MESSAGE_LIMIT);
    assert_eq!(PAGE_OF_INSTALLATIONS_RECORDS, 1406);
    holds::<QueryInstallationsResponseView<'static>, PageOfInstallations>(&honest, 703);
    assert!(matches!(
        wire::count(&page(101), &PageOfInstallations::BOUND),
        Err(Exceeded::Entries {
            number: 1,
            most: 100,
            ..
        })
    ));
}

#[test]
fn a_node_info_answer_has_a_bound() {
    let answer = |modules: usize| {
        GetNodeInfoResponse {
            default_node_info: DefaultNodeInfo {
                protocol_version: ProtocolVersion {
                    p2p: 9,
                    block: 11,
                    app: 1,
                    ..Default::default()
                }
                .into(),
                default_node_id: "a".repeat(40),
                listen_addr: "tcp://0.0.0.0:26656".to_owned(),
                network: "mirrorboards-1".to_owned(),
                version: "0.38.17".to_owned(),
                channels: vec![0x40, 0x20, 0x21, 0x22, 0x23, 0x30, 0x38, 0x60, 0x61, 0x00],
                moniker: "node".to_owned(),
                other: DefaultNodeInfoOther {
                    tx_index: "on".to_owned(),
                    rpc_address: "tcp://0.0.0.0:26657".to_owned(),
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            }
            .into(),
            application_version: VersionInfo {
                name: "mirrorboards".to_owned(),
                app_name: "mirrorboards-node".to_owned(),
                version: "0.1.0".to_owned(),
                git_commit: "a".repeat(40),
                build_tags: "netgo".to_owned(),
                go_version: "go version go1.25.5 linux/amd64".to_owned(),
                build_deps: vec![
                    Module {
                        path: "github.com/cosmos/cosmos-sdk".to_owned(),
                        version: "v0.53.4".to_owned(),
                        sum: format!("h1:{}=", "a".repeat(43)),
                        ..Default::default()
                    };
                    modules
                ],
                cosmos_sdk_version: "v0.53.4".to_owned(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
        .encode_to_vec()
    };
    // Największa uczciwa odpowiedź: moduły kompilacji do limitu bajtów.
    let one = answer(1).len() - answer(0).len();
    let modules = (MESSAGE_LIMIT - answer(0).len()) / one;
    let honest = answer(modules);
    assert!(honest.len() <= MESSAGE_LIMIT);
    let records = wire::count(&honest, &NodeInfoAnswer::BOUND).unwrap();
    assert!(honest.len() > records * 8, "{records}");
    assert!(records <= LISTED_RECORDS / 2, "{records}");
    holds::<GetNodeInfoResponseView<'static>, NodeInfoAnswer>(&honest, records);
}

/// Transport, który na każde żądanie odpowiada bajtami `0` w protokole Connect.
#[derive(Clone)]
struct Answering(Vec<u8>);

impl ClientTransport for Answering {
    type ResponseBody = ClientBody;
    type Error = std::io::Error;

    fn send(
        &self,
        _: connectrpc::http::Request<ClientBody>,
    ) -> BoxFuture<'static, Result<connectrpc::http::Response<ClientBody>, Self::Error>> {
        let body = self.0.clone();
        Box::pin(async move {
            Ok(connectrpc::http::Response::builder()
                .status(200)
                .header("content-type", "application/proto")
                .header("x-cosmos-block-height", "42")
                .body(full_body(body.into()))
                .unwrap())
        })
    }
}

fn answering(answer: Vec<u8>) -> (Answering, ClientConfig) {
    let config = ClientConfig::new("http://node:9090".parse().unwrap());
    (Answering(answer), config)
}

/// Każdy odczyt klienta ma swoją granicę: odpowiedź z rekordem ponad nią to nazwana odmowa.
#[tokio::test]
async fn every_read_refuses_an_answer_over_its_bound() {
    fn refused<T: std::fmt::Debug>(read: &str, answer: Result<T, ChainError>, most: usize) {
        let expected = Exceeded::Records {
            most,
            read: most + 1,
        };
        match answer {
            Err(ChainError::Bound(exceeded)) if exceeded == expected => {}
            other => panic!("{read}: {other:?}"),
        }
    }
    let over = |most: usize| answering(UNKNOWN.repeat(most + 1));
    let chain = |most| {
        let (transport, config) = over(most);
        Chain::new(transport, config)
    };
    let transactions = |most| {
        let (transport, config) = over(most);
        Transactions::new(transport, config)
    };
    let hash = "00".repeat(32);

    // Granice bez kształtu do policzenia w teście: liczby wprost.
    assert_eq!((LISTED_RECORDS, TX_SIG_LIMIT), (16_384, 7));

    let most = ACCOUNT_ANSWER_RECORDS;
    refused("account", chain(most).account("a").await, most);
    let most = IDENTITY_ANSWER_RECORDS;
    refused("number", chain(most).identity_by_number(7).await, most);
    refused("name", chain(most).identity("a").await, most);
    let most = REVOCATION_ANSWER_RECORDS;
    refused(
        "revocation",
        chain(most).revocation(7, &[2; 33]).await,
        most,
    );
    let most = INSTALLATION_ANSWER_RECORDS;
    refused("installation", chain(most).installation("a").await, most);
    let most = PAGE_OF_INSTALLATIONS_RECORDS;
    refused("installations", chain(most).installations().await, most);
    let most = LISTED_RECORDS;
    refused("simulate", transactions(most).simulate(vec![1]).await, most);
    refused(
        "broadcast",
        transactions(most).broadcast(vec![1]).await,
        most,
    );
    refused("included", transactions(most).included(&hash).await, most);
    let (transport, config) = over(most);
    refused("node", Node::new(transport, config).chain_id().await, most);

    // Bajty w odpowiedzi, które klient dekoduje osobno, mają własną granicę.
    let most = BASE_ACCOUNT_RECORDS;
    let account = QueryAccountResponse {
        account: Any {
            type_url: "/cosmos.auth.v1beta1.BaseAccount".to_owned(),
            value: UNKNOWN.repeat(most + 1).into(),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    };
    let (transport, config) = answering(account.encode_to_vec());
    let answer = Transactions::new(transport, config).account("a").await;
    refused("base account", answer, most);

    let most = LISTED_RECORDS;
    let included = GetTxResponse {
        tx_response: TxResponse {
            height: 7,
            txhash: mirrorboards_chain_sdk::tx::hash(b"tx"),
            data: hex::encode(UNKNOWN.repeat(most + 1)),
            tx: Any {
                type_url: "/cosmos.tx.v1beta1.Tx".to_owned(),
                value: b"tx".to_vec().into(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    };
    let (transport, config) = answering(included.encode_to_vec());
    let hash = mirrorboards_chain_sdk::tx::hash(b"tx");
    let answer = Transactions::new(transport, config).included(&hash).await;
    refused("transaction data", answer, most);
}
