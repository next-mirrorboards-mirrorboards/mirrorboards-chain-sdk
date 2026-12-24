//! Rozmowa z węzłem przez gRPC Cosmos SDK: klienci connectrpc nad dowolnym transportem
//! (protokół gRPC natywnie, gRPC-Web w przeglądarce). Odczyt konta, tożsamości i odwołań
//! delegacji, odczyt wpisu magazynu z dowodem ([`Node`]), konta, symulacja, wysłanie
//! transakcji i sprawdzenie, czy weszła do bloku ([`Transactions`]); `Node` i `Transactions` są te
//! same dla węzła aury. Czekanie między
//! sprawdzeniami należy do wołającego, bo zegar zależy od środowiska.

use buffa::Message;
use buffa_types::google::protobuf::Any;
use connectrpc::client::{CallOptions, ClientConfig, ClientTransport};
use connectrpc::{ConnectError, ErrorCode};

use crate::delegation::Revocation;
use crate::proof::{self, Op, Proven};
use crate::proto::cosmos::auth::v1beta1::{
    __buffa::view::QueryAccountResponseView, BaseAccount, QUERY_ACCOUNT_SPEC, QueryAccountRequest,
};
use crate::proto::cosmos::base::abci::v1beta1::{TxMsgData, TxResponse};
use crate::proto::cosmos::base::query::v1beta1::PageRequest;
use crate::proto::cosmos::base::tendermint::v1beta1::{
    __buffa::view::{ABCIQueryResponseView, GetNodeInfoResponseView},
    ABCIQueryRequest, ABCIQueryResponse, GetNodeInfoRequest, SERVICE_ABCI_QUERY_SPEC,
    SERVICE_GET_NODE_INFO_SPEC,
};
use crate::proto::cosmos::tx::v1beta1::{
    __buffa::view::{BroadcastTxResponseView, GetTxResponseView, SimulateResponseView},
    BroadcastMode, BroadcastTxRequest, GetTxRequest, SERVICE_BROADCAST_TX_SPEC,
    SERVICE_GET_TX_SPEC, SERVICE_SIMULATE_SPEC, SimulateRequest,
};
use crate::proto::mirrorboards::identity::v1::{
    __buffa::view::{
        QueryIdentityByNameResponseView, QueryIdentityResponseView, QueryRevocationResponseView,
    },
    Identity, QUERY_IDENTITY_BY_NAME_SPEC, QUERY_IDENTITY_SPEC, QUERY_REVOCATION_SPEC,
    QueryIdentityByNameRequest, QueryIdentityRequest, QueryRevocationRequest,
};
use crate::proto::mirrorboards::installation::v1::{
    __buffa::view::{QueryInstallationResponseView, QueryInstallationsResponseView},
    Installation, QUERY_INSTALLATION_SPEC, QUERY_INSTALLATIONS_SPEC, QueryInstallationRequest,
    QueryInstallationsRequest,
};
use crate::wire::{self, Bound, Bounded, Exceeded, FLAT, Field, Kind, Refusal, Shape};

/// Klient węzła łańcucha Mirrorboards.
pub struct Chain<T> {
    node: Node<T>,
    transactions: Transactions<T>,
    transport: T,
    config: ClientConfig,
}

/// Konta i transakcje łańcucha Cosmos SDK: odczyt konta, symulacja, wysłanie i sprawdzenie,
/// czy transakcja weszła do bloku. Te same usługi `cosmos.auth.v1beta1` i `cosmos.tx.v1beta1`
/// w węźle Mirrorboards i w węźle aury.
pub struct Transactions<T> {
    transport: T,
    config: ClientConfig,
}

impl<T> std::fmt::Debug for Transactions<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transactions").finish_non_exhaustive()
    }
}

/// Zapytania ABCI węzła łańcucha Cosmos SDK o wpisy magazynu, z dowodem i bez: ta sama usługa
/// `cosmos.base.tendermint.v1beta1` w węźle Mirrorboards i w węźle aury. Odpowiedź o wpis ma
/// granicę [`StoreAnswer`], sprawdzaną przed dekodowaniem.
pub struct Node<T> {
    transport: T,
    config: ClientConfig,
}

/// Pola z granicą odpowiedzi ABCI: `proof_ops` (pole 8) raz, a w nim najwyżej
/// [`proof::MAX_DEPTH`] operacji (pole 1).
const STORE_ANSWER: Shape = Shape::new(&[Field {
    number: 8,
    most: 1,
    kind: Kind::Message(&PROOF_OPS),
}]);

/// Pola z granicą `ProofOps`: operacje.
const PROOF_OPS: Shape = Shape::new(&[Field {
    number: 1,
    most: proof::MAX_DEPTH,
    kind: Kind::Message(&FLAT),
}]);

/// Najwięcej rekordów odpowiedzi ABCI o wpis: odpowiedź ma 9 pól i po 4 rekordy na każdą
/// z najwyżej [`proof::MAX_DEPTH`] operacji (wpis w `ProofOps` i trzy pola); granica to dwa
/// razy tyle.
pub const STORE_ANSWER_RECORDS: usize = 2 * (9 + proof::MAX_DEPTH * 4);

/// Granica odpowiedzi ABCI o wpis magazynu ([`Node::proven`], [`Node::latest`]).
#[derive(Debug)]
pub struct StoreAnswer;

impl Bounded for StoreAnswer {
    const BOUND: Bound = Bound {
        shape: &STORE_ANSWER,
        records: STORE_ANSWER_RECORDS,
    };
}

/// Pola z granicą odpowiedzi o konto: konto (`Any`, pole 1) raz.
const ACCOUNT_ANSWER: Shape = Shape::new(&[Field {
    number: 1,
    most: 1,
    kind: Kind::Message(&FLAT),
}]);

/// Najwięcej rekordów odpowiedzi o konto: odpowiedź ma 1 pole, a `Any` 2; granica to dwa razy
/// tyle.
pub const ACCOUNT_ANSWER_RECORDS: usize = 2 * (1 + 2);

/// Granica odpowiedzi o konto ([`Transactions::account`]).
#[derive(Debug)]
pub struct AccountAnswer;

impl Bounded for AccountAnswer {
    const BOUND: Bound = Bound {
        shape: &ACCOUNT_ANSWER,
        records: ACCOUNT_ANSWER_RECORDS,
    };
}

/// Pola z granicą `BaseAccount`: klucz publiczny (`Any`, pole 2) raz.
const BASE_ACCOUNT: Shape = Shape::new(&[Field {
    number: 2,
    most: 1,
    kind: Kind::Message(&FLAT),
}]);

/// Najwięcej rekordów `BaseAccount`: konto ma 4 pola, a klucz w `Any` 2; granica to dwa razy
/// tyle.
pub const BASE_ACCOUNT_RECORDS: usize = 2 * (4 + 2);

/// Granica `BaseAccount` z odpowiedzi o konto, sprawdzana przed jego dekodowaniem.
#[derive(Debug)]
pub struct BaseAccountEntry;

impl Bounded for BaseAccountEntry {
    const BOUND: Bound = Bound {
        shape: &BASE_ACCOUNT,
        records: BASE_ACCOUNT_RECORDS,
    };
}

/// Najwięcej rekordów odpowiedzi z listami, których protokół nie ogranicza (zdarzenia i ich
/// atrybuty, odpowiedzi i wiadomości transakcji, monety, moduły wersji węzła): jeden rekord na
/// 4 bajty [`MESSAGE_LIMIT`]. Rekord uczciwej odpowiedzi to znacznik, długość i treść, a nazwy,
/// adresy i kwoty zdarzeń Cosmos SDK mają po kilka do kilkudziesięciu bajtów, więc ma ona średnio
/// ponad 8 bajtów na rekord (odpowiedź z samych zdarzeń przelewu: 12); granica to dwa razy tyle
/// rekordów. Tyle wpisów ma też najwyżej każda z tych list.
pub const LISTED_RECORDS: usize = MESSAGE_LIMIT / 4;

/// Pola z granicą zdarzenia (`tendermint.abci.Event`): atrybuty (pole 2).
const EVENT: Shape = Shape::new(&[Field {
    number: 2,
    most: LISTED_RECORDS,
    kind: Kind::Message(&FLAT),
}]);

/// Pola z granicą wyniku wykonania (`cosmos.base.abci.v1beta1.Result`): zdarzenia (pole 3)
/// i odpowiedzi wiadomości (`Any`, pole 4).
const EXECUTION: Shape = Shape::new(&[
    Field {
        number: 3,
        most: LISTED_RECORDS,
        kind: Kind::Message(&EVENT),
    },
    Field {
        number: 4,
        most: LISTED_RECORDS,
        kind: Kind::Message(&FLAT),
    },
]);

/// Pola z granicą odpowiedzi symulacji: gaz (pole 1) i wynik (pole 2), każde raz.
const SIMULATE_ANSWER: Shape = Shape::new(&[
    Field {
        number: 1,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 2,
        most: 1,
        kind: Kind::Message(&EXECUTION),
    },
]);

/// Granica odpowiedzi symulacji ([`Transactions::simulate`]): [`LISTED_RECORDS`].
#[derive(Debug)]
pub struct SimulateAnswer;

impl Bounded for SimulateAnswer {
    const BOUND: Bound = Bound {
        shape: &SIMULATE_ANSWER,
        records: LISTED_RECORDS,
    };
}

/// Pola z granicą zdarzenia w dzienniku wiadomości (`StringEvent`): atrybuty (pole 2).
const STRING_EVENT: Shape = Shape::new(&[Field {
    number: 2,
    most: LISTED_RECORDS,
    kind: Kind::Message(&FLAT),
}]);

/// Pola z granicą dziennika wiadomości (`ABCIMessageLog`): zdarzenia (pole 3).
const MESSAGE_LOG: Shape = Shape::new(&[Field {
    number: 3,
    most: LISTED_RECORDS,
    kind: Kind::Message(&STRING_EVENT),
}]);

/// Pola z granicą wyniku transakcji (`TxResponse`): dzienniki wiadomości (pole 7), transakcja
/// (`Any`, pole 11) raz i zdarzenia (pole 13).
const TX_RESPONSE: Shape = Shape::new(&[
    Field {
        number: 7,
        most: LISTED_RECORDS,
        kind: Kind::Message(&MESSAGE_LOG),
    },
    Field {
        number: 11,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 13,
        most: LISTED_RECORDS,
        kind: Kind::Message(&EVENT),
    },
]);

/// Pola z granicą odpowiedzi na wysłanie transakcji: wynik (pole 1) raz.
const BROADCAST_ANSWER: Shape = Shape::new(&[Field {
    number: 1,
    most: 1,
    kind: Kind::Message(&TX_RESPONSE),
}]);

/// Granica odpowiedzi na wysłanie transakcji ([`Transactions::broadcast`]): [`LISTED_RECORDS`].
#[derive(Debug)]
pub struct BroadcastAnswer;

impl Bounded for BroadcastAnswer {
    const BOUND: Bound = Bound {
        shape: &BROADCAST_ANSWER,
        records: LISTED_RECORDS,
    };
}

/// Najwięcej podpisów transakcji: domyślny `TxSigLimit` modułu `auth` Cosmos SDK, granica kluczy
/// podpisujących jednej transakcji, także kluczy w wielopodpisie. To parametr łańcucha, więc po jego
/// podniesieniu trzeba podnieść i tę stałą. Wielopodpis w wielopodpisie klient odrzuca.
pub const TX_SIG_LIMIT: usize = 7;

/// Pola z granicą treści transakcji (`TxBody`): wiadomości (`Any`, pole 1), termin (pole 5) raz
/// i opcje rozszerzeń (`Any`, pola 1023 i 2047).
const TX_BODY: Shape = Shape::new(&[
    Field {
        number: 1,
        most: LISTED_RECORDS,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 5,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 1023,
        most: LISTED_RECORDS,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 2047,
        most: LISTED_RECORDS,
        kind: Kind::Message(&FLAT),
    },
]);

/// Pola z granicą monet opłaty (`Fee`) i napiwku (`Tip`): monety (pole 1).
const COINS: Shape = Shape::new(&[Field {
    number: 1,
    most: LISTED_RECORDS,
    kind: Kind::Message(&FLAT),
}]);

/// Pola z granicą trybu podpisu w wielopodpisie (`ModeInfo`): pojedynczy (pole 1) raz;
/// wielopodpis zagnieżdżony (pole 2) nie.
const LEAF_MODE: Shape = Shape::new(&[
    Field {
        number: 1,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 2,
        most: 0,
        kind: Kind::Message(&FLAT),
    },
]);

/// Pola z granicą wielopodpisu (`ModeInfo.Multi`): mapa bitów (pole 1) raz i tryby kluczy
/// (pole 2), najwyżej [`TX_SIG_LIMIT`].
const MULTI_MODE: Shape = Shape::new(&[
    Field {
        number: 1,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 2,
        most: TX_SIG_LIMIT,
        kind: Kind::Message(&LEAF_MODE),
    },
]);

/// Pola z granicą trybu podpisu (`ModeInfo`): pojedynczy (pole 1) albo wielopodpis jednego
/// poziomu (pole 2), każde raz.
const MODE: Shape = Shape::new(&[
    Field {
        number: 1,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 2,
        most: 1,
        kind: Kind::Message(&MULTI_MODE),
    },
]);

/// Pola z granicą podpisującego (`SignerInfo`): klucz (`Any`, pole 1) i tryb (pole 2), każde
/// raz.
const SIGNER: Shape = Shape::new(&[
    Field {
        number: 1,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 2,
        most: 1,
        kind: Kind::Message(&MODE),
    },
]);

/// Pola z granicą danych podpisu (`AuthInfo`): podpisujący (pole 1), najwyżej [`TX_SIG_LIMIT`],
/// opłata (pole 2) i napiwek (pole 3), każde raz.
const AUTH_INFO: Shape = Shape::new(&[
    Field {
        number: 1,
        most: TX_SIG_LIMIT,
        kind: Kind::Message(&SIGNER),
    },
    Field {
        number: 2,
        most: 1,
        kind: Kind::Message(&COINS),
    },
    Field {
        number: 3,
        most: 1,
        kind: Kind::Message(&COINS),
    },
]);

/// Pola z granicą transakcji (`Tx`): treść (pole 1) i dane podpisu (pole 2), każde raz,
/// i podpisy (pole 3), najwyżej [`TX_SIG_LIMIT`].
const TX: Shape = Shape::new(&[
    Field {
        number: 1,
        most: 1,
        kind: Kind::Message(&TX_BODY),
    },
    Field {
        number: 2,
        most: 1,
        kind: Kind::Message(&AUTH_INFO),
    },
    Field {
        number: 3,
        most: TX_SIG_LIMIT,
        kind: Kind::Bytes,
    },
]);

/// Pola z granicą odpowiedzi o transakcję: transakcja (pole 1) i jej wynik (pole 2), każde raz.
const TX_ANSWER: Shape = Shape::new(&[
    Field {
        number: 1,
        most: 1,
        kind: Kind::Message(&TX),
    },
    Field {
        number: 2,
        most: 1,
        kind: Kind::Message(&TX_RESPONSE),
    },
]);

/// Granica odpowiedzi o transakcję ([`Transactions::included`]): [`LISTED_RECORDS`].
#[derive(Debug)]
pub struct TxAnswer;

impl Bounded for TxAnswer {
    const BOUND: Bound = Bound {
        shape: &TX_ANSWER,
        records: LISTED_RECORDS,
    };
}

/// Pola z granicą danych wiadomości transakcji (`TxMsgData`): dane (pole 1) i odpowiedzi
/// (`Any`, pole 2).
const TX_DATA: Shape = Shape::new(&[
    Field {
        number: 1,
        most: LISTED_RECORDS,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 2,
        most: LISTED_RECORDS,
        kind: Kind::Message(&FLAT),
    },
]);

/// Granica danych wiadomości z wyniku transakcji, sprawdzana przed ich dekodowaniem
/// ([`Transactions::included`]): [`LISTED_RECORDS`].
#[derive(Debug)]
pub struct TxData;

impl Bounded for TxData {
    const BOUND: Bound = Bound {
        shape: &TX_DATA,
        records: LISTED_RECORDS,
    };
}

/// Pola z granicą wpisu usługi (`Service`): wpis jawny (pole 1) raz; zapieczętowanego (pole 2)
/// łańcuch nie przyjmuje (`ValidateService` modułu `identity`).
const SERVICE: Shape = Shape::new(&[
    Field {
        number: 1,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 2,
        most: 0,
        kind: Kind::Message(&FLAT),
    },
]);

/// Pola z granicą tożsamości (`Identity`): wpis usługi (pole 5) raz.
const IDENTITY: Shape = Shape::new(&[Field {
    number: 5,
    most: 1,
    kind: Kind::Message(&SERVICE),
}]);

/// Pola z granicą odpowiedzi o tożsamość, po numerze i po nazwie: tożsamość (pole 1) raz.
const IDENTITY_ANSWER: Shape = Shape::new(&[Field {
    number: 1,
    most: 1,
    kind: Kind::Message(&IDENTITY),
}]);

/// Najwięcej rekordów odpowiedzi o tożsamość: odpowiedź ma 1 pole, tożsamość 5, wpis usługi 1,
/// a wpis jawny 2; granica to dwa razy tyle.
pub const IDENTITY_ANSWER_RECORDS: usize = 2 * (1 + 5 + 1 + 2);

/// Granica odpowiedzi o tożsamość ([`Chain::identity`], [`Chain::identity_by_number`]).
#[derive(Debug)]
pub struct IdentityAnswer;

impl Bounded for IdentityAnswer {
    const BOUND: Bound = Bound {
        shape: &IDENTITY_ANSWER,
        records: IDENTITY_ANSWER_RECORDS,
    };
}

/// Najwięcej rekordów odpowiedzi o odwołanie delegacji: odpowiedź ma 1 pole; granica to dwa razy
/// tyle.
pub const REVOCATION_ANSWER_RECORDS: usize = 2;

/// Granica odpowiedzi o odwołanie delegacji ([`Chain::revocation`]).
#[derive(Debug)]
pub struct RevocationAnswer;

impl Bounded for RevocationAnswer {
    const BOUND: Bound = Bound {
        shape: &FLAT,
        records: REVOCATION_ANSWER_RECORDS,
    };
}

/// Pola z granicą instalacji (`Installation`): cena gazu (`DecCoin`, pole 4) raz.
const INSTALLATION: Shape = Shape::new(&[Field {
    number: 4,
    most: 1,
    kind: Kind::Message(&FLAT),
}]);

/// Rekordy instalacji z jej wpisem: wpis, 4 pola instalacji i 2 pola ceny gazu.
const INSTALLATION_RECORDS: usize = 1 + 4 + 2;

/// Pola z granicą odpowiedzi o instalację: instalacja (pole 1) raz.
const INSTALLATION_ANSWER: Shape = Shape::new(&[Field {
    number: 1,
    most: 1,
    kind: Kind::Message(&INSTALLATION),
}]);

/// Najwięcej rekordów odpowiedzi o instalację: instalacja z wpisem; granica to dwa razy tyle.
pub const INSTALLATION_ANSWER_RECORDS: usize = 2 * INSTALLATION_RECORDS;

/// Granica odpowiedzi o instalację ([`Chain::installation`]).
#[derive(Debug)]
pub struct InstallationAnswer;

impl Bounded for InstallationAnswer {
    const BOUND: Bound = Bound {
        shape: &INSTALLATION_ANSWER,
        records: INSTALLATION_ANSWER_RECORDS,
    };
}

/// Pola z granicą strony spisu instalacji: najwyżej [`INSTALLATIONS_PER_PAGE`] instalacji
/// (pole 1) i raz strona (pole 2).
const PAGE_OF_INSTALLATIONS: Shape = Shape::new(&[
    Field {
        number: 1,
        most: MOST_INSTALLATIONS,
        kind: Kind::Message(&INSTALLATION),
    },
    Field {
        number: 2,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
]);

/// [`INSTALLATIONS_PER_PAGE`] jako `usize`.
#[allow(clippy::cast_possible_truncation)]
const MOST_INSTALLATIONS: usize = INSTALLATIONS_PER_PAGE as usize;

/// Najwięcej rekordów strony spisu instalacji: najwyżej [`INSTALLATIONS_PER_PAGE`] instalacji
/// z wpisami i 3 rekordy strony; granica to dwa razy tyle.
pub const PAGE_OF_INSTALLATIONS_RECORDS: usize =
    2 * (MOST_INSTALLATIONS * INSTALLATION_RECORDS + 3);

/// Granica strony spisu instalacji ([`Chain::installations`]).
#[derive(Debug)]
pub struct PageOfInstallations;

impl Bounded for PageOfInstallations {
    const BOUND: Bound = Bound {
        shape: &PAGE_OF_INSTALLATIONS,
        records: PAGE_OF_INSTALLATIONS_RECORDS,
    };
}

/// Pola z granicą opisu węzła CometBFT (`DefaultNodeInfo`): wersja protokołu (pole 1) i reszta
/// (pole 8), każde raz.
const NODE_INFO: Shape = Shape::new(&[
    Field {
        number: 1,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 8,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
]);

/// Pola z granicą wersji aplikacji (`VersionInfo`): moduły kompilacji (pole 7).
const VERSION: Shape = Shape::new(&[Field {
    number: 7,
    most: LISTED_RECORDS,
    kind: Kind::Message(&FLAT),
}]);

/// Pola z granicą odpowiedzi o węzeł: opis węzła (pole 1) i wersja aplikacji (pole 2), każde
/// raz.
const NODE_INFO_ANSWER: Shape = Shape::new(&[
    Field {
        number: 1,
        most: 1,
        kind: Kind::Message(&NODE_INFO),
    },
    Field {
        number: 2,
        most: 1,
        kind: Kind::Message(&VERSION),
    },
]);

/// Granica odpowiedzi o węzeł ([`Node::chain_id`]): [`LISTED_RECORDS`], bo modułów kompilacji
/// protokół nie ogranicza.
#[derive(Debug)]
pub struct NodeInfoAnswer;

impl Bounded for NodeInfoAnswer {
    const BOUND: Bound = Bound {
        shape: &NODE_INFO_ANSWER,
        records: LISTED_RECORDS,
    };
}

/// Wywołanie unarne `spec` przez transport `transport` z odpowiedzią w granicy `B` ([`wire::call`]).
async fn read<T, Req, V, B>(
    transport: &T,
    config: &ClientConfig,
    spec: connectrpc::Spec,
    request: Req,
) -> Result<wire::Answer<V>, Refusal>
where
    T: ClientTransport,
    <T::ResponseBody as http_body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    Req: buffa::Message + connectrpc::codec::JsonSerialize,
    V: buffa::MessageView<'static> + Send,
    V::Owned: buffa::Message + connectrpc::codec::JsonDeserialize,
    B: Bounded,
{
    wire::call::<T, Req, V, B>(
        transport,
        config,
        spec.with_origin(connectrpc::SpecOrigin::Client),
        request,
        CallOptions::default(),
    )
    .await
}

impl<T> std::fmt::Debug for Node<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node").finish_non_exhaustive()
    }
}

impl<T> std::fmt::Debug for Chain<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chain").finish_non_exhaustive()
    }
}

/// Konto klucza: numer i sekwencja do podpisu oraz wysokość stanu, na której węzeł je przeczytał.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Account {
    /// Numer konta.
    pub number: u64,
    /// Sekwencja konta.
    pub sequence: u64,
    /// Wysokość stanu z nagłówka [`BLOCK_HEIGHT_HEADER`], bez dowodu: podstawa `timeout_height`
    /// transakcji ([`crate::tx::prepare`]). Zawyżona wydłuża ważność transakcji, więc granica
    /// obowiązuje dopiero z wysokością sprawdzoną lekkim klientem (FW-296).
    pub height: u64,
}

/// Nagłówek odpowiedzi gRPC Cosmos SDK z wysokością stanu, na której węzeł odpowiedział.
pub const BLOCK_HEIGHT_HEADER: &str = "x-cosmos-block-height";

/// Wpis magazynu na najnowszej wysokości, bez dowodu, z wysokością stanu, z której pochodzi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Latest {
    /// Wysokość stanu.
    pub height: i64,
    /// Wartość wpisu; pusta, gdy klucza nie ma.
    pub value: Vec<u8>,
}

/// Transakcja w bloku.
#[derive(Debug, Clone, PartialEq)]
pub struct Included {
    /// Wysokość bloku.
    pub height: i64,
    /// Odpowiedzi wiadomości, w kolejności wiadomości.
    pub responses: Vec<Any>,
}

/// Błąd rozmowy z węzłem.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// Wywołanie gRPC nie przeszło.
    #[error("the node call failed: {0}")]
    Call(#[from] ConnectError),
    /// Łańcuch odrzucił transakcję: przy sprawdzeniu albo w bloku.
    #[error("the chain refused the transaction: {codespace} {code}: {log}")]
    Refused {
        /// Przestrzeń kodów modułu.
        codespace: String,
        /// Kod błędu w przestrzeni.
        code: u32,
        /// Opis błędu.
        log: String,
    },
    /// Odpowiedź węzła nie ma oczekiwanego kształtu.
    #[error("the node gave an answer that cannot be read: {0}")]
    Unreadable(&'static str),
    /// Odpowiedź węzła poza granicą swojego odczytu ([`wire`]).
    #[error("the node gave an answer over the bound of its read: {0}")]
    Bound(Exceeded),
}

impl From<Refusal> for ChainError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Call(error) => Self::Call(error),
            Refusal::Bound(exceeded) => Self::Bound(exceeded),
            Refusal::Decode(_) => Self::Unreadable("an answer that cannot be decoded"),
        }
    }
}

impl<T> Chain<T>
where
    T: ClientTransport + Clone,
    <T::ResponseBody as http_body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Klient nad transportem `transport` z konfiguracją `config` (adres i protokół).
    pub fn new(transport: T, config: ClientConfig) -> Self {
        Self {
            node: Node::new(transport.clone(), config.clone()),
            transactions: Transactions::new(transport.clone(), config.clone()),
            transport,
            config,
        }
    }

    /// Konto adresu albo `None`, gdy go nie ma.
    pub async fn account(&self, address: &str) -> Result<Option<Account>, ChainError> {
        self.transactions.account(address).await
    }

    /// Tożsamość o numerze `number` albo `None`, gdy jej nie ma.
    pub async fn identity_by_number(&self, number: u64) -> Result<Option<Identity>, ChainError> {
        let request = QueryIdentityRequest {
            number,
            ..Default::default()
        };
        match read::<_, _, QueryIdentityResponseView<'static>, IdentityAnswer>(
            &self.transport,
            &self.config,
            QUERY_IDENTITY_SPEC,
            request,
        )
        .await
        {
            Ok(answer) => Ok(answer.view.to_owned_message().identity.into_option()),
            Err(Refusal::Call(error)) if error.code == ErrorCode::NotFound => Ok(None),
            Err(refusal) => Err(refusal.into()),
        }
    }

    /// Tożsamość o pełnej nazwie `name` albo `None`, gdy jej nie ma.
    pub async fn identity(&self, name: &str) -> Result<Option<Identity>, ChainError> {
        let request = QueryIdentityByNameRequest {
            name: name.to_owned(),
            ..Default::default()
        };
        match read::<_, _, QueryIdentityByNameResponseView<'static>, IdentityAnswer>(
            &self.transport,
            &self.config,
            QUERY_IDENTITY_BY_NAME_SPEC,
            request,
        )
        .await
        {
            Ok(answer) => Ok(answer.view.to_owned_message().identity.into_option()),
            Err(Refusal::Call(error)) if error.code == ErrorCode::NotFound => Ok(None),
            Err(refusal) => Err(refusal.into()),
        }
    }

    /// Stan delegacji klucza `key` wystawionej przez tożsamość o numerze `identity`: drugi etap
    /// sprawdzania delegacji ([`crate::delegation::VerifiedDelegation::unrevoked`]).
    pub async fn revocation(&self, identity: u64, key: &[u8]) -> Result<Revocation, ChainError> {
        let request = QueryRevocationRequest {
            identity,
            key: key.to_vec(),
            ..Default::default()
        };
        let response = read::<_, _, QueryRevocationResponseView<'static>, RevocationAnswer>(
            &self.transport,
            &self.config,
            QUERY_REVOCATION_SPEC,
            request,
        )
        .await?
        .view
        .to_owned_message();

        Ok(if response.revoked {
            Revocation::Revoked
        } else {
            Revocation::NotRevoked
        })
    }

    /// Instalacja Aury o chain-id `chain_id` ze spisu (FW-13) albo `None`, gdy jej tam nie ma.
    pub async fn installation(&self, chain_id: &str) -> Result<Option<Installation>, ChainError> {
        let request = QueryInstallationRequest {
            chain_id: chain_id.to_owned(),
            ..Default::default()
        };
        match read::<_, _, QueryInstallationResponseView<'static>, InstallationAnswer>(
            &self.transport,
            &self.config,
            QUERY_INSTALLATION_SPEC,
            request,
        )
        .await
        {
            Ok(answer) => Ok(answer.view.to_owned_message().installation.into_option()),
            Err(Refusal::Call(error)) if error.code == ErrorCode::NotFound => Ok(None),
            Err(refusal) => Err(refusal.into()),
        }
    }

    /// Wszystkie instalacje spisu (FW-13), rosnąco po chain-id, strona po stronie.
    pub async fn installations(&self) -> Result<Vec<Installation>, ChainError> {
        let mut installations = Vec::new();
        let mut key = Vec::new();
        for _ in 0..MAX_INSTALLATION_PAGES {
            let request = QueryInstallationsRequest {
                pagination: PageRequest {
                    key: key.clone(),
                    limit: INSTALLATIONS_PER_PAGE,
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            };
            let response =
                read::<_, _, QueryInstallationsResponseView<'static>, PageOfInstallations>(
                    &self.transport,
                    &self.config,
                    QUERY_INSTALLATIONS_SPEC,
                    request,
                )
                .await?
                .view
                .to_owned_message();
            installations.extend(response.installations);
            key = response
                .pagination
                .into_option()
                .map(|page| page.next_key)
                .unwrap_or_default();
            if key.is_empty() {
                return Ok(installations);
            }
        }
        Err(ChainError::Unreadable(
            "an installation list longer than the most pages a client reads",
        ))
    }

    /// Wpis pod kluczem `key` magazynu `store` na wysokości `height`, z dowodem ([`Node::proven`]).
    pub async fn proven(&self, store: &str, key: &[u8], height: i64) -> Result<Proven, ChainError> {
        self.node.proven(store, key, height).await
    }

    /// Wpis pod kluczem `key` magazynu `store` na najnowszej wysokości węzła ([`Node::latest`]).
    pub async fn latest(&self, store: &str, key: &[u8]) -> Result<Latest, ChainError> {
        self.node.latest(store, key).await
    }

    /// Wysyła bajty transakcji i zwraca jej skrót, gdy przeszła sprawdzenie (CheckTx).
    pub async fn broadcast(&self, tx: Vec<u8>) -> Result<String, ChainError> {
        self.transactions.broadcast(tx).await
    }

    /// Transakcja o skrócie `hash`, gdy jest już w bloku; odmowa w bloku to błąd.
    pub async fn included(&self, hash: &str) -> Result<Option<Included>, ChainError> {
        self.transactions.included(hash).await
    }
}

impl<T> Transactions<T>
where
    T: ClientTransport + Clone,
    <T::ResponseBody as http_body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Klient nad transportem `transport` z konfiguracją `config` (adres i protokół).
    pub fn new(transport: T, config: ClientConfig) -> Self {
        Self { transport, config }
    }

    /// Konto adresu albo `None`, gdy go nie ma.
    pub async fn account(&self, address: &str) -> Result<Option<Account>, ChainError> {
        let request = QueryAccountRequest {
            address: address.to_owned(),
            ..Default::default()
        };
        let answer = match read::<_, _, QueryAccountResponseView<'static>, AccountAnswer>(
            &self.transport,
            &self.config,
            QUERY_ACCOUNT_SPEC,
            request,
        )
        .await
        {
            Ok(answer) => answer,
            Err(Refusal::Call(error)) if error.code == ErrorCode::NotFound => return Ok(None),
            Err(refusal) => return Err(refusal.into()),
        };
        let height = answer
            .headers
            .get(BLOCK_HEIGHT_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or(ChainError::Unreadable(
                "an account answer without the height of its state",
            ))?;

        let response = answer.view.to_owned_message();
        let any = response.account.as_option().ok_or(ChainError::Unreadable(
            "an account answer without an account",
        ))?;
        if any.type_url != "/cosmos.auth.v1beta1.BaseAccount" {
            return Err(ChainError::Unreadable(
                "an account that is not a BaseAccount",
            ));
        }

        wire::count(&any.value, &BaseAccountEntry::BOUND).map_err(ChainError::Bound)?;
        let account = BaseAccount::decode_from_slice(&any.value)
            .map_err(|_| ChainError::Unreadable("a BaseAccount that does not decode"))?;

        Ok(Some(Account {
            number: account.account_number,
            sequence: account.sequence,
            height,
        }))
    }

    /// Gaz, który transakcja `tx` zużyła w symulacji na najnowszym stanie. Symulacja nie
    /// sprawdza podpisu, ale sprawdza sekwencję i treść jak blok.
    pub async fn simulate(&self, tx: Vec<u8>) -> Result<u64, ChainError> {
        let request = SimulateRequest {
            tx_bytes: tx,
            ..Default::default()
        };
        let response = read::<_, _, SimulateResponseView<'static>, SimulateAnswer>(
            &self.transport,
            &self.config,
            SERVICE_SIMULATE_SPEC,
            request,
        )
        .await?
        .view
        .to_owned_message();
        let gas = response
            .gas_info
            .into_option()
            .ok_or(ChainError::Unreadable("a simulation answer without gas"))?;

        Ok(gas.gas_used)
    }

    /// Wysyła bajty transakcji i zwraca jej skrót, gdy przeszła sprawdzenie (CheckTx).
    pub async fn broadcast(&self, tx: Vec<u8>) -> Result<String, ChainError> {
        let hash = crate::tx::hash(&tx);
        let request = BroadcastTxRequest {
            tx_bytes: tx,
            mode: BroadcastMode::BROADCAST_MODE_SYNC.into(),
            ..Default::default()
        };
        let response = read::<_, _, BroadcastTxResponseView<'static>, BroadcastAnswer>(
            &self.transport,
            &self.config,
            SERVICE_BROADCAST_TX_SPEC,
            request,
        )
        .await?
        .view
        .to_owned_message();
        let result = response
            .tx_response
            .into_option()
            .ok_or(ChainError::Unreadable(
                "a broadcast answer without a result",
            ))?;

        refused(&result)?;
        // Skrót idzie dalej do `GetTx` i na terminal: ten policzony z wysłanych bajtów, a węzeł
        // musi podać ten sam (wielkość liter cyfr szesnastkowych bez znaczenia).
        if !result.txhash.eq_ignore_ascii_case(&hash) {
            return Err(ChainError::Unreadable(
                "a broadcast answer with the hash of another transaction",
            ));
        }

        Ok(hash)
    }

    /// Transakcja o skrócie `hash`, gdy jest już w bloku; odmowa w bloku to błąd.
    pub async fn included(&self, hash: &str) -> Result<Option<Included>, ChainError> {
        let request = GetTxRequest {
            hash: hash.to_owned(),
            ..Default::default()
        };
        let response = match read::<_, _, GetTxResponseView<'static>, TxAnswer>(
            &self.transport,
            &self.config,
            SERVICE_GET_TX_SPEC,
            request,
        )
        .await
        {
            Ok(answer) => answer.view.to_owned_message(),
            Err(Refusal::Call(error)) if error.code == ErrorCode::NotFound => return Ok(None),
            Err(refusal) => return Err(refusal.into()),
        };
        let result = response
            .tx_response
            .into_option()
            .ok_or(ChainError::Unreadable(
                "a transaction answer without a result",
            ))?;

        same_transaction(&result, hash)?;
        refused(&result)?;

        let data = hex::decode(&result.data)
            .map_err(|_| ChainError::Unreadable("transaction data that is not hex"))?;
        wire::count(&data, &TxData::BOUND).map_err(ChainError::Bound)?;
        let data = TxMsgData::decode_from_slice(&data)
            .map_err(|_| ChainError::Unreadable("transaction data that does not decode"))?;

        Ok(Some(Included {
            height: result.height,
            responses: data.msg_responses,
        }))
    }
}

/// Konfiguracja klienta gRPC węzła pod `uri` z limitem odpowiedzi `limit` bajtów i bez kompresji
/// (pusty rejestr: klient nie ogłasza kodowań i nie rozpakowuje odpowiedzi niezaufanego węzła).
/// Wspólna dla `x` i strażnika.
pub fn node_config(uri: connectrpc::http::Uri, limit: usize) -> ClientConfig {
    ClientConfig::new(uri)
        .with_protocol(connectrpc::Protocol::Grpc)
        .with_compression(connectrpc::CompressionRegistry::new())
        .with_default_max_message_size(limit)
}

/// Najwięcej stron spisu instalacji, które klient czyta: węzeł, który podaje bez końca następną
/// stronę, kończy się błędem, a nie zajętą pamięcią. Strona węzła ma domyślnie 100 wpisów.
pub const MAX_INSTALLATION_PAGES: usize = 64;

/// Wpisy jednej strony spisu instalacji: SDK ustawia je wprost, a nie zostawia węzłowi, więc
/// strona największych wpisów mieści się w [`MESSAGE_LIMIT`].
pub const INSTALLATIONS_PER_PAGE: u64 = 100;

/// Najwięcej bajtów jednej odpowiedzi gRPC węzła Mirrorboards na pytania SDK. Największe to
/// strona spisu instalacji ([`INSTALLATIONS_PER_PAGE`] wpisów z najdłuższymi polami, około
/// 31 KiB), tożsamość z dowodem i transakcja tożsamości (kilka KiB); więcej to węzeł, który się
/// myli.
pub const MESSAGE_LIMIT: usize = 64 * 1024;

/// Adres typu transakcji w `TxResponse.tx`.
const TX_TYPE_URL: &str = "/cosmos.tx.v1beta1.Tx";

/// Wynik `GetTx` dotyczy transakcji o skrócie `hash`: bajty `tx` z odpowiedzi mają ten skrót
/// i `txhash` go podaje. Węzeł oddaje w `tx` kodowanie odtworzone z dekodowanej transakcji,
/// równe wysłanym bajtom, bo SDK koduje jak Cosmos SDK (wektory `testdata/tx`, test Go
/// `TestTheNodeGivesBackTheBytesOfATransaction`).
/// To nie dowód włączenia w blok (ten da lekki klient, FW-296): sprawdzenie łapie węzeł, który
/// podaje wynik innej transakcji, nie węzeł, który kłamie.
fn same_transaction(result: &TxResponse, hash: &str) -> Result<(), ChainError> {
    let tx = result
        .tx
        .as_option()
        .filter(|tx| tx.type_url == TX_TYPE_URL)
        .ok_or(ChainError::Unreadable(
            "a transaction answer without the transaction",
        ))?;
    if !crate::tx::hash(&tx.value).eq_ignore_ascii_case(hash)
        || !result.txhash.eq_ignore_ascii_case(hash)
    {
        return Err(ChainError::Unreadable(
            "a transaction answer with the bytes of another transaction; the transaction may be in a block",
        ));
    }
    Ok(())
}

fn refused(result: &TxResponse) -> Result<(), ChainError> {
    if result.code == 0 {
        return Ok(());
    }

    Err(ChainError::refused(
        &result.codespace,
        result.code,
        &result.raw_log,
    ))
}

/// Najwięcej znaków napisu węzła w błędzie: dłuższy węzeł nie zapełni dziennika.
const NODE_TEXT_CHARS: usize = 256;

impl ChainError {
    /// Odmowa węzła z jego napisami przyciętymi do [`NODE_TEXT_CHARS`] znaków, ze znakami
    /// sterującymi zapisanymi jako `\u{…}`: napisy pochodzą od węzła, któremu czytelnik nie musi
    /// ufać, i idą do dziennika.
    fn refused(codespace: &str, code: u32, log: &str) -> Self {
        Self::Refused {
            codespace: bounded(codespace),
            code,
            log: bounded(log),
        }
    }
}

/// Napis węzła przycięty do [`NODE_TEXT_CHARS`] znaków, ze znakami sterującymi jako `\u{…}`.
fn bounded(text: &str) -> String {
    let mut bounded = String::new();
    for (index, character) in text.chars().enumerate() {
        if index == NODE_TEXT_CHARS {
            bounded.push('…');
            break;
        }
        if character.is_control() {
            bounded.extend(character.escape_unicode());
        } else {
            bounded.push(character);
        }
    }
    bounded
}

impl<T> Node<T>
where
    T: ClientTransport + Clone,
    <T::ResponseBody as http_body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Klient nad transportem `transport` z konfiguracją `config` (adres i protokół).
    pub fn new(transport: T, config: ClientConfig) -> Self {
        Self { transport, config }
    }

    /// Zapytanie ABCI `request` z odpowiedzią w granicy [`StoreAnswer`].
    async fn stored(&self, request: ABCIQueryRequest) -> Result<ABCIQueryResponse, ChainError> {
        let answer = read::<_, _, ABCIQueryResponseView<'static>, StoreAnswer>(
            &self.transport,
            &self.config,
            SERVICE_ABCI_QUERY_SPEC,
            request,
        )
        .await?;
        Ok(answer.view.to_owned_message())
    }

    /// Chain-id, który węzeł podaje o sobie (`GetNodeInfo`, pole `network` CometBFT). Węzeł może
    /// skłamać, ale tylko o sobie: odmowa po rozjeździe chroni przed pomyłką adresu, a podpisy
    /// i tak wiążą chain-id.
    pub async fn chain_id(&self) -> Result<String, ChainError> {
        let response = read::<_, _, GetNodeInfoResponseView<'static>, NodeInfoAnswer>(
            &self.transport,
            &self.config,
            SERVICE_GET_NODE_INFO_SPEC,
            GetNodeInfoRequest::default(),
        )
        .await?
        .view
        .to_owned_message();
        let info = response
            .default_node_info
            .into_option()
            .ok_or(ChainError::Unreadable(
                "a node info answer without the node",
            ))?;
        if info.network.is_empty() {
            return Err(ChainError::Unreadable(
                "a node info answer without a chain-id",
            ));
        }
        Ok(info.network)
    }

    /// Wpis pod kluczem `key` magazynu `store` na wysokości `height`, z dowodem (zapytanie ABCI
    /// z `prove`). Odpowiedź z inną wysokością albo innym kluczem to błąd; dowodu nie sprawdza.
    pub async fn proven(&self, store: &str, key: &[u8], height: i64) -> Result<Proven, ChainError> {
        let request = ABCIQueryRequest {
            data: key.to_vec(),
            path: format!("/store/{store}/key"),
            height,
            prove: true,
            ..Default::default()
        };
        let response = self.stored(request).await?;

        if response.code != 0 {
            return Err(ChainError::refused(
                &response.codespace,
                response.code,
                &response.log,
            ));
        }

        if response.height != height {
            return Err(ChainError::Unreadable(
                "a proven entry of another height than asked",
            ));
        }

        if response.key != key {
            return Err(ChainError::Unreadable(
                "a proven entry of another key than asked",
            ));
        }

        let ops = response
            .proof_ops
            .into_option()
            .map(|proof| proof.ops)
            .unwrap_or_default()
            .into_iter()
            .map(|op| Op {
                kind: op.r#type,
                key: op.key,
                data: op.data,
            })
            .collect();

        Ok(Proven {
            value: response.value,
            ops,
        })
    }

    /// Wpis pod kluczem `key` magazynu `store` na najnowszej wysokości węzła, z tą wysokością
    /// (zapytanie ABCI bez dowodu). Odpowiedź z innym kluczem albo bez wysokości to błąd.
    pub async fn latest(&self, store: &str, key: &[u8]) -> Result<Latest, ChainError> {
        let request = ABCIQueryRequest {
            data: key.to_vec(),
            path: format!("/store/{store}/key"),
            ..Default::default()
        };
        let response = self.stored(request).await?;

        if response.code != 0 {
            return Err(ChainError::refused(
                &response.codespace,
                response.code,
                &response.log,
            ));
        }

        if response.height <= 0 {
            return Err(ChainError::Unreadable(
                "an entry without the height of its state",
            ));
        }

        if response.key != key {
            return Err(ChainError::Unreadable("an entry of another key than asked"));
        }

        Ok(Latest {
            height: response.height,
            value: response.value,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_client_has_no_compression_and_its_limit() {
        let config = node_config("http://node:9090".parse().unwrap(), MESSAGE_LIMIT);
        assert!(config.compression().supported_encodings().is_empty());
        assert_eq!(config.default_max_message_size(), Some(MESSAGE_LIMIT));
        assert_eq!(config.protocol(), connectrpc::Protocol::Grpc);
    }

    #[test]
    fn a_transaction_answer_is_about_the_transaction_of_the_hash() {
        let answer = |type_url: &str, value: &[u8]| TxResponse {
            txhash: crate::tx::hash(value),
            tx: Any {
                type_url: type_url.to_owned(),
                value: value.to_vec().into(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        };
        let hash = crate::tx::hash(b"tx");
        assert!(same_transaction(&answer(TX_TYPE_URL, b"tx"), &hash).is_ok());
        assert!(same_transaction(&answer(TX_TYPE_URL, b"tx"), &hash.to_lowercase()).is_ok());
        let named_other = TxResponse {
            txhash: crate::tx::hash(b"other"),
            ..answer(TX_TYPE_URL, b"tx")
        };
        let other_bytes = TxResponse {
            txhash: hash.clone(),
            ..answer(TX_TYPE_URL, b"other")
        };
        let another = "the bytes of another transaction; the transaction may be in a block";
        for (found, why) in [
            (answer(TX_TYPE_URL, b"other"), another),
            (named_other, another),
            (other_bytes, another),
            (
                answer("/cosmos.tx.v1beta1.TxRaw", b"tx"),
                "without the transaction",
            ),
            (TxResponse::default(), "without the transaction"),
        ] {
            match same_transaction(&found, &hash) {
                Err(ChainError::Unreadable(text)) => assert!(text.ends_with(why), "{text}"),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_node_text_is_bounded_and_without_control_characters() {
        assert_eq!(bounded("out of gas"), "out of gas");
        assert_eq!(bounded("a\x1b[2Jb\n"), "a\\u{1b}[2Jb\\u{a}");
        let long = "x".repeat(NODE_TEXT_CHARS + 10);
        assert_eq!(bounded(&long).chars().count(), NODE_TEXT_CHARS + 1);
        assert!(bounded(&long).ends_with('…'));
    }

    #[test]
    fn a_transaction_hash_is_the_upper_hexadecimal_sha256_of_its_bytes() {
        assert_eq!(
            crate::tx::hash(b""),
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        );
        assert_eq!(
            crate::tx::hash(b"abc"),
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        );
    }
}
