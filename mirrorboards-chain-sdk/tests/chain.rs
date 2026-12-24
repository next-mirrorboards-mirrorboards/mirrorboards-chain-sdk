//! Klient węzła przeciw atrapom spisu instalacji `mirrorboards.installation.v1.Query`, usługi
//! transakcji `cosmos.tx.v1beta1.Service` i zapytań kont `cosmos.auth.v1beta1.Query` na serwerze
//! Korei.

use std::sync::Arc;

use buffa_types::google::protobuf::Any;

use buffa::Message as _;
use connectrpc::client::{ClientConfig, Http2Connection};
use connectrpc::{ConnectError, Protocol, RequestContext, ServiceRequest, ServiceResult};
use korea::envelope::{Envelope, Variables};
use korea::server::{Server, ServerEnvelope};
use mirrorboards_chain_sdk::chain::{
    Account, BLOCK_HEIGHT_HEADER, Chain, ChainError, INSTALLATIONS_PER_PAGE,
    MAX_INSTALLATION_PAGES, MESSAGE_LIMIT, node_config,
};
use mirrorboards_chain_sdk::proto::cosmos::auth::v1beta1::{
    AddressBytesToStringRequest, AddressBytesToStringResponse, AddressStringToBytesRequest,
    AddressStringToBytesResponse, BaseAccount, Bech32PrefixRequest, Bech32PrefixResponse,
    Query as AuthQuery, QueryAccountAddressByIDRequest, QueryAccountAddressByIDResponse,
    QueryAccountInfoRequest, QueryAccountInfoResponse, QueryAccountRequest, QueryAccountResponse,
    QueryAccountsRequest, QueryAccountsResponse, QueryExt as _, QueryModuleAccountByNameRequest,
    QueryModuleAccountByNameResponse, QueryModuleAccountsRequest, QueryModuleAccountsResponse,
    QueryParamsRequest as AuthParamsRequest, QueryParamsResponse as AuthParamsResponse,
};
use mirrorboards_chain_sdk::proto::cosmos::base::abci::v1beta1::TxResponse;
use mirrorboards_chain_sdk::proto::cosmos::base::query::v1beta1::PageResponse;
use mirrorboards_chain_sdk::proto::cosmos::tx::v1beta1::{
    BroadcastTxRequest, BroadcastTxResponse, GetBlockWithTxsRequest, GetBlockWithTxsResponse,
    GetTxRequest, GetTxResponse, GetTxsEventRequest, GetTxsEventResponse, Service, ServiceExt,
    SimulateRequest, SimulateResponse, TxDecodeAminoRequest, TxDecodeAminoResponse,
    TxDecodeRequest, TxDecodeResponse, TxEncodeAminoRequest, TxEncodeAminoResponse,
    TxEncodeRequest, TxEncodeResponse,
};
use mirrorboards_chain_sdk::proto::mirrorboards::installation::v1::{
    Installation, Query, QueryExt, QueryInstallationRequest, QueryInstallationResponse,
    QueryInstallationsRequest, QueryInstallationsResponse, QueryParamsRequest, QueryParamsResponse,
};

/// Atrapa spisu: `pages` stron po jednej instalacji, a z `None` następna strona bez końca.
struct FakeInstallations {
    pages: Option<usize>,
}

#[allow(refining_impl_trait)]
impl Query for FakeInstallations {
    async fn installation(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, QueryInstallationRequest>,
    ) -> ServiceResult<QueryInstallationResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn params(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, QueryParamsRequest>,
    ) -> ServiceResult<QueryParamsResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn installations(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, QueryInstallationsRequest>,
    ) -> ServiceResult<QueryInstallationsResponse> {
        // Stronę ustawia SDK wprost (RSL): bez tego węzeł decyduje o rozmiarze odpowiedzi.
        if request
            .pagination
            .as_option()
            .is_none_or(|page| page.limit != INSTALLATIONS_PER_PAGE)
        {
            return Err(ConnectError::invalid_argument("no explicit page limit"));
        }
        let page = request
            .pagination
            .as_option()
            .map_or(0, |page| page.key.first().copied().map_or(0, usize::from));
        let last = self.pages.is_some_and(|pages| page + 1 >= pages);
        // Klucz następnej strony: jej numer (atrapa ma ich mniej niż 256), a bez końca zawsze ten sam.
        let next_key = match (last, self.pages) {
            (true, _) => Vec::new(),
            (false, Some(_)) => vec![u8::try_from(page + 1).unwrap()],
            (false, None) => vec![1],
        };
        Ok(QueryInstallationsResponse {
            installations: vec![Installation {
                chain_id: format!("aura-{page}"),
                ..Default::default()
            }],
            pagination: PageResponse {
                next_key,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
        .into())
    }
}

/// Spis czyta strony do pustego klucza, a węzeł, który podaje następną stronę bez końca, kończy
/// się błędem po [`MAX_INSTALLATION_PAGES`] stronach.
#[tokio::test(flavor = "multi_thread")]
async fn the_installation_list_reads_a_bounded_number_of_pages() {
    for (pages, wanted) in [
        (Some(3), Some(3)),
        (Some(MAX_INSTALLATION_PAGES), Some(MAX_INSTALLATION_PAGES)),
        (None, None),
    ] {
        let envelope = ServerEnvelope::read(&Variables::from_pairs([
            ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
            ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
        ]))
        .unwrap();
        let server = Server::bind(&envelope).await.unwrap();
        let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let router = Arc::new(FakeInstallations { pages }).register(connectrpc::Router::new());
        let served = tokio::spawn(server.serve(router, &[], async move {
            let _ = stopped.await;
        }));
        let connection = Http2Connection::connect_plaintext(uri.clone())
            .await
            .unwrap()
            .shared(4);
        let chain = Chain::new(
            connection,
            ClientConfig::new(uri).with_protocol(Protocol::Grpc),
        );

        match (chain.installations().await, wanted) {
            (Ok(found), Some(wanted)) => {
                assert_eq!(found.len(), wanted);
                assert_eq!(found[wanted - 1].chain_id, format!("aura-{}", wanted - 1));
            }
            (Err(ChainError::Unreadable(_)), None) => {}
            (other, _) => panic!("{pages:?}: {other:?}"),
        }

        stop.send(()).unwrap();
        served.await.unwrap().unwrap();
    }
}

/// Strona spisu instalacji z [`INSTALLATIONS_PER_PAGE`] wpisami o najdłuższych polach, które
/// przyjmuje łańcuch, i kluczem następnej strony mieści się w [`MESSAGE_LIMIT`] z zapasem.
#[test]
fn a_page_of_the_longest_installations_fits_in_the_message_limit() {
    use buffa::Message as _;
    let entry = Installation {
        chain_id: "a".repeat(mirrorboards_chain_sdk::services::MAX_INSTALLATION_LENGTH),
        aura: "a".repeat(mirrorboards_chain_sdk::installation::MAX_ENDPOINT_LENGTH),
        ..Default::default()
    };
    let page = QueryInstallationsResponse {
        installations: vec![entry; usize::try_from(INSTALLATIONS_PER_PAGE).unwrap()],
        pagination: PageResponse {
            next_key: vec![0xff; 128],
            ..Default::default()
        }
        .into(),
        ..Default::default()
    };
    let size = page.encode_to_vec().len();
    assert!(size * 3 / 2 <= MESSAGE_LIMIT, "{size} bytes");
}

/// Atrapa usługi transakcji: `GetTx` odpowiada wynikiem w bloku z bajtami `tx`.
struct FakeTransactions {
    tx: &'static [u8],
}

macro_rules! unimplemented_in_the_fake {
    ($($name:ident: $request:ty => $response:ty;)*) => {
        $(
            async fn $name(
                &self,
                _: RequestContext,
                _: ServiceRequest<'_, $request>,
            ) -> ServiceResult<$response> {
                Err(ConnectError::unimplemented("not in the fake"))
            }
        )*
    };
}

#[allow(refining_impl_trait)]
impl Service for FakeTransactions {
    unimplemented_in_the_fake! {
        simulate: SimulateRequest => SimulateResponse;
        broadcast_tx: BroadcastTxRequest => BroadcastTxResponse;
        get_txs_event: GetTxsEventRequest => GetTxsEventResponse;
        get_block_with_txs: GetBlockWithTxsRequest => GetBlockWithTxsResponse;
        tx_decode: TxDecodeRequest => TxDecodeResponse;
        tx_encode: TxEncodeRequest => TxEncodeResponse;
        tx_encode_amino: TxEncodeAminoRequest => TxEncodeAminoResponse;
        tx_decode_amino: TxDecodeAminoRequest => TxDecodeAminoResponse;
    }

    async fn get_tx(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, GetTxRequest>,
    ) -> ServiceResult<GetTxResponse> {
        Ok(GetTxResponse {
            tx_response: TxResponse {
                height: 7,
                txhash: mirrorboards_chain_sdk::tx::hash(self.tx),
                tx: Any {
                    type_url: "/cosmos.tx.v1beta1.Tx".to_owned(),
                    value: self.tx.to_vec().into(),
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
        .into())
    }
}

/// Wynik `GetTx` z bajtami innej transakcji niż ta, o którą klient pytał, to błąd, a nie wynik
/// (RSL): klient sprawdza skrót bajtów z odpowiedzi.
#[tokio::test(flavor = "multi_thread")]
async fn an_included_transaction_has_the_bytes_of_its_hash() {
    for (tx, included) in [(&b"tx"[..], true), (&b"other"[..], false)] {
        let envelope = ServerEnvelope::read(&Variables::from_pairs([
            ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
            ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
        ]))
        .unwrap();
        let server = Server::bind(&envelope).await.unwrap();
        let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let router = Arc::new(FakeTransactions { tx }).register(connectrpc::Router::new());
        let served = tokio::spawn(server.serve(router, &[], async move {
            let _ = stopped.await;
        }));
        let connection = Http2Connection::connect_plaintext(uri.clone())
            .await
            .unwrap()
            .shared(4);
        let chain = Chain::new(
            connection,
            ClientConfig::new(uri).with_protocol(Protocol::Grpc),
        );

        let found = chain
            .included(&mirrorboards_chain_sdk::tx::hash(b"tx"))
            .await;
        match (found, included) {
            (Ok(Some(found)), true) => assert_eq!(found.height, 7),
            (Err(ChainError::Unreadable(text)), false) => {
                assert!(text.contains("the bytes of another transaction"), "{text}");
            }
            (other, _) => panic!("{tx:?}: {other:?}"),
        }

        stop.send(()).unwrap();
        served.await.unwrap().unwrap();
    }
}

/// Atrapa zapytań kont: `account` odpowiada kontem 7 z sekwencją 3, z nagłówkiem wysokości
/// `height` albo bez niego i z kluczem publicznym długości `key`.
struct FakeAccounts {
    height: Option<&'static str>,
    key: usize,
}

impl FakeAccounts {
    fn answer(&self) -> QueryAccountResponse {
        let account = BaseAccount {
            pub_key: Any {
                value: vec![7; self.key].into(),
                ..Default::default()
            }
            .into(),
            account_number: 7,
            sequence: 3,
            ..Default::default()
        };
        QueryAccountResponse {
            account: Any {
                type_url: "/cosmos.auth.v1beta1.BaseAccount".to_owned(),
                value: account.encode_to_vec().into(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
    }
}

#[allow(refining_impl_trait)]
impl AuthQuery for FakeAccounts {
    unimplemented_in_the_fake! {
        accounts: QueryAccountsRequest => QueryAccountsResponse;
        account_address_by_id: QueryAccountAddressByIDRequest => QueryAccountAddressByIDResponse;
        params: AuthParamsRequest => AuthParamsResponse;
        module_accounts: QueryModuleAccountsRequest => QueryModuleAccountsResponse;
        module_account_by_name: QueryModuleAccountByNameRequest => QueryModuleAccountByNameResponse;
        bech32_prefix: Bech32PrefixRequest => Bech32PrefixResponse;
        address_bytes_to_string: AddressBytesToStringRequest => AddressBytesToStringResponse;
        address_string_to_bytes: AddressStringToBytesRequest => AddressStringToBytesResponse;
        account_info: QueryAccountInfoRequest => QueryAccountInfoResponse;
    }

    async fn account(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, QueryAccountRequest>,
    ) -> ServiceResult<QueryAccountResponse> {
        let response: connectrpc::Response<QueryAccountResponse> = self.answer().into();
        Ok(match self.height {
            Some(height) => response.with_header(BLOCK_HEIGHT_HEADER, height),
            None => response,
        })
    }
}

/// Konto niesie wysokość stanu z nagłówka węzła; odpowiedź bez niej (albo z nieczytelną) to
/// błąd, a nie konto bez wysokości.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_carries_the_height_of_its_state() {
    for (height, expected) in [
        (Some("42"), Some(42)),
        (None, None),
        (Some("-1"), None),
        (Some("forty"), None),
    ] {
        let envelope = ServerEnvelope::read(&Variables::from_pairs([
            ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
            ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
        ]))
        .unwrap();
        let server = Server::bind(&envelope).await.unwrap();
        let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let router = Arc::new(FakeAccounts { height, key: 33 }).register(connectrpc::Router::new());
        let served = tokio::spawn(server.serve(router, &[], async move {
            let _ = stopped.await;
        }));
        let connection = Http2Connection::connect_plaintext(uri.clone())
            .await
            .unwrap()
            .shared(4);
        let chain = Chain::new(
            connection,
            ClientConfig::new(uri).with_protocol(Protocol::Grpc),
        );

        match (chain.account("mirrorboards1").await, expected) {
            (Ok(Some(account)), Some(height)) => assert_eq!(
                account,
                Account {
                    number: 7,
                    sequence: 3,
                    height,
                }
            ),
            (Err(ChainError::Unreadable(text)), None) => {
                assert!(text.contains("the height of its state"), "{text}");
            }
            (other, _) => panic!("{height:?}: {other:?}"),
        }

        stop.send(()).unwrap();
        served.await.unwrap().unwrap();
    }
}

/// Odpowiedź węzła długości dokładnie [`MESSAGE_LIMIT`] przechodzi, a o bajt dłuższa to nazwany
/// błąd wywołania.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_of_the_limit_passes_and_one_byte_more_is_refused() {
    // Długości pól mają po trzy bajty przy każdym takim kluczu, więc bajt klucza to bajt odpowiedzi.
    let answer = |key| FakeAccounts {
        height: Some("42"),
        key,
    };
    let key = MESSAGE_LIMIT / 2;
    let largest = key + MESSAGE_LIMIT - answer(key).answer().encode_to_vec().len();

    for (key, bytes) in [(largest, MESSAGE_LIMIT), (largest + 1, MESSAGE_LIMIT + 1)] {
        let node = answer(key);
        assert_eq!(node.answer().encode_to_vec().len(), bytes);

        let envelope = ServerEnvelope::read(&Variables::from_pairs([
            ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
            ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
        ]))
        .unwrap();
        let server = Server::bind(&envelope).await.unwrap();
        let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let router = Arc::new(node).register(connectrpc::Router::new());
        let served = tokio::spawn(server.serve(router, &[], async move {
            let _ = stopped.await;
        }));
        let connection = Http2Connection::connect_plaintext(uri.clone())
            .await
            .unwrap()
            .shared(4);
        let chain = Chain::new(connection, node_config(uri, MESSAGE_LIMIT));

        match chain.account("mirrorboards1").await {
            Ok(Some(account)) if bytes == MESSAGE_LIMIT => assert_eq!(account.number, 7),
            Err(ChainError::Call(error)) if bytes > MESSAGE_LIMIT => {
                let text = error.to_string();
                assert!(
                    text.contains(&format!("exceeds limit {MESSAGE_LIMIT}")),
                    "{text}"
                );
            }
            other => panic!("{bytes} bytes: {other:?}"),
        }

        stop.send(()).unwrap();
        served.await.unwrap().unwrap();
    }
}
