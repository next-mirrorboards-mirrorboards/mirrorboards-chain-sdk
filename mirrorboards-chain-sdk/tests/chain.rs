//! Klient węzła przeciw atrapie spisu instalacji `mirrorboards.installation.v1.Query` na serwerze
//! Korei.

use std::sync::Arc;

use connectrpc::client::{ClientConfig, Http2Connection};
use connectrpc::{ConnectError, Protocol, RequestContext, ServiceRequest, ServiceResult};
use korea::envelope::{Envelope, Variables};
use korea::server::{Server, ServerEnvelope};
use mirrorboards_chain_sdk::chain::{Chain, ChainError, MAX_INSTALLATION_PAGES};
use mirrorboards_chain_sdk::proto::cosmos::base::query::v1beta1::PageResponse;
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
