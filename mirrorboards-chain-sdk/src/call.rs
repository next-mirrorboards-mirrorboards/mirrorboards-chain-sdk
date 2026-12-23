//! Podpisy wywołań (D3, AF-Q185): klucz z delegacji podpisuje jedno wywołanie usługi w imieniu
//! tożsamości. Klient wysyła podpis w nagłówku `Aura-Signature`, a delegację
//! w `Aura-Delegation`, oba jako base64; strażnik sprawdza delegację ([`crate::delegation`]),
//! a potem podpis kluczem z niej. To jedyna implementacja (FW-186); Go jej nie ma.
//!
//! Podpis obejmuje SHA-256(domena || content), gdzie content to bajty `CallContent` tak, jak
//! przyszły (FW-69): weryfikacja sprawdza podpis, zanim zdekoduje treść. Potem porównuje treść
//! z żądaniem, które widzi strażnik (łańcuch, cel, czyli usługa za strażnikiem, jej najem albo miejsce, typ usługi,
//! wersja wpisu katalogu i instancja strażnika, metoda, skrót delegacji), i sprawdza długość
//! skrótu ciała, nonce i czas. Wersję i instancję dzwoniący bierze z widoku strażnika tuż przed
//! podpisem (FW-311, FW-321): podpis przechodzi przez dokładnie jeden proces strażnika, chyba że
//! ktoś sklonuje sam proces (np. z migawki maszyny bez TEE), bo klon dzieli instancję. Skrót
//! ciała porównuje [`VerifiedCall::check_body`] na końcu, gdy strażnik przeczyta ciało. Nonce
//! wraca do strażnika, który pamięta go do [`VerifiedCall::expires_ms`].
//!
//! [`screen`] robi te same sprawdzenia treści bez podpisu i bez ciała: strażnik odrzuca nim
//! wywołanie, zanim zapyta łańcuch o klucz i zanim przeczyta ciało. Jego „tak” nic nie mówi
//! o podpisie. Wektory: `testdata/call/vectors.json` z niezależnego generatora
//! `testdata/gen/call.py`.

use base64::Engine;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use buffa::Message;
use k256::ecdsa::signature::{Signer, Verifier};
use k256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

use crate::at::At;
use crate::delegation::{SignError, parse_key};
use crate::proto::mirrorboards::identity::v1::{CallContent, CallSignature};

/// Domena podpisu wywołania.
pub const DOMAIN: &[u8] = b"mirrorboards/identity/call/v4";
/// Najdalej przed zegarem strażnika może leżeć czas podpisu: 60 s.
pub const PAST_MS: u64 = 60_000;
/// Najdalej po zegarze strażnika może leżeć czas podpisu: 5 s.
pub const FUTURE_MS: u64 = 5_000;
/// Długość nonce: 16 bajtów.
pub const NONCE_LENGTH: usize = 16;
/// Długość numeru instancji strażnika: 16 bajtów.
pub const INSTANCE_LENGTH: usize = 16;
/// Najdłuższa wiadomość wywołania przez strażnika, w obie strony: 1 MiB treści, bez koperty
/// i bez kompresji (FW-294, AF-Q185). Większe dane idą przez XS3 (AF-Q143).
pub const MAX_MESSAGE_BYTES: usize = 1 << 20;
/// Nagłówek z podpisem wywołania (`CallSignature` w base64).
pub const SIGNATURE_HEADER: &str = "aura-signature";
/// Nagłówek z delegacją (`Delegation` w base64).
pub const DELEGATION_HEADER: &str = "aura-delegation";

/// Base64 nagłówków: standardowy alfabet z dopełnieniem, tylko w postaci kanonicznej.
const HEADER: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_encode_padding(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical)
        .with_decode_allow_trailing_bits(false),
);

/// Żądanie tak, jak widzi je strażnik, bez ciała.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// Chain-id łańcucha Mirrorboards strażnika.
    pub chain_id: &'a str,
    /// Pełna nazwa tożsamości usługi za strażnikiem, np. `mania/echo`.
    pub target: &'a str,
    /// Gdzie działa usługa za strażnikiem: najem jego komórki (`AURA_CELL_LEASE`) albo miejsce
    /// wspólnej usługi.
    pub at: At<'a>,
    /// Typ usługi za strażnikiem, np. `xboards.echo.v1.Echo`.
    pub service_type: &'a str,
    /// Strażnik, który sprawdza wywołanie: wersja wpisu katalogu, którą obsługuje, i jego
    /// instancja.
    pub guard: Guard,
    /// Ścieżka metody, np. `/xboards.echo.v1.Echo/Say`.
    pub method: &'a str,
    /// Bajty delegacji z nagłówka `Aura-Delegation`.
    pub delegation: &'a [u8],
}

/// Proces strażnika, dla którego dzwoniący podpisuje: wersja wpisu katalogu typu usługi, którą
/// obsługuje, i instancja losowana przy wejściu w obsługę. Dzwoniący czyta oba z widoku
/// strażnika tuż przed podpisem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guard {
    /// Wersja wpisu katalogu, większa od zera.
    pub catalog_version: u64,
    /// Instancja strażnika.
    pub instance: [u8; INSTANCE_LENGTH],
}

/// Wywołanie z dobrym podpisem klucza z delegacji, zgodne z żądaniem, w oknie czasu. Ciało
/// sprawdza jeszcze [`VerifiedCall::check_body`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCall {
    body_sha256: [u8; 32],
    nonce: [u8; NONCE_LENGTH],
    time_ms: u64,
}

impl VerifiedCall {
    /// Sprawdza, że podpis obejmuje ciało `body` tak, jak przyszło.
    pub fn check_body(&self, body: &[u8]) -> Result<(), CallError> {
        if Sha256::digest(body)[..] == self.body_sha256[..] {
            Ok(())
        } else {
            Err(CallError::Body)
        }
    }

    /// Nonce, który strażnik pamięta do [`VerifiedCall::expires`].
    pub fn nonce(&self) -> &[u8; NONCE_LENGTH] {
        &self.nonce
    }

    /// Czas podpisu w milisekundach od epoki Unix.
    pub fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// Koniec okna podpisu w milisekundach od epoki Unix: później ten sam podpis i tak nie
    /// przejdzie, więc nonce można zapomnieć.
    pub fn expires_ms(&self) -> u64 {
        // Czas w oknie wokół zegara strażnika jest daleko od końca u64.
        self.time_ms.saturating_add(PAST_MS)
    }
}

/// Powód odmowy; nazwa w wektorach w nawiasie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// Podpis nie jest podpisem klucza z delegacji nad domeną i treścią (`signature`).
    #[error("the signature is not the delegated key's over the call domain and content")]
    Signature,
    /// Bajty nie są podpisem wywołania ani jego treścią albo koperta ma nieznane pola
    /// (`decode`).
    #[error("the bytes are not a call signature")]
    Decode,
    /// Podpis należy do innego łańcucha (`chain_id`).
    #[error("the call is signed for another chain")]
    ChainId,
    /// Podpis jest dla innej usługi (`target`).
    #[error("the call is signed for another service")]
    Target,
    /// Podpis jest dla innego najmu (`lease`): wywołanie podpisane dla strażnika innej komórki
    /// (FW-321).
    #[error("the call is signed for another lease")]
    Lease,
    /// Podpis jest dla innego miejsca (`place`): wywołanie podpisane dla najmu albo dla innej
    /// wspólnej usługi.
    #[error("the call is signed for another place")]
    Place,
    /// Podpis jest dla innego typu usługi (`service_type`).
    #[error("the call is signed for another service type")]
    ServiceType,
    /// Podpis jest dla innej wersji wpisu katalogu albo innej instancji strażnika (`guard`).
    /// Dzwoniący czyta je z widoku strażnika przed podpisem i nie ponawia sam takiego wywołania
    /// (FW-321): mogło wykonać się u uruchomienia, dla którego je podpisał.
    #[error("the call is signed for another version or instance of the guard")]
    Guard,
    /// Podpis jest dla innej metody (`method`).
    #[error("the call is signed for another method")]
    Method,
    /// Podpis jest dla innej delegacji albo skrót delegacji nie ma 32 bajtów (`delegation`).
    #[error("the call is signed with another delegation")]
    Delegation,
    /// Podpis jest dla innego ciała albo skrót ciała nie ma 32 bajtów (`body`).
    #[error("the call is signed for another body")]
    Body,
    /// Nonce nie ma 16 bajtów (`nonce`).
    #[error("the call nonce does not have 16 bytes")]
    Nonce,
    /// Czasu nie ma albo leży poza oknem (`time`).
    #[error("the call time is missing or outside the window")]
    Time,
}

/// Nagłówek nie jest base64 w postaci kanonicznej albo jest pusty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the header is not canonical standard base64 with padding")]
pub struct HeaderError;

/// Wartość nagłówka `Aura-Signature` albo `Aura-Delegation` z bajtów.
pub fn encode_header(bytes: &[u8]) -> String {
    HEADER.encode(bytes)
}

/// Bajty z wartości nagłówka `Aura-Signature` albo `Aura-Delegation`: standardowy base64
/// z dopełnieniem, w postaci kanonicznej, niepusty.
pub fn decode_header(value: &str) -> Result<Vec<u8>, HeaderError> {
    if value.is_empty() {
        return Err(HeaderError);
    }

    HEADER.decode(value).map_err(|_| HeaderError)
}

/// Treść podpisu wywołania żądania `request` z ciałem `body` (do skrótu), czasem `time_ms`
/// (milisekundy od epoki Unix) i nonce `nonce`.
pub fn content(
    request: &Request<'_>,
    body: &[u8],
    time_ms: u64,
    nonce: &[u8; NONCE_LENGTH],
) -> CallContent {
    let (lease, place) = request.at.fields();
    CallContent {
        chain_id: request.chain_id.to_owned(),
        target: request.target.to_owned(),
        lease: lease.to_owned(),
        place: place.to_owned(),
        service_type: request.service_type.to_owned(),
        catalog_version: request.guard.catalog_version,
        guard_instance: request.guard.instance.to_vec(),
        method: request.method.to_owned(),
        delegation_sha256: Sha256::digest(request.delegation).to_vec(),
        body_sha256: Sha256::digest(body).to_vec(),
        time_ms,
        nonce: nonce.to_vec(),
        ..Default::default()
    }
}

/// Podpisuje treść kluczem z delegacji (RFC 6979, niskie s) i zwraca bajty `CallSignature`.
pub fn sign(content: &CallContent, private_key: &[u8]) -> Result<Vec<u8>, SignError> {
    // `from_slice` dopełnia krótsze klucze zerami; klucz ma mieć dokładnie 32 bajty.
    if private_key.len() != 32 {
        return Err(SignError);
    }
    let signing_key = SigningKey::from_slice(private_key).map_err(|_| SignError)?;

    let content = content.encode_to_vec();
    let signature: Signature = signing_key.sign(&signed_message(&content));
    let call = CallSignature {
        content,
        signature: signature.to_bytes().to_vec(),
        ..Default::default()
    };
    Ok(call.encode_to_vec())
}

/// Treść wywołania po [`screen`], z niesprawdzonym podpisem: nonce i czas wolno w niej tylko
/// porównać z już zapamiętanymi, nigdy zapamiętać.
#[derive(Debug, Clone, PartialEq)]
pub struct ScreenedCall {
    nonce: [u8; NONCE_LENGTH],
    time_ms: u64,
}

impl ScreenedCall {
    /// Nonce z treści, jeszcze bez podpisu.
    pub fn nonce(&self) -> &[u8; NONCE_LENGTH] {
        &self.nonce
    }

    /// Czas z treści w milisekundach od epoki Unix, jeszcze bez podpisu.
    pub fn time_ms(&self) -> u64 {
        self.time_ms
    }
}

/// Sprawdza treść podpisu wywołania `signature` względem żądania `request` w chwili `now_ms`
/// (milisekundy od epoki Unix), bez podpisu i bez ciała. Odmowa jest ostateczna; „tak” nic nie
/// mówi o podpisie, więc wywołanie i tak przechodzi potem [`verify`].
pub fn screen(
    signature: &[u8],
    request: &Request<'_>,
    now_ms: u64,
) -> Result<ScreenedCall, CallError> {
    let call = envelope(signature)?;
    check_content(&call.content, request, now_ms).map(|verified| ScreenedCall {
        nonce: verified.nonce,
        time_ms: verified.time_ms,
    })
}

/// Sprawdza podpis wywołania `signature` (bajty `CallSignature`) kluczem `key` z delegacji,
/// względem żądania `request`, w chwili `now_ms` (milisekundy od epoki Unix). Ciało sprawdza
/// potem [`VerifiedCall::check_body`].
pub fn verify(
    signature: &[u8],
    key: &[u8],
    request: &Request<'_>,
    now_ms: u64,
) -> Result<VerifiedCall, CallError> {
    let call = envelope(signature)?;
    verify_signature(key, &call.content, &call.signature)?;
    check_content(&call.content, request, now_ms)
}

/// Koperta podpisu: ścisła, bez nieznanych pól.
fn envelope(signature: &[u8]) -> Result<CallSignature, CallError> {
    let call = CallSignature::decode_from_slice(signature).map_err(|_| CallError::Decode)?;

    if !call.__buffa_unknown_fields.is_empty() {
        return Err(CallError::Decode);
    }

    Ok(call)
}

/// Treść wywołania zgodna z żądaniem, z czasem od [`PAST_MS`] przed `now_ms` do [`FUTURE_MS`]
/// po nim (włącznie z krańcami).
fn check_content(
    content: &[u8],
    request: &Request<'_>,
    now_ms: u64,
) -> Result<VerifiedCall, CallError> {
    let content = CallContent::decode_from_slice(content).map_err(|_| CallError::Decode)?;

    // Treść jest ścisła: weryfikator, który pomija pole, przeoczyłby ograniczenie dodane
    // później (przegląd K8).
    if !content.__buffa_unknown_fields.is_empty() {
        return Err(CallError::Decode);
    }

    if content.chain_id != request.chain_id {
        return Err(CallError::ChainId);
    }

    if content.target != request.target {
        return Err(CallError::Target);
    }

    // Treść bez miejsca albo z oboma polami naraz nie jest dla żadnego strażnika, także dla takiego,
    // który sam nie zna swojego miejsca (`At` z pustym napisem).
    if At::of(&content.lease, &content.place) != Some(request.at) {
        return Err(match request.at {
            At::Lease(_) => CallError::Lease,
            At::Place(_) => CallError::Place,
        });
    }

    if content.service_type != request.service_type {
        return Err(CallError::ServiceType);
    }

    if content.catalog_version != request.guard.catalog_version
        || content.guard_instance[..] != request.guard.instance[..]
    {
        return Err(CallError::Guard);
    }

    if content.method != request.method {
        return Err(CallError::Method);
    }

    if content.delegation_sha256[..] != Sha256::digest(request.delegation)[..] {
        return Err(CallError::Delegation);
    }

    let body_sha256: [u8; 32] = content
        .body_sha256
        .as_slice()
        .try_into()
        .map_err(|_| CallError::Body)?;

    let nonce: [u8; NONCE_LENGTH] = content
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| CallError::Nonce)?;

    if !in_window(content.time_ms, now_ms) {
        return Err(CallError::Time);
    }

    Ok(VerifiedCall {
        body_sha256,
        nonce,
        time_ms: content.time_ms,
    })
}

/// Czy czas podpisu `time_ms` leży od [`PAST_MS`] przed `now_ms` do [`FUTURE_MS`] po nim;
/// czas zero to brak czasu.
fn in_window(time_ms: u64, now_ms: u64) -> bool {
    time_ms != 0
        && time_ms
            .checked_add(PAST_MS)
            .is_some_and(|end| end >= now_ms)
        && now_ms
            .checked_add(FUTURE_MS)
            .is_none_or(|latest| time_ms <= latest)
}

fn signed_message(content: &[u8]) -> Vec<u8> {
    [DOMAIN, content].concat()
}

/// Podpis 64 bajty r || s, z niskim s, nad SHA-256(domena || treść).
fn verify_signature(key: &[u8], content: &[u8], signature: &[u8]) -> Result<(), CallError> {
    let key = parse_key(key).ok_or(CallError::Signature)?;
    let signature = Signature::from_slice(signature).map_err(|_| CallError::Signature)?;
    key.verify(&signed_message(content), &signature)
        .map_err(|_| CallError::Signature)
}
