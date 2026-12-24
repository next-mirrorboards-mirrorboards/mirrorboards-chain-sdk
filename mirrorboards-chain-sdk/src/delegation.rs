//! Delegacje (FW-88, FW-186, K3-5): tożsamość pozwala innemu kluczowi podpisywać w jej imieniu.
//! To jedyna implementacja sprawdzania delegacji; Go jej nie ma.
//!
//! Delegacja urządzenia (`CLIENT`) ma okres ważności. Delegacja działającej usługi (`SERVICE`) nie
//! ma go: obowiązuje, dopóki wiązanie usługi w aurze wskazuje miejsce z delegacji. Dlatego po
//! sprawdzeniu odwołania ([`VerifiedDelegation::unrevoked`]) nie autoryzuje jeszcze niczego:
//! [`ServiceDelegation`] daje dopiero [`UnboundService::bound`], z miejscem, które wołający
//! przeczytał z łańcucha z dowodem.
//!
//! Podpis obejmuje SHA-256(domena || content), gdzie content to bajty `DelegationContent` tak,
//! jak przyszły (FW-69): weryfikacja sprawdza podpis, zanim zdekoduje treść. Wektory:
//! `testdata/delegation/vectors.json` z niezależnego generatora `testdata/gen/delegation.py`.

use crate::at::At;
use crate::proto::mirrorboards::identity::v1::{Delegation, DelegationContent, DelegationKind};
use buffa::Message;
use buffa_types::google::protobuf::Timestamp;
use k256::ecdsa::signature::{Signer, Verifier};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};

/// Domena podpisu delegacji.
pub const DOMAIN: &[u8] = b"mirrorboards/identity/delegation/v2";
/// Najdłuższa delegacja klucza urządzenia (FW-88): 30 dni.
pub const CLIENT_MAX_LIFETIME_SECONDS: i64 = 30 * 24 * 3600;

/// Tożsamość, która wystawiła delegację albo prośbę o grant ([`crate::grant_request`]), tak jak
/// podaje ją łańcuch Mirrorboards.
#[derive(Debug, Clone, Copy)]
pub struct Issuer<'a> {
    /// Chain-id łańcucha Mirrorboards.
    pub chain_id: &'a str,
    /// Numer tożsamości.
    pub identity: u64,
    /// Klucz tożsamości: skompresowany klucz publiczny secp256k1, 33 bajty.
    pub key: &'a [u8],
}

/// Delegacja po pierwszym etapie: podpis, treść i czas są sprawdzone, odwołanie jeszcze nie.
/// Klucz autoryzuje dopiero wynik [`VerifiedDelegation::unrevoked`], a klucz usługi dopiero
/// [`UnboundService::bound`]. Nie da się jej skopiować: jeden wynik pierwszego etapu daje najwyżej
/// jedną autoryzację.
#[derive(Debug, PartialEq)]
pub struct VerifiedDelegation {
    delegation: UnrevokedDelegation,
}

impl VerifiedDelegation {
    /// Klucz, który dostał delegację: o jego odwołanie trzeba zapytać łańcuch (zapytanie
    /// `Revocation` o tożsamość wystawcy i ten klucz).
    pub fn key(&self) -> &[u8] {
        self.delegation.key()
    }

    /// Drugi etap: stan odwołania klucza z łańcucha i czas `now`, w którym klucz ma działać.
    /// Między etapami mija czas (zapytanie o odwołanie), więc okres ważności jest sprawdzany
    /// jeszcze raz, przed odwołaniem. Delegacja usługi okresu nie ma.
    pub fn unrevoked(
        self,
        revocation: Revocation,
        now: &Timestamp,
    ) -> Result<UnrevokedDelegation, DelegationError> {
        if let UnrevokedDelegation::Client(client) = &self.delegation {
            current(&client.not_before, &client.not_after, now)?;
        }

        match revocation {
            Revocation::NotRevoked => Ok(self.delegation),
            Revocation::Revoked => Err(DelegationError::Revoked),
        }
    }
}

/// Stan odwołania klucza delegacji na łańcuchu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    /// Tożsamość nie odwołała delegacji tego klucza.
    NotRevoked,
    /// Tożsamość odwołała delegację tego klucza.
    Revoked,
}

/// Delegacja sprawdzona razem z odwołaniem, według rodzaju.
#[derive(Debug, PartialEq)]
pub enum UnrevokedDelegation {
    /// Klucz urządzenia: autoryzuje.
    Client(ClientDelegation),
    /// Klucz działającej usługi: nie autoryzuje, dopóki łańcuch nie powie, gdzie usługa działa.
    Service(UnboundService),
}

impl UnrevokedDelegation {
    /// Klucz, który dostał delegację.
    pub fn key(&self) -> &[u8] {
        match self {
            Self::Client(client) => &client.key,
            Self::Service(service) => &service.key,
        }
    }
}

/// Delegacja klucza urządzenia (`CLIENT`), sprawdzona w całości: autoryzuje klucz.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientDelegation {
    key: Vec<u8>,
    not_before: Timestamp,
    not_after: Timestamp,
}

impl ClientDelegation {
    /// Klucz, który dostał delegację.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Początek ważności.
    pub fn not_before(&self) -> &Timestamp {
        &self.not_before
    }

    /// Koniec ważności.
    pub fn not_after(&self) -> &Timestamp {
        &self.not_after
    }
}

/// Delegacja klucza usługi (`SERVICE`) z miejscem, w którym usługa ma działać, bez dowodu, że tam
/// działa. Nie da się jej skopiować.
#[derive(Debug, PartialEq, Eq)]
pub struct UnboundService {
    key: Vec<u8>,
    installation: String,
    lease: String,
    place: String,
}

impl UnboundService {
    /// Chain-id aury z delegacji.
    pub fn installation(&self) -> &str {
        &self.installation
    }

    /// Miejsce z delegacji.
    pub fn at(&self) -> At<'_> {
        if self.lease.is_empty() {
            At::Place(&self.place)
        } else {
            At::Lease(&self.lease)
        }
    }

    /// Trzeci etap: `installation` to aura wołającego, a `at` miejsce, które wskazuje tam wiązanie
    /// usługi, sprawdzone dowodem i bieżącym kluczem jej tożsamości (`None`, gdy wiązania nie ma,
    /// jest odwołane albo z innego klucza). Czy najem z wiązania trwa i ma środki, sprawdza jeszcze
    /// wołający.
    ///
    /// # Errors
    ///
    /// [`DelegationError::Installation`] dla delegacji z innej aury i [`DelegationError::Unbound`],
    /// gdy usługa działa gdzie indziej albo nigdzie.
    pub fn bound(
        self,
        installation: &str,
        at: Option<At<'_>>,
    ) -> Result<ServiceDelegation, DelegationError> {
        if self.installation != installation {
            return Err(DelegationError::Installation);
        }
        if at != Some(self.at()) {
            return Err(DelegationError::Unbound);
        }
        Ok(ServiceDelegation(self))
    }
}

/// Delegacja klucza usługi (`SERVICE`), która działa tam, gdzie mówi delegacja: autoryzuje klucz.
#[derive(Debug, PartialEq, Eq)]
pub struct ServiceDelegation(UnboundService);

impl ServiceDelegation {
    /// Klucz, który dostał delegację.
    pub fn key(&self) -> &[u8] {
        &self.0.key
    }

    /// Miejsce, w którym działa usługa.
    pub fn at(&self) -> At<'_> {
        self.0.at()
    }
}

/// Powód odmowy; nazwa w wektorach w nawiasie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DelegationError {
    /// Podpis nie jest podpisem klucza wystawcy nad domeną i treścią (`signature`).
    #[error("the signature is not the issuer's over the delegation domain and content")]
    Signature,
    /// Bajty nie są delegacją ani jej treścią albo koperta ma nieznane pola (`decode`).
    #[error("the bytes are not a delegation")]
    Decode,
    /// Delegacja należy do innego łańcucha (`chain_id`).
    #[error("the delegation belongs to another chain")]
    ChainId,
    /// Delegacja należy do innej tożsamości (`identity`).
    #[error("the delegation belongs to another identity")]
    Identity,
    /// Rodzaj delegacji jest pusty albo nieznany (`kind`).
    #[error("the delegation has no known kind")]
    Kind,
    /// Klucz delegacji nie jest skompresowanym kluczem secp256k1 (`key`).
    #[error("the delegated key is not a compressed secp256k1 key")]
    Key,
    /// Pola nie pasują do rodzaju (`scope`): `CLIENT` ma okres ważności i nie ma instalacji ani
    /// miejsca, a `SERVICE` ma instalację i dokładnie jedno miejsce, bez okresu.
    #[error("the delegation has fields of another kind, or not all of its own")]
    Scope,
    /// Okres ważności jest niepełny albo pusty (`window`).
    #[error("the validity window is missing or empty")]
    Window,
    /// Delegacja trwa dłużej niż pozwala jej rodzaj (`lifetime`).
    #[error("the delegation lasts longer than its kind allows")]
    Lifetime,
    /// Delegacja jeszcze nie obowiązuje (`not_yet_valid`).
    #[error("the delegation is not valid yet")]
    NotYetValid,
    /// Delegacja już wygasła (`expired`).
    #[error("the delegation has expired")]
    Expired,
    /// Tożsamość odwołała delegację tego klucza (`revoked`).
    #[error("the identity has revoked the delegation of this key")]
    Revoked,
    /// Delegacja usługi należy do innej aury (`installation`).
    #[error("the delegation is for a service in another aura")]
    Installation,
    /// Usługa nie działa tam, gdzie mówi delegacja (`unbound`).
    #[error("the service does not run where the delegation says")]
    Unbound,
}

/// Błąd podpisu delegacji i prośby o grant ([`crate::grant_request`]): klucz prywatny nie jest
/// kluczem secp256k1 o długości 32 bajtów.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the private key is not a secp256k1 key")]
pub struct SignError;

/// Pierwszy etap sprawdzania delegacji: najpierw koperta (bez nieznanych pól) i podpis nad
/// bajtami treści, potem treść (też bez nieznanych pól) i czas `now`. Odwołanie sprawdza drugi etap,
/// [`VerifiedDelegation::unrevoked`], ze stanem z łańcucha.
pub fn verify(
    delegation: &[u8],
    issuer: &Issuer<'_>,
    now: &Timestamp,
) -> Result<VerifiedDelegation, DelegationError> {
    let delegation =
        Delegation::decode_from_slice(delegation).map_err(|_| DelegationError::Decode)?;

    if !delegation.__buffa_unknown_fields.is_empty() {
        return Err(DelegationError::Decode);
    }

    verify_signature(issuer.key, &delegation.content, &delegation.signature)?;

    let content = strict_content(&delegation.content)?;

    if content.chain_id != issuer.chain_id {
        return Err(DelegationError::ChainId);
    }

    if content.identity != issuer.identity {
        return Err(DelegationError::Identity);
    }

    let service = match content.kind.as_known() {
        Some(DelegationKind::DELEGATION_KIND_CLIENT) => false,
        Some(DelegationKind::DELEGATION_KIND_SERVICE) => true,
        Some(DelegationKind::DELEGATION_KIND_UNSPECIFIED) | None => {
            return Err(DelegationError::Kind);
        }
    };

    if !is_key(&content.key) {
        return Err(DelegationError::Key);
    }

    let delegation = if service {
        UnrevokedDelegation::Service(service_content(content)?)
    } else {
        UnrevokedDelegation::Client(client_content(content, now)?)
    };
    Ok(VerifiedDelegation { delegation })
}

/// Treść `CLIENT` z dobrym okresem ważności w chwili `now`.
fn client_content(
    content: DelegationContent,
    now: &Timestamp,
) -> Result<ClientDelegation, DelegationError> {
    if !content.installation.is_empty() || !content.lease.is_empty() || !content.place.is_empty() {
        return Err(DelegationError::Scope);
    }

    let (Some(not_before), Some(not_after)) = (
        content.not_before.as_option(),
        content.not_after.as_option(),
    ) else {
        return Err(DelegationError::Window);
    };

    if !is_time(not_before) || !is_time(not_after) || instant(not_after) <= instant(not_before) {
        return Err(DelegationError::Window);
    }

    if instant(not_after) - instant(not_before) > i128::from(CLIENT_MAX_LIFETIME_SECONDS) * NANOS {
        return Err(DelegationError::Lifetime);
    }

    current(not_before, not_after, now)?;

    Ok(ClientDelegation {
        not_before: not_before.clone(),
        not_after: not_after.clone(),
        key: content.key,
    })
}

/// Treść `SERVICE`: instalacja, dokładnie jedno miejsce i żadnego okresu.
fn service_content(content: DelegationContent) -> Result<UnboundService, DelegationError> {
    if content.not_before.as_option().is_some()
        || content.not_after.as_option().is_some()
        || content.installation.is_empty()
        || At::of(&content.lease, &content.place).is_none()
    {
        return Err(DelegationError::Scope);
    }

    Ok(UnboundService {
        key: content.key,
        installation: content.installation,
        lease: content.lease,
        place: content.place,
    })
}

/// Treść delegacji: ścisła, razem z jej czasami. Weryfikator, który pomija pole, przeoczyłby
/// ograniczenie dodane później (przegląd K8).
fn strict_content(bytes: &[u8]) -> Result<DelegationContent, DelegationError> {
    let content =
        DelegationContent::decode_from_slice(bytes).map_err(|_| DelegationError::Decode)?;
    let strict = |time: &Timestamp| time.__buffa_unknown_fields.is_empty();
    if !content.__buffa_unknown_fields.is_empty()
        || !content.not_before.as_option().is_none_or(strict)
        || !content.not_after.as_option().is_none_or(strict)
    {
        return Err(DelegationError::Decode);
    }
    Ok(content)
}

/// Numer tożsamości, którą wskazuje delegacja, odczytany przed jakimkolwiek sprawdzeniem:
/// NIEZAUFANY. Strażnik potrzebuje go tylko po to, żeby wiedzieć, o którą tożsamość zapytać
/// łańcuch; potem [`verify`] sprawdza delegację kluczem tej tożsamości. Koperta i treść są i tu
/// ścisłe.
pub fn claimed_identity(delegation: &[u8]) -> Result<u64, DelegationError> {
    let delegation =
        Delegation::decode_from_slice(delegation).map_err(|_| DelegationError::Decode)?;

    if !delegation.__buffa_unknown_fields.is_empty() {
        return Err(DelegationError::Decode);
    }

    let content = strict_content(&delegation.content)?;

    if content.identity == 0 {
        return Err(DelegationError::Identity);
    }

    Ok(content.identity)
}

/// Treść delegacji usługi, odczytana bez sprawdzenia podpisu: NIEZAUFANA. Nie autoryzuje niczego;
/// porównuje ją ze swoim miejscem ten, kto delegację tylko przenosi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedService {
    /// Chain-id łańcucha Mirrorboards.
    pub chain_id: String,
    /// Numer tożsamości usługi.
    pub identity: u64,
    /// Klucz, który dostał delegację.
    pub key: Vec<u8>,
    /// Chain-id aury.
    pub installation: String,
    lease: String,
    place: String,
}

impl ClaimedService {
    /// Miejsce, w którym usługa ma działać.
    pub fn at(&self) -> At<'_> {
        At::of(&self.lease, &self.place).expect("the content of a service names one place")
    }
}

/// Treść delegacji usługi bez sprawdzenia podpisu ([`ClaimedService`]). Koperta, treść, rodzaj, klucz
/// i pola mają te same reguły co w [`verify`].
pub fn claimed_service(delegation: &[u8]) -> Result<ClaimedService, DelegationError> {
    let identity = claimed_identity(delegation)?;
    let delegation =
        Delegation::decode_from_slice(delegation).map_err(|_| DelegationError::Decode)?;
    let content = strict_content(&delegation.content)?;
    if content.kind.as_known() != Some(DelegationKind::DELEGATION_KIND_SERVICE) {
        return Err(DelegationError::Kind);
    }
    if !is_key(&content.key) {
        return Err(DelegationError::Key);
    }
    let chain_id = content.chain_id.clone();
    let UnboundService {
        key,
        installation,
        lease,
        place,
    } = service_content(content)?;
    Ok(ClaimedService {
        chain_id,
        identity,
        key,
        installation,
        lease,
        place,
    })
}

/// Podpisuje treść kluczem tożsamości (RFC 6979, niskie s) i zwraca bajty delegacji.
pub fn sign(content: &DelegationContent, private_key: &[u8]) -> Result<Vec<u8>, SignError> {
    // `from_slice` dopełnia krótsze klucze zerami; klucz ma mieć dokładnie 32 bajty.
    if private_key.len() != 32 {
        return Err(SignError);
    }
    let signing_key = SigningKey::from_slice(private_key).map_err(|_| SignError)?;

    let content = content.encode_to_vec();
    let signature: Signature = signing_key.sign(&signed_message(&content));
    let delegation = Delegation {
        content,
        signature: signature.to_bytes().to_vec(),
        ..Default::default()
    };
    Ok(delegation.encode_to_vec())
}

pub(crate) const NANOS: i128 = 1_000_000_000;

fn signed_message(content: &[u8]) -> Vec<u8> {
    [DOMAIN, content].concat()
}

/// Podpis 64 bajty r || s, z niskim s, nad SHA-256(domena || treść). Wysokie s odrzuca już
/// weryfikacja k256 (wektor „high s”).
fn verify_signature(key: &[u8], content: &[u8], signature: &[u8]) -> Result<(), DelegationError> {
    let key = parse_key(key).ok_or(DelegationError::Signature)?;
    let signature = Signature::from_slice(signature).map_err(|_| DelegationError::Signature)?;
    key.verify(&signed_message(content), &signature)
        .map_err(|_| DelegationError::Signature)
}

/// Skompresowany klucz publiczny secp256k1 (33 bajty, przedrostek 0x02 albo 0x03), jak `ParseKey` w Go.
pub(crate) fn parse_key(key: &[u8]) -> Option<VerifyingKey> {
    if key.len() != 33 || !matches!(key[0], 0x02 | 0x03) {
        return None;
    }
    VerifyingKey::from_sec1_bytes(key).ok()
}

fn is_key(key: &[u8]) -> bool {
    parse_key(key).is_some()
}

pub(crate) fn is_time(time: &Timestamp) -> bool {
    (0..1_000_000_000).contains(&time.nanos)
}

pub(crate) fn instant(time: &Timestamp) -> i128 {
    i128::from(time.seconds) * NANOS + i128::from(time.nanos)
}

/// Sprawdza, że `now` leży w okresie ważności `[not_before, not_after)`.
fn current(
    not_before: &Timestamp,
    not_after: &Timestamp,
    now: &Timestamp,
) -> Result<(), DelegationError> {
    if instant(now) < instant(not_before) {
        return Err(DelegationError::NotYetValid);
    }

    if instant(now) >= instant(not_after) {
        return Err(DelegationError::Expired);
    }

    Ok(())
}
