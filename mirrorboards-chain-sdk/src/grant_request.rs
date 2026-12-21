//! Prośba o grant opłat aury (FW-285, plan KP4b-1 §2.4, przegląd M1 i M4): tożsamość z łańcucha
//! Mirrorboards prosi operatora instalacji aury o grant opłat dla konta aury, którego klucz
//! trzyma. To jedyna implementacja sprawdzania prośby; Go jej nie ma.
//!
//! Prośbę podpisują dwa klucze nad bajtami `AuraGrantRequestContent` tak, jak przyszły (FW-69):
//! klucz tożsamości nad SHA-256([`IDENTITY_DOMAIN`] || content) i klucz konta aury nad
//! SHA-256([`ACCOUNT_DOMAIN`] || content). Podpis tożsamości mówi, kto prosi; podpis konta, że
//! proszący trzyma klucz konta, któremu grant ma przypaść (M1). Weryfikacja sprawdza podpis
//! tożsamości, zanim zdekoduje treść. Prośba żyje dokładnie [`LIFETIME_SECONDS`], a jej skrót
//! ([`VerifiedGrantRequest::hash`], przeciw powtórce u operatora, M4) to SHA-256 bajtów treści,
//! nie koperty: podpis da się przerobić bez klucza (np. s na n − s), treści nie. Wektory:
//! `testdata/grant_request/vectors.json` z niezależnego generatora
//! `testdata/gen/grant_request.py`.

use crate::address;
use crate::delegation::{Issuer, SignError, parse_key};
use crate::installation::AURA_PREFIX;
use crate::proto::mirrorboards::identity::v1::{AuraGrantRequest, AuraGrantRequestContent};
use buffa::Message;
use k256::ecdsa::signature::{Signer, Verifier};
use k256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

/// Domena podpisu prośby kluczem tożsamości.
pub const IDENTITY_DOMAIN: &[u8] = b"mirrorboards/identity/aura-grant-request/v1";
/// Domena podpisu prośby kluczem konta aury. Klucz konta należy do aury; stała leży tu, bo jedna
/// funkcja, [`verify`], sprawdza oba podpisy.
pub const ACCOUNT_DOMAIN: &[u8] = b"aura/account/grant-request/v1";
/// Czas życia prośby: `not_after` to dokładnie `issued_at` + 7 dni.
pub const LIFETIME_SECONDS: i64 = 7 * 24 * 3600;
/// O tyle `issued_at` może wyprzedzać zegar sprawdzającego.
pub const CLOCK_SKEW_SECONDS: i64 = 300;

/// Prośba sprawdzona w całości: podpisy, treść i czas.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedGrantRequest {
    identity: u64,
    aura_chain_id: String,
    account: String,
    account_key: Vec<u8>,
    issued_at: i64,
    not_after: i64,
    hash: [u8; 32],
}

impl VerifiedGrantRequest {
    /// Numer tożsamości, która prosi.
    pub fn identity(&self) -> u64 {
        self.identity
    }

    /// Chain-id instalacji aury, o której grant prośba prosi.
    pub fn aura_chain_id(&self) -> &str {
        &self.aura_chain_id
    }

    /// Kanoniczny adres konta aury, któremu grant ma przypaść.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Skompresowany klucz publiczny konta aury, 33 bajty.
    pub fn account_key(&self) -> &[u8] {
        &self.account_key
    }

    /// Chwila wystawienia, sekundy unix.
    pub fn issued_at(&self) -> i64 {
        self.issued_at
    }

    /// Koniec ważności, sekundy unix.
    pub fn not_after(&self) -> i64 {
        self.not_after
    }

    /// SHA-256 bajtów treści: klucz przeciw powtórce prośby u operatora. Liczony z treści, nie
    /// z koperty, bo podpis da się przerobić, a treści bez klucza nie.
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
}

/// Powód odmowy; nazwa w wektorach w nawiasie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantRequestError {
    /// Bajty nie są prośbą ani jej treścią, koperta lub treść ma nieznane pola albo treść nie jest
    /// kanoniczna (`decode`).
    #[error("the bytes are not a grant request")]
    Decode,
    /// Podpis tożsamości nie jest podpisem jej klucza nad domeną tożsamości i treścią
    /// (`identity_signature`).
    #[error("the identity signature is not the identity's over the identity domain and content")]
    IdentitySignature,
    /// Prośba należy do innego łańcucha Mirrorboards (`chain_id`).
    #[error("the grant request belongs to another Mirrorboards chain")]
    ChainId,
    /// Prośba należy do innej tożsamości albo nie ma tożsamości (`identity`).
    #[error("the grant request belongs to another identity")]
    Identity,
    /// Prośba dotyczy innej instalacji aury (`aura_chain_id`).
    #[error("the grant request is for another aura installation")]
    AuraChainId,
    /// Klucz konta nie jest skompresowanym kluczem secp256k1 (`key`).
    #[error("the account key is not a compressed secp256k1 key")]
    Key,
    /// Konto nie jest kanonicznym adresem aury klucza konta (`account`).
    #[error("the account is not the canonical aura address of the account key")]
    Account,
    /// Podpis konta nie jest podpisem klucza konta nad domeną konta i treścią
    /// (`account_signature`).
    #[error("the account signature is not the account key's over the account domain and content")]
    AccountSignature,
    /// `not_after` to nie dokładnie `issued_at` + 7 dni (`window`).
    #[error("the grant request does not last exactly seven days")]
    Window,
    /// Prośba wystawiona dalej w przyszłości niż pozwala różnica zegarów (`not_yet_valid`).
    #[error("the grant request is not valid yet")]
    NotYetValid,
    /// Prośba już wygasła (`expired`).
    #[error("the grant request has expired")]
    Expired,
}

/// Sprawdza prośbę o grant względem tożsamości `issuer` z łańcucha Mirrorboards, instalacji
/// `aura_chain_id` i czasu `now` (sekundy unix). Kolejność: koperta (bez nieznanych pól), podpis
/// tożsamości, treść (bez nieznanych pól), łańcuch Mirrorboards, tożsamość, instalacja aury,
/// klucz konta, adres konta, podpis konta, okno, `issued_at`, `not_after`.
pub fn verify(
    request: &[u8],
    issuer: &Issuer<'_>,
    aura_chain_id: &str,
    now: i64,
) -> Result<VerifiedGrantRequest, GrantRequestError> {
    let request = strict_envelope(request)?;

    if !is_signature(
        issuer.key,
        IDENTITY_DOMAIN,
        &request.content,
        &request.identity_signature,
    ) {
        return Err(GrantRequestError::IdentitySignature);
    }

    let content = strict_content(&request.content)?;

    if content.mirrorboards_chain_id != issuer.chain_id {
        return Err(GrantRequestError::ChainId);
    }

    if content.identity != issuer.identity {
        return Err(GrantRequestError::Identity);
    }

    if content.aura_chain_id != aura_chain_id {
        return Err(GrantRequestError::AuraChainId);
    }

    if parse_key(&content.account_key).is_none() {
        return Err(GrantRequestError::Key);
    }

    // Porównanie z adresem, który tworzy klucz, wymusza też zapis kanoniczny konta.
    if !address::of_key_with(AURA_PREFIX, &content.account_key)
        .is_ok_and(|account| account == content.account)
    {
        return Err(GrantRequestError::Account);
    }

    if !is_signature(
        &content.account_key,
        ACCOUNT_DOMAIN,
        &request.content,
        &request.account_signature,
    ) {
        return Err(GrantRequestError::AccountSignature);
    }

    let (issued_at, not_after, now) = (
        i128::from(content.issued_at),
        i128::from(content.not_after),
        i128::from(now),
    );

    if not_after - issued_at != i128::from(LIFETIME_SECONDS) {
        return Err(GrantRequestError::Window);
    }

    if issued_at > now + i128::from(CLOCK_SKEW_SECONDS) {
        return Err(GrantRequestError::NotYetValid);
    }

    if now >= not_after {
        return Err(GrantRequestError::Expired);
    }

    Ok(VerifiedGrantRequest {
        identity: content.identity,
        aura_chain_id: content.aura_chain_id,
        account: content.account,
        account_key: content.account_key,
        issued_at: content.issued_at,
        not_after: content.not_after,
        hash: Sha256::digest(&request.content).into(),
    })
}

/// Numer tożsamości, którą wskazuje prośba, odczytany przed jakimkolwiek sprawdzeniem:
/// NIEZAUFANY. Operator potrzebuje go tylko po to, żeby wiedzieć, o klucz której tożsamości
/// zapytać łańcuch; potem [`verify`] sprawdza prośbę tym kluczem. Koperta i treść są i tu ścisłe.
pub fn claimed_identity(request: &[u8]) -> Result<u64, GrantRequestError> {
    let request = strict_envelope(request)?;
    let content = strict_content(&request.content)?;

    if content.identity == 0 {
        return Err(GrantRequestError::Identity);
    }

    Ok(content.identity)
}

/// Bajty treści prośby. `not_after` to `issued_at` + [`LIFETIME_SECONDS`]: treść składa tylko
/// ta funkcja, więc okno jest zawsze dokładne. Dla `issued_at` tak bliskiego `i64::MAX`, że
/// okno się nie mieści, `not_after` to `i64::MAX`, a [`verify`] odmawia (`window`).
pub fn content(
    mirrorboards_chain_id: &str,
    identity: u64,
    aura_chain_id: &str,
    account: &str,
    account_key: &[u8],
    issued_at: i64,
) -> Vec<u8> {
    AuraGrantRequestContent {
        mirrorboards_chain_id: mirrorboards_chain_id.to_owned(),
        identity,
        aura_chain_id: aura_chain_id.to_owned(),
        account: account.to_owned(),
        account_key: account_key.to_vec(),
        issued_at,
        not_after: issued_at.saturating_add(LIFETIME_SECONDS),
        ..Default::default()
    }
    .encode_to_vec()
}

/// Podpis treści kluczem tożsamości (RFC 6979, niskie s), 64 bajty r || s.
pub fn identity_signature(content: &[u8], private_key: &[u8]) -> Result<Vec<u8>, SignError> {
    sign(IDENTITY_DOMAIN, content, private_key)
}

/// Podpis treści kluczem konta aury (RFC 6979, niskie s), 64 bajty r || s.
pub fn account_signature(content: &[u8], private_key: &[u8]) -> Result<Vec<u8>, SignError> {
    sign(ACCOUNT_DOMAIN, content, private_key)
}

/// Bajty prośby z treści i obu podpisów.
pub fn envelope(
    content: Vec<u8>,
    identity_signature: Vec<u8>,
    account_signature: Vec<u8>,
) -> Vec<u8> {
    AuraGrantRequest {
        content,
        identity_signature,
        account_signature,
        ..Default::default()
    }
    .encode_to_vec()
}

fn strict_envelope(bytes: &[u8]) -> Result<AuraGrantRequest, GrantRequestError> {
    let request =
        AuraGrantRequest::decode_from_slice(bytes).map_err(|_| GrantRequestError::Decode)?;
    if !request.__buffa_unknown_fields.is_empty() {
        return Err(GrantRequestError::Decode);
    }
    Ok(request)
}

/// Treść prośby, ścisła: weryfikator, który pomija pole, przeoczyłby ograniczenie dodane
/// później (przegląd K8). Treść musi być kanoniczna (te same bajty po ponownym zakodowaniu), bo
/// jej skrót jest kluczem zapisu operatora: jedna prośba ma jeden skrót.
fn strict_content(bytes: &[u8]) -> Result<AuraGrantRequestContent, GrantRequestError> {
    let content =
        AuraGrantRequestContent::decode_from_slice(bytes).map_err(|_| GrantRequestError::Decode)?;
    if !content.__buffa_unknown_fields.is_empty() || content.encode_to_vec() != bytes {
        return Err(GrantRequestError::Decode);
    }
    Ok(content)
}

fn sign(domain: &[u8], content: &[u8], private_key: &[u8]) -> Result<Vec<u8>, SignError> {
    // `from_slice` dopełnia krótsze klucze zerami; klucz ma mieć dokładnie 32 bajty.
    if private_key.len() != 32 {
        return Err(SignError);
    }
    let signing_key = SigningKey::from_slice(private_key).map_err(|_| SignError)?;
    let signature: Signature = signing_key.sign(&[domain, content].concat());
    Ok(signature.to_bytes().to_vec())
}

/// Czy `signature` to podpis klucza `key`: 64 bajty r || s, z niskim s, nad
/// SHA-256(domena || treść). Wysokie s odrzuca już weryfikacja k256 (wektory „high s”).
fn is_signature(key: &[u8], domain: &[u8], content: &[u8], signature: &[u8]) -> bool {
    let (Some(key), Ok(signature)) = (parse_key(key), Signature::from_slice(signature)) else {
        return false;
    };
    key.verify(&[domain, content].concat(), &signature).is_ok()
}
