//! Transakcje łańcucha: ciało, informacje o podpisie i dokument do podpisu w trybie
//! `SIGN_MODE_DIRECT`, jak `x/auth/tx` Cosmos SDK. Podpisuje się bajty dokumentu dokładnie tak,
//! jak pójdą (FW-69): [`Unsigned`] trzyma bajty ciała i informacji o podpisie, z których
//! powstaje i dokument, i transakcja. Łańcuch Mirrorboards nie ma opłat: jego transakcja ma
//! w opłacie tylko limit gazu. Transakcja aury płaci jedną monetą ([`Payment`]), z konta, które
//! podpisuje, albo przydziałem opłat (feegrant, FW-285).

use buffa::{Message, MessageName};
use buffa_types::google::protobuf::Any;
use k256::ecdsa::signature::Signer as _;
use k256::ecdsa::{Signature, SigningKey};

use crate::proto::cosmos::base::v1beta1::Coin;
use crate::proto::cosmos::crypto::secp256k1::PubKey;
use crate::proto::cosmos::tx::signing::v1beta1::SignMode;
use crate::proto::cosmos::tx::v1beta1::{
    AuthInfo, Fee, ModeInfo, SignDoc, SignerInfo, TxBody, TxRaw, mode_info,
};

/// Klucz, który podpisuje, z numerem konta i sekwencją z łańcucha. Nowy klucz, który zakłada
/// swoją tożsamość, nie ma jeszcze konta: podpisuje z numerem 0 i sekwencją 0 (K3-2).
#[derive(Debug, Clone, Copy)]
pub struct Signer<'a> {
    /// Skompresowany klucz publiczny secp256k1, 33 bajty.
    pub public_key: &'a [u8],
    /// Numer konta.
    pub account_number: u64,
    /// Sekwencja konta.
    pub sequence: u64,
}

/// Opłata transakcji: jedna moneta, którą płaci podpisujący albo, przy `granter`, konto, które dało
/// mu przydział opłat (feegrant). Pole `payer` opłaty zostaje puste.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payment<'a> {
    /// Denominacja opłaty.
    pub denom: &'a str,
    /// Kwota opłaty w jednostkach denominacji.
    pub amount: u128,
    /// Adres konta, które płaci przydziałem; `None`: płaci podpisujący.
    pub granter: Option<&'a str>,
}

/// Denominacja Cosmos: litera, potem od 2 do 127 znaków z liter, cyfr i `/:._-`.
pub fn is_denom(text: &str) -> bool {
    let bytes = text.as_bytes();
    (3..=128).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/:._-".contains(byte))
}

/// Kwota z zapisu dziesiętnego bez znaku i bez zer wiodących, gdy jest od 1 do 2^128 − 1.
pub fn amount(text: &str) -> Option<u128> {
    if text.is_empty() || text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

/// Transakcja przed podpisem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsigned {
    body_bytes: Vec<u8>,
    auth_info_bytes: Vec<u8>,
    sign_doc: Vec<u8>,
}

/// Klucz prywatny nie jest kluczem secp256k1 (32 bajty).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the private key is not a secp256k1 key")]
pub struct NotAPrivateKey;

/// Pakuje wiadomość w `Any` z adresem typu Cosmos SDK (`/` i pełna nazwa).
pub fn message<M: Message + MessageName>(message: &M) -> Any {
    Any::pack(message, format!("/{}", M::FULL_NAME))
}

/// Odpakowuje odpowiedź wiadomości z transakcji w bloku: `None`, gdy `Any` ma adres innego typu
/// albo bajty nie dekodują się jako `M`.
pub fn response<M: Message + MessageName>(any: &Any) -> Option<M> {
    if any.type_url != format!("/{}", M::FULL_NAME) {
        return None;
    }
    M::decode_from_slice(&any.value).ok()
}

/// Skrót transakcji o bajtach `tx` w formie Cosmos SDK i CometBFT: SHA-256 wielkimi cyframi
/// szesnastkowymi. Znany przed wysyłką, więc wołający wie, czego szukać, także gdy odpowiedź na
/// wysyłkę nie przyjdzie.
pub fn hash(tx: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode_upper(sha2::Sha256::digest(tx))
}

/// Buduje transakcję z wiadomościami `messages` jednego podpisującego, z limitem gazu
/// `gas_limit` i opłatą `payment` (`None`: bez opłaty, jak na łańcuchu Mirrorboards), dla
/// łańcucha `chain_id`. `timeout_height` to wysokość, po której
/// transakcja nie wejdzie do bloku (`TxBody.timeout_height`); 0 znaczy bez limitu, jak w Cosmos SDK.
pub fn prepare(
    chain_id: &str,
    messages: Vec<Any>,
    signer: Signer<'_>,
    gas_limit: u64,
    payment: Option<&Payment<'_>>,
    timeout_height: u64,
) -> Unsigned {
    let body_bytes = TxBody {
        messages,
        timeout_height,
        ..Default::default()
    }
    .encode_to_vec();

    let public_key = PubKey {
        key: signer.public_key.to_vec(),
        ..Default::default()
    };
    let auth_info_bytes = AuthInfo {
        signer_infos: vec![SignerInfo {
            public_key: message(&public_key).into(),
            mode_info: ModeInfo {
                sum: Some(
                    mode_info::Single {
                        mode: SignMode::SIGN_MODE_DIRECT.into(),
                        ..Default::default()
                    }
                    .into(),
                ),
                ..Default::default()
            }
            .into(),
            sequence: signer.sequence,
            ..Default::default()
        }],
        fee: Fee {
            amount: payment
                .map(|payment| Coin {
                    denom: payment.denom.to_owned(),
                    amount: payment.amount.to_string(),
                    ..Default::default()
                })
                .into_iter()
                .collect(),
            gas_limit,
            granter: payment
                .and_then(|payment| payment.granter)
                .unwrap_or_default()
                .to_owned(),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    }
    .encode_to_vec();

    let sign_doc = SignDoc {
        body_bytes: body_bytes.clone(),
        auth_info_bytes: auth_info_bytes.clone(),
        chain_id: chain_id.to_owned(),
        account_number: signer.account_number,
        ..Default::default()
    }
    .encode_to_vec();

    Unsigned {
        body_bytes,
        auth_info_bytes,
        sign_doc,
    }
}

impl Unsigned {
    /// Bajty dokumentu do podpisu (`SignDoc`).
    pub fn sign_doc(&self) -> &[u8] {
        &self.sign_doc
    }

    /// Podpisuje dokument kluczem prywatnym secp256k1 i zwraca bajty transakcji (`TxRaw`).
    pub fn sign(self, private_key: &[u8]) -> Result<Vec<u8>, NotAPrivateKey> {
        // `from_slice` dopełnia krótsze klucze zerami; klucz ma mieć dokładnie 32 bajty.
        if private_key.len() != 32 {
            return Err(NotAPrivateKey);
        }
        let key = SigningKey::from_slice(private_key).map_err(|_| NotAPrivateKey)?;
        let signature: Signature = key.sign(&self.sign_doc);

        Ok(self.with_signature(&signature.to_bytes().into()))
    }

    /// Bajty transakcji (`TxRaw`) z podpisem złożonym gdzie indziej: ECDSA secp256k1 nad
    /// SHA-256 dokumentu, 64 bajty r || s z niskim s.
    pub fn with_signature(self, signature: &[u8; 64]) -> Vec<u8> {
        TxRaw {
            body_bytes: self.body_bytes,
            auth_info_bytes: self.auth_info_bytes,
            signatures: vec![signature.to_vec()],
            ..Default::default()
        }
        .encode_to_vec()
    }
}
