//! Adres konta klucza: bech32 z przedrostkiem łańcucha (`mirrorboards`, a w aurze `akash`) nad
//! RIPEMD-160(SHA-256(klucz)) skompresowanego klucza publicznego secp256k1, jak `sdk.AccAddress`
//! w Go (FW-75).

use bech32::{Bech32, Hrp};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// Przedrostek adresów kont łańcucha Mirrorboards.
pub const PREFIX: &str = "mirrorboards";

/// Klucz nie jest skompresowanym kluczem publicznym secp256k1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the key is not a compressed secp256k1 public key")]
pub struct NotAKey;

/// Adres konta łańcucha Mirrorboards skompresowanego klucza publicznego secp256k1 (33 bajty).
pub fn of_key(public_key: &[u8]) -> Result<String, NotAKey> {
    of_key_with(PREFIX, public_key)
}

/// Adres konta z przedrostkiem `prefix` skompresowanego klucza publicznego secp256k1 (33 bajty).
///
/// # Panics
///
/// Gdy `prefix` nie jest przedrostkiem bech32: przedrostki to stałe łańcuchów.
pub fn of_key_with(prefix: &str, public_key: &[u8]) -> Result<String, NotAKey> {
    if public_key.len() != 33 || k256::PublicKey::from_sec1_bytes(public_key).is_err() {
        return Err(NotAKey);
    }

    let hash = Ripemd160::digest(Sha256::digest(public_key));
    let prefix = Hrp::parse(prefix).expect("the prefix is a valid bech32 prefix");

    Ok(bech32::encode::<Bech32>(prefix, &hash).expect("20 bytes fit in a bech32 address"))
}

/// Czy `text` to adres konta z przedrostkiem `prefix` w zapisie, który tworzy [`of_key_with`]:
/// bech32 (nie bech32m), małe litery, 20 bajtów. Inny zapis tego samego konta (wielkie litery)
/// nie przechodzi, żeby porównanie adresów tekstem było porównaniem kont.
pub fn is_account_with(prefix: &str, text: &str) -> bool {
    account_bytes_with(prefix, text).is_some()
}

/// 20 bajtów adresu konta `text` z przedrostkiem `prefix` (klucz konta w magazynie auth), gdy
/// `text` jest adresem w zapisie [`is_account_with`]; inaczej `None`.
pub fn account_bytes_with(prefix: &str, text: &str) -> Option<[u8; 20]> {
    let prefix = Hrp::parse(prefix).ok()?;
    let (_, data) = bech32::decode(text).ok()?;
    let bytes: [u8; 20] = data.as_slice().try_into().ok()?;
    // Ten sam zapis po zakodowaniu z `prefix` sprawdza naraz przedrostek, małe litery i bech32.
    bech32::encode::<Bech32>(prefix, &bytes)
        .is_ok_and(|again| again == text)
        .then_some(bytes)
}
