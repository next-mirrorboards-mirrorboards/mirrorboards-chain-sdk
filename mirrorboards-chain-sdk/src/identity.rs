//! Klucze magazynu modułu tożsamości (FW-6, FW-11).
//!
//! Aura trzyma nagłówki Mirrorboards, a strażnik sprawdza wpisy z dowodem względem ich korzenia
//! (moduł [`crate::proof`]). Dowód wskazuje wpis po nazwie magazynu i kluczu, więc klucze są
//! częścią protokołu; ta sama reguła jest w Go (`mirrorboards/identity/v1/store.go`), a keeper
//! modułu bierze ją stamtąd.

/// Nazwa magazynu modułu tożsamości w magazynie łańcucha.
pub const STORE_KEY: &str = "identity";

/// Przedrostek kolekcji numer tożsamości → `Identity`.
pub const IDENTITIES_PREFIX: u8 = 1;
/// Przedrostek kolekcji pełna nazwa → numer tożsamości.
pub const NAMES_PREFIX: u8 = 2;
/// Przedrostek kolekcji (numer tożsamości, klucz z delegacji) → [`REVOKED_VALUE`].
pub const REVOCATIONS_PREFIX: u8 = 3;
/// Przedrostek następnego wolnego numeru tożsamości.
pub const NUMBERS_PREFIX: u8 = 4;

/// Wartość odwołania (`collections.BoolValue`, true). Nie jest pusta: ICS23 nie liczy dowodu
/// wpisu z pustą wartością, a taki wpis jako sąsiad psułby też dowody nieobecności kluczy obok
/// niego.
pub const REVOKED_VALUE: &[u8] = &[1];

/// Klucz tożsamości o numerze: przedrostek i numer jako 8 bajtów big-endian.
pub fn identity_key(number: u64) -> Vec<u8> {
    let mut key = vec![IDENTITIES_PREFIX];
    key.extend_from_slice(&number.to_be_bytes());
    key
}

/// Klucz numeru tożsamości o pełnej nazwie: przedrostek i bajty nazwy.
pub fn name_key(name: &str) -> Vec<u8> {
    let mut key = vec![NAMES_PREFIX];
    key.extend_from_slice(name.as_bytes());
    key
}

/// Klucz odwołania delegacji klucza `key` tożsamości o numerze: przedrostek, numer jako
/// 8 bajtów big-endian i bajty klucza. Delegacja nieodwołana to dowód nieobecności tego klucza.
pub fn revocation_key(number: u64, key: &[u8]) -> Vec<u8> {
    let mut revocation = vec![REVOCATIONS_PREFIX];
    revocation.extend_from_slice(&number.to_be_bytes());
    revocation.extend_from_slice(key);
    revocation
}

/// Klucz następnego wolnego numeru tożsamości (`collections.Sequence`): sam przedrostek.
/// Wartość to [`number_value`]; tożsamości mają numery mniejsze od niej.
pub fn numbers_key() -> Vec<u8> {
    vec![NUMBERS_PREFIX]
}

/// Wartość kolekcji nazw: numer tożsamości jako 8 bajtów big-endian.
pub fn number_value(number: u64) -> [u8; 8] {
    number.to_be_bytes()
}
