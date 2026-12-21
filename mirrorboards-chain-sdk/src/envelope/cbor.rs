//! Deterministyczny CBOR kopert (RFC 8949, 4.2.1), wzięty z `xvault-format` (repozytorium
//! xvault, 32f72b3, `src/cbor.rs`). Kopertę czyta się tak samo jak strukturę skarbca: bajty
//! dekoduje się do wartości, rozbiera do typu, typ koduje z powrotem i wejście przechodzi tylko
//! wtedy, gdy oba ciągi bajtów są identyczne ([`super::decode`]). To jedno porównanie odrzuca
//! nienajkrótsze nagłówki, nieokreślone długości i bajty na końcu.
//!
//! Przed dekodowaniem [`decode`] liczy elementy danych ([`count_items`]) i odrzuca więcej niż
//! [`MOST_ITEMS`]: ciborium buduje dla każdego elementu wartość wielokrotnie większą od jego
//! bajtu.

pub use ciborium::value::{Integer, Value};

use super::EnvelopeError;

/// Najwięcej elementów danych jednej koperty.
pub const MOST_ITEMS: usize = 4096;

/// Liczba bez znaku.
pub fn uint(value: u64) -> Value {
    Value::Integer(Integer::from(value))
}

/// Ciąg bajtów, kopia `value`.
pub fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}

/// Napis, kopia `value`.
pub fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

/// Mapa z kluczami bez znaku w podanej kolejności; wołający podaje je rosnąco.
pub fn map(entries: Vec<(u64, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (uint(k), v)).collect())
}

/// Kodowanie `value`.
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("CBOR encodes into a vector");
    out
}

/// Wartość z początku `bytes` po policzeniu jej elementów: najwyżej [`MOST_ITEMS`], inaczej
/// [`EnvelopeError::TooManyItems`] bez dekodowania. Bajtów za wartością nie ogląda: odrzuca je
/// porównanie z kodowaniem w [`super::decode`].
pub fn decode(bytes: &[u8]) -> Result<Value, EnvelopeError> {
    count_items(bytes)?;
    ciborium::from_reader(bytes).map_err(|_| EnvelopeError::Malformed)
}

/// Elementy danych jednej wartości na początku `bytes`, policzone bez dekodowania: każdy
/// nagłówek to element, nagłówek tablicy dokłada jej elementy do elementów do przeczytania,
/// a mapy jej klucze i wartości. Więcej niż [`MOST_ITEMS`] to [`EnvelopeError::TooManyItems`].
/// Więcej elementów do przeczytania niż bajtów, długość za końcem, długość nieokreślona,
/// argument zarezerwowany i typ główny spoza kopert (znaczniki, liczby zmiennoprzecinkowe,
/// wartości proste) to [`EnvelopeError::Malformed`].
pub fn count_items(bytes: &[u8]) -> Result<usize, EnvelopeError> {
    let mut count = 0usize;
    let mut pending = 1usize;
    let mut at = 0usize;

    while pending > 0 {
        let head = *bytes.get(at).ok_or(EnvelopeError::Malformed)?;
        count += 1;
        if count > MOST_ITEMS {
            return Err(EnvelopeError::TooManyItems);
        }

        at += 1;
        let (major, minor) = (head >> 5, head & 0x1f);
        let argument = match minor {
            0..=23 => u64::from(minor),
            24..=27 => {
                let width = 1usize << (minor - 24);
                let end = at.checked_add(width).ok_or(EnvelopeError::Malformed)?;
                let field = bytes.get(at..end).ok_or(EnvelopeError::Malformed)?;
                at = end;
                field
                    .iter()
                    .fold(0u64, |value, byte| value << 8 | u64::from(*byte))
            }
            _ => return Err(EnvelopeError::Malformed),
        };

        pending -= 1;
        let left = bytes.len() - at;
        match major {
            0 | 1 => {}
            2 | 3 => {
                let length = usize::try_from(argument).map_err(|_| EnvelopeError::Malformed)?;
                if length > left {
                    return Err(EnvelopeError::Malformed);
                }
                at += length;
            }
            4 | 5 => {
                let items = argument
                    .checked_mul(if major == 4 { 1 } else { 2 })
                    .and_then(|items| usize::try_from(items).ok())
                    .ok_or(EnvelopeError::Malformed)?;
                pending = pending.checked_add(items).ok_or(EnvelopeError::Malformed)?;
            }
            _ => return Err(EnvelopeError::Malformed),
        }

        if pending > bytes.len() - at {
            return Err(EnvelopeError::Malformed);
        }
    }

    Ok(count)
}

/// Liczba bez znaku z `value` albo [`EnvelopeError::Malformed`].
pub fn as_uint(value: &Value) -> Result<u64, EnvelopeError> {
    value
        .as_integer()
        .and_then(|i| u64::try_from(i).ok())
        .ok_or(EnvelopeError::Malformed)
}

/// Ciąg bajtów z `value` albo [`EnvelopeError::Malformed`].
pub fn as_bytes(value: &Value) -> Result<&[u8], EnvelopeError> {
    value
        .as_bytes()
        .map(Vec::as_slice)
        .ok_or(EnvelopeError::Malformed)
}

/// Napis z `value` albo [`EnvelopeError::Malformed`].
pub fn as_text(value: &Value) -> Result<&str, EnvelopeError> {
    value.as_text().ok_or(EnvelopeError::Malformed)
}

/// Ciąg dokładnie `N` bajtów z `value` albo [`EnvelopeError::Malformed`].
pub fn as_array<const N: usize>(value: &Value) -> Result<[u8; N], EnvelopeError> {
    as_bytes(value)?
        .try_into()
        .map_err(|_| EnvelopeError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tablica `n` zer: `n + 1` elementów w najwyżej `n + 5` bajtach.
    fn zeros(n: usize) -> Vec<u8> {
        encode(&Value::Array(vec![uint(0); n]))
    }

    #[test]
    fn the_items_are_counted_before_anything_is_decoded() {
        assert_eq!(count_items(&zeros(MOST_ITEMS - 1)), Ok(MOST_ITEMS));
        assert_eq!(
            count_items(&zeros(MOST_ITEMS)),
            Err(EnvelopeError::TooManyItems)
        );
        assert_eq!(decode(&zeros(MOST_ITEMS)), Err(EnvelopeError::TooManyItems));
        assert!(decode(&zeros(MOST_ITEMS - 1)).is_ok());

        let map = encode(&map(vec![
            (1, uint(2)),
            (3, Value::Array(vec![bytes(b"abc")])),
        ]));
        assert_eq!(count_items(&map), Ok(6));
    }

    #[test]
    fn a_head_that_announces_more_than_the_bytes_hold_is_malformed() {
        // Tablica 2^32 − 1 elementów w 5 bajtach.
        assert_eq!(
            count_items(&[0x9a, 0xff, 0xff, 0xff, 0xff]),
            Err(EnvelopeError::Malformed)
        );
        // Mapa 2^63 wpisów: 2^64 elementów.
        assert_eq!(
            count_items(&[0xbb, 0x80, 0, 0, 0, 0, 0, 0, 0]),
            Err(EnvelopeError::Malformed)
        );
        // Ciąg 2^64 − 1 bajtów.
        assert_eq!(
            count_items(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            Err(EnvelopeError::Malformed)
        );
        // Tablica nieokreślonej długości, znacznik i liczba zmiennoprzecinkowa.
        for bytes in [&[0x9f, 0xff][..], &[0xc0, 0x00], &[0xf9, 0, 0]] {
            assert_eq!(count_items(bytes), Err(EnvelopeError::Malformed));
        }
        assert_eq!(count_items(&[]), Err(EnvelopeError::Malformed));
    }

    #[test]
    fn values_are_read_by_their_type() {
        assert_eq!(as_uint(&uint(7)), Ok(7));
        assert_eq!(as_uint(&bytes(b"7")), Err(EnvelopeError::Malformed));
        assert_eq!(as_array::<2>(&bytes(b"ab")), Ok(*b"ab"));
        assert_eq!(as_array::<2>(&bytes(b"abc")), Err(EnvelopeError::Malformed));
        assert_eq!(as_bytes(&uint(1)), Err(EnvelopeError::Malformed));
        assert_eq!(as_text(&text("a")), Ok("a"));
        assert_eq!(as_text(&bytes(b"a")), Err(EnvelopeError::Malformed));
    }
}
