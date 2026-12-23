//! Koperty szyfrowane na łańcuchach (FW-208, FW-209, FW-210): rejestr zestawów algorytmów, jawny
//! nagłówek i kodowanie. Koperta to jedna mapa deterministycznego CBOR (RFC 8949, 4.2.1)
//! z kluczami bez znaku w ściśle rosnącej kolejności. Klucze 1, 2 i 3 to jawny nagłówek: wersja
//! formatu koperty, zestaw algorytmów z rejestru i epoka klucza; klucze od 4 należą do formatu
//! koperty (np. pakiet sekretów komórki w SDK aury).
//!
//! Czytelnik ([`decode`]) sprawdza po kolei: rozmiar, liczbę elementów danych, kształt (mapa
//! z kluczami bez znaku rosnąco), wersję, zestaw (najpierw rejestr, potem zestawy formatu), epokę,
//! a na końcu, że bajty są dokładnie kodowaniem tego, co przeczytał. Nieznana wersja, nieznany
//! zestaw i zestaw, którego format nie przyjmuje, to nazwane błędy, zanim czytelnik obejrzy resztę.
//! Wektory są w `testdata/envelope/vectors.json` z niezależnego generatora.
//!
//! Zestaw domyślny i zestawy dozwolone będą parametrami łańcucha (FW-209); do tego kroku każdy
//! czytelnik zna tylko stały rejestr [`Suite`].

pub mod cbor;

use cbor::Value;

/// Pierwszy klucz formatu koperty; mniejsze to nagłówek.
pub const FIRST_FORMAT_KEY: u64 = 4;

const VERSION_KEY: u64 = 1;
const SUITE_KEY: u64 = 2;
const EPOCH_KEY: u64 = 3;

/// Zestaw algorytmów z rejestru (FW-209). Numer zestawu nigdy nie wraca do innego znaczenia.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
    /// Zestaw 1: HPKE w trybie Base (RFC 9180) z DHKEM(X25519, HKDF-SHA256), HKDF-SHA256
    /// i AES-256-GCM oraz podpis nadawcy Ed25519 (RFC 8032, weryfikacja według ZIP-215).
    One,
    /// Zestaw 2: szyfrowanie jak w zestawie 1, podpis nadawcy secp256k1 kluczem tożsamości
    /// organizacji (ECDSA nad SHA-256, niskie `s`) w domenie formatu koperty.
    Two,
}

impl Suite {
    /// Numer zestawu w rejestrze.
    pub const fn number(self) -> u64 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }

    /// Zestaw o numerze `number` albo [`EnvelopeError::UnknownSuite`] (FW-210).
    pub const fn from_number(number: u64) -> Result<Self, EnvelopeError> {
        match number {
            1 => Ok(Self::One),
            2 => Ok(Self::Two),
            _ => Err(EnvelopeError::UnknownSuite(number)),
        }
    }
}

/// Format jednego rodzaju koperty: wersja, którą zna czytelnik, największa koperta w bajtach
/// i zestawy z rejestru, które format przyjmuje (podpis nadawcy należy do formatu, więc format
/// jednego rodzaju podpisu nie przyjmuje zestawu z innym).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Format {
    pub version: u64,
    pub most_bytes: usize,
    pub suites: &'static [Suite],
}

/// Jawny nagłówek koperty (FW-208). Wersję daje [`Format`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub suite: Suite,
    pub epoch: u64,
}

/// Błąd czytania koperty.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    #[error("the envelope is larger than its format allows")]
    TooLarge,
    #[error("the envelope has more data items than any envelope may")]
    TooManyItems,
    #[error("the envelope is not a deterministic CBOR map of its format")]
    Malformed,
    #[error("the envelope has format version {0}, which this reader does not know")]
    UnknownVersion(u64),
    #[error("the envelope uses algorithm suite {0}, which this reader does not know")]
    UnknownSuite(u64),
    #[error("the envelope uses algorithm suite {0}, which its format does not take")]
    SuiteNotOfFormat(u64),
}

/// Przeczytana koperta: nagłówek i pola formatu (klucze od [`FIRST_FORMAT_KEY`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Opened {
    pub header: Header,
    fields: Vec<(u64, Value)>,
}

impl Opened {
    /// Pola formatu w kolejności kluczy; czytający je format odrzuca klucze, których nie zna
    /// ([`Opened::only`]).
    pub fn fields(&self) -> &[(u64, Value)] {
        &self.fields
    }

    /// Wartość klucza `key` albo [`EnvelopeError::Malformed`], gdy koperta jej nie ma.
    pub fn required(&self, key: u64) -> Result<&Value, EnvelopeError> {
        self.fields
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
            .ok_or(EnvelopeError::Malformed)
    }

    /// Ta sama koperta, gdy ma tylko klucze z `known`; inaczej [`EnvelopeError::Malformed`].
    pub fn only(self, known: &[u64]) -> Result<Self, EnvelopeError> {
        if self.fields.iter().all(|(k, _)| known.contains(k)) {
            Ok(self)
        } else {
            Err(EnvelopeError::Malformed)
        }
    }
}

/// Kodowanie koperty z nagłówkiem `header` w formacie `format` i polami `fields`. Klucze pól
/// muszą rosnąć ściśle od [`FIRST_FORMAT_KEY`], a zestaw nagłówka należeć do zestawów formatu:
/// jedno i drugie to błąd programu formatu, więc panika.
pub fn encode(format: Format, header: Header, fields: Vec<(u64, Value)>) -> Vec<u8> {
    assert!(
        format.suites.contains(&header.suite),
        "the suite of the header is one of the suites of the format"
    );
    assert!(
        ascending(fields.iter().map(|(k, _)| *k), FIRST_FORMAT_KEY),
        "the keys of an envelope format rise strictly from {FIRST_FORMAT_KEY}"
    );

    let mut entries = vec![
        (VERSION_KEY, cbor::uint(format.version)),
        (SUITE_KEY, cbor::uint(header.suite.number())),
        (EPOCH_KEY, cbor::uint(header.epoch)),
    ];
    entries.extend(fields);
    cbor::encode(&cbor::map(entries))
}

/// Koperta formatu `format` z `bytes`, sprawdzona w kolejności z opisu modułu.
pub fn decode(format: Format, bytes: &[u8]) -> Result<Opened, EnvelopeError> {
    if bytes.len() > format.most_bytes {
        return Err(EnvelopeError::TooLarge);
    }

    let value = cbor::decode(bytes)?;
    let entries = value.as_map().ok_or(EnvelopeError::Malformed)?;
    let mut keyed = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let key = key
            .as_integer()
            .and_then(|k| u64::try_from(k).ok())
            .ok_or(EnvelopeError::Malformed)?;
        keyed.push((key, value));
    }
    if !ascending(keyed.iter().map(|(k, _)| *k), VERSION_KEY) {
        return Err(EnvelopeError::Malformed);
    }

    let header = |key: u64| {
        keyed
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
            .ok_or(EnvelopeError::Malformed)
    };
    let version = cbor::as_uint(header(VERSION_KEY)?)?;
    if version != format.version {
        return Err(EnvelopeError::UnknownVersion(version));
    }
    let suite = Suite::from_number(cbor::as_uint(header(SUITE_KEY)?)?)?;
    if !format.suites.contains(&suite) {
        return Err(EnvelopeError::SuiteNotOfFormat(suite.number()));
    }
    let epoch = cbor::as_uint(header(EPOCH_KEY)?)?;

    let fields: Vec<(u64, Value)> = keyed
        .into_iter()
        .filter(|(k, _)| *k >= FIRST_FORMAT_KEY)
        .map(|(k, v)| (k, v.clone()))
        .collect();
    let opened = Opened {
        header: Header { suite, epoch },
        fields,
    };

    if encode(format, opened.header, opened.fields.clone()) != bytes {
        return Err(EnvelopeError::Malformed);
    }

    Ok(opened)
}

/// Czy `keys` rosną ściśle, a pierwszy jest nie mniejszy niż `from`.
fn ascending(keys: impl Iterator<Item = u64>, from: u64) -> bool {
    let mut next = from;
    for key in keys {
        if key < next {
            return false;
        }
        match key.checked_add(1) {
            Some(after) => next = after,
            None => return false,
        }
    }
    true
}
