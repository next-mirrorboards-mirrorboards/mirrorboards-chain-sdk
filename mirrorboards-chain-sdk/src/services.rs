//! Wpis usługi tożsamości (AF-Q158): instalacja, w której działa usługa, i typ usługi.
//!
//! Instalacja to chain-id jej aura chaina, klucz jej wpisu w spisie instalacji (FW-13): od 1 do 50
//! znaków a-z, 0-9 i '-', zaczyna się literą, nie kończy się '-' i nie ma "--". Typ to pełna
//! nazwa usługi proto `<wydawca>.<produkt>.v1.<Usługa>` (FW-76, FW-77): wydawca `xboards`
//! albo `aura`, produkt z a-z i 0-9 zaczynający się literą, usługa z liter i cyfr zaczynająca
//! się wielką literą; cały typ ma najwyżej 128 znaków. Wektory: `testdata/services/vectors.json`.

/// Najdłuższa instalacja: najdłuższy chain-id CometBFT.
pub const MAX_INSTALLATION_LENGTH: usize = 50;

/// Najdłuższy typ usługi.
pub const MAX_TYPE_LENGTH: usize = 128;

/// Mówi, czy `s` jest instalacją.
pub fn is_installation(s: &str) -> bool {
    crate::slug::is(s, MAX_INSTALLATION_LENGTH)
}

/// Mówi, czy `s` jest typem usługi.
pub fn is_type(s: &str) -> bool {
    if s.len() > MAX_TYPE_LENGTH {
        return false;
    }
    let mut parts = s.split('.');
    let (Some(publisher), Some(product), Some(version), Some(service), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    matches!(publisher, "xboards" | "aura")
        && is_product(product)
        && version == "v1"
        && is_service_name(service)
}

fn is_product(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

fn is_service_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_uppercase())
        && bytes.all(|byte| byte.is_ascii_alphanumeric())
}
