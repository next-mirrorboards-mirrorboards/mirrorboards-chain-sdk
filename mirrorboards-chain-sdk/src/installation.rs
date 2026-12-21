//! Wpis spisu instalacji Aury (FW-13).
//!
//! Chain-id to instalacja z reguł wpisu usługi ([`crate::services::is_installation`]): wpis
//! usługi wskazuje instalację tym samym chain-id. Adres to `http://` albo `https://`, host
//! i opcjonalny port, bez ścieżki, zapytania, fragmentu i userinfo, cały najwyżej 256 bajtów.
//! Host to nazwa DNS małymi literami (etykiety od 1 do 63 znaków a-z, 0-9 i '-', bez '-' na
//! krańcach, ostatnia nie z samych cyfr) albo adres IPv4 w zapisie dziesiętnym bez zer
//! wiodących. Port to liczba od 1 do 65535 bez zer wiodących. Płatnik to kanoniczny adres konta aury, a cena gazu dodatnia `DecCoin` w denominacji Cosmos
//! (FW-285); sufitu ceny pilnuje łańcuch, nie klient (M3). Te same reguły ma pakiet Go
//! `installation` z `installationv1.ValidateInstallation`; wektory:
//! `testdata/installation/vectors.json`.

use crate::address;
use crate::proto::cosmos::base::v1beta1::DecCoin;
use crate::proto::mirrorboards::installation::v1::Installation;
use crate::services;

/// Przedrostek adresów kont aury.
pub const AURA_PREFIX: &str = "akash";

/// Cena gazu wpisu instalacji.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GasPrice {
    /// Denominacja opłaty.
    pub denom: String,
    /// Cena w jednostkach 10^-18 denominacji za jednostkę gazu, większa od zera.
    pub atto: u128,
}

/// Cena gazu z `DecCoin` w zapisie na drucie (`LegacyDec`: wartość × 10^18), gdy jest ceną:
/// denominacja Cosmos i liczba dziesiętna bez zer wiodących od 1 do 2^128 − 1.
pub fn gas_price(coin: &DecCoin) -> Option<GasPrice> {
    if !is_denom(&coin.denom)
        || !is_digits(&coin.amount)
        || (coin.amount.len() > 1 && coin.amount.starts_with('0'))
    {
        return None;
    }
    let atto = coin.amount.parse::<u128>().ok().filter(|atto| *atto > 0)?;
    Some(GasPrice {
        denom: coin.denom.clone(),
        atto,
    })
}

/// Denominacja Cosmos: litera, potem od 2 do 127 znaków z liter, cyfr i `/:._-`.
fn is_denom(s: &str) -> bool {
    let bytes = s.as_bytes();
    (3..=128).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/:._-".contains(byte))
}

/// Najdłuższy adres.
pub const MAX_ENDPOINT_LENGTH: usize = 256;

/// Mówi, czy `s` jest adresem we wpisie instalacji.
pub fn is_endpoint(s: &str) -> bool {
    if s.len() > MAX_ENDPOINT_LENGTH {
        return false;
    }

    let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    else {
        return false;
    };

    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    };
    if port.is_some_and(|port| !is_port(port)) {
        return false;
    }

    is_ipv4(host) || is_dns_name(host)
}

/// Mówi, czy wpis instalacji jest poprawny.
pub fn is_installation(installation: &Installation) -> bool {
    services::is_installation(&installation.chain_id)
        && is_endpoint(&installation.aura)
        && address::is_account_with(AURA_PREFIX, &installation.fee_granter)
        && installation
            .gas_price
            .as_option()
            .is_some_and(|price| gas_price(price).is_some())
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|byte| byte.is_ascii_digit())
}

/// Liczba dziesiętna bez zer wiodących od 0 do `max`.
fn is_number(s: &str, max: u64) -> bool {
    is_digits(s)
        && !(s.len() > 1 && s.starts_with('0'))
        && s.parse::<u64>().is_ok_and(|value| value <= max)
}

fn is_port(s: &str) -> bool {
    is_number(s, 65535) && s != "0"
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|part| is_number(part, 255))
}

fn is_dns_name(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    labels.iter().all(|label| is_label(label))
        // Nazwa z samych cyfr i kropek to nie nazwa DNS, tylko zły adres IPv4.
        && labels.last().is_some_and(|last| !is_digits(last))
}

fn is_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}
