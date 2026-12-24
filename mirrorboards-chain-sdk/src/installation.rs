//! Wpis spisu instalacji Aury (FW-13).
//!
//! Chain-id to instalacja z reguł wpisu usługi ([`crate::services::is_installation`]): wpis
//! usługi wskazuje instalację tym samym chain-id. Adres to `http://` albo `https://`, host
//! i opcjonalny port, bez ścieżki, zapytania, fragmentu i userinfo, cały najwyżej 256 bajtów.
//! Host to nazwa DNS małymi literami (etykiety od 1 do 63 znaków a-z, 0-9 i '-', bez '-' na
//! krańcach, ostatnia nie z samych cyfr) albo adres IPv4 w zapisie dziesiętnym bez zer
//! wiodących. Port to liczba od 1 do 65535 bez zer wiodących. Płatnik to kanoniczny adres konta aury, a cena gazu dodatnia `DecCoin` w denominacji Cosmos
//! (FW-285); sufitu ceny spisu pilnuje łańcuch, nie klient (M3), a sufit każdej opłaty transakcji aury
//! to [`FEE_DENOM`], [`MOST_GAS_PRICE`] i [`MOST_GAS`] (FW-301). Te same reguły ma pakiet Go
//! `installation` z `installationv1.ValidateInstallation`; wektory:
//! `testdata/installation/vectors.json`.

use crate::address;
use crate::proto::cosmos::base::v1beta1::DecCoin;
use crate::proto::mirrorboards::installation::v1::Installation;
use crate::services;
use crate::tx;

/// Nazwa magazynu modułu spisu instalacji w magazynie łańcucha. Dowód wskazuje wpis po nazwie
/// magazynu i kluczu, więc oba są częścią protokołu.
pub const STORE_KEY: &str = "installation";

/// Klucz parametrów spisu (`Params`, z numerem operatora sieci) w magazynie [`STORE_KEY`]: to samo
/// co `collections.NewPrefix(1)` w keeperze modułu.
pub const PARAMS_KEY: [u8; 1] = [1];

/// Przedrostek adresów kont aury.
pub const AURA_PREFIX: &str = "akash";

/// Denominacja każdej opłaty transakcji aury (FW-301). [`FEE_DENOM`], [`MOST_GAS_PRICE`]
/// i [`MOST_GAS`] to sufit każdej opłaty transakcji aury, którą podpisuje demon skarbca, nie
/// tylko płatności przez płatnika instalacji: rdzeń podpisu odmawia opłaty w innej denominacji,
/// z większym limitem gazu albo wyższej niż ⌈[`MOST_GAS_PRICE`] × limit gazu / 10^18⌉, a łańcuch
/// Mirrorboards nie przyjmuje sufitu ceny spisu (`Params.max_gas_price`) powyżej
/// [`MOST_GAS_PRICE`]. Te same stałe ma pakiet Go `installation`; wektor:
/// `fee_ceiling` w `testdata/installation/vectors.json`.
pub const FEE_DENOM: &str = "uakt";

/// Najwyższa cena gazu w jednostkach 10^-18 [`FEE_DENOM`] za jednostkę gazu: 0,25 uakt (FW-301).
pub const MOST_GAS_PRICE: u128 = 250_000_000_000_000_000;

/// Najwięcej gazu jednej transakcji aury (FW-301).
pub const MOST_GAS: u64 = 5_000_000;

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
    if !tx::is_denom(&coin.denom) {
        return None;
    }
    Some(GasPrice {
        denom: coin.denom.clone(),
        atto: tx::amount(&coin.amount)?,
    })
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
