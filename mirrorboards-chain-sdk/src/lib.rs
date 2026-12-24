//! Reguły łańcucha Mirrorboards dla Rust (FW-71): nazwy, wpis usługi, wpis spisu instalacji
//! (FW-13), miejsce działania usługi, delegacje, koperty szyfrowane z rejestrem zestawów algorytmów (FW-208, FW-209), prośby o grant opłat aury (FW-285), podpisy wywołań, gaz, adresy kont, transakcje oraz klucze i dowody wpisów
//! magazynu tożsamości (FW-11), z typami proto łańcucha i Cosmos SDK. Te same reguły ma pakiet Go w tym
//! repozytorium, a obie implementacje czytają wektory z `testdata/`. Tylko w Rust: granica odpowiedzi
//! węzła, sprawdzana przed dekodowaniem ([`wire`]).

pub mod address;
pub mod at;
pub mod call;
#[cfg(feature = "rpc")]
pub mod chain;
pub mod delegation;
pub mod envelope;
pub mod gas;
pub mod grant_request;
pub mod identity;
pub mod installation;
pub mod names;
pub mod proof;
pub mod proto;
pub mod services;
pub mod tx;
pub mod wire;

mod slug;
