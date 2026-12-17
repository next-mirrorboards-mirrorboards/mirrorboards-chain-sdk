//! Reguły łańcucha Mirrorboards dla Rust (FW-71): nazwy, wpis usługi, delegacje, podpisy
//! wywołań, gaz, adresy
//! kont i transakcje, z typami proto łańcucha i Cosmos SDK. Te same reguły ma pakiet Go w tym
//! repozytorium, a obie implementacje czytają wektory z `testdata/`.

pub mod address;
pub mod call;
pub mod chain;
pub mod delegation;
pub mod gas;
pub mod names;
pub mod proto;
pub mod services;
pub mod tx;

mod slug;
