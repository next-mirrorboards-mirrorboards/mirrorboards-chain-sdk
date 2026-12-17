//! Gaz transakcji tożsamości. Łańcuch nie ma opłat, więc klient daje stały limit zamiast
//! symulacji: transakcja, która zakłada konto podpisującego, musi mieć w chwili zakładania
//! konta jeszcze [`CREATE_ACCOUNT_GAS`] gazu, a zużywa w całości mniej, więc limit
//! z symulacji dałby odmowę. Te same stałe ma Go (`identityv1`); wartości są w
//! `testdata/gas/vectors.json`.

/// Gaz, który musi zostać transakcji, gdy ante zakłada konto jej podpisującego.
pub const CREATE_ACCOUNT_GAS: u64 = 100_000;

/// Limit gazu każdej transakcji z jedną wiadomością tożsamości.
pub const IDENTITY_GAS_LIMIT: u64 = 200_000;
