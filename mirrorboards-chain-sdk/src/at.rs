//! Gdzie działa usługa (FW-316): najem jej komórki albo, przy wspólnej usłudze, jej miejsce
//! u providera. Tak wskazują ją wiązanie w aurze, delegacja `SERVICE` ([`crate::delegation`])
//! i podpis wywołania ([`crate::call`]). Postać najmu i miejsca zna SDK aury; tu to napisy, które
//! porównuje się bajt po bajcie.

/// Miejsce działania usługi: dokładnie jedno z dwóch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At<'a> {
    /// Najem w jedynej formie `owner/dseq/gseq/oseq/provider`.
    Lease(&'a str),
    /// Miejsce wspólnej usługi w jedynej formie `provider/nazwa`.
    Place(&'a str),
}

impl<'a> At<'a> {
    /// Miejsce z dwóch pól, z których wypełnione ma być dokładnie jedno; inaczej `None`.
    pub fn of(lease: &'a str, place: &'a str) -> Option<Self> {
        match (lease.is_empty(), place.is_empty()) {
            (false, true) => Some(Self::Lease(lease)),
            (true, false) => Some(Self::Place(place)),
            (true, true) | (false, false) => None,
        }
    }

    /// Pola `lease` i `place`: jedno z nich jest puste.
    pub fn fields(self) -> (&'a str, &'a str) {
        match self {
            Self::Lease(lease) => (lease, ""),
            Self::Place(place) => ("", place),
        }
    }
}
