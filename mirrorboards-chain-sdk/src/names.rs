//! Nazwy tożsamości (FW-101).
//!
//! Etykieta ma od 1 do 32 znaków a-z, 0-9 i '-', zaczyna się literą, nie kończy się '-'
//! i nie ma "--". Nazwa najwyższego poziomu to jedna etykieta o długości co najmniej 3.
//! Nazwa w przestrzeni tożsamości najwyższego poziomu to jej nazwa, '/' i etykieta, np.
//! `mania/echo`; głębiej się nie zagnieżdża. Wektory: `testdata/names/vectors.json`.

use std::fmt;

/// Najdłuższa etykieta.
pub const MAX_LABEL_LENGTH: usize = 32;
/// Najkrótsza nazwa najwyższego poziomu.
pub const MIN_TOP_LEVEL_LENGTH: usize = 3;
/// Łączy nazwę tożsamości najwyższego poziomu z etykietą.
pub const SEPARATOR: char = '/';

/// Nazwa tożsamości rozłożona na części; `owner` jest pusty dla nazwy najwyższego poziomu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name<'a> {
    pub owner: Option<&'a str>,
    pub label: &'a str,
}

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.owner {
            Some(owner) => write!(f, "{owner}{SEPARATOR}{}", self.label),
            None => f.write_str(self.label),
        }
    }
}

/// Mówi, czy `s` jest etykietą.
pub fn is_label(s: &str) -> bool {
    let bytes = s.as_bytes();
    let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    if bytes.len() > MAX_LABEL_LENGTH || !first.is_ascii_lowercase() || *last == b'-' {
        return false;
    }
    bytes.windows(2).all(|pair| match pair[1] {
        b'a'..=b'z' | b'0'..=b'9' => true,
        b'-' => pair[0] != b'-',
        _ => false,
    })
}

/// Mówi, czy `name` jest nazwą najwyższego poziomu.
pub fn is_top_level(name: &str) -> bool {
    name.len() >= MIN_TOP_LEVEL_LENGTH && is_label(name)
}

/// Rozkłada pełną nazwę; dla napisu, który nie jest nazwą, zwraca `None`.
pub fn split(name: &str) -> Option<Name<'_>> {
    match name.split_once(SEPARATOR) {
        None => is_top_level(name).then_some(Name {
            owner: None,
            label: name,
        }),
        Some((owner, label)) => (is_top_level(owner) && is_label(label)).then_some(Name {
            owner: Some(owner),
            label,
        }),
    }
}
