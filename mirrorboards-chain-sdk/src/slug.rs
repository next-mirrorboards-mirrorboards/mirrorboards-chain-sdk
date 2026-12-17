//! Jedna gramatyka krótkich nazw, wspólna dla etykiet tożsamości i instalacji: znaki a-z,
//! 0-9 i '-', pierwsza litera, bez '-' na końcu i bez "--".

/// Mówi, czy `s` ma od 1 do `max_length` znaków gramatyki.
pub(crate) fn is(s: &str, max_length: usize) -> bool {
    let bytes = s.as_bytes();
    let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    if bytes.len() > max_length || !first.is_ascii_lowercase() || *last == b'-' {
        return false;
    }
    bytes.windows(2).all(|pair| match pair[1] {
        b'a'..=b'z' | b'0'..=b'9' => true,
        b'-' => pair[0] != b'-',
        _ => false,
    })
}
