// Package slug trzyma jedną gramatykę krótkich nazw, wspólną dla etykiet tożsamości
// i instalacji: znaki a-z, 0-9 i '-', pierwsza litera, bez '-' na końcu i bez "--".
package slug

// Is mówi, czy s ma od 1 do maxLength znaków gramatyki.
func Is(s string, maxLength int) bool {
	if len(s) < 1 || len(s) > maxLength {
		return false
	}

	if s[0] < 'a' || s[0] > 'z' || s[len(s)-1] == '-' {
		return false
	}

	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-':
			if s[i-1] == '-' {
				return false
			}
		default:
			return false
		}
	}

	return true
}
