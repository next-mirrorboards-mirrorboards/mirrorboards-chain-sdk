// Package names trzyma reguły nazw tożsamości łańcucha Mirrorboards (FW-71, FW-101).
//
// Etykieta ma od 1 do 32 znaków a-z, 0-9 i '-', zaczyna się literą, nie kończy się '-'
// i nie ma "--". Nazwa najwyższego poziomu to jedna etykieta o długości co najmniej 3.
// Nazwa w przestrzeni tożsamości najwyższego poziomu to jej nazwa, '/' i etykieta, np.
// `mania/echo`; głębiej się nie zagnieżdża. Te same reguły ma crate mirrorboards-chain-sdk,
// a obie implementacje czytają wektory z testdata/names/vectors.json.
//
// Pakiet importuje tylko bibliotekę standardową Go.
package names

import "strings"

const (
	// MaxLabelLength to najdłuższa etykieta.
	MaxLabelLength = 32
	// MinTopLevelLength to najkrótsza nazwa najwyższego poziomu.
	MinTopLevelLength = 3
	// Separator łączy nazwę tożsamości najwyższego poziomu z etykietą.
	Separator = "/"
)

// Name to nazwa tożsamości rozłożona na części. Owner jest pusty dla nazwy najwyższego
// poziomu.
type Name struct {
	Owner string
	Label string
}

// String składa nazwę z powrotem.
func (n Name) String() string {
	if n.Owner == "" {
		return n.Label
	}

	return n.Owner + Separator + n.Label
}

// IsLabel mówi, czy s jest etykietą.
func IsLabel(s string) bool {
	if len(s) < 1 || len(s) > MaxLabelLength {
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

// IsTopLevel mówi, czy name jest nazwą najwyższego poziomu.
func IsTopLevel(name string) bool {
	return len(name) >= MinTopLevelLength && IsLabel(name)
}

// Split rozkłada pełną nazwę; dla napisu, który nie jest nazwą, zwraca false.
func Split(name string) (Name, bool) {
	owner, label, owned := strings.Cut(name, Separator)
	if !owned {
		if !IsTopLevel(name) {
			return Name{}, false
		}

		return Name{Label: name}, true
	}

	if !IsTopLevel(owner) || !IsLabel(label) {
		return Name{}, false
	}

	return Name{Owner: owner, Label: label}, true
}
