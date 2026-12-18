// Package services trzyma reguły wpisu usługi tożsamości (AF-Q158): instalacji, w której
// działa usługa, i typu usługi. Te same reguły ma crate mirrorboards-chain-sdk, a obie
// implementacje czytają wektory z testdata/services/vectors.json.
//
// Instalacja to chain-id jej aura chaina, klucz jej wpisu w spisie instalacji (FW-13): od 1 do 50
// znaków a-z, 0-9 i '-', zaczyna się literą, nie kończy się '-' i nie ma "--". Typ to pełna
// nazwa usługi proto `<wydawca>.<produkt>.v1.<Usługa>` (FW-76, FW-77): wydawca `xboards`
// albo `aura`, produkt z a-z i 0-9 zaczynający się literą, usługa z liter i cyfr zaczynająca
// się wielką literą; cały typ ma najwyżej 128 znaków.
//
// Pakiet importuje tylko bibliotekę standardową Go.
package services

import (
	"strings"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/internal/slug"
)

// MaxInstallationLength to najdłuższa instalacja: najdłuższy chain-id CometBFT.
const MaxInstallationLength = 50

// MaxTypeLength to najdłuższy typ usługi.
const MaxTypeLength = 128

// IsInstallation mówi, czy s jest instalacją.
func IsInstallation(s string) bool {
	return slug.Is(s, MaxInstallationLength)
}

// IsType mówi, czy s jest typem usługi.
func IsType(s string) bool {
	if len(s) > MaxTypeLength {
		return false
	}

	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}

	publisher, product, version, service := parts[0], parts[1], parts[2], parts[3]

	return (publisher == "xboards" || publisher == "aura") &&
		isProduct(product) && version == "v1" && isServiceName(service)
}

func isProduct(s string) bool {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return false
	}

	for i := 1; i < len(s); i++ {
		if (s[i] < 'a' || s[i] > 'z') && (s[i] < '0' || s[i] > '9') {
			return false
		}
	}

	return true
}

func isServiceName(s string) bool {
	if s == "" || s[0] < 'A' || s[0] > 'Z' {
		return false
	}

	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}

	return true
}
