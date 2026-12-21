// Package installation trzyma reguły wpisu spisu instalacji Aury (FW-13). Chain-id wpisu to
// instalacja z reguł wpisu usługi (services.IsInstallation): wpis usługi wskazuje instalację
// tym samym chain-id. Adres to `http://` albo `https://`, host i opcjonalny port, bez ścieżki,
// zapytania, fragmentu i userinfo, cały najwyżej 256 bajtów. Host to nazwa DNS małymi literami
// (etykiety od 1 do 63 znaków a-z, 0-9 i '-', bez '-' na krańcach, ostatnia nie z samych cyfr)
// albo adres IPv4 w zapisie dziesiętnym bez zer wiodących. Port to liczba od 1 do 65535 bez zer
// wiodących. Te same reguły ma crate mirrorboards-chain-sdk, a obie implementacje czytają
// wektory z testdata/installation/vectors.json.
//
// Pakiet importuje tylko bibliotekę standardową Go.
package installation

import (
	"strconv"
	"strings"
)

// FeeDenom, MostGasPrice i MostGas to sufit każdej opłaty transakcji aury, którą podpisuje
// demon skarbca, nie tylko płatności przez płatnika instalacji (FW-301): rdzeń podpisu odmawia
// opłaty w innej denominacji, z większym limitem gazu albo wyższej niż
// ⌈MostGasPrice × limit gazu / 10^18⌉, a łańcuch Mirrorboards nie przyjmuje sufitu ceny spisu
// (Params.MaxGasPrice) powyżej MostGasPrice. Te same stałe ma crate mirrorboards-chain-sdk;
// wektor: fee_ceiling w testdata/installation/vectors.json.
const (
	// FeeDenom to denominacja każdej opłaty transakcji aury.
	FeeDenom = "uakt"
	// MostGasPrice to najwyższa cena gazu w jednostkach 10^-18 FeeDenom za jednostkę gazu:
	// 0,25 uakt.
	MostGasPrice uint64 = 250_000_000_000_000_000
	// MostGas to najwięcej gazu jednej transakcji aury.
	MostGas uint64 = 5_000_000
)

// MaxEndpointLength to najdłuższy adres.
const MaxEndpointLength = 256

// IsEndpoint mówi, czy s jest adresem we wpisie instalacji.
func IsEndpoint(s string) bool {
	if len(s) > MaxEndpointLength {
		return false
	}

	var rest string
	switch {
	case strings.HasPrefix(s, "https://"):
		rest = s[len("https://"):]
	case strings.HasPrefix(s, "http://"):
		rest = s[len("http://"):]
	default:
		return false
	}

	host, port, hasPort := strings.Cut(rest, ":")
	if hasPort && !isPort(port) {
		return false
	}

	return isIPv4(host) || isDNSName(host)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}

	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return true
}

// isNumber mówi, czy s to liczba dziesiętna bez zer wiodących od 0 do max.
func isNumber(s string, max uint64) bool {
	if !isDigits(s) || (len(s) > 1 && s[0] == '0') {
		return false
	}

	value, err := strconv.ParseUint(s, 10, 64)

	return err == nil && value <= max
}

func isPort(s string) bool {
	return isNumber(s, 65535) && s != "0"
}

func isIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}

	for _, part := range parts {
		if !isNumber(part, 255) {
			return false
		}
	}

	return true
}

func isDNSName(s string) bool {
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if !isLabel(label) {
			return false
		}
	}

	// Nazwa z samych cyfr i kropek to nie nazwa DNS, tylko zły adres IPv4.
	return !isDigits(labels[len(labels)-1])
}

func isLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}

	return true
}
