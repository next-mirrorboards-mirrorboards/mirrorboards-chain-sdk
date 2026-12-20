package identityv1

import (
	"encoding/binary"
)

// Magazyn modułu tożsamości to część protokołu połączenia (FW-6, FW-11): aura trzyma nagłówki
// Mirrorboards, a strażnik sprawdza wpisy z dowodem względem ich korzenia. Dowód wskazuje wpis
// po nazwie magazynu i kluczu, więc klucze i ich kodowanie są tutaj, a keeper modułu bierze je
// stąd.

// StoreKey to nazwa magazynu modułu tożsamości w magazynie łańcucha.
const StoreKey = "identity"

// MaxIdentityBytes to najdłuższa zakodowana tożsamość, którą łańcuch przyjmuje: najdłuższe numery,
// nazwa z dwóch najdłuższych etykiet, klucz i jawny wpis usługi z najdłuższą instalacją i typem.
// Czytelnik dowodu tożsamości (przypięcie w aurze) odrzuca dłuższe bajty przed dowodem. Wpis
// zapieczętowany (przekrój 2) zmieni tę granicę.
const MaxIdentityBytes = 313

// Przedrostki kolekcji modułu tożsamości.
const (
	// IdentitiesPrefix: numer tożsamości → Identity.
	IdentitiesPrefix byte = 1
	// NamesPrefix: pełna nazwa → numer tożsamości.
	NamesPrefix byte = 2
	// RevocationsPrefix: (numer tożsamości, klucz z delegacji) → RevokedValue.
	RevocationsPrefix byte = 3
	// NumbersPrefix: następny wolny numer tożsamości.
	NumbersPrefix byte = 4
)

// IdentityKey to klucz tożsamości o numerze: przedrostek i numer jako 8 bajtów big-endian
// (collections.Uint64Key).
func IdentityKey(number uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{IdentitiesPrefix}, number)
}

// NameKey to klucz numeru tożsamości o pełnej nazwie: przedrostek i bajty nazwy
// (collections.StringKey na końcu klucza).
func NameKey(name string) []byte {
	return append([]byte{NamesPrefix}, name...)
}

// RevocationKey to klucz odwołania delegacji klucza key tożsamości o numerze: przedrostek,
// numer jako 8 bajtów big-endian i bajty klucza (collections.Pair z Uint64Key i BytesKey na
// końcu). Delegacja nieodwołana to dowód nieobecności tego klucza.
func RevocationKey(number uint64, key []byte) []byte {
	return append(binary.BigEndian.AppendUint64([]byte{RevocationsPrefix}, number), key...)
}

// NumbersKey to klucz następnego wolnego numeru tożsamości (collections.Sequence): sam
// przedrostek. Wartość to NumberValue; tożsamości mają numery mniejsze od niej.
func NumbersKey() []byte {
	return []byte{NumbersPrefix}
}

// RevokedValue to wartość odwołania (collections.BoolValue, true). Nie jest pusta: ICS23 nie
// liczy dowodu wpisu z pustą wartością, a taki wpis jako sąsiad psułby też dowody nieobecności
// kluczy obok niego.
func RevokedValue() []byte {
	return []byte{1}
}

// NumberValue to wartość kolekcji Names: numer tożsamości jako 8 bajtów big-endian
// (collections.Uint64Value).
func NumberValue(number uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, number)
}
