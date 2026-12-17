package identityv1

import (
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	errorsmod "cosmossdk.io/errors"

	cryptosecp256k1 "github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
)

// KeyLength to długość klucza tożsamości i klucza delegacji: skompresowany klucz publiczny
// secp256k1.
const KeyLength = secp256k1.PubKeyBytesLenCompressed

// ParseKey sprawdza klucz: 33 bajty, postać skompresowana, punkt na krzywej.
func ParseKey(key []byte) (*cryptosecp256k1.PubKey, error) {
	if len(key) != KeyLength {
		return nil, errorsmod.Wrapf(ErrInvalidKey, "key has %d bytes, want %d", len(key), KeyLength)
	}

	// Skompresowany klucz zaczyna się bajtem 0x02 albo 0x03 (parzystość y).
	if key[0] != 0x02 && key[0] != 0x03 {
		return nil, errorsmod.Wrap(ErrInvalidKey, "key is not in compressed form")
	}

	if _, err := secp256k1.ParsePubKey(key); err != nil {
		return nil, errorsmod.Wrapf(ErrInvalidKey, "key is not a point on secp256k1: %v", err)
	}

	return &cryptosecp256k1.PubKey{Key: append([]byte(nil), key...)}, nil
}

// KeyAddress zwraca adres konta klucza tożsamości (mirrorboards1…).
func KeyAddress(key []byte) (sdk.AccAddress, error) {
	pubKey, err := ParseKey(key)
	if err != nil {
		return nil, err
	}

	return sdk.AccAddress(pubKey.Address()), nil
}
