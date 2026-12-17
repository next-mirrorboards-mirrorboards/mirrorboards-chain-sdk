package identityv1_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"

	identityv1 "github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/mirrorboards/identity/v1"
)

func TestParseKeyAcceptsACompressedPoint(t *testing.T) {
	key := secp256k1.GenPrivKey().PubKey().Bytes()

	parsed, err := identityv1.ParseKey(key)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(parsed.Bytes(), key) {
		t.Fatal("parsed key differs")
	}
}

func TestParseKeyRejectsOtherBytes(t *testing.T) {
	key := secp256k1.GenPrivKey().PubKey().Bytes()

	uncompressed := append([]byte{0x04}, key[1:]...)
	offCurve := append([]byte{0x02}, bytes.Repeat([]byte{0xff}, 32)...)

	for name, input := range map[string][]byte{
		"empty":        nil,
		"short":        key[:32],
		"long":         append(append([]byte(nil), key...), 0),
		"uncompressed": uncompressed,
		"off curve":    offCurve,
	} {
		if _, err := identityv1.ParseKey(input); !errors.Is(err, identityv1.ErrInvalidKey) {
			t.Errorf("%s: err = %v, want ErrInvalidKey", name, err)
		}
	}
}
