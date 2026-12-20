package identityv1_test

import (
	"math"
	"strings"
	"testing"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"

	identityv1 "github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/mirrorboards/identity/v1"
	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/names"
	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/services"
)

// Najdłuższa tożsamość, którą łańcuch przyjmuje (najdłuższe numery, nazwa z dwóch najdłuższych
// etykiet, klucz i jawny wpis usługi z najdłuższą instalacją i typem), ma dokładnie
// MaxIdentityBytes bajtów.
func TestTheLongestIdentityHasMaxIdentityBytes(t *testing.T) {
	label := "a" + strings.Repeat("b", names.MaxLabelLength-1)
	typ := "xboards.p.v1.S" + strings.Repeat("s", services.MaxTypeLength-len("xboards.p.v1.S"))
	installation := "a" + strings.Repeat("b", services.MaxInstallationLength-1)
	if !names.IsLabel(label) || !services.IsType(typ) || !services.IsInstallation(installation) {
		t.Fatal("the longest parts are not valid")
	}

	identity := identityv1.Identity{
		Number: math.MaxUint64,
		Name:   names.Name{Owner: label, Label: label}.String(),
		Owner:  math.MaxUint64,
		Key:    secp256k1.GenPrivKey().PubKey().Bytes(),
		Service: &identityv1.Service{Entry: &identityv1.Service_Public{Public: &identityv1.PublicService{
			Installation: installation,
			Type:         typ,
		}}},
	}
	if got := identity.Size(); got != identityv1.MaxIdentityBytes {
		t.Fatalf("the longest identity has %d bytes, MaxIdentityBytes is %d", got, identityv1.MaxIdentityBytes)
	}
}
