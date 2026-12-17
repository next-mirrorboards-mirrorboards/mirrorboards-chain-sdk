package identityv1_test

import (
	"encoding/json"
	"os"
	"testing"

	identityv1 "github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/mirrorboards/identity/v1"
)

func TestGasConstantsMatchTheVectors(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/gas/vectors.json")
	if err != nil {
		t.Fatal(err)
	}

	var vectors struct {
		CreateAccountGas uint64 `json:"create_account_gas"`
		IdentityGasLimit uint64 `json:"identity_gas_limit"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	if identityv1.CreateAccountGas != vectors.CreateAccountGas || identityv1.IdentityGasLimit != vectors.IdentityGasLimit {
		t.Fatalf("constants %d, %d; vectors %+v", identityv1.CreateAccountGas, identityv1.IdentityGasLimit, vectors)
	}

	if identityv1.IdentityGasLimit <= identityv1.CreateAccountGas {
		t.Fatal("the gas limit leaves no room above CreateAccountGas")
	}
}
