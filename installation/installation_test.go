package installation_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"cosmossdk.io/math"
	"github.com/cosmos/cosmos-sdk/types"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/installation"
	installationv1 "github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/mirrorboards/installation/v1"
)

type vectors struct {
	Description string `json:"description"`
	Endpoints   []struct {
		Input string `json:"input"`
		Valid bool   `json:"valid"`
	} `json:"endpoints"`
	Installations []struct {
		Installation struct {
			ChainID    string `json:"chain_id"`
			Aura       string `json:"aura"`
			FeeGranter string `json:"fee_granter"`
			GasPrice   *struct {
				Denom  string `json:"denom"`
				Amount string `json:"amount"`
			} `json:"gas_price"`
		} `json:"installation"`
		Valid bool `json:"valid"`
	} `json:"installations"`
}

func readVectors(t *testing.T) vectors {
	t.Helper()

	data, err := os.ReadFile("../testdata/installation/vectors.json")
	if err != nil {
		t.Fatal(err)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var v vectors
	if err := decoder.Decode(&v); err != nil {
		t.Fatal(err)
	}

	if len(v.Endpoints) == 0 || len(v.Installations) == 0 {
		t.Fatal("the installation vectors are empty")
	}

	return v
}

func TestEndpointsFollowTheVectors(t *testing.T) {
	for _, c := range readVectors(t).Endpoints {
		if got := installation.IsEndpoint(c.Input); got != c.Valid {
			t.Errorf("IsEndpoint(%q) = %v, want %v", c.Input, got, c.Valid)
		}
	}
}

func TestInstallationsFollowTheVectors(t *testing.T) {
	for _, c := range readVectors(t).Installations {
		entry := installationv1.Installation{ChainId: c.Installation.ChainID, Aura: c.Installation.Aura, FeeGranter: c.Installation.FeeGranter}
		if price := c.Installation.GasPrice; price != nil {
			// Cena w wektorach jest w zapisie na drucie: wartość × 10^18.
			wire, ok := new(big.Int).SetString(price.Amount, 10)
			if !ok {
				t.Fatalf("the amount %q is not an integer", price.Amount)
			}
			entry.GasPrice = &types.DecCoin{Denom: price.Denom, Amount: math.LegacyNewDecFromBigIntWithPrec(wire, math.LegacyPrecision)}
		}
		err := installationv1.ValidateInstallation(entry)
		if (err == nil) != c.Valid {
			t.Errorf("ValidateInstallation(%+v) = %v, want valid %v", c.Installation, err, c.Valid)
		}
	}
}

func TestTheGasPriceStaysUnderTheCeilingInItsDenomination(t *testing.T) {
	ceiling := installationv1.Params{MaxGasPrice: &types.DecCoin{Denom: "uakt", Amount: math.LegacyMustNewDecFromStr("0.1")}}
	if err := installationv1.ValidateParams(ceiling); err != nil {
		t.Fatal(err)
	}

	for price, valid := range map[string]bool{
		"0.1uakt":                  true,
		"0.025uakt":                true,
		"0.100000000000000001uakt": false,
		"1uakt":                    false,
		"0.025uact":                false,
	} {
		coin, err := types.ParseDecCoin(price)
		if err != nil {
			t.Fatal(err)
		}

		err = installationv1.ValidateGasPrice(installationv1.Installation{GasPrice: &coin}, ceiling)
		if (err == nil) != valid || (err != nil && !errors.Is(err, installationv1.ErrGasPrice)) {
			t.Errorf("ValidateGasPrice(%s) = %v, want valid %v", price, err, valid)
		}
	}

	for _, params := range []installationv1.Params{
		{},
		{MaxGasPrice: &types.DecCoin{Denom: "uakt", Amount: math.LegacyZeroDec()}},
		{MaxGasPrice: &types.DecCoin{Denom: "uakt", Amount: math.LegacyNewDec(-1)}},
		{MaxGasPrice: &types.DecCoin{Denom: "1akt", Amount: math.LegacyNewDec(1)}},
	} {
		if err := installationv1.ValidateParams(params); !errors.Is(err, installationv1.ErrInvalidParams) {
			t.Errorf("ValidateParams(%v) = %v, want ErrInvalidParams", params, err)
		}
	}
}
