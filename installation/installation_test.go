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
	FeeCeiling  struct {
		Denom        string `json:"denom"`
		MostGasPrice string `json:"most_gas_price"`
		MostGas      uint64 `json:"most_gas"`
		MostFee      string `json:"most_fee"`
	} `json:"fee_ceiling"`
	Endpoints []struct {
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
		// Sufit spisu nad sufitem opłat FW-301 albo w innej denominacji.
		{MaxGasPrice: &types.DecCoin{Denom: "uakt", Amount: math.LegacyMustNewDecFromStr("0.250000000000000001")}},
		{MaxGasPrice: &types.DecCoin{Denom: "uakt", Amount: math.LegacyNewDec(1)}},
		{MaxGasPrice: &types.DecCoin{Denom: "uatom", Amount: math.LegacyMustNewDecFromStr("0.1")}},
	} {
		if err := installationv1.ValidateParams(params); !errors.Is(err, installationv1.ErrInvalidParams) {
			t.Errorf("ValidateParams(%v) = %v, want ErrInvalidParams", params, err)
		}
	}
}

// Sufit opłat transakcji aury (FW-301) to te same liczby co w wektorze, który czyta też Rust,
// a najwyższa opłata to ⌈cena × gaz / 10^18⌉ z tych stałych.
func TestTheFeeCeilingFollowsTheVector(t *testing.T) {
	ceiling := readVectors(t).FeeCeiling
	if installation.FeeDenom != ceiling.Denom || installation.MostGas != ceiling.MostGas {
		t.Fatalf("FeeDenom %q, MostGas %d, want %+v", installation.FeeDenom, installation.MostGas, ceiling)
	}

	price := new(big.Int).SetUint64(installation.MostGasPrice)
	if price.String() != ceiling.MostGasPrice {
		t.Fatalf("MostGasPrice %s, want %s", price, ceiling.MostGasPrice)
	}

	fee := math.LegacyNewDecFromBigIntWithPrec(price, math.LegacyPrecision).MulInt64(int64(installation.MostGas)).Ceil().TruncateInt()
	if fee.String() != ceiling.MostFee {
		t.Fatalf("the most fee %s, want %s", fee, ceiling.MostFee)
	}
}

// Sufit spisu równy sufitowi opłat FW-301 przechodzi, a cena wpisu równa sufitowi spisu też.
func TestAParamsCeilingAtTheMostGasPriceIsValid(t *testing.T) {
	ceiling := installationv1.Params{MaxGasPrice: &types.DecCoin{Denom: installation.FeeDenom, Amount: math.LegacyMustNewDecFromStr("0.25")}}
	if err := installationv1.ValidateParams(ceiling); err != nil {
		t.Fatal(err)
	}

	price := types.NewDecCoinFromDec(installation.FeeDenom, math.LegacyMustNewDecFromStr("0.25"))
	if err := installationv1.ValidateGasPrice(installationv1.Installation{GasPrice: &price}, ceiling); err != nil {
		t.Fatal(err)
	}
}
