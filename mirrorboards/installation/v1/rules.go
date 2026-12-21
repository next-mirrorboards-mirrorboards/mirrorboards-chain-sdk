package installationv1

import (
	"math/big"

	errorsmod "cosmossdk.io/errors"
	"cosmossdk.io/math"

	"github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/bech32"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/installation"
	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/services"
)

// AuraPrefix to przedrostek adresów kont aury.
const AuraPrefix = "akash"

// maxPriceBits to najwięcej bitów ceny gazu w zapisie na drucie (LegacyDec: wartość × 10^18):
// cena mieści się w 128 bitach bez znaku, więc klienci liczą opłatę bez dużych liczb.
const maxPriceBits = 128

// ValidateInstallation sprawdza wpis instalacji bez parametrów spisu: chain-id i adres regułami
// pakietów services i installation, płatnika jako kanoniczny adres konta aury i cenę gazu.
// Sufitu ceny pilnuje ValidateGasPrice.
func ValidateInstallation(entry Installation) error {
	if !services.IsInstallation(entry.ChainId) {
		return errorsmod.Wrapf(ErrInvalidInstallation, "chain id %q is not an installation", entry.ChainId)
	}

	if !installation.IsEndpoint(entry.Aura) {
		return errorsmod.Wrapf(ErrInvalidInstallation, "aura %q is not an endpoint", entry.Aura)
	}

	if !IsAuraAccount(entry.FeeGranter) {
		return errorsmod.Wrapf(ErrInvalidInstallation, "fee granter %q is not an aura account", entry.FeeGranter)
	}

	if !IsPrice(entry.GasPrice) {
		return errorsmod.Wrapf(ErrInvalidInstallation, "gas price %v is not a positive price", entry.GasPrice)
	}

	return nil
}

// mostGasPrice to installation.MostGasPrice jako cena: wartość × 10^-18.
var mostGasPrice = math.LegacyNewDecFromBigIntWithPrec(new(big.Int).SetUint64(installation.MostGasPrice), math.LegacyPrecision)

// ValidateParams sprawdza parametry spisu: sufit ceny gazu to dodatnia cena w
// installation.FeeDenom nie wyżej niż installation.MostGasPrice (FW-301), więc genesis ani
// zmiana parametrów nie dopuści wpisu, za który demon skarbca nie podpisze opłaty.
func ValidateParams(params Params) error {
	if !IsPrice(params.MaxGasPrice) {
		return errorsmod.Wrapf(ErrInvalidParams, "max gas price %v is not a positive price", params.MaxGasPrice)
	}

	if params.MaxGasPrice.Denom != installation.FeeDenom {
		return errorsmod.Wrapf(ErrInvalidParams, "max gas price %v is not in %s", params.MaxGasPrice, installation.FeeDenom)
	}

	if params.MaxGasPrice.Amount.GT(mostGasPrice) {
		return errorsmod.Wrapf(ErrInvalidParams, "max gas price %v is above the most gas price %s%s", params.MaxGasPrice, mostGasPrice, installation.FeeDenom)
	}

	return nil
}

// ValidateGasPrice sprawdza cenę gazu poprawnego wpisu względem poprawnych parametrów: ta sama
// denominacja co sufit i nie wyżej niż on.
func ValidateGasPrice(entry Installation, params Params) error {
	price, ceiling := entry.GasPrice, params.MaxGasPrice
	if price.Denom != ceiling.Denom {
		return errorsmod.Wrapf(ErrGasPrice, "%s is not in the denomination of the ceiling %s", price, ceiling)
	}

	if price.Amount.GT(ceiling.Amount) {
		return errorsmod.Wrapf(ErrGasPrice, "%s is above the ceiling %s", price, ceiling)
	}

	return nil
}

// IsAuraAccount mówi, czy s to adres konta aury w zapisie kanonicznym: bech32 (nie bech32m)
// z przedrostkiem akash, małe litery, 20 bajtów. Inny zapis tego samego konta nie przechodzi,
// żeby porównanie adresów tekstem było porównaniem kont.
func IsAuraAccount(s string) bool {
	prefix, data, err := bech32.DecodeAndConvert(s)
	if err != nil || prefix != AuraPrefix || len(data) != 20 {
		return false
	}

	canonical, err := bech32.ConvertAndEncode(AuraPrefix, data)

	return err == nil && canonical == s
}

// IsPrice mówi, czy price to cena gazu: denominacja Cosmos, wartość dodatnia, która na drucie
// (wartość × 10^18) mieści się w 128 bitach.
func IsPrice(price *types.DecCoin) bool {
	if price == nil || price.Amount.IsNil() || price.Validate() != nil || !price.Amount.IsPositive() {
		return false
	}

	return price.Amount.BigInt().BitLen() <= maxPriceBits
}
