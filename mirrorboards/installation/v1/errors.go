package installationv1

import (
	"google.golang.org/grpc/codes"

	errorsmod "cosmossdk.io/errors"
)

// Codespace to przestrzeń kodów błędów spisu instalacji.
const Codespace = "installation"

// Błędy spisu instalacji. Kody są stałe: klienci rozpoznają po nich odmowę.
var (
	ErrInvalidInstallation = errorsmod.Register(Codespace, 2, "invalid installation")
	ErrNotOperator         = errorsmod.Register(Codespace, 3, "signer is not the network operator")
	ErrNotFound            = errorsmod.RegisterWithGRPCCode(Codespace, 4, codes.NotFound, "installation not found")
	ErrInvalidGenesis      = errorsmod.Register(Codespace, 5, "invalid genesis state")
	ErrInvalidParams       = errorsmod.Register(Codespace, 6, "invalid params")
	ErrGasPrice            = errorsmod.Register(Codespace, 7, "gas price outside the ceiling")
)
