package identityv1

import (
	"google.golang.org/grpc/codes"

	errorsmod "cosmossdk.io/errors"
)

// Codespace to przestrzeń kodów błędów modułu tożsamości.
const Codespace = "identity"

// Błędy modułu tożsamości. Kody są stałe: klienci rozpoznają po nich odmowę.
var (
	ErrInvalidName         = errorsmod.Register(Codespace, 2, "invalid identity name")
	ErrNameTaken           = errorsmod.Register(Codespace, 3, "identity name is taken")
	ErrInvalidKey          = errorsmod.Register(Codespace, 4, "invalid key")
	ErrNotManager          = errorsmod.Register(Codespace, 5, "signer may not manage this identity")
	ErrNotFound            = errorsmod.RegisterWithGRPCCode(Codespace, 6, codes.NotFound, "identity not found")
	ErrInvalidService      = errorsmod.Register(Codespace, 7, "invalid service entry")
	ErrNotYetSupported     = errorsmod.Register(Codespace, 8, "not yet supported")
	ErrInvalidGenesis      = errorsmod.Register(Codespace, 9, "invalid genesis state")
	ErrInvalidAccountSetup = errorsmod.Register(Codespace, 10, "invalid account creation")
)
