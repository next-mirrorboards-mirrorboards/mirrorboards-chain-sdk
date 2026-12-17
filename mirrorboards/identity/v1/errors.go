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
	ErrKeyInUse            = errorsmod.Register(Codespace, 4, "key already holds a top-level identity")
	ErrInvalidKey          = errorsmod.Register(Codespace, 5, "invalid key")
	ErrNoTopLevelIdentity  = errorsmod.Register(Codespace, 6, "signer holds no top-level identity")
	ErrNotManager          = errorsmod.Register(Codespace, 7, "signer may not manage this identity")
	ErrNotFound            = errorsmod.RegisterWithGRPCCode(Codespace, 8, codes.NotFound, "identity not found")
	ErrInvalidService      = errorsmod.Register(Codespace, 9, "invalid service entry")
	ErrNotYetSupported     = errorsmod.Register(Codespace, 10, "not yet supported")
	ErrInvalidGenesis      = errorsmod.Register(Codespace, 11, "invalid genesis state")
	ErrInvalidAccountSetup = errorsmod.Register(Codespace, 12, "invalid account creation")
)
