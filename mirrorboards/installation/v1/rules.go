package installationv1

import (
	errorsmod "cosmossdk.io/errors"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/installation"
	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/services"
)

// ValidateInstallation sprawdza wpis instalacji regułami pakietu installation.
func ValidateInstallation(entry Installation) error {
	if !services.IsInstallation(entry.ChainId) {
		return errorsmod.Wrapf(ErrInvalidInstallation, "chain id %q is not an installation", entry.ChainId)
	}

	if !installation.IsEndpoint(entry.Aura) {
		return errorsmod.Wrapf(ErrInvalidInstallation, "aura %q is not an endpoint", entry.Aura)
	}

	return nil
}
