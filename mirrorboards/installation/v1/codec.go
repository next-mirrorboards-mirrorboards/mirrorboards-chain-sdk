package installationv1

import (
	"github.com/cosmos/cosmos-sdk/codec"
	"github.com/cosmos/cosmos-sdk/codec/legacy"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/msgservice"
)

// RegisterInterfaces rejestruje wiadomości modułu w rejestrze typów aplikacji.
func RegisterInterfaces(registry codectypes.InterfaceRegistry) {
	registry.RegisterImplementations((*sdk.Msg)(nil),
		&MsgSetInstallationRequest{},
		&MsgRemoveInstallationRequest{},
	)
	msgservice.RegisterMsgServiceDesc(registry, &_Msg_serviceDesc)
}

// RegisterLegacyAminoCodec rejestruje nazwy Amino wiadomości z przedrostkiem mirrorboards/
// (FW-75); te same nazwy niesie opcja amino.name w tx.proto.
func RegisterLegacyAminoCodec(cdc *codec.LegacyAmino) {
	legacy.RegisterAminoMsg(cdc, &MsgSetInstallationRequest{}, "mirrorboards/MsgSetInstallation")
	legacy.RegisterAminoMsg(cdc, &MsgRemoveInstallationRequest{}, "mirrorboards/MsgRemoveInstallation")
}
