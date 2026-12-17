package identityv1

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
		&MsgCreateIdentityRequest{},
		&MsgCreateOwnedIdentityRequest{},
		&MsgSetServiceRequest{},
		&MsgRevokeDelegationRequest{},
	)
	msgservice.RegisterMsgServiceDesc(registry, &_Msg_serviceDesc)
}

// RegisterLegacyAminoCodec rejestruje nazwy Amino wiadomości z przedrostkiem mirrorboards/
// (FW-75); te same nazwy niesie opcja amino.name w tx.proto.
func RegisterLegacyAminoCodec(cdc *codec.LegacyAmino) {
	legacy.RegisterAminoMsg(cdc, &MsgCreateIdentityRequest{}, "mirrorboards/MsgCreateIdentity")
	legacy.RegisterAminoMsg(cdc, &MsgCreateOwnedIdentityRequest{}, "mirrorboards/MsgCreateOwnedIdentity")
	legacy.RegisterAminoMsg(cdc, &MsgSetServiceRequest{}, "mirrorboards/MsgSetService")
	legacy.RegisterAminoMsg(cdc, &MsgRevokeDelegationRequest{}, "mirrorboards/MsgRevokeDelegation")
}
