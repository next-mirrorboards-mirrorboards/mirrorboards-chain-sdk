/// Pliki proto crate'a: z cechą `rpc` z kodem usług, bez niej same typy wiadomości.
const FILES: &[&str] = &[
    "mirrorboards/identity/v1/call.proto",
    "mirrorboards/identity/v1/delegation.proto",
    "mirrorboards/identity/v1/grant_request.proto",
    "mirrorboards/identity/v1/identity.proto",
    "mirrorboards/identity/v1/query.proto",
    "mirrorboards/identity/v1/tx.proto",
    "mirrorboards/installation/v1/genesis.proto",
    "mirrorboards/installation/v1/installation.proto",
    "mirrorboards/installation/v1/query.proto",
    "mirrorboards/installation/v1/tx.proto",
    "cosmos/auth/v1beta1/auth.proto",
    "cosmos/auth/v1beta1/query.proto",
    "cosmos/base/abci/v1beta1/abci.proto",
    "cosmos/base/query/v1beta1/pagination.proto",
    "cosmos/base/tendermint/v1beta1/query.proto",
    "cosmos/base/tendermint/v1beta1/types.proto",
    "cosmos/base/v1beta1/coin.proto",
    "cosmos/crypto/multisig/v1beta1/multisig.proto",
    "cosmos/crypto/secp256k1/keys.proto",
    "cosmos/staking/v1beta1/staking.proto",
    "cosmos/tx/signing/v1beta1/signing.proto",
    "cosmos/tx/v1beta1/service.proto",
    "cosmos/tx/v1beta1/tx.proto",
    "tendermint/abci/types.proto",
    "tendermint/crypto/keys.proto",
    "tendermint/crypto/proof.proto",
    "tendermint/p2p/types.proto",
    "tendermint/types/block.proto",
    "tendermint/types/evidence.proto",
    "tendermint/types/params.proto",
    "tendermint/types/types.proto",
    "tendermint/types/validator.proto",
    "tendermint/version/types.proto",
];

fn main() {
    if std::env::var_os("CARGO_FEATURE_RPC").is_some() {
        korea_build::compile(FILES);
    } else {
        korea_build::compile_messages(FILES);
    }
}
