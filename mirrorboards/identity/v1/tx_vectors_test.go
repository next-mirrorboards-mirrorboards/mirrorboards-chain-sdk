package identityv1_test

import (
	"bytes"
	"context"
	"cosmossdk.io/math"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"cosmossdk.io/x/tx/signing"
	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/codec"
	"github.com/cosmos/cosmos-sdk/codec/address"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	cryptocodec "github.com/cosmos/cosmos-sdk/crypto/codec"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	signingtypes "github.com/cosmos/cosmos-sdk/types/tx/signing"
	authsigning "github.com/cosmos/cosmos-sdk/x/auth/signing"
	authtx "github.com/cosmos/cosmos-sdk/x/auth/tx"
	"github.com/cosmos/gogoproto/proto"

	identityv1 "github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/mirrorboards/identity/v1"
)

// updateTx przepisuje testdata/tx/vectors.json: go test -run TestTxVectors -update.
var updateTx = flag.Bool("update", false, "write testdata/tx/vectors.json")

const txVectorsPath = "../../../testdata/tx/vectors.json"

// txVectors to transakcje zbudowane i podpisane przez Cosmos SDK (x/auth/tx, SIGN_MODE_DIRECT):
// klient w innym języku musi dać te same bajty.
type txVectors struct {
	Description string     `json:"description"`
	Prefix      string     `json:"address_prefix"`
	PrivateKey  string     `json:"private_key"`
	PublicKey   string     `json:"public_key"`
	Address     string     `json:"address"`
	Cases       []txVector `json:"cases"`
}

type txVector struct {
	Name          string `json:"name"`
	ChainID       string `json:"chain_id"`
	AccountNumber uint64 `json:"account_number"`
	Sequence      uint64 `json:"sequence"`
	GasLimit      uint64 `json:"gas_limit"`
	TimeoutHeight uint64 `json:"timeout_height"`
	Fee           *txFee `json:"fee,omitempty"`
	TypeURL       string `json:"type_url"`
	Message       string `json:"message"`
	BodyBytes     string `json:"body_bytes"`
	AuthInfoBytes string `json:"auth_info_bytes"`
	SignDoc       string `json:"sign_doc"`
	Signature     string `json:"signature"`
	Tx            string `json:"tx"`
}

// txFee to opłata transakcji: jedna moneta i konto, które płaci ją przydziałem (puste: płaci
// podpisujący).
type txFee struct {
	Denom   string `json:"denom"`
	Amount  string `json:"amount"`
	Granter string `json:"granter,omitempty"`
}

func txConfig(t *testing.T) client.TxConfig {
	t.Helper()

	registry, err := codectypes.NewInterfaceRegistryWithOptions(codectypes.InterfaceRegistryOptions{
		ProtoFiles: proto.HybridResolver,
		SigningOptions: signing.Options{
			AddressCodec:          address.NewBech32Codec("mirrorboards"),
			ValidatorAddressCodec: address.NewBech32Codec("mirrorboardsvaloper"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	cryptocodec.RegisterInterfaces(registry)
	identityv1.RegisterInterfaces(registry)
	protoCodec := codec.NewProtoCodec(registry)

	config, err := authtx.NewTxConfigWithOptions(protoCodec, authtx.ConfigOptions{
		EnabledSignModes: []signingtypes.SignMode{signingtypes.SignMode_SIGN_MODE_DIRECT},
		SigningOptions: &signing.Options{
			AddressCodec:          address.NewBech32Codec("mirrorboards"),
			ValidatorAddressCodec: address.NewBech32Codec("mirrorboardsvaloper"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	return config
}

func buildTxVectors(t *testing.T) txVectors {
	t.Helper()

	private := &secp256k1.PrivKey{Key: bytes.Repeat([]byte{0x5a}, 32)}
	public := private.PubKey()
	signer := sdk.MustBech32ifyAddressBytes("mirrorboards", public.Address())
	echo := (&secp256k1.PrivKey{Key: bytes.Repeat([]byte{0x3c}, 32)}).PubKey()

	vectors := txVectors{
		Description: "Transactions built and signed by the Cosmos SDK (x/auth/tx, SIGN_MODE_DIRECT, with no fee or with a fee of one coin paid by the signer or by a fee granter): a client in another language must give the same bytes. The signature is ECDSA secp256k1 with RFC 6979 nonces and low s over SHA-256 of sign_doc, 64 bytes r || s. Written by go test -run TestTxVectors -update in mirrorboards/identity/v1.",
		Prefix:      "mirrorboards",
		PrivateKey:  hex.EncodeToString(private.Key),
		PublicKey:   hex.EncodeToString(public.Bytes()),
		Address:     signer,
	}

	config := txConfig(t)
	for _, c := range []struct {
		name          string
		chainID       string
		accountNumber uint64
		sequence      uint64
		timeoutHeight uint64
		fee           *txFee
		msg           sdk.Msg
	}{
		{
			name:    "a new key creates its identity",
			chainID: "mirrorboards-localnet",
			msg: &identityv1.MsgCreateIdentityRequest{
				Signer: signer,
				Name:   "mania",
			},
		},
		{
			name:          "an identity creates one in its namespace",
			chainID:       "mirrorboards-localnet",
			accountNumber: 7,
			sequence:      3,
			msg: &identityv1.MsgCreateOwnedIdentityRequest{
				Signer: signer,
				Owner:  "mania",
				Label:  "echo",
				Key:    echo.Bytes(),
			},
		},
		{
			name:          "a transaction that does not enter a block after its timeout height",
			chainID:       "mirrorboards-localnet",
			accountNumber: 7,
			sequence:      4,
			timeoutHeight: 1234567,
			msg: &identityv1.MsgCreateOwnedIdentityRequest{
				Signer: signer,
				Owner:  "mania",
				Label:  "later",
				Key:    echo.Bytes(),
			},
		},
		{
			name:          "a fee paid by the signer",
			chainID:       "mirrorboards-localnet",
			accountNumber: 7,
			sequence:      5,
			fee:           &txFee{Denom: "uakt", Amount: "125000"},
			msg: &identityv1.MsgCreateOwnedIdentityRequest{
				Signer: signer,
				Owner:  "mania",
				Label:  "paid",
				Key:    echo.Bytes(),
			},
		},
		{
			name:          "a fee paid by a fee grant",
			chainID:       "mirrorboards-localnet",
			accountNumber: 7,
			sequence:      6,
			timeoutHeight: 1234567,
			fee:           &txFee{Denom: "uakt", Amount: "340282366920938463463374607431768211455", Granter: "granter"},
			msg: &identityv1.MsgCreateOwnedIdentityRequest{
				Signer: signer,
				Owner:  "mania",
				Label:  "granted",
				Key:    echo.Bytes(),
			},
		},
	} {
		builder := config.NewTxBuilder()
		if err := builder.SetMsgs(c.msg); err != nil {
			t.Fatal(err)
		}

		builder.SetGasLimit(identityv1.IdentityGasLimit)
		builder.SetTimeoutHeight(c.timeoutHeight)
		if c.fee != nil {
			amount, ok := math.NewIntFromString(c.fee.Amount)
			if !ok {
				t.Fatalf("%s: the fee %q is not an integer", c.name, c.fee.Amount)
			}

			builder.SetFeeAmount(sdk.NewCoins(sdk.NewCoin(c.fee.Denom, amount)))
			if c.fee.Granter != "" {
				// SetFeeGranter zapisuje adres z globalnym przedrostkiem Cosmos SDK; wektor bierze
				// tekst, który SDK naprawdę zakodował (niżej, z AuthInfo).
				builder.SetFeeGranter(sdk.AccAddress(echo.Address()))
			}
		}

		empty := signingtypes.SignatureV2{
			PubKey:   public,
			Data:     &signingtypes.SingleSignatureData{SignMode: signingtypes.SignMode_SIGN_MODE_DIRECT},
			Sequence: c.sequence,
		}
		if err := builder.SetSignatures(empty); err != nil {
			t.Fatal(err)
		}

		signDoc, err := authsigning.GetSignBytesAdapter(context.Background(), config.SignModeHandler(), signingtypes.SignMode_SIGN_MODE_DIRECT, authsigning.SignerData{
			Address:       signer,
			ChainID:       c.chainID,
			AccountNumber: c.accountNumber,
			Sequence:      c.sequence,
			PubKey:        public,
		}, builder.GetTx())
		if err != nil {
			t.Fatal(err)
		}

		signature, err := private.Sign(signDoc)
		if err != nil {
			t.Fatal(err)
		}

		empty.Data = &signingtypes.SingleSignatureData{
			SignMode:  signingtypes.SignMode_SIGN_MODE_DIRECT,
			Signature: signature,
		}
		if err := builder.SetSignatures(empty); err != nil {
			t.Fatal(err)
		}

		raw, err := config.TxEncoder()(builder.GetTx())
		if err != nil {
			t.Fatal(err)
		}

		var decoded txtypes.TxRaw
		if err := proto.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}

		if c.fee != nil && c.fee.Granter != "" {
			var authInfo txtypes.AuthInfo
			if err := proto.Unmarshal(decoded.AuthInfoBytes, &authInfo); err != nil {
				t.Fatal(err)
			}

			c.fee.Granter = authInfo.Fee.Granter
		}

		message, err := codectypes.NewAnyWithValue(c.msg)
		if err != nil {
			t.Fatal(err)
		}

		vectors.Cases = append(vectors.Cases, txVector{
			Name:          c.name,
			ChainID:       c.chainID,
			AccountNumber: c.accountNumber,
			Sequence:      c.sequence,
			GasLimit:      identityv1.IdentityGasLimit,
			TimeoutHeight: c.timeoutHeight,
			Fee:           c.fee,
			TypeURL:       message.TypeUrl,
			Message:       hex.EncodeToString(message.Value),
			BodyBytes:     hex.EncodeToString(decoded.BodyBytes),
			AuthInfoBytes: hex.EncodeToString(decoded.AuthInfoBytes),
			SignDoc:       hex.EncodeToString(signDoc),
			Signature:     hex.EncodeToString(signature),
			Tx:            hex.EncodeToString(raw),
		})
	}

	return vectors
}

func TestTxVectors(t *testing.T) {
	vectors := buildTxVectors(t)

	data, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	data = append(data, '\n')
	if *updateTx {
		if err := os.WriteFile(txVectorsPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	written, err := os.ReadFile(txVectorsPath)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(written, data) {
		t.Fatal("testdata/tx/vectors.json differs from what the Cosmos SDK builds; run go test -run TestTxVectors -update")
	}
}

// TestTheNodeGivesBackTheBytesOfATransaction: węzeł w GetTx oddaje transakcję w
// `tx_response.tx`, zakodowaną od nowa z dekodowanej postaci (x/auth/tx, mkTxResult →
// AsAny), a SDK w Ruście sprawdza, że te bajty mają skrót, o który pytał. Kodowanie od nowa musi
// więc dać bajty wysłane.
func TestTheNodeGivesBackTheBytesOfATransaction(t *testing.T) {
	data, err := os.ReadFile(txVectorsPath)
	if err != nil {
		t.Fatal(err)
	}

	var vectors txVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	decode := txConfig(t).TxDecoder()
	for _, vector := range vectors.Cases {
		sent, err := hex.DecodeString(vector.Tx)
		if err != nil {
			t.Fatal(err)
		}

		decoded, err := decode(sent)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}

		packed, ok := decoded.(interface{ AsAny() *codectypes.Any })
		if !ok {
			t.Fatalf("%s: the decoded transaction %T has no AsAny", vector.Name, decoded)
		}

		answer := packed.AsAny()
		if answer.TypeUrl != "/cosmos.tx.v1beta1.Tx" {
			t.Fatalf("%s: type %s", vector.Name, answer.TypeUrl)
		}

		if !bytes.Equal(answer.Value, sent) {
			t.Fatalf("%s: the node gives back other bytes than were sent", vector.Name)
		}
	}
}
