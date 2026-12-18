// Package proof sprawdza wpis magazynu łańcucha Mirrorboards z dowodem względem korzenia stanu
// (FW-11, FW-12). Aura trzyma sprawdzone nagłówki Mirrorboards, a ich AppHash to korzeń: dowód
// z zapytania na wysokości H sprawdza się korzeniem z nagłówka H+1.
//
// Dowód to dwie operacje CometBFT (ProofOps), jak oddaje je zapytanie ABCI z prove=true:
// dowód ICS23 klucza w drzewie IAVL magazynu ("ics23:iavl", klucz wpisu) i dowód ICS23
// korzenia tego magazynu w drzewie magazynów łańcucha ("ics23:simple", nazwa magazynu). Ta
// sama reguła jest w Rust (crate mirrorboards-chain-sdk, moduł proof); obie implementacje
// czytają wektory z testdata/proof.
package proof

import (
	"bytes"
	"errors"
	"fmt"

	ics23 "github.com/cosmos/ics23/go"
)

// Rodzaje operacji dowodu, jak w magazynie Cosmos SDK.
const (
	// OpIAVL to dowód klucza w drzewie IAVL magazynu.
	OpIAVL = "ics23:iavl"
	// OpSimple to dowód korzenia magazynu w drzewie magazynów łańcucha.
	OpSimple = "ics23:simple"
)

// ErrInvalidProof mówi, że dowód nie dowodzi tego, o co pytano.
var ErrInvalidProof = errors.New("invalid proof")

// Op to jedna operacja dowodu: rodzaj, klucz i zakodowany CommitmentProof ICS23.
type Op struct {
	Type string
	Key  []byte
	Data []byte
}

// VerifyMembership sprawdza, że magazyn store łańcucha o korzeniu root ma pod kluczem key
// wartość value. Pusta wartość nie ma dowodu obecności (ICS23); sprawdza się ją dowodem
// nieobecności innego klucza albo wcale.
func VerifyMembership(root []byte, store string, ops []Op, key, value []byte) error {
	if len(value) == 0 {
		return fmt.Errorf("%w: an empty value has no membership proof", ErrInvalidProof)
	}

	leaf, storeRoot, err := open(root, store, ops, key, true)
	if err != nil {
		return err
	}

	if !ics23.VerifyMembership(ics23.IavlSpec, storeRoot, leaf, key, value) {
		return fmt.Errorf("%w: key %x does not hold the value in store %q", ErrInvalidProof, key, store)
	}

	return nil
}

// VerifyNonMembership sprawdza, że magazyn store łańcucha o korzeniu root nie ma klucza key.
func VerifyNonMembership(root []byte, store string, ops []Op, key []byte) error {
	leaf, storeRoot, err := open(root, store, ops, key, false)
	if err != nil {
		return err
	}

	if !ics23.VerifyNonMembership(ics23.IavlSpec, storeRoot, leaf, key) {
		return fmt.Errorf("%w: key %x is not proven absent from store %q", ErrInvalidProof, key, store)
	}

	return nil
}

// open sprawdza postać dowodu i drugą operację: korzeń magazynu z pierwszej operacji należy do
// drzewa magazynów o korzeniu root pod nazwą store. Pierwsza operacja to dowód istnienia
// (member) albo nieistnienia klucza, druga dowód istnienia magazynu; innych postaci ICS23
// (batch, compressed) węzeł nie oddaje, więc ich nie przyjmujemy. Zwraca dowód klucza i korzeń
// magazynu.
func open(root []byte, store string, ops []Op, key []byte, member bool) (*ics23.CommitmentProof, []byte, error) {
	if len(root) == 0 {
		return nil, nil, fmt.Errorf("%w: empty root", ErrInvalidProof)
	}

	if len(ops) != 2 {
		return nil, nil, fmt.Errorf("%w: %d operations, want %s and %s", ErrInvalidProof, len(ops), OpIAVL, OpSimple)
	}

	if ops[0].Type != OpIAVL || !bytes.Equal(ops[0].Key, key) {
		return nil, nil, fmt.Errorf("%w: first operation is %s for %x, want %s for %x", ErrInvalidProof, ops[0].Type, ops[0].Key, OpIAVL, key)
	}

	if ops[1].Type != OpSimple || string(ops[1].Key) != store {
		return nil, nil, fmt.Errorf("%w: second operation is %s for %q, want %s for %q", ErrInvalidProof, ops[1].Type, ops[1].Key, OpSimple, store)
	}

	leaf, err := decode(ops[0].Data)
	if err != nil {
		return nil, nil, err
	}

	stores, err := decode(ops[1].Data)
	if err != nil {
		return nil, nil, err
	}

	if member && leaf.GetExist() == nil {
		return nil, nil, fmt.Errorf("%w: the key proof is not an existence proof", ErrInvalidProof)
	}

	if !member && leaf.GetNonexist() == nil {
		return nil, nil, fmt.Errorf("%w: the key proof is not a non-existence proof", ErrInvalidProof)
	}

	if stores.GetExist() == nil {
		return nil, nil, fmt.Errorf("%w: the store proof is not an existence proof", ErrInvalidProof)
	}

	storeRoot, err := leaf.Calculate()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: store root: %v", ErrInvalidProof, err)
	}

	if !ics23.VerifyMembership(ics23.TendermintSpec, root, stores, []byte(store), storeRoot) {
		return nil, nil, fmt.Errorf("%w: store %q with root %x is not in the chain root %x", ErrInvalidProof, store, storeRoot, root)
	}

	return leaf, storeRoot, nil
}

func decode(data []byte) (*ics23.CommitmentProof, error) {
	var proof ics23.CommitmentProof
	if err := proof.Unmarshal(data); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidProof, err)
	}

	return &proof, nil
}
