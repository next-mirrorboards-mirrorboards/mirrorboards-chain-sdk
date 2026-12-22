package proof_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"math/rand/v2"
	"os"
	"slices"
	"testing"

	ics23 "github.com/cosmos/ics23/go"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/proof"
)

// hostileRounds to liczba zmienionych dowodów w jednym teście.
const hostileRounds = 30_000

// mutateBytes zmienia, wstawia i ucina bajty, najwyżej cztery razy.
func mutateBytes(random *rand.Rand, data []byte) []byte {
	data = slices.Clone(data)
	for range 1 + random.IntN(4) {
		switch random.IntN(4) {
		case 0:
			if len(data) > 0 {
				data[random.IntN(len(data))] = byte(random.Uint32())
			}
		case 1:
			if len(data) > 0 {
				data[random.IntN(len(data))] ^= 1 << random.IntN(8)
			}
		case 2:
			data = slices.Insert(data, random.IntN(len(data)+1), byte(random.Uint32()))
		default:
			data = data[:random.IntN(len(data)+1)]
		}
	}

	return data
}

// mutateLeaf zwraca kopię dowodu istnienia ze zmienionym jednym polem: kluczem, wartością, operacją
// liścia albo ścieżką.
func mutateLeaf(random *rand.Rand, exist *ics23.ExistenceProof) *ics23.ExistenceProof {
	if exist == nil {
		return nil
	}

	copied := *exist
	copied.Path = nil
	for _, step := range exist.Path {
		inner := *step
		copied.Path = append(copied.Path, &inner)
	}

	if exist.Leaf != nil {
		leaf := *exist.Leaf
		copied.Leaf = &leaf
	}

	number := int32(random.IntN(12) - 1)
	switch random.IntN(12) {
	case 0:
		copied.Key = mutateBytes(random, copied.Key)
	case 1:
		copied.Value = mutateBytes(random, copied.Value)
	case 2:
		copied.Leaf = nil
	case 3:
		if cuts := cut(exist); len(cuts) > 0 {
			return cuts[random.IntN(len(cuts))]
		}
	case 4:
		copied.Path = copied.Path[:random.IntN(len(copied.Path)+1)]
	default:
		if len(copied.Path) == 0 || (random.IntN(2) == 0 && copied.Leaf != nil) {
			mutateLeafOp(random, copied.Leaf, number)

			break
		}

		step := copied.Path[random.IntN(len(copied.Path))]
		switch random.IntN(5) {
		case 0:
			step.Hash = ics23.HashOp(number)
		case 1:
			step.Prefix = mutateBytes(random, step.Prefix)
		case 2:
			step.Suffix = mutateBytes(random, step.Suffix)
		case 3:
			copied.Path = append(copied.Path, step)
		default:
			random.Shuffle(len(copied.Path), func(i, j int) { copied.Path[i], copied.Path[j] = copied.Path[j], copied.Path[i] })
		}
	}

	return &copied
}

func mutateLeafOp(random *rand.Rand, leaf *ics23.LeafOp, number int32) {
	if leaf == nil {
		return
	}

	switch random.IntN(5) {
	case 0:
		leaf.Hash = ics23.HashOp(number)
	case 1:
		leaf.PrehashKey = ics23.HashOp(number)
	case 2:
		leaf.PrehashValue = ics23.HashOp(number)
	case 3:
		leaf.Length = ics23.LengthOp(number)
	default:
		leaf.Prefix = mutateBytes(random, leaf.Prefix)
	}
}

// ownRoot zwraca korzeń łańcucha i dowód magazynu, z którymi zgadza się dowód braku commitment: bez
// tego prawie każdy zmieniony dowód odpadłby na korzeniu, a dalsze sprawdzenia nigdy by nie biegły.
func ownRoot(t *testing.T, commitment *ics23.CommitmentProof) ([]byte, []byte) {
	t.Helper()

	storeRoot, err := commitment.Calculate()
	if err != nil || len(storeRoot) == 0 {
		empty := sha256.Sum256(nil)
		storeRoot = empty[:]
	}

	stores := &ics23.ExistenceProof{Key: []byte(treeStore), Value: storeRoot, Leaf: ics23.TendermintSpec.LeafSpec}
	root, err := stores.Calculate()
	if err != nil {
		t.Fatal(err)
	}

	data, err := (&ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: stores}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}

	return root, data
}

// TestHostileProofsNeverPanic: zmienione dowody prawdziwych drzew, zmienione bajty i same losowe
// bajty dają odpowiedź, a nie panikę, i żaden nie dowodzi względem prawdziwego korzenia braku klucza,
// który jest.
func TestHostileProofsNeverPanic(t *testing.T) {
	data, err := os.ReadFile(treesPath)
	if err != nil {
		t.Fatal(err)
	}

	var trees Trees
	if err := json.Unmarshal(data, &trees); err != nil {
		t.Fatal(err)
	}

	leaves := make([][]*ics23.ExistenceProof, len(trees.Trees))
	for i, tree := range trees.Trees {
		for _, entry := range tree.Entries {
			var commitment ics23.CommitmentProof
			if err := commitment.Unmarshal(unhex(t, entry.Proof)); err != nil {
				t.Fatal(err)
			}
			leaves[i] = append(leaves[i], commitment.GetExist())
		}
	}

	random := rand.New(rand.NewPCG(3, 0))
	verify := func(root, storeOp, key, data []byte) error {
		ops := []proof.Op{{Type: proof.OpIAVL, Key: key, Data: data}, {Type: proof.OpSimple, Key: []byte(treeStore), Data: storeOp}}
		_ = proof.VerifyMembership(root, treeStore, ops, key, []byte{1})

		return proof.VerifyNonMembership(root, treeStore, ops, key)
	}

	for round := range hostileRounds {
		index := round % len(trees.Trees)
		tree, exist := trees.Trees[index], leaves[index]
		root, storeOp := unhex(t, tree.Root), unhex(t, tree.StoreOp)
		present := exist[random.IntN(len(exist))].Key

		side := func() *ics23.ExistenceProof {
			switch random.IntN(4) {
			case 0:
				return nil
			case 1:
				return exist[random.IntN(len(exist))]
			default:
				return mutateLeaf(random, exist[random.IntN(len(exist))])
			}
		}
		forged := func(key []byte) *ics23.CommitmentProof {
			return &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Nonexist{Nonexist: &ics23.NonExistenceProof{Key: key, Left: side(), Right: side()}}}
		}

		commitment := forged(present)
		encoded, err := commitment.Marshal()
		if err != nil {
			t.Fatal(err)
		}

		for _, hostile := range [][]byte{encoded, mutateBytes(random, encoded)} {
			if err := verify(root, storeOp, present, hostile); err == nil {
				t.Fatalf("round %d: the entry %x is proven absent by %x", round, present, hostile)
			}
		}
		_ = verify(root, mutateBytes(random, storeOp), present, encoded)
		_ = verify(root, storeOp, present, bytes.Repeat([]byte{byte(random.Uint32())}, random.IntN(64)))

		between := forged(mutateBytes(random, present))
		ownedRoot, owned := ownRoot(t, between)
		if encoded, err = between.Marshal(); err != nil {
			t.Fatal(err)
		}
		_ = verify(ownedRoot, owned, between.GetNonexist().Key, encoded)
	}
}
