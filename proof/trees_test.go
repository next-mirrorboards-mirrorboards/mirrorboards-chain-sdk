package proof_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"slices"
	"testing"

	ics23 "github.com/cosmos/ics23/go"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/proof"
)

const treesPath = "../testdata/proof/trees.json"

// treeStore to magazyn łańcucha z losowym drzewem.
const treeStore = "tree"

// Trees to losowe drzewa IAVL z ich prawdziwymi dowodami; Go i Rust sprawdzają na nich tę samą
// własność (checkTree).
type Trees struct {
	Description string `json:"description"`
	Trees       []Tree `json:"trees"`
}

// Tree to jeden magazyn: korzeń łańcucha, dowód magazynu w nim, wpisy rosnąco po kluczu i klucze,
// których w nim nie ma.
type Tree struct {
	Root    string  `json:"root"`
	StoreOp string  `json:"store_op"`
	Entries []Entry `json:"entries"`
	Absent  []Entry `json:"absent"`
}

// Entry to klucz, jego wartość (pusta, gdy wpis jej nie ma albo klucza nie ma) i dowód ICS23.
type Entry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Proof string `json:"proof"`
}

// randomKey losuje krótki klucz z bajtów, które w drzewie IAVL coś znaczą (prefiks liścia, długość
// skrótu) albo leżą na skraju porządku, więc klucze często są swoimi początkami.
func randomKey(random *rand.Rand) []byte {
	alphabet := []byte{0x00, 0x01, 0x02, 0x20, 0xff}
	key := make([]byte, 1+random.IntN(4))
	for i := range key {
		key[i] = alphabet[random.IntN(len(alphabet))]
	}

	return key
}

// randomValue losuje wartość: co druga jest pusta, a część wygląda jak skrót, także pustej wartości.
func randomValue(random *rand.Rand) []byte {
	switch random.IntN(6) {
	case 0, 1, 2:
		return []byte{}
	case 3:
		hash := sha256.Sum256(nil)

		return hash[:]
	case 4:
		return bytes.Repeat([]byte{byte(random.IntN(256))}, 32)
	default:
		return bytes.Repeat([]byte{byte(random.IntN(256))}, 1+random.IntN(3))
	}
}

// randomTree zakłada w kilku wysokościach magazyn z size wpisami; część wpisów po drodze znika, więc
// drzewo ma różne kształty i wersje liści.
func randomTree(t *testing.T, random *rand.Rand, size int) Tree {
	t.Helper()

	c := newChain(t, "acc", treeStore)
	c.set("acc", []byte("account"), []byte("balance"))
	values := map[string][]byte{}
	for len(values) < size {
		key, value := randomKey(random), randomValue(random)
		c.set(treeStore, key, value)
		values[string(key)] = value

		if random.IntN(3) == 0 {
			c.commit = c.store.Commit()
		}

		if gone := randomKey(random); random.IntN(3) == 0 && !bytes.Equal(gone, key) {
			c.store.GetKVStore(c.keys[treeStore]).Delete(gone)
			delete(values, string(gone))
		}
	}
	c.commit = c.store.Commit()

	entry := func(key, value []byte) Entry {
		return Entry{Key: hex.EncodeToString(key), Value: hex.EncodeToString(value), Proof: c.prove(treeStore, key)[0].Data}
	}
	tree := Tree{Root: hex.EncodeToString(c.commit.Hash), StoreOp: c.prove(treeStore, []byte("any"))[1].Data}
	absent := map[string]bool{"\x00": true, "\xff\xff\xff\xff\xff": true}
	for key, value := range values {
		tree.Entries = append(tree.Entries, entry([]byte(key), value))
		absent[key+"\x00"] = true
		absent[key[:len(key)-1]+string([]byte{key[len(key)-1] ^ 1})] = true
	}
	for key := range absent {
		if _, present := values[key]; !present {
			tree.Absent = append(tree.Absent, entry([]byte(key), nil))
		}
	}
	byKey := func(a, b Entry) int { return bytes.Compare(unhex(t, a.Key), unhex(t, b.Key)) }
	slices.SortFunc(tree.Entries, byKey)
	slices.SortFunc(tree.Absent, byKey)

	return tree
}

// cut zwraca ten sam liść z każdą inną granicą prefiksu i klucza, jaką dają jego bajty: przed kluczem
// stoi jego długość (varint), więc granica może być wszędzie tam, gdzie bajty przed nią są długością
// tego, co po niej, w kluczu i w prefiksie. Bajty liścia i korzeń się nie zmieniają, a klucz tak, więc
// węzeł, który kłamie, umieściłby taki liść w innym miejscu porządku.
func cut(leaf *ics23.ExistenceProof) []*ics23.ExistenceProof {
	image := binary.AppendUvarint(slices.Clone(leaf.Leaf.Prefix), uint64(len(leaf.Key)))
	whole := len(image)
	image = append(image, leaf.Key...)

	var cuts []*ics23.ExistenceProof
	for start := 1; start < len(image); start++ {
		prefix, sized := bytes.CutSuffix(image[:start], binary.AppendUvarint(nil, uint64(len(image)-start)))
		if start == whole || !sized || len(prefix) == 0 {
			continue
		}

		forged, op := *leaf, *leaf.Leaf
		op.Prefix = prefix
		forged.Leaf, forged.Key = &op, image[start:]
		cuts = append(cuts, &forged)
	}

	return cuts
}

// checkTree sprawdza własność weryfikatora na drzewie tree. Dowód węzła dowodzi każdego braku
// i każdej niepustej wartości, a nigdy braku klucza, który jest. Dowód braku złożony z dowolnych
// dwóch wpisów drzewa (albo jednego, albo żadnego) przechodzi wtedy i tylko wtedy, gdy klucza nie ma,
// a wpisy są jego sąsiadami; z liściem przeciętym w innym miejscu (cut) nie przechodzi nigdy.
func checkTree(t *testing.T, tree Tree) {
	t.Helper()

	root := unhex(t, tree.Root)
	ops := func(key, data []byte) []proof.Op {
		return []proof.Op{
			{Type: proof.OpIAVL, Key: key, Data: data},
			{Type: proof.OpSimple, Key: []byte(treeStore), Data: unhex(t, tree.StoreOp)},
		}
	}

	neighbours := []*ics23.ExistenceProof{nil}
	for _, entry := range tree.Entries {
		key, value, data := unhex(t, entry.Key), unhex(t, entry.Value), unhex(t, entry.Proof)
		if err := proof.VerifyMembership(root, treeStore, ops(key, data), key, value); (err == nil) != (len(value) > 0) {
			t.Fatalf("membership of %x with the value %x: %v", key, value, err)
		}

		if err := proof.VerifyNonMembership(root, treeStore, ops(key, data), key); err == nil {
			t.Fatalf("the entry %x is proven absent by its own proof", key)
		}

		var commitment ics23.CommitmentProof
		if err := commitment.Unmarshal(data); err != nil {
			t.Fatal(err)
		}
		neighbours = append(neighbours, commitment.GetExist())
	}

	genuine := len(neighbours)
	for _, neighbour := range neighbours[1:genuine] {
		neighbours = append(neighbours, cut(neighbour)...)
	}

	check := func(probe Entry, present bool) {
		key := unhex(t, probe.Key)
		// left i right to miejsca prawdziwych sąsiadów w neighbours; 0 znaczy brak sąsiada.
		left, right := 0, 0
		for i, neighbour := range neighbours[1:genuine] {
			if order := bytes.Compare(neighbour.Key, key); order < 0 {
				left = i + 1
			} else if order > 0 && right == 0 {
				right = i + 1
			}
		}

		for i := range neighbours {
			for j := range neighbours {
				forged := ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Nonexist{
					Nonexist: &ics23.NonExistenceProof{Key: key, Left: neighbours[i], Right: neighbours[j]},
				}}
				data, err := forged.Marshal()
				if err != nil {
					t.Fatal(err)
				}

				want := !present && i == left && j == right
				if err := proof.VerifyNonMembership(root, treeStore, ops(key, data), key); (err == nil) != want {
					t.Fatalf("absence of %x between the entries %d and %d of %d, want proven %v: %v", key, i, j, genuine-1, want, err)
				}
			}
		}
	}

	for _, entry := range tree.Entries {
		check(entry, true)
	}
	for _, probe := range tree.Absent {
		key := unhex(t, probe.Key)
		if err := proof.VerifyNonMembership(root, treeStore, ops(key, unhex(t, probe.Proof)), key); err != nil {
			t.Fatalf("the absence of %x is not proven: %v", key, err)
		}
		check(probe, false)
	}
}

// TestTreeVectors: zapisane drzewa, z których własność sprawdza też Rust, to drzewa z generatora.
func TestTreeVectors(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 0))
	trees := Trees{Description: "Random IAVL trees with entries without a value and their real proofs. Written by go test " +
		"-run TestTreeVectors -update in proof."}
	for _, size := range []int{1, 1, 2, 2, 3, 4, 5, 7, 9, 12} {
		trees.Trees = append(trees.Trees, randomTree(t, random, size))
	}

	data, err := json.MarshalIndent(trees, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *update {
		if err := os.WriteFile(treesPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	stored, err := os.ReadFile(treesPath)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(stored, data) {
		t.Fatalf("%s differs from the trees of the generator; run go test -run TestTreeVectors -update", treesPath)
	}

	for _, tree := range trees.Trees {
		checkTree(t, tree)
	}
}

// TestAbsenceInRandomTrees sprawdza tę samą własność na wielu drzewach, których nie zapisujemy.
func TestAbsenceInRandomTrees(t *testing.T) {
	for seed := range uint64(150) {
		random := rand.New(rand.NewPCG(2, seed))
		checkTree(t, randomTree(t, random, 1+random.IntN(14)))
	}
}
