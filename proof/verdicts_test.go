package proof_test

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"math/rand/v2"
	"os"
	"slices"
	"testing"

	ics23 "github.com/cosmos/ics23/go"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/proof"
)

// Długi przebieg na żądanie pisze przypadki do podanego pliku (zwykle potoku), z którego czyta je
// test Rust `long_verdicts_are_the_verdicts_of_go`; polecenia są w README.
var (
	verdictsTo   = flag.String("verdicts", "", "write the cases of a long run to this file")
	verdictSeed  = flag.Uint64("verdict-seed", 1, "the seed of a long run")
	verdictRound = flag.Int("verdict-rounds", 1_000_000, "the rounds of a long run")
)

const verdictsPath = "../testdata/proof/verdicts.jsonl"

// storedRounds to liczba rund, których przypadki leżą w verdictsPath.
const storedRounds = 80

// Verdict to wrogi dowód klucza w magazynie treeStore i odpowiedź Go: powód odmowy albo pusty, gdy
// dowód przechodzi. Rust musi odpowiedzieć tak samo.
type Verdict struct {
	Root    string `json:"root"`
	StoreOp string `json:"store_op"`
	Key     string `json:"key"`
	Data    string `json:"data"`
	// Value to wartość, której obecność się sprawdza; bez niej sprawdza się brak klucza.
	Value  *string `json:"value"`
	Reason string  `json:"reason"`
}

// parts to pola CommitmentProof, które same są wiadomościami, na każdym poziomie.
type parts map[protowire.Number]parts

var (
	existParts      = parts{3: {}, 4: {}}
	commitmentParts = parts{1: existParts, 2: {2: existParts, 3: existParts}}
)

// respell zwraca bajty z obcym zapisem w jednym losowym miejscu dowodu: z nieznanym polem albo grupą
// (także źle zamkniętą), z polem o wartości domyślnej, z polem powtórzonym albo przestawionym i z za
// długim varintem. Długości wiadomości wokół się zgadzają, więc część dekoderów czyta z nich ten sam
// dowód.
func respell(t *testing.T, random *rand.Rand, message []byte, nested parts) []byte {
	t.Helper()

	var fields [][]byte
	var inner []int
	for rest := message; len(rest) > 0; {
		number, _, size := protowire.ConsumeField(rest)
		if size < 0 {
			t.Fatalf("%x is not a message", message)
		}

		if _, is := nested[number]; is {
			inner = append(inner, len(fields))
		}
		fields = append(fields, rest[:size:size])
		rest = rest[size:]
	}

	if len(inner) > 0 && random.IntN(4) > 0 {
		at := inner[random.IntN(len(inner))]
		number, kind, tag := protowire.ConsumeTag(fields[at])
		content, _ := protowire.ConsumeBytes(fields[at][tag:])
		fields[at] = protowire.AppendBytes(protowire.AppendTag(nil, number, kind), respell(t, random, content, nested[number]))

		return bytes.Join(fields, nil)
	}

	unknown := protowire.Number(6 + random.IntN(40))
	place := random.IntN(len(fields) + 1)
	switch random.IntN(6) {
	case 0:
		field := protowire.AppendTag(nil, unknown, protowire.VarintType)
		fields = slices.Insert(fields, place, protowire.AppendVarint(field, uint64(random.IntN(3))))
	case 1:
		group := protowire.AppendTag(nil, unknown, protowire.StartGroupType)
		fields = slices.Insert(fields, place, protowire.AppendTag(group, unknown, protowire.EndGroupType))
	case 2:
		group := protowire.AppendTag(nil, unknown, protowire.StartGroupType)
		fields = slices.Insert(fields, place, append(group, byte(random.IntN(8)<<3)|byte(protowire.EndGroupType)))
	case 3:
		fields = slices.Insert(fields, place, []byte{byte(1+random.IntN(5))<<3 | byte(random.IntN(2)*2), 0})
	case 4:
		if len(fields) > 0 {
			fields = slices.Insert(fields, place, fields[random.IntN(len(fields))])
			random.Shuffle(len(fields), func(i, j int) { fields[i], fields[j] = fields[j], fields[i] })
		}
	default:
		if len(fields) > 0 {
			at := random.IntN(len(fields))
			fields[at] = slices.Concat([]byte{fields[at][0] | 0x80, 0}, fields[at][1:])
		}
	}

	return bytes.Join(fields, nil)
}

// verdicts daje w każdej rundzie kilka wrogich dowodów z werdyktem Go i sprawdza, że żaden nie
// dowodzi nieprawdy względem prawdziwego korzenia, a dowód, który przechodzi, ma jeden zapis.
func verdicts(t *testing.T, random *rand.Rand, rounds int, give func(Verdict)) {
	t.Helper()

	data, err := os.ReadFile(treesPath)
	if err != nil {
		t.Fatal(err)
	}

	var trees Trees
	if err := json.Unmarshal(data, &trees); err != nil {
		t.Fatal(err)
	}

	judge := func(root, storeOp, key, data []byte, value *string) bool {
		ops := []proof.Op{{Type: proof.OpIAVL, Key: key, Data: data}, {Type: proof.OpSimple, Key: []byte(treeStore), Data: storeOp}}
		if value == nil {
			err = proof.VerifyNonMembership(root, treeStore, ops, key)
		} else {
			err = proof.VerifyMembership(root, treeStore, ops, key, unhex(t, *value))
		}
		give(Verdict{
			Root: hex.EncodeToString(root), StoreOp: hex.EncodeToString(storeOp), Key: hex.EncodeToString(key),
			Data: hex.EncodeToString(data), Value: value, Reason: string(proof.ReasonOf(err)),
		})

		for _, data := range [][]byte{data, storeOp} {
			if err == nil && !bytes.Equal(marshal(t, unmarshal(t, data)), data) {
				t.Fatalf("a proof with the bytes %x, which are not canonical, passes", data)
			}
		}

		return err == nil
	}

	for round := range rounds {
		tree := trees.Trees[round%len(trees.Trees)]
		root, storeOp := unhex(t, tree.Root), unhex(t, tree.StoreOp)
		real := map[string]string{}
		var leaves []*ics23.ExistenceProof
		for _, entry := range tree.Entries {
			real[entry.Key] = entry.Value
			leaves = append(leaves, unmarshal(t, unhex(t, entry.Proof)).GetExist())
		}

		// Obecność: prawdziwy dowód, zmieniony, z obcym zapisem i ze zmienionymi bajtami. Pusta wartość
		// odpada od razu, więc częściej idą wpisy z wartością.
		entry := tree.Entries[random.IntN(len(tree.Entries))]
		for again := 0; entry.Value == "" && again < 4; again++ {
			entry = tree.Entries[random.IntN(len(tree.Entries))]
		}
		genuine := unhex(t, entry.Proof)
		changed := mutateLeaf(random, unmarshal(t, genuine).GetExist())
		member := marshal(t, &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: changed}})
		value := entry.Value
		if random.IntN(4) == 0 {
			value = hex.EncodeToString(mutateBytes(random, unhex(t, value)))
		}
		for _, hostile := range []struct{ key, data, storeOp []byte }{
			{unhex(t, entry.Key), genuine, storeOp},
			{unhex(t, entry.Key), genuine, respell(t, random, storeOp, commitmentParts)},
			{unhex(t, entry.Key), respell(t, random, genuine, commitmentParts), storeOp},
			{unhex(t, entry.Key), mutateBytes(random, genuine), storeOp},
			{changed.Key, member, storeOp},
		} {
			key := hex.EncodeToString(hostile.key)
			if held, present := real[key]; judge(root, hostile.storeOp, hostile.key, hostile.data, &value) && (!present || held != value) {
				t.Fatalf("round %d: %x proves the value %s of %s", round, hostile.data, value, key)
			}
		}

		// Brak: prawdziwy, z obcym zapisem, i złożony z dowolnych sąsiadów dla klucza, który jest.
		absent := tree.Absent[random.IntN(len(tree.Absent))]
		judge(root, storeOp, unhex(t, absent.Key), respell(t, random, unhex(t, absent.Proof), commitmentParts), nil)
		side := func() *ics23.ExistenceProof {
			if random.IntN(4) == 0 {
				return nil
			}

			return mutateLeaf(random, leaves[random.IntN(len(leaves))])
		}
		forged := func(key []byte) []byte {
			return marshal(t, &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Nonexist{Nonexist: &ics23.NonExistenceProof{Key: key, Left: side(), Right: side()}}})
		}
		present := unhex(t, entry.Key)
		if hostile := forged(present); judge(root, storeOp, present, hostile, nil) {
			t.Fatalf("round %d: the entry %x is proven absent by %x", round, present, hostile)
		}

		// Brak pod korzeniem, z którym zgadza się sam dowód: dalsze sprawdzenia też muszą biec.
		between := mutateBytes(random, present)
		hostile := forged(between)
		own, owned := ownRoot(t, unmarshal(t, hostile))
		judge(own, owned, between, hostile, nil)
	}
}

func unmarshal(t *testing.T, data []byte) *ics23.CommitmentProof {
	t.Helper()

	var commitment ics23.CommitmentProof
	if err := commitment.Unmarshal(data); err != nil {
		t.Fatal(err)
	}

	return &commitment
}

func marshal(t *testing.T, commitment *ics23.CommitmentProof) []byte {
	t.Helper()

	data, err := commitment.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// TestVerdicts: zapisane przypadki, na które Rust odpowiada tak samo, to przypadki z generatora.
func TestVerdicts(t *testing.T) {
	var cases bytes.Buffer
	reasons := map[string]int{}
	verdicts(t, rand.New(rand.NewPCG(4, 0)), storedRounds, func(verdict Verdict) {
		reasons[verdict.Reason]++
		if err := json.NewEncoder(&cases).Encode(verdict); err != nil {
			t.Fatal(err)
		}
	})
	if reasons[""] == 0 || reasons[string(proof.ReasonUndecodable)] == 0 || reasons[string(proof.ReasonAbsenceNotProven)] == 0 {
		t.Fatalf("the cases do not reach every part of the verifier: %v", reasons)
	}

	if *update {
		if err := os.WriteFile(verdictsPath, cases.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	stored, err := os.ReadFile(verdictsPath)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(stored, cases.Bytes()) {
		t.Fatalf("%s differs from the cases of the generator; run go test -run TestVerdicts -update", verdictsPath)
	}
}

// TestLongVerdicts pisze przypadki długiego przebiegu do pliku z flagi -verdicts.
func TestLongVerdicts(t *testing.T) {
	if *verdictsTo == "" {
		t.Skip("runs with -verdicts")
	}

	file, err := os.OpenFile(*verdictsTo, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	out := bufio.NewWriterSize(file, 1<<20)
	encoder := json.NewEncoder(out)
	verdicts(t, rand.New(rand.NewPCG(*verdictSeed, 5)), *verdictRound, func(verdict Verdict) {
		if err := encoder.Encode(verdict); err != nil {
			t.Fatal(err)
		}
	})
	if err := out.Flush(); err != nil {
		t.Fatal(err)
	}
}
