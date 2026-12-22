package proof_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"cosmossdk.io/log"
	"cosmossdk.io/store/metrics"
	"cosmossdk.io/store/rootmulti"
	storetypes "cosmossdk.io/store/types"
	dbm "github.com/cosmos/cosmos-db"
	ics23 "github.com/cosmos/ics23/go"

	identityv1 "github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/mirrorboards/identity/v1"
	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/proof"
)

// update przepisuje testdata/proof/vectors.json: go test -run TestProofVectors -update.
var update = flag.Bool("update", false, "write testdata/proof/vectors.json")

const vectorsPath = "../testdata/proof/vectors.json"

// Vectors to wektory dowodów: prawdziwe dowody magazynu Cosmos SDK (rootmulti z IAVL), jakie
// oddaje zapytanie ABCI z prove=true, i ich przeróbki, które muszą zostać odrzucone.
type Vectors struct {
	Description string `json:"description"`
	Cases       []Case `json:"cases"`
}

// Case to jeden przypadek: sprawdzenie obecności (value) albo nieobecności (value null) klucza
// key w magazynie store względem korzenia root dowodem ops.
type Case struct {
	Name  string  `json:"name"`
	Store string  `json:"store"`
	Root  string  `json:"root"`
	Ops   []Op    `json:"ops"`
	Key   string  `json:"key"`
	Value *string `json:"value"`
	Valid bool    `json:"valid"`
	// Reason to powód odrzucenia (proof.Reason); pusty przy dowodzie, który przechodzi.
	Reason string `json:"reason,omitempty"`
}

// Op to operacja dowodu w wektorach, z kluczem i danymi w hex.
type Op struct {
	Type string `json:"type"`
	Key  string `json:"key"`
	Data string `json:"data"`
}

func (c Case) ops(t *testing.T) []proof.Op {
	ops := make([]proof.Op, 0, len(c.Ops))
	for _, op := range c.Ops {
		ops = append(ops, proof.Op{Type: op.Type, Key: unhex(t, op.Key), Data: unhex(t, op.Data)})
	}

	return ops
}

func (c Case) verify(t *testing.T) error {
	if c.Value == nil {
		return proof.VerifyNonMembership(unhex(t, c.Root), c.Store, c.ops(t), unhex(t, c.Key))
	}

	return proof.VerifyMembership(unhex(t, c.Root), c.Store, c.ops(t), unhex(t, c.Key), unhex(t, *c.Value))
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()

	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// emptyStore to magazyn łańcucha, do którego nic nie zapisano.
const emptyStore = "empty"

// boundaryStore to magazyn łańcucha z kluczem, którego liść da się przeciąć w innym miejscu.
const boundaryStore = "boundary"

// indexStore to magazyn łańcucha z indeksem, którego wpisy nie mają wartości.
const indexStore = "index"

// chain to magazyn łańcucha z magazynami o podanych nazwach, jak w węźle.
type chain struct {
	t      *testing.T
	store  *rootmulti.Store
	keys   map[string]*storetypes.KVStoreKey
	commit storetypes.CommitID
}

func newChain(t *testing.T, stores ...string) *chain {
	c := &chain{
		t:     t,
		store: rootmulti.NewStore(dbm.NewMemDB(), log.NewNopLogger(), metrics.NewNoOpMetrics()),
		keys:  map[string]*storetypes.KVStoreKey{},
	}

	for _, name := range stores {
		c.keys[name] = storetypes.NewKVStoreKey(name)
		c.store.MountStoreWithDB(c.keys[name], storetypes.StoreTypeIAVL, nil)
	}

	if err := c.store.LoadLatestVersion(); err != nil {
		t.Fatal(err)
	}

	return c
}

func (c *chain) set(store string, key, value []byte) {
	c.store.GetKVStore(c.keys[store]).Set(key, value)
}

// prove pyta magazyn o klucz z dowodem na ostatniej wysokości, jak zapytanie ABCI
// /store/<magazyn>/key.
func (c *chain) prove(store string, key []byte) []Op {
	c.t.Helper()

	response, err := c.store.Query(&storetypes.RequestQuery{
		Path:   fmt.Sprintf("/%s/key", store),
		Data:   key,
		Height: c.commit.Version,
		Prove:  true,
	})
	if err != nil {
		c.t.Fatal(err)
	}

	ops := make([]Op, 0, len(response.ProofOps.Ops))
	for _, op := range response.ProofOps.Ops {
		ops = append(ops, Op{Type: op.Type, Key: hex.EncodeToString(op.Key), Data: hex.EncodeToString(op.Data)})
	}

	return ops
}

// decode czyta dowód ICS23 klucza (pierwszą operację) z operacji dowodu.
func decode(t *testing.T, ops []Op) *ics23.CommitmentProof {
	t.Helper()

	var commitment ics23.CommitmentProof
	if err := commitment.Unmarshal(unhex(t, ops[0].Data)); err != nil {
		t.Fatal(err)
	}

	return &commitment
}

// encode zwraca operacje dowodu z dowodem ICS23 klucza zastąpionym przez commitment.
func encode(t *testing.T, ops []Op, commitment *ics23.CommitmentProof) []Op {
	t.Helper()

	data, err := commitment.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	copied := append([]Op(nil), ops...)
	copied[0].Data = hex.EncodeToString(data)

	return copied
}

func identity(number uint64, name string, owner uint64) identityv1.Identity {
	return identityv1.Identity{
		Number: number,
		Name:   name,
		Key:    append([]byte{0x02}, bytes.Repeat([]byte{byte(number)}, 32)...),
		Owner:  owner,
	}
}

func value(data []byte) *string {
	text := hex.EncodeToString(data)

	return &text
}

// build zakłada łańcuch z tożsamościami w dwóch wysokościach i układa przypadki.
func build(t *testing.T) Vectors {
	c := newChain(t, "acc", identityv1.StoreKey)

	put := func(entry identityv1.Identity) []byte {
		data, err := entry.Marshal()
		if err != nil {
			t.Fatal(err)
		}

		c.set(identityv1.StoreKey, identityv1.IdentityKey(entry.Number), data)
		c.set(identityv1.StoreKey, identityv1.NameKey(entry.Name), identityv1.NumberValue(entry.Number))

		return data
	}

	for number := uint64(1); number <= 4; number++ {
		put(identity(number, fmt.Sprintf("name-%d", number), 0))
	}
	c.set("acc", []byte("account-1"), []byte("balance-1"))
	c.commit = c.store.Commit()
	oldRoot := hex.EncodeToString(c.commit.Hash)

	put(identity(5, "mania", 0))
	echo := put(identity(7, "mania/echo", 5))
	for number := uint64(8); number <= 20; number++ {
		put(identity(number, fmt.Sprintf("name-%d", number), 0))
	}

	revoked := bytes.Repeat([]byte{0x03}, 33)
	other := bytes.Repeat([]byte{0x04}, 33)
	c.set(identityv1.StoreKey, identityv1.RevocationKey(7, revoked), identityv1.RevokedValue())
	c.set(identityv1.StoreKey, identityv1.NumbersKey(), identityv1.NumberValue(21))
	c.set("acc", []byte("account-2"), []byte("balance-2"))
	c.commit = c.store.Commit()
	root := hex.EncodeToString(c.commit.Hash)

	echoKey := identityv1.IdentityKey(7)
	echoOps := c.prove(identityv1.StoreKey, echoKey)
	nameKey := identityv1.NameKey("mania/echo")
	notRevokedKey := identityv1.RevocationKey(7, other)
	notRevokedOps := c.prove(identityv1.StoreKey, notRevokedKey)
	revokedKey := identityv1.RevocationKey(7, revoked)
	accountOps := c.prove("acc", []byte("account-2"))

	changed := identity(7, "mania/echo", 5)
	changed.Key = other
	changedData, err := changed.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	// reason "" to dowód, który przechodzi; inny to powód, z którym dowód musi zostać odrzucony.
	member := func(name string, ops []Op, key, data []byte, reason proof.Reason) Case {
		return Case{Name: name, Store: identityv1.StoreKey, Root: root, Ops: ops, Key: hex.EncodeToString(key), Value: value(data), Valid: reason == "", Reason: string(reason)}
	}
	absent := func(name string, ops []Op, key []byte, reason proof.Reason) Case {
		return Case{Name: name, Store: identityv1.StoreKey, Root: root, Ops: ops, Key: hex.EncodeToString(key), Valid: reason == "", Reason: string(reason)}
	}
	relabel := func(ops []Op, index int, key []byte) []Op {
		copied := append([]Op(nil), ops...)
		copied[index].Key = hex.EncodeToString(key)

		return copied
	}

	cases := []Case{
		member("identity by number", echoOps, echoKey, echo, ""),
		member("number by name", c.prove(identityv1.StoreKey, nameKey), nameKey, identityv1.NumberValue(7), ""),
		absent("delegation key not revoked", notRevokedOps, notRevokedKey, ""),
		absent("unknown name", c.prove(identityv1.StoreKey, identityv1.NameKey("mania/nope")), identityv1.NameKey("mania/nope"), ""),
		member("revoked delegation key", c.prove(identityv1.StoreKey, revokedKey), revokedKey, identityv1.RevokedValue(), ""),
		member("next identity number", c.prove(identityv1.StoreKey, identityv1.NumbersKey()), identityv1.NumbersKey(), identityv1.NumberValue(21), ""),
		absent("revoked delegation key is not absent", c.prove(identityv1.StoreKey, revokedKey), revokedKey, proof.ReasonNotNonExistence),
		member("empty value has no membership proof", c.prove(identityv1.StoreKey, revokedKey), revokedKey, []byte{}, proof.ReasonEmptyValue),
		member("value changed", echoOps, echoKey, changedData, proof.ReasonValueNotProven),
		member("another number with the same proof", relabel(echoOps, 0, identityv1.IdentityKey(8)), identityv1.IdentityKey(8), echo, proof.ReasonValueNotProven),
		absent("present entry is not absent", echoOps, echoKey, proof.ReasonNotNonExistence),
		absent("absence proof of another key", relabel(notRevokedOps, 0, revokedKey), revokedKey, proof.ReasonAbsenceNotProven),
		member("absence proof is no membership proof", notRevokedOps, notRevokedKey, []byte{1}, proof.ReasonNotExistence),
		member("proof from another store", relabel(accountOps, 1, []byte(identityv1.StoreKey)), []byte("account-2"), []byte("balance-2"), proof.ReasonStoreNotInRoot),
		member("operations swapped", []Op{echoOps[1], echoOps[0]}, echoKey, echo, proof.ReasonKeyOperation),
		member("store operation missing", echoOps[:1], echoKey, echo, proof.ReasonOperationCount),
		member("truncated key proof", []Op{{Type: echoOps[0].Type, Key: echoOps[0].Key, Data: echoOps[0].Data[:len(echoOps[0].Data)/4*2]}, echoOps[1]}, echoKey, echo, proof.ReasonUndecodable),
	}

	old := member("root of an older height", echoOps, echoKey, echo, proof.ReasonStoreNotInRoot)
	old.Root = oldRoot
	cases = append(cases, old)

	// Przerobione dowody nieobecności: prawdziwe dowody istnienia innych wpisów
	// złożone w dowód nieobecności, który nie dowodzi, że klucza nie ma, i prawdziwy dowód
	// nieobecności w kształcie, którego weryfikator nie przyjmuje (partia).
	exist := func(key []byte) *ics23.ExistenceProof {
		return decode(t, c.prove(identityv1.StoreKey, key)).GetExist()
	}
	genuine := decode(t, notRevokedOps).GetNonexist()
	if genuine == nil || genuine.Left == nil || genuine.Right == nil {
		t.Fatalf("the absence proof of %x has no two neighbours", notRevokedKey)
	}
	nonexist := func(key []byte, left, right *ics23.ExistenceProof) *ics23.CommitmentProof {
		return &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Nonexist{Nonexist: &ics23.NonExistenceProof{Key: key, Left: left, Right: right}}}
	}
	foreignLeaf := *genuine.Left
	foreignLeaf.Value = echo

	// deep to ten sam dowód istnienia ze ścieżką wydłużoną powtórzeniem ostatniej operacji do
	// MaxDepth+1.
	deep := func(shallow *ics23.ExistenceProof) *ics23.ExistenceProof {
		copied := *shallow
		copied.Path = append([]*ics23.InnerOp(nil), shallow.Path...)
		for len(copied.Path) <= proof.MaxDepth {
			copied.Path = append(copied.Path, shallow.Path[len(shallow.Path)-1])
		}

		return &copied
	}
	storeOps := func(ops []Op, commitment *ics23.CommitmentProof) []Op {
		data, err := commitment.Marshal()
		if err != nil {
			t.Fatal(err)
		}

		copied := append([]Op(nil), ops...)
		copied[1].Data = hex.EncodeToString(data)

		return copied
	}
	var stores ics23.CommitmentProof
	if err := stores.Unmarshal(unhex(t, echoOps[1].Data)); err != nil {
		t.Fatal(err)
	}

	cases = append(cases,
		absent("absence between neighbours that are not adjacent",
			encode(t, notRevokedOps, nonexist(notRevokedKey, exist(nameKey), genuine.Right)), notRevokedKey, proof.ReasonAbsenceNotProven),
		absent("absence with only the left neighbour",
			encode(t, notRevokedOps, nonexist(notRevokedKey, genuine.Left, nil)), notRevokedKey, proof.ReasonAbsenceNotProven),
		absent("absence with only the right neighbour",
			encode(t, notRevokedOps, nonexist(notRevokedKey, nil, genuine.Right)), notRevokedKey, proof.ReasonAbsenceNotProven),
		absent("absence with the key as its own neighbour",
			encode(t, echoOps, nonexist(echoKey, exist(echoKey), exist(identityv1.IdentityKey(8)))), echoKey, proof.ReasonAbsenceNotProven),
		absent("true absence in a batch proof, a shape that is not accepted",
			encode(t, notRevokedOps, &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Batch{Batch: &ics23.BatchProof{
				Entries: []*ics23.BatchEntry{{Proof: &ics23.BatchEntry_Nonexist{Nonexist: genuine}}},
			}}}), notRevokedKey, proof.ReasonNotNonExistence),
		absent("absence of an entry between its neighbours",
			encode(t, echoOps, nonexist(echoKey, exist(identityv1.IdentityKey(5)), exist(identityv1.IdentityKey(8)))), echoKey, proof.ReasonAbsenceNotProven),
		absent("absence with the value of another leaf",
			encode(t, notRevokedOps, nonexist(notRevokedKey, &foreignLeaf, genuine.Right)), notRevokedKey, proof.ReasonStoreNotInRoot),
		// Ścieżki dłuższe niż limit głębokości: odrzucone przed liczeniem skrótów.
		member("key proof deeper than the depth limit",
			encode(t, echoOps, &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: deep(exist(echoKey))}}), echoKey, echo, proof.ReasonTooDeep),
		absent("absence with a neighbour deeper than the depth limit",
			encode(t, notRevokedOps, nonexist(notRevokedKey, deep(genuine.Left), genuine.Right)), notRevokedKey, proof.ReasonTooDeep),
		member("store proof deeper than the depth limit",
			storeOps(echoOps, &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: deep(stores.GetExist())}}), echoKey, echo, proof.ReasonTooDeep),
	)

	// Pusty magazyn: dowód nieistnienia bez sąsiadów i magazyn
	// z korzeniem pustego drzewa w drzewie magazynów. Bez sąsiadów w magazynie, który nie jest
	// pusty, nic nie dowodzi braku. Osobny łańcuch, żeby korzenie powyżej (wpisane w rekordy
	// mirrorlink aura-chain-sdk) się nie zmieniły.
	e := newChain(t, "acc", emptyStore)
	e.set("acc", []byte("account-1"), []byte("balance-1"))
	e.commit = e.store.Commit()
	emptyRoot := hex.EncodeToString(e.commit.Hash)
	emptyKey := []byte("missing")
	emptyOps := e.prove(emptyStore, emptyKey)
	if neighbourless := decode(t, emptyOps).GetNonexist(); neighbourless == nil || neighbourless.Left != nil || neighbourless.Right != nil {
		t.Fatalf("the absence proof in the empty store has neighbours")
	}
	in := func(store string, c Case) Case {
		c.Store = store
		c.Root = emptyRoot

		return c
	}
	cases = append(cases,
		in(emptyStore, absent("absence in an empty store", emptyOps, emptyKey, "")),
		in(emptyStore, absent("empty store proof of another key", relabel(emptyOps, 0, []byte("other")), []byte("other"), proof.ReasonAbsenceNotProven)),
		in(emptyStore, member("empty store has no entry", emptyOps, emptyKey, []byte{1}, proof.ReasonNotExistence)),
		in("acc", absent("empty store proof for a store that is not empty", relabel(emptyOps, 1, []byte("acc")), emptyKey, proof.ReasonStoreNotInRoot)),
		absent("absence without neighbours in a store that is not empty",
			encode(t, notRevokedOps, nonexist(notRevokedKey, nil, nil)), notRevokedKey, proof.ReasonStoreNotInRoot),
	)

	// Sąsiad z pustą wartością: indeksy magazynów (collections.KeySet) nie mają wartości, a leżą
	// obok wpisów, o których brak pyta się z dowodem. Osobny łańcuch, jak wyżej.
	i := newChain(t, "acc", indexStore)
	head, content, index, next := []byte("\x01head"), []byte("\x02content"), []byte("\x03index"), []byte("\x04next")
	i.set(indexStore, head, []byte("head"))
	i.set(indexStore, index, []byte{})
	i.set(indexStore, next, []byte("next"))
	i.commit = i.store.Commit()
	indexed := func(c Case) Case {
		c.Store = indexStore
		c.Root = hex.EncodeToString(i.commit.Hash)

		return c
	}
	beforeIndex, afterIndex := i.prove(indexStore, content), i.prove(indexStore, []byte("\x03jndex"))
	proven := decode(t, beforeIndex).GetNonexist()
	if proven == nil || proven.Right == nil || !bytes.Equal(proven.Right.Key, index) || len(proven.Right.Value) != 0 {
		t.Fatalf("the right neighbour of %x is not the index entry without a value", content)
	}
	valued := *proven.Right
	valued.Value = []byte("value")
	digest := sha256.Sum256(nil)
	unhashed := *proven.Right
	unhashed.Value = digest[:]
	unhashedLeaf := *proven.Right.Leaf
	unhashedLeaf.PrehashValue = ics23.HashOp_NO_HASH
	unhashed.Leaf = &unhashedLeaf
	nextProof := decode(t, i.prove(indexStore, next)).GetExist()
	cases = append(cases,
		indexed(absent("absence before a neighbour with an empty value", beforeIndex, content, "")),
		indexed(absent("absence after a neighbour with an empty value", afterIndex, []byte("\x03jndex"), "")),
		indexed(absent("absence with a value given to the neighbour that has none",
			encode(t, beforeIndex, nonexist(content, proven.Left, &valued)), content, proof.ReasonAbsenceNotProven)),
		indexed(absent("absence with a neighbour that gives the hash of its value as the value",
			encode(t, beforeIndex, nonexist(content, proven.Left, &unhashed)), content, proof.ReasonAbsenceNotProven)),
		indexed(absent("absence of the entry with an empty value between its neighbours",
			encode(t, i.prove(indexStore, index), nonexist(index, proven.Left, nextProof)), index, proof.ReasonAbsenceNotProven)),
		indexed(member("an entry with an empty value has no membership proof", i.prove(indexStore, index), index, []byte{}, proof.ReasonEmptyValue)),
	)

	// Rodzaj i klucz każdej operacji, korzeń i postać dowodu magazynu: węzeł podaje je sam, więc
	// zgodność reszty dowodu nie wystarcza.
	retype := func(ops []Op, index int, kind string) []Op {
		copied := append([]Op(nil), ops...)
		copied[index].Type = kind

		return copied
	}
	rootless := member("no root", echoOps, echoKey, echo, proof.ReasonEmptyRoot)
	rootless.Root = ""
	cases = append(cases,
		rootless,
		member("key operation of another kind", retype(echoOps, 0, proof.OpSimple), echoKey, echo, proof.ReasonKeyOperation),
		member("key operation for another key", relabel(echoOps, 0, identityv1.IdentityKey(8)), echoKey, echo, proof.ReasonKeyOperation),
		member("store operation of another kind", retype(echoOps, 1, proof.OpIAVL), echoKey, echo, proof.ReasonStoreOperation),
		member("store operation for another store", relabel(echoOps, 1, []byte("acc")), echoKey, echo, proof.ReasonStoreOperation),
		member("store proof that is not an existence proof", storeOps(echoOps, nonexist([]byte(identityv1.StoreKey), nil, nil)), echoKey, echo, proof.ReasonStoreNotExistence),
		absent("absence with a right neighbour deeper than the depth limit",
			encode(t, notRevokedOps, nonexist(notRevokedKey, genuine.Left, deep(genuine.Right))), notRevokedKey, proof.ReasonTooDeep),
		indexed(absent("absence with a left neighbour that gives the hash of its value as the value",
			encode(t, afterIndex, nonexist([]byte("\x03jndex"), &unhashed, nextProof)), []byte("\x03jndex"), proof.ReasonAbsenceNotProven)),
	)

	// Liść przecięty w innym miejscu (cut): te same bajty z inną granicą prefiksu i klucza. Klucz
	// 01 01 05 kończy się bajtem 1 i jednym bajtem, więc uchodziłby za wpis o kluczu 05, który leży
	// za ostatnim wpisem magazynu, i zakryłby wpis 04.
	b := newChain(t, "acc", boundaryStore)
	first, long, present := []byte{0x00}, []byte{0x01, 0x01, 0x05}, []byte{0x04}
	for _, key := range [][]byte{first, long, present} {
		b.set(boundaryStore, key, []byte("value"))
	}
	b.commit = b.store.Commit()
	bounded := func(c Case) Case {
		c.Store = boundaryStore
		c.Root = hex.EncodeToString(b.commit.Hash)

		return c
	}
	leafOf := func(key []byte) *ics23.ExistenceProof {
		return decode(t, b.prove(boundaryStore, key)).GetExist()
	}
	whole := leafOf(long)
	cuts := cut(whole)
	if len(cuts) != 1 || !bytes.Equal(cuts[0].Key, []byte{0x05}) {
		t.Fatalf("the leaf %x has %d other boundaries, want one with the key 05", long, len(cuts))
	}
	presentOps := b.prove(boundaryStore, present)
	cases = append(cases,
		bounded(absent("absence of an entry before a leaf with another boundary of its key",
			encode(t, presentOps, nonexist(present, leafOf(first), cuts[0])), present, proof.ReasonAbsenceNotProven)),
		bounded(absent("absence of an entry between a leaf and the same leaf with another boundary of its key",
			encode(t, presentOps, nonexist(present, whole, cuts[0])), present, proof.ReasonAbsenceNotProven)),
	)

	bent := *genuine.Left
	bent.Path = slices.Clone(genuine.Left.Path)
	step := *bent.Path[0]
	step.Prefix = append([]byte{0xff}, step.Prefix...)
	bent.Path[0] = &step
	bentOps := encode(t, notRevokedOps, nonexist(notRevokedKey, &bent, genuine.Right))
	cases = append(cases,
		absent("absence with a neighbour whose path is not of an IAVL tree", bentOps, notRevokedKey, proof.ReasonAbsenceNotProven),
		absent("absence with that neighbour and a store proof that is not an existence proof",
			storeOps(bentOps, nonexist([]byte(identityv1.StoreKey), nil, nil)), notRevokedKey, proof.ReasonStoreNotExistence),
	)

	// Nazwa magazynu przecięta tak samo jak klucz: liść magazynu "x\x03foo" uchodziłby za "foo".
	n := newChain(t, "acc", "x\x03foo")
	n.set("x\x03foo", present, []byte("value"))
	n.commit = n.store.Commit()
	nameOps := n.prove("x\x03foo", present)
	var named ics23.CommitmentProof
	if err := named.Unmarshal(unhex(t, nameOps[1].Data)); err != nil {
		t.Fatal(err)
	}
	names := cut(named.GetExist())
	if len(names) != 1 || string(names[0].Key) != "foo" {
		t.Fatalf("the leaf of the store has %d other boundaries, want one with the name foo", len(names))
	}
	renamed := member("store proof with another boundary of the name of its store",
		relabel(storeOps(nameOps, &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: names[0]}}), 1, []byte("foo")),
		present, []byte("value"), proof.ReasonStoreNotInRoot)
	renamed.Store = "foo"
	renamed.Root = hex.EncodeToString(n.commit.Hash)
	cases = append(cases, renamed)

	// Liść magazynu bez prefiksu i dowód magazynu bez liścia.
	bare := func(change func(*ics23.ExistenceProof)) []Op {
		leaf := *stores.GetExist()
		change(&leaf)

		return storeOps(echoOps, &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: &leaf}})
	}
	cases = append(cases,
		member("store proof with a leaf without its prefix", bare(func(leaf *ics23.ExistenceProof) {
			op := *leaf.Leaf
			op.Prefix = nil
			leaf.Leaf = &op
		}), echoKey, echo, proof.ReasonStoreNotInRoot),
		member("store proof without a leaf", bare(func(leaf *ics23.ExistenceProof) { leaf.Leaf = nil }), echoKey, echo, proof.ReasonStoreNotInRoot),
	)

	return Vectors{
		Description: "Real proofs of a Cosmos SDK multistore (IAVL) as an ABCI query with prove=true gives them, and changed " +
			"proofs that must be refused. Written by go test -run TestProofVectors -update in proof.",
		Cases: cases,
	}
}

func TestProofVectors(t *testing.T) {
	vectors := build(t)

	data, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *update {
		if err := os.MkdirAll(filepath.Dir(vectorsPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	stored, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(stored, data) {
		t.Fatalf("%s differs from the proofs of the store; run go test -run TestProofVectors -update", vectorsPath)
	}
}

func TestVerifyFollowsTheVectors(t *testing.T) {
	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}

	var vectors Vectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	if len(vectors.Cases) == 0 {
		t.Fatal("no cases")
	}

	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			err := c.verify(t)
			if c.Valid && err != nil {
				t.Fatalf("refused: %v", err)
			}

			if !c.Valid && (!errors.Is(err, proof.ErrInvalidProof) || string(proof.ReasonOf(err)) != c.Reason) {
				t.Fatalf("err = %v (%s), want %v with %s", err, proof.ReasonOf(err), proof.ErrInvalidProof, c.Reason)
			}

			if c.Valid != (c.Reason == "") {
				t.Fatalf("valid %v with the reason %q", c.Valid, c.Reason)
			}
		})
	}
}
