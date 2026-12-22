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
	"crypto/sha256"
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

// ErrInvalidProof mówi, że dowód nie dowodzi tego, o co pytano; błąd odrzucenia to
// *InvalidProofError z powodem.
var ErrInvalidProof = errors.New("invalid proof")

// Reason to powód odrzucenia dowodu: zamknięty zbiór, ten sam w Go i w Rust, zapisany
// w wektorach dowodów.
type Reason string

const (
	// ReasonEmptyValue: pusta wartość nie ma dowodu obecności.
	ReasonEmptyValue Reason = "empty_value"
	// ReasonEmptyRoot: pusty korzeń.
	ReasonEmptyRoot Reason = "empty_root"
	// ReasonOperationCount: nie dwie operacje.
	ReasonOperationCount Reason = "operation_count"
	// ReasonKeyOperation: pierwsza operacja nie jest dowodem IAVL pytanego klucza.
	ReasonKeyOperation Reason = "key_operation"
	// ReasonStoreOperation: druga operacja nie jest dowodem pytanego magazynu.
	ReasonStoreOperation Reason = "store_operation"
	// ReasonUndecodable: dane operacji nie są kanonicznymi bajtami dowodu ICS23.
	ReasonUndecodable Reason = "undecodable"
	// ReasonNotExistence: dowód klucza przy obecności nie jest dowodem istnienia.
	ReasonNotExistence Reason = "not_existence"
	// ReasonNotNonExistence: dowód klucza przy nieobecności nie jest dowodem nieistnienia.
	ReasonNotNonExistence Reason = "not_non_existence"
	// ReasonStoreNotExistence: dowód magazynu nie jest dowodem istnienia.
	ReasonStoreNotExistence Reason = "store_not_existence"
	// ReasonStoreNotInRoot: korzeń magazynu, jaki daje dowód klucza, nie należy do korzenia łańcucha.
	ReasonStoreNotInRoot Reason = "store_not_in_root"
	// ReasonValueNotProven: dowód nie dowodzi wartości klucza.
	ReasonValueNotProven Reason = "value_not_proven"
	// ReasonAbsenceNotProven: dowód nie dowodzi nieobecności klucza.
	ReasonAbsenceNotProven Reason = "absence_not_proven"
	// ReasonTooDeep: ścieżka dowodu ma więcej operacji niż MaxDepth.
	ReasonTooDeep Reason = "too_deep"
)

// MaxDepth to najwięcej operacji wewnętrznych jednej ścieżki dowodu ICS23 (klucza, sąsiada albo
// magazynu). Drzewo AVL o 2^40 wpisach ma ścieżki najwyżej około 58; dłuższą ścieżkę odrzuca się
// przed liczeniem skrótów, więc węzeł, który kłamie, nie każe weryfikatorowi liczyć bez końca.
const MaxDepth = 64

// InvalidProofError to odrzucenie dowodu z powodem.
type InvalidProofError struct {
	Reason Reason
	Detail string
}

func (e *InvalidProofError) Error() string { return "invalid proof: " + e.Detail }

// Is mówi, że odrzucenie to ErrInvalidProof.
func (e *InvalidProofError) Is(target error) bool { return target == ErrInvalidProof }

func invalid(reason Reason, format string, args ...any) error {
	return &InvalidProofError{Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// ReasonOf zwraca powód odrzucenia dowodu; pusty, gdy err nim nie jest.
func ReasonOf(err error) Reason {
	var invalid *InvalidProofError
	if errors.As(err, &invalid) {
		return invalid.Reason
	}

	return ""
}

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
		return invalid(ReasonEmptyValue, "an empty value has no membership proof")
	}

	leaf, storeRoot, err := open(root, store, ops, key, true)
	if err != nil {
		return err
	}

	if !ics23.VerifyMembership(ics23.IavlSpec, storeRoot, leaf, key, value) {
		return invalid(ReasonValueNotProven, "key %x does not hold the value in store %q", key, store)
	}

	return nil
}

// emptyStoreRoot to korzeń pustego drzewa IAVL: sha256 pustego ciągu. Dowód nieistnienia klucza
// w pustym magazynie nie ma sąsiadów, a magazyn ma w drzewie magazynów ten korzeń. Tablica, nie
// wycinek: nikt w procesie nie zmieni korzenia, z którym brak przechodzi bez sąsiadów.
var emptyStoreRoot = sha256.Sum256(nil)

// VerifyNonMembership sprawdza, że magazyn store łańcucha o korzeniu root nie ma klucza key.
// Dowód bez sąsiadów dowodzi braku tylko wtedy, gdy magazyn jest pusty, czyli gdy korzeń łańcucha
// ma go z korzeniem pustego drzewa IAVL (sprawdza to open). Brak całego magazynu nie ma dowodu.
func VerifyNonMembership(root []byte, store string, ops []Op, key []byte) error {
	leaf, storeRoot, err := open(root, store, ops, key, false)
	if err != nil {
		return err
	}

	if nonexist := leaf.GetNonexist(); nonexist.GetLeft() == nil && nonexist.GetRight() == nil {
		if !bytes.Equal(nonexist.GetKey(), key) {
			return invalid(ReasonAbsenceNotProven, "the empty store %q proves the absence of %x, not of %x", store, nonexist.GetKey(), key)
		}

		return nil
	}

	if !ics23.VerifyNonMembership(hashedSpec, storeRoot, leaf, key) {
		return invalid(ReasonAbsenceNotProven, "key %x is not proven absent from store %q", key, store)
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
		return nil, nil, invalid(ReasonEmptyRoot, "empty root")
	}

	if len(ops) != 2 {
		return nil, nil, invalid(ReasonOperationCount, "%d operations, want %s and %s", len(ops), OpIAVL, OpSimple)
	}

	if ops[0].Type != OpIAVL || !bytes.Equal(ops[0].Key, key) {
		return nil, nil, invalid(ReasonKeyOperation, "first operation is %s for %x, want %s for %x", ops[0].Type, ops[0].Key, OpIAVL, key)
	}

	if ops[1].Type != OpSimple || string(ops[1].Key) != store {
		return nil, nil, invalid(ReasonStoreOperation, "second operation is %s for %q, want %s for %q", ops[1].Type, ops[1].Key, OpSimple, store)
	}

	leaf, err := decode(ops[0].Data)
	if err != nil {
		return nil, nil, err
	}

	stores, err := decode(ops[1].Data)
	if err != nil {
		return nil, nil, err
	}

	if depth(leaf) > MaxDepth || depth(stores) > MaxDepth {
		return nil, nil, invalid(ReasonTooDeep, "a proof path has more than %d operations", MaxDepth)
	}

	if member && leaf.GetExist() == nil {
		return nil, nil, invalid(ReasonNotExistence, "the key proof is not an existence proof")
	}

	if !member && leaf.GetNonexist() == nil {
		return nil, nil, invalid(ReasonNotNonExistence, "the key proof is not a non-existence proof")
	}

	if stores.GetExist() == nil {
		return nil, nil, invalid(ReasonStoreNotExistence, "the store proof is not an existence proof")
	}

	// Postać sprawdza się przed korzeniem: ICS23 w Go i w Rust różnie liczą skróty operacji spoza niej.
	if exist := leaf.GetExist(); exist != nil && !isIAVL(exist) {
		return nil, nil, invalid(ReasonValueNotProven, "the proof of %x is not of a leaf of an IAVL tree", key)
	}

	if err := hashNeighbours(leaf.GetNonexist()); err != nil {
		return nil, nil, err
	}

	// Korzeń magazynu liczy się z dowodu klucza: z dowodu istnienia albo z sąsiada w dowodzie
	// nieistnienia, a bez sąsiadów to korzeń pustego magazynu.
	empty := emptyStoreRoot
	storeRoot := empty[:]
	if nonexist := leaf.GetNonexist(); nonexist == nil || nonexist.GetLeft() != nil || nonexist.GetRight() != nil {
		storeRoot, err = leaf.Calculate()
		if err != nil {
			return nil, nil, invalid(ReasonStoreNotInRoot, "store root: %v", err)
		}
	}

	// ICS23 pilnuje tylko początku prefiksu liścia drzewa magazynów, więc dłuższy prefiks przesunąłby
	// granicę nazwy magazynu.
	if !bytes.Equal(stores.GetExist().GetLeaf().GetPrefix(), ics23.TendermintSpec.LeafSpec.Prefix) ||
		!ics23.VerifyMembership(ics23.TendermintSpec, root, stores, []byte(store), storeRoot) {
		return nil, nil, invalid(ReasonStoreNotInRoot, "store %q with root %x is not in the chain root %x", store, storeRoot, root)
	}

	return leaf, storeRoot, nil
}

// hashedSpec to postać drzewa IAVL dla sąsiadów z hashNeighbours: wartość liścia jest już skrótem.
var hashedSpec = func() *ics23.ProofSpec {
	leaf := *ics23.IavlSpec.LeafSpec
	leaf.PrehashValue = ics23.HashOp_NO_HASH
	spec := *ics23.IavlSpec
	spec.LeafSpec = &leaf

	return &spec
}()

// hashNeighbours zastępuje wartości sąsiadów w dowodzie nieistnienia ich skrótami. Liść IAVL i tak
// ma w sobie tylko skrót wartości, więc jego bajty i korzeń zostają te same, a ICS23 odrzuca pustą
// wartość, którą mają wpisy indeksów (collections.KeySet): bez tego brak klucza obok takiego wpisu
// nie miałby dowodu.
//
// Przed zamianą sąsiad przechodzi całe sprawdzenie postaci IavlSpec: ICS23 pilnuje ścisłych
// prefiksów liścia i węzłów IAVL tylko przy dokładnie tej specyfikacji, więc hashedSpec ich nie
// pilnuje. Bez nich węzeł przesunąłby granicę prefiksu i klucza w bajtach prawdziwego liścia
// i dowiódł braku klucza, który jest.
func hashNeighbours(nonexist *ics23.NonExistenceProof) error {
	for _, neighbour := range []*ics23.ExistenceProof{nonexist.GetLeft(), nonexist.GetRight()} {
		if neighbour == nil {
			continue
		}

		if !isIAVL(neighbour) {
			return invalid(ReasonAbsenceNotProven, "the neighbour %x is not a leaf of an IAVL tree", neighbour.Key)
		}

		hash := sha256.Sum256(neighbour.Value)
		neighbour.Value = hash[:]
		neighbour.Leaf.PrehashValue = ics23.HashOp_NO_HASH
	}

	return nil
}

// isIAVL mówi, czy liść i cała ścieżka dowodu mają postać IavlSpec, a każdy węzeł ścieżki dwoje dzieci
// (hasTwoChildren). Postać nie zależy od wartości, więc sprawdza ją ICS23 na tym samym dowodzie
// z wartością, która nie jest pusta, i z korzeniem, który z niej wychodzi.
func isIAVL(leaf *ics23.ExistenceProof) bool {
	for _, step := range leaf.Path {
		if !hasTwoChildren(step) {
			return false
		}
	}

	probe := *leaf
	probe.Value = []byte{1}

	root, err := probe.Calculate()
	if err != nil {
		return false
	}

	commitment := &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: &probe}}

	return ics23.VerifyMembership(ics23.IavlSpec, root, commitment, probe.Key, probe.Value)
}

// hasTwoChildren mówi, czy węzeł step ma przed dzieckiem ścieżki albo za nim dokładnie jedno drugie
// dziecko. ICS23 sprawdza długość prefiksu i sufiksu osobno, a porządek sąsiadów czyta tylko z węzła,
// w którym jedno pasuje do drugiego. Węzeł, którego rozmiar i wersja zajmują razem ponad 10 bajtów (na
// przykład od 2^27 wpisów i wersji 2^34), też tu odpada.
func hasTwoChildren(step *ics23.InnerOp) bool {
	spec := ics23.IavlSpec.InnerSpec
	child, least, most := int(spec.ChildSize), int(spec.MinPrefixLength), int(spec.MaxPrefixLength)
	prefix := len(step.GetPrefix())
	switch len(step.GetSuffix()) {
	case child:
		return least <= prefix && prefix <= most
	case 0:
		return least+child <= prefix && prefix <= most+child
	default:
		return false
	}
}

// depth to najdłuższa ścieżka dowodu istnienia albo nieistnienia (sąsiadów); zero dla innych
// postaci, które weryfikator i tak odrzuca.
func depth(proof *ics23.CommitmentProof) int {
	if exist := proof.GetExist(); exist != nil {
		return len(exist.Path)
	}

	if nonexist := proof.GetNonexist(); nonexist != nil {
		return max(len(nonexist.GetLeft().GetPath()), len(nonexist.GetRight().GetPath()))
	}

	return 0
}

// decode czyta dowód operacji i przyjmuje tylko jego kanoniczne bajty: te, które daje ponowne
// zakodowanie. Dekodery Go i Rust różnie traktują nieznane pola, więc bez tego ten sam dowód mógłby
// przejść w jednym języku, a w drugim nie. Węzeł oddaje kanoniczne bajty. Powód odmowy jest jeden, bo
// od dekodera zależy, czy obcy zapis w ogóle się odczyta.
func decode(data []byte) (*ics23.CommitmentProof, error) {
	var proof ics23.CommitmentProof
	if err := proof.Unmarshal(data); err != nil {
		return nil, invalid(ReasonUndecodable, "%v", err)
	}

	canonical, err := proof.Marshal()
	if err != nil {
		return nil, invalid(ReasonUndecodable, "%v", err)
	}

	if !bytes.Equal(canonical, data) {
		return nil, invalid(ReasonUndecodable, "the bytes of the proof are not canonical")
	}

	return &proof, nil
}
