//! Dowód wpisu magazynu łańcucha Cosmos SDK (store v1, IAVL) względem korzenia stanu (FW-11,
//! FW-12): wpisów Mirrorboards korzeniem z kopii nagłówków w aurze i wpisów aury (bieżący korzeń
//! `mirrorlink`) korzeniem nagłówka aury.
//!
//! Korzeniem jest AppHash nagłówka: dowód z zapytania na wysokości H sprawdza się korzeniem
//! z nagłówka H+1. Dowód to dwie operacje CometBFT
//! (ProofOps), jak oddaje je zapytanie ABCI z prove=true: dowód ICS23 klucza w drzewie IAVL
//! magazynu (`ics23:iavl`, klucz wpisu) i dowód ICS23 korzenia tego magazynu w drzewie
//! magazynów łańcucha (`ics23:simple`, nazwa magazynu). Ta sama reguła jest w Go (pakiet
//! `proof`); obie implementacje czytają wektory `testdata/proof/vectors.json`.

use ics23::commitment_proof::Proof;
use ics23::{
    CommitmentProof, ExistenceProof, HashOp, HostFunctionsManager as Hashes, InnerOp, LeafOp,
    NonExistenceProof, ProofSpec,
};
use prost::Message;
use sha2::{Digest as _, Sha256};

use crate::wire::{self, Bound, Exceeded, FLAT, Field, Kind, Shape, Width};

/// Dowód klucza w drzewie IAVL magazynu.
pub const OP_IAVL: &str = "ics23:iavl";
/// Dowód korzenia magazynu w drzewie magazynów łańcucha.
pub const OP_SIMPLE: &str = "ics23:simple";

/// Jedna operacja dowodu: rodzaj, klucz i zakodowany `CommitmentProof` ICS23.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Op {
    pub kind: String,
    pub key: Vec<u8>,
    pub data: Vec<u8>,
}

/// Wpis magazynu z dowodem, jak oddał go węzeł: nic tu nie jest jeszcze sprawdzone. Dowód
/// sprawdza ten moduł korzeniem z nagłówka wysokości `height + 1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proven {
    /// Wartość wpisu; pusta, gdy klucza nie ma.
    pub value: Vec<u8>,
    /// Operacje dowodu obecności albo nieobecności.
    pub ops: Vec<Op>,
}

/// Korzeń pustego drzewa IAVL: sha256 pustego ciągu. Dowód nieistnienia klucza w pustym magazynie
/// nie ma sąsiadów, a magazyn ma w drzewie magazynów ten korzeń.
pub const EMPTY_STORE_ROOT: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// Najwięcej operacji wewnętrznych jednej ścieżki dowodu ICS23 (klucza, sąsiada albo magazynu).
/// Drzewo AVL o 2^40 wpisach ma ścieżki najwyżej około 58; dłuższą ścieżkę odrzuca się przed
/// liczeniem skrótów, więc węzeł, który kłamie, nie każe weryfikatorowi liczyć bez końca.
pub const MAX_DEPTH: usize = 64;

/// Najwięcej rekordów jednej operacji dowodu (`wire`). Tyle ma dowód braku z kluczem i dwoma
/// sąsiadami, w którym każde pole jest zapisane: sąsiad to klucz, wartość, liść z pięcioma polami
/// i [`MAX_DEPTH`] kroków po trzy pola. Dowód istnienia ma ich mniej, więc kanoniczny dowód istnienia
/// albo braku ponad tę granicę ma zawsze za długą ścieżkę.
pub const MOST_RECORDS: usize = 1 + 3 + 2 * (3 + 5 + MAX_DEPTH * (1 + 3));

/// Dowód nie dowodzi tego, o co pytano: powód i opis.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid proof: {detail}")]
pub struct InvalidProof {
    pub reason: Reason,
    pub detail: String,
}

/// Powód odrzucenia dowodu: zamknięty zbiór, ten sam w Go (`proof.Reason`) i w Rust, zapisany
/// w wektorach dowodów.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Pusta wartość nie ma dowodu obecności.
    EmptyValue,
    /// Pusty korzeń.
    EmptyRoot,
    /// Nie dwie operacje.
    OperationCount,
    /// Pierwsza operacja nie jest dowodem IAVL pytanego klucza.
    KeyOperation,
    /// Druga operacja nie jest dowodem pytanego magazynu.
    StoreOperation,
    /// Dane operacji nie są kanonicznymi bajtami dowodu ICS23.
    Undecodable,
    /// Dowód klucza przy obecności nie jest dowodem istnienia.
    NotExistence,
    /// Dowód klucza przy nieobecności nie jest dowodem nieistnienia.
    NotNonExistence,
    /// Dowód magazynu nie jest dowodem istnienia.
    StoreNotExistence,
    /// Korzeń magazynu, jaki daje dowód klucza, nie należy do korzenia łańcucha.
    StoreNotInRoot,
    /// Dowód nie dowodzi wartości klucza.
    ValueNotProven,
    /// Dowód nie dowodzi nieobecności klucza.
    AbsenceNotProven,
    /// Ścieżka dowodu ma więcej operacji niż [`MAX_DEPTH`] albo cały dowód więcej rekordów niż
    /// [`MOST_RECORDS`].
    TooDeep,
}

impl Reason {
    /// Nazwa powodu, jak w Go i w wektorach.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::EmptyValue => "empty_value",
            Reason::EmptyRoot => "empty_root",
            Reason::OperationCount => "operation_count",
            Reason::KeyOperation => "key_operation",
            Reason::StoreOperation => "store_operation",
            Reason::Undecodable => "undecodable",
            Reason::NotExistence => "not_existence",
            Reason::NotNonExistence => "not_non_existence",
            Reason::StoreNotExistence => "store_not_existence",
            Reason::StoreNotInRoot => "store_not_in_root",
            Reason::ValueNotProven => "value_not_proven",
            Reason::AbsenceNotProven => "absence_not_proven",
            Reason::TooDeep => "too_deep",
        }
    }
}

fn invalid(reason: Reason, detail: impl Into<String>) -> InvalidProof {
    InvalidProof {
        reason,
        detail: detail.into(),
    }
}

/// Sprawdza, że magazyn `store` łańcucha o korzeniu `root` ma pod kluczem `key` wartość
/// `value`. Pusta wartość nie ma dowodu obecności (ICS23).
pub fn verify_membership(
    root: &[u8],
    store: &str,
    ops: &[Op],
    key: &[u8],
    value: &[u8],
) -> Result<(), InvalidProof> {
    if value.is_empty() {
        return Err(invalid(
            Reason::EmptyValue,
            "an empty value has no membership proof",
        ));
    }

    let (leaf, store_root) = open(root, store, ops, key, true)?;

    if !ics23::verify_membership::<Hashes>(&leaf, &ics23::iavl_spec(), &store_root, key, value) {
        return Err(invalid(
            Reason::ValueNotProven,
            format!(
                "key {} does not hold the value in store {store:?}",
                hex::encode(key)
            ),
        ));
    }

    Ok(())
}

/// Sprawdza, że magazyn `store` łańcucha o korzeniu `root` nie ma klucza `key`. Dowód bez
/// sąsiadów dowodzi braku tylko wtedy, gdy magazyn jest pusty, czyli gdy korzeń łańcucha ma go
/// z korzeniem [`EMPTY_STORE_ROOT`] (sprawdza to `open`). Brak całego magazynu nie ma dowodu.
pub fn verify_non_membership(
    root: &[u8],
    store: &str,
    ops: &[Op],
    key: &[u8],
) -> Result<(), InvalidProof> {
    let (leaf, store_root) = open(root, store, ops, key, false)?;

    if let Some(Proof::Nonexist(nonexist)) = &leaf.proof
        && nonexist.left.is_none()
        && nonexist.right.is_none()
    {
        if nonexist.key != key {
            return Err(invalid(
                Reason::AbsenceNotProven,
                format!(
                    "the empty store {store:?} proves the absence of {}, not of {}",
                    hex::encode(&nonexist.key),
                    hex::encode(key)
                ),
            ));
        }
        return Ok(());
    }

    if !ics23::verify_non_membership::<Hashes>(&leaf, &hashed_spec(), &store_root, key) {
        return Err(invalid(
            Reason::AbsenceNotProven,
            format!(
                "key {} is not proven absent from store {store:?}",
                hex::encode(key)
            ),
        ));
    }

    Ok(())
}

/// Sprawdza postać dowodu i drugą operację: korzeń magazynu z pierwszej operacji należy do
/// drzewa magazynów o korzeniu `root` pod nazwą `store`. Pierwsza operacja to dowód istnienia
/// (`member`) albo nieistnienia klucza, druga dowód istnienia magazynu; innych postaci ICS23
/// (batch, compressed) węzeł nie oddaje, więc ich nie przyjmujemy. Zwraca dowód klucza
/// i korzeń magazynu.
fn open(
    root: &[u8],
    store: &str,
    ops: &[Op],
    key: &[u8],
    member: bool,
) -> Result<(CommitmentProof, Vec<u8>), InvalidProof> {
    if root.is_empty() {
        return Err(invalid(Reason::EmptyRoot, "empty root"));
    }

    let [leaf_op, store_op] = ops else {
        return Err(invalid(
            Reason::OperationCount,
            format!("{} operations, want {OP_IAVL} and {OP_SIMPLE}", ops.len()),
        ));
    };

    if leaf_op.kind != OP_IAVL || leaf_op.key != key {
        return Err(invalid(
            Reason::KeyOperation,
            format!(
                "first operation is {} for {}, want {OP_IAVL} for {}",
                leaf_op.kind,
                hex::encode(&leaf_op.key),
                hex::encode(key)
            ),
        ));
    }

    if store_op.kind != OP_SIMPLE || store_op.key != store.as_bytes() {
        return Err(invalid(
            Reason::StoreOperation,
            format!(
                "second operation is {} for {:?}, want {OP_SIMPLE} for {store:?}",
                store_op.kind,
                String::from_utf8_lossy(&store_op.key)
            ),
        ));
    }

    let mut leaf = decode(&leaf_op.data)?;
    let stores = decode(&store_op.data)?;

    if depth(&leaf) > MAX_DEPTH || depth(&stores) > MAX_DEPTH {
        return Err(invalid(
            Reason::TooDeep,
            format!("a proof path has more than {MAX_DEPTH} operations"),
        ));
    }

    match (&leaf.proof, member) {
        (Some(Proof::Exist(_)), true) | (Some(Proof::Nonexist(_)), false) => {}
        (_, true) => {
            return Err(invalid(
                Reason::NotExistence,
                "the key proof is not an existence proof",
            ));
        }
        (_, false) => {
            return Err(invalid(
                Reason::NotNonExistence,
                "the key proof is not a non-existence proof",
            ));
        }
    }

    let Some(Proof::Exist(store_leaf)) = &stores.proof else {
        return Err(invalid(
            Reason::StoreNotExistence,
            "the store proof is not an existence proof",
        ));
    };

    // Postać sprawdza się przed korzeniem: ICS23 w Go i w Rust różnie liczą skróty operacji spoza niej.
    match &mut leaf.proof {
        Some(Proof::Exist(exist)) if !is_iavl(exist) => {
            return Err(invalid(
                Reason::ValueNotProven,
                format!(
                    "the proof of {} is not of a leaf of an IAVL tree",
                    hex::encode(key)
                ),
            ));
        }
        Some(Proof::Nonexist(nonexist)) => hash_neighbours(nonexist)?,
        _ => {}
    }

    // Korzeń magazynu liczy się z dowodu klucza: z dowodu istnienia albo z sąsiada w dowodzie
    // nieistnienia, jak CommitmentProof.Calculate w Go, a bez sąsiadów to korzeń pustego
    // magazynu.
    let existence = match &leaf.proof {
        Some(Proof::Exist(exist)) => Some(exist),
        Some(Proof::Nonexist(nonexist)) => nonexist.left.as_ref().or(nonexist.right.as_ref()),
        _ => None,
    };
    let store_root = match existence {
        Some(existence) => ics23::calculate_existence_root::<Hashes>(existence)
            .map_err(|error| invalid(Reason::StoreNotInRoot, format!("store root: {error}")))?,
        None => EMPTY_STORE_ROOT.to_vec(),
    };

    // ICS23 pilnuje tylko początku prefiksu liścia drzewa magazynów, więc dłuższy prefiks przesunąłby
    // granicę nazwy magazynu.
    let spec = ics23::tendermint_spec();
    let prefix = |leaf: &Option<LeafOp>| leaf.as_ref().map(|leaf| leaf.prefix.clone());
    if prefix(&store_leaf.leaf) != prefix(&spec.leaf_spec)
        || !ics23::verify_membership::<Hashes>(
            &stores,
            &spec,
            &root.to_vec(),
            store.as_bytes(),
            &store_root,
        )
    {
        return Err(invalid(
            Reason::StoreNotInRoot,
            format!(
                "store {store:?} with root {} is not in the chain root {}",
                hex::encode(&store_root),
                hex::encode(root)
            ),
        ));
    }

    Ok((leaf, store_root))
}

/// Postać drzewa IAVL dla sąsiadów z [`hash_neighbours`]: wartość liścia jest już skrótem.
fn hashed_spec() -> ProofSpec {
    let mut spec = ics23::iavl_spec();
    if let Some(leaf) = &mut spec.leaf_spec {
        leaf.prehash_value = HashOp::NoHash.into();
    }
    spec
}

/// Zastępuje wartości sąsiadów w dowodzie nieistnienia ich skrótami. Liść IAVL i tak ma w sobie
/// tylko skrót wartości, więc jego bajty i korzeń zostają te same, a ICS23 odrzuca pustą wartość,
/// którą mają wpisy indeksów (`collections.KeySet`): bez tego brak klucza obok takiego wpisu nie
/// miałby dowodu.
///
/// Przed zamianą sąsiad przechodzi całe sprawdzenie postaci `iavl_spec`: ICS23 pilnuje ścisłych
/// prefiksów liścia i węzłów IAVL tylko przy dokładnie tej specyfikacji, więc [`hashed_spec`] ich nie
/// pilnuje. Bez nich węzeł przesunąłby granicę prefiksu i klucza w bajtach prawdziwego liścia
/// i dowiódł braku klucza, który jest.
fn hash_neighbours(nonexist: &mut NonExistenceProof) -> Result<(), InvalidProof> {
    for neighbour in [&mut nonexist.left, &mut nonexist.right]
        .into_iter()
        .flatten()
    {
        let iavl = is_iavl(neighbour);
        let Some(leaf) = neighbour.leaf.as_mut().filter(|_| iavl) else {
            return Err(invalid(
                Reason::AbsenceNotProven,
                format!(
                    "the neighbour {} is not a leaf of an IAVL tree",
                    hex::encode(&neighbour.key)
                ),
            ));
        };
        leaf.prehash_value = HashOp::NoHash.into();
        neighbour.value = Sha256::digest(&neighbour.value).to_vec();
    }
    Ok(())
}

/// Czy liść i cała ścieżka dowodu mają postać `iavl_spec`, a każdy węzeł ścieżki dwoje dzieci
/// ([`has_two_children`]). Postać nie zależy od wartości, więc sprawdza ją ICS23 na tym samym dowodzie
/// z wartością, która nie jest pusta, i z korzeniem, który z niej wychodzi.
fn is_iavl(leaf: &ExistenceProof) -> bool {
    let spec = ics23::iavl_spec();
    if !leaf.path.iter().all(|step| has_two_children(step, &spec)) {
        return false;
    }
    let probe = ExistenceProof {
        value: vec![1],
        ..leaf.clone()
    };
    let Ok(root) = ics23::calculate_existence_root::<Hashes>(&probe) else {
        return false;
    };
    let (key, value) = (probe.key.clone(), probe.value.clone());
    let commitment = CommitmentProof {
        proof: Some(Proof::Exist(probe)),
    };
    ics23::verify_membership::<Hashes>(&commitment, &spec, &root, &key, &value)
}

/// Czy węzeł `step` ma przed dzieckiem ścieżki albo za nim dokładnie jedno drugie dziecko. ICS23
/// sprawdza długość prefiksu i sufiksu osobno, a porządek sąsiadów czyta tylko z węzła, w którym jedno
/// pasuje do drugiego. Węzeł, którego rozmiar i wersja zajmują razem ponad 10 bajtów (na przykład od
/// 2^27 wpisów i wersji 2^34), też tu odpada.
fn has_two_children(step: &InnerOp, spec: &ProofSpec) -> bool {
    let Some(inner) = &spec.inner_spec else {
        return false;
    };
    let size = |length: i32| usize::try_from(length).unwrap_or_default();
    let child = size(inner.child_size);
    let prefix = size(inner.min_prefix_length)..=size(inner.max_prefix_length);
    if step.suffix.len() == child {
        prefix.contains(&step.prefix.len())
    } else {
        step.suffix.is_empty()
            && step
                .prefix
                .len()
                .checked_sub(child)
                .is_some_and(|before| prefix.contains(&before))
    }
}

/// Najdłuższa ścieżka dowodu istnienia albo nieistnienia (sąsiadów); zero dla innych postaci,
/// które weryfikator i tak odrzuca.
fn depth(proof: &CommitmentProof) -> usize {
    match &proof.proof {
        Some(Proof::Exist(exist)) => exist.path.len(),
        Some(Proof::Nonexist(nonexist)) => [&nonexist.left, &nonexist.right]
            .into_iter()
            .flatten()
            .map(|neighbour| neighbour.path.len())
            .max()
            .unwrap_or(0),
        _ => 0,
    }
}

/// Pole-wiadomość dowodu. Wpisów nie ogranicza osobno: starcza liczba rekordów całego dowodu.
const fn message(number: u32, shape: &'static Shape) -> Field {
    Field {
        number,
        most: MOST_RECORDS,
        kind: Kind::Message(shape),
    }
}

/// `ExistenceProof`: liść i kroki ścieżki.
const EXISTENCE: Shape = Shape::new(&[message(3, &FLAT), message(4, &FLAT)]);

/// `NonExistenceProof`: sąsiedzi.
const NON_EXISTENCE: Shape = Shape::new(&[message(2, &EXISTENCE), message(3, &EXISTENCE)]);

/// `BatchEntry`: jeden z dowodów zbioru.
const BATCH_ENTRY: Shape = Shape::new(&[message(1, &EXISTENCE), message(2, &NON_EXISTENCE)]);

/// `BatchProof`: zbiór dowodów.
const BATCH: Shape = Shape::new(&[message(1, &BATCH_ENTRY)]);

/// `CompressedExistenceProof`: liść i numery kroków ze wspólnego spisu.
const COMPRESSED_EXISTENCE: Shape = Shape::new(&[
    message(3, &FLAT),
    Field {
        number: 4,
        most: MOST_RECORDS,
        kind: Kind::Numbers(Width::Varint),
    },
]);

/// `CompressedNonExistenceProof`: sąsiedzi.
const COMPRESSED_NON_EXISTENCE: Shape = Shape::new(&[
    message(2, &COMPRESSED_EXISTENCE),
    message(3, &COMPRESSED_EXISTENCE),
]);

/// `CompressedBatchEntry`: jeden z dowodów zbioru ze spisem.
const COMPRESSED_BATCH_ENTRY: Shape = Shape::new(&[
    message(1, &COMPRESSED_EXISTENCE),
    message(2, &COMPRESSED_NON_EXISTENCE),
]);

/// `CompressedBatchProof`: zbiór dowodów i spis kroków.
const COMPRESSED_BATCH: Shape =
    Shape::new(&[message(1, &COMPRESSED_BATCH_ENTRY), message(2, &FLAT)]);

/// Granica jednej operacji dowodu. Kształt ma wszystkie postaci `CommitmentProof`, bo postać, której
/// weryfikator nie przyjmuje, też się najpierw dekoduje, a jej powód odmowy zostaje.
const PROOF: Bound = Bound {
    shape: &Shape::new(&[
        message(1, &EXISTENCE),
        message(2, &NON_EXISTENCE),
        message(3, &BATCH),
        message(4, &COMPRESSED_BATCH),
    ]),
    records: MOST_RECORDS,
};

/// Liczy rekordy dowodu operacji ([`MOST_RECORDS`]), a potem go czyta i przyjmuje tylko jego
/// kanoniczne bajty: te, które daje ponowne zakodowanie.
/// Dekodery Go i Rust różnie traktują nieznane pola, więc bez tego ten sam dowód mógłby przejść
/// w jednym języku, a w drugim nie. Węzeł oddaje kanoniczne bajty. Powód odmowy jest jeden, bo od
/// dekodera zależy, czy obcy zapis w ogóle się odczyta.
fn decode(data: &[u8]) -> Result<CommitmentProof, InvalidProof> {
    wire::count(data, &PROOF).map_err(|exceeded| {
        let reason = match exceeded {
            Exceeded::Records { .. } => Reason::TooDeep,
            _ => Reason::Undecodable,
        };
        invalid(reason, format!("a proof operation has {exceeded}"))
    })?;
    let proof = CommitmentProof::decode(data)
        .map_err(|error| invalid(Reason::Undecodable, error.to_string()))?;
    if proof.encode_to_vec() != data {
        return Err(invalid(
            Reason::Undecodable,
            "the bytes of the proof are not canonical",
        ));
    }
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use ics23::commitment_proof::Proof;
    use ics23::{
        BatchEntry, BatchProof, CommitmentProof, CompressedBatchEntry, CompressedBatchProof,
        CompressedExistenceProof, CompressedNonExistenceProof, ExistenceProof, InnerOp, LeafOp,
        NonExistenceProof, batch_entry, compressed_batch_entry,
    };
    use prost::Message as _;
    use sha2::{Digest, Sha256};

    use super::{PROOF, Reason, decode};
    use crate::wire;

    #[test]
    fn the_empty_store_root_is_the_hash_of_nothing() {
        assert_eq!(
            <[u8; 32]>::from(Sha256::digest(b"")),
            super::EMPTY_STORE_ROOT
        );
    }

    /// Liść z każdym polem.
    fn leaf() -> Option<LeafOp> {
        Some(LeafOp {
            hash: 1,
            prehash_key: 1,
            prehash_value: 1,
            length: 1,
            prefix: vec![1],
        })
    }

    /// Krok ścieżki z każdym polem.
    fn step() -> InnerOp {
        InnerOp {
            hash: 1,
            prefix: vec![1],
            suffix: vec![1],
        }
    }

    /// Dowód istnienia z każdym polem i `steps` krokami.
    fn existence(steps: usize) -> ExistenceProof {
        ExistenceProof {
            key: vec![1],
            value: vec![1],
            leaf: leaf(),
            path: vec![step(); steps],
        }
    }

    /// Dowód braku z każdym polem i sąsiadami `left` i `right`.
    fn between(left: ExistenceProof, right: ExistenceProof) -> NonExistenceProof {
        NonExistenceProof {
            key: vec![1],
            left: Some(left),
            right: Some(right),
        }
    }

    fn encoded(proof: Proof) -> Vec<u8> {
        CommitmentProof { proof: Some(proof) }.encode_to_vec()
    }

    /// Najdłuższy dowód, jaki przyjmuje weryfikator, ma 532 rekordy i się czyta, a kanoniczny dowód
    /// z jednym więcej już nie. Liczby są tu wpisane osobno, nie wzięte z kodu.
    #[test]
    fn a_proof_of_532_records_is_read_and_one_of_533_is_not() {
        let longest = encoded(Proof::Nonexist(between(existence(64), existence(64))));
        assert_eq!(wire::count(&longest, &PROOF), Ok(532));
        decode(&longest).unwrap();

        // Jeden krok więcej to cztery rekordy, a trzy puste pola się nie zapisują.
        let mut left = existence(65);
        left.key.clear();
        left.value.clear();
        left.path[0].suffix.clear();
        let over = encoded(Proof::Nonexist(between(left, existence(64))));
        assert_eq!(
            CommitmentProof::decode(&*over).unwrap().encode_to_vec(),
            over,
            "the longer proof is canonical"
        );
        let refused = decode(&over).unwrap_err();
        assert_eq!(refused.reason, Reason::TooDeep);
        assert_eq!(
            refused.detail,
            "a proof operation has more than 532 records (read 533)"
        );
    }

    /// Rekordy liczą się na każdym poziomie każdej postaci dowodu, także tej, której weryfikator nie
    /// przyjmuje.
    #[test]
    fn every_record_of_every_form_of_a_proof_counts() {
        let compressed = || CompressedExistenceProof {
            key: vec![1],
            value: vec![1],
            leaf: leaf(),
            path: vec![1, 2, 3],
        };
        let forms = [
            (Proof::Exist(existence(1)), 13),
            (Proof::Nonexist(between(existence(1), existence(1))), 28),
            (
                Proof::Batch(BatchProof {
                    entries: [
                        batch_entry::Proof::Exist(existence(1)),
                        batch_entry::Proof::Nonexist(between(existence(1), existence(1))),
                    ]
                    .map(|proof| BatchEntry { proof: Some(proof) })
                    .to_vec(),
                }),
                44,
            ),
            (
                Proof::Compressed(CompressedBatchProof {
                    entries: [
                        compressed_batch_entry::Proof::Exist(compressed()),
                        compressed_batch_entry::Proof::Nonexist(CompressedNonExistenceProof {
                            key: vec![1],
                            left: Some(compressed()),
                            right: Some(compressed()),
                        }),
                    ]
                    .map(|proof| CompressedBatchEntry { proof: Some(proof) })
                    .to_vec(),
                    lookup_inners: vec![step(); 2],
                }),
                49,
            ),
        ];
        for (form, records) in forms {
            let shown = format!("{form:?}");
            assert_eq!(wire::count(&encoded(form), &PROOF), Ok(records), "{shown}");
        }
    }
}
