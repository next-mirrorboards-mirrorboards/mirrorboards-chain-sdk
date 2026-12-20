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
use ics23::{CommitmentProof, HostFunctionsManager as Hashes};
use prost::Message;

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

/// Najwięcej operacji wewnętrznych jednej ścieżki dowodu ICS23 (klucza, sąsiada albo magazynu).
/// Drzewo AVL o 2^40 wpisach ma ścieżki najwyżej około 58; dłuższą ścieżkę odrzuca się przed
/// liczeniem skrótów, więc węzeł, który kłamie, nie każe weryfikatorowi liczyć bez końca.
pub const MAX_DEPTH: usize = 64;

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
    /// Dane operacji nie są dowodem ICS23.
    Undecodable,
    /// Dowód klucza przy obecności nie jest dowodem istnienia.
    NotExistence,
    /// Dowód klucza przy nieobecności nie jest dowodem nieistnienia.
    NotNonExistence,
    /// Dowód magazynu nie jest dowodem istnienia.
    StoreNotExistence,
    /// Z dowodu klucza nie da się policzyć korzenia magazynu.
    StoreRoot,
    /// Korzeń magazynu nie należy do korzenia łańcucha.
    StoreNotInRoot,
    /// Dowód nie dowodzi wartości klucza.
    ValueNotProven,
    /// Dowód nie dowodzi nieobecności klucza.
    AbsenceNotProven,
    /// Ścieżka dowodu ma więcej operacji niż [`MAX_DEPTH`].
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
            Reason::StoreRoot => "store_root",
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

/// Sprawdza, że magazyn `store` łańcucha o korzeniu `root` nie ma klucza `key`.
pub fn verify_non_membership(
    root: &[u8],
    store: &str,
    ops: &[Op],
    key: &[u8],
) -> Result<(), InvalidProof> {
    let (leaf, store_root) = open(root, store, ops, key, false)?;

    if !ics23::verify_non_membership::<Hashes>(&leaf, &ics23::iavl_spec(), &store_root, key) {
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

    let leaf = decode(&leaf_op.data)?;
    let stores = decode(&store_op.data)?;

    if depth(&leaf) > MAX_DEPTH || depth(&stores) > MAX_DEPTH {
        return Err(invalid(
            Reason::TooDeep,
            format!("a proof path has more than {MAX_DEPTH} operations"),
        ));
    }

    // Korzeń magazynu liczy się z dowodu klucza: z dowodu istnienia albo z sąsiada w dowodzie
    // nieistnienia, jak CommitmentProof.Calculate w Go.
    let existence = match (&leaf.proof, member) {
        (Some(Proof::Exist(exist)), true) => exist,
        (Some(Proof::Nonexist(nonexist)), false) => nonexist
            .left
            .as_ref()
            .or(nonexist.right.as_ref())
            .ok_or_else(|| invalid(Reason::StoreRoot, "non-existence proof without neighbours"))?,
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
    };

    if !matches!(stores.proof, Some(Proof::Exist(_))) {
        return Err(invalid(
            Reason::StoreNotExistence,
            "the store proof is not an existence proof",
        ));
    }

    let store_root = ics23::calculate_existence_root::<Hashes>(existence)
        .map_err(|error| invalid(Reason::StoreRoot, format!("store root: {error}")))?;

    if !ics23::verify_membership::<Hashes>(
        &stores,
        &ics23::tendermint_spec(),
        &root.to_vec(),
        store.as_bytes(),
        &store_root,
    ) {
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

fn decode(data: &[u8]) -> Result<CommitmentProof, InvalidProof> {
    CommitmentProof::decode(data).map_err(|error| invalid(Reason::Undecodable, error.to_string()))
}
