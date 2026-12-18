//! Dowód wpisu magazynu łańcucha Mirrorboards względem korzenia stanu (FW-11, FW-12).
//!
//! Aura trzyma sprawdzone nagłówki Mirrorboards, a ich AppHash to korzeń: dowód z zapytania na
//! wysokości H sprawdza się korzeniem z nagłówka H+1. Dowód to dwie operacje CometBFT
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

/// Dowód nie dowodzi tego, o co pytano.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid proof: {0}")]
pub struct InvalidProof(String);

fn invalid(reason: impl Into<String>) -> InvalidProof {
    InvalidProof(reason.into())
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
        return Err(invalid("an empty value has no membership proof"));
    }

    let (leaf, store_root) = open(root, store, ops, key, true)?;

    if !ics23::verify_membership::<Hashes>(&leaf, &ics23::iavl_spec(), &store_root, key, value) {
        return Err(invalid(format!(
            "key {} does not hold the value in store {store:?}",
            hex::encode(key)
        )));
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
        return Err(invalid(format!(
            "key {} is not proven absent from store {store:?}",
            hex::encode(key)
        )));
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
        return Err(invalid("empty root"));
    }

    let [leaf_op, store_op] = ops else {
        return Err(invalid(format!(
            "{} operations, want {OP_IAVL} and {OP_SIMPLE}",
            ops.len()
        )));
    };

    if leaf_op.kind != OP_IAVL || leaf_op.key != key {
        return Err(invalid(format!(
            "first operation is {} for {}, want {OP_IAVL} for {}",
            leaf_op.kind,
            hex::encode(&leaf_op.key),
            hex::encode(key)
        )));
    }

    if store_op.kind != OP_SIMPLE || store_op.key != store.as_bytes() {
        return Err(invalid(format!(
            "second operation is {} for {:?}, want {OP_SIMPLE} for {store:?}",
            store_op.kind,
            String::from_utf8_lossy(&store_op.key)
        )));
    }

    let leaf = decode(&leaf_op.data)?;
    let stores = decode(&store_op.data)?;

    // Korzeń magazynu liczy się z dowodu klucza: z dowodu istnienia albo z sąsiada w dowodzie
    // nieistnienia, jak CommitmentProof.Calculate w Go.
    let existence = match (&leaf.proof, member) {
        (Some(Proof::Exist(exist)), true) => exist,
        (Some(Proof::Nonexist(nonexist)), false) => nonexist
            .left
            .as_ref()
            .or(nonexist.right.as_ref())
            .ok_or_else(|| invalid("non-existence proof without neighbours"))?,
        (_, true) => return Err(invalid("the key proof is not an existence proof")),
        (_, false) => return Err(invalid("the key proof is not a non-existence proof")),
    };

    if !matches!(stores.proof, Some(Proof::Exist(_))) {
        return Err(invalid("the store proof is not an existence proof"));
    }

    let store_root = ics23::calculate_existence_root::<Hashes>(existence)
        .map_err(|error| invalid(format!("store root: {error}")))?;

    if !ics23::verify_membership::<Hashes>(
        &stores,
        &ics23::tendermint_spec(),
        &root.to_vec(),
        store.as_bytes(),
        &store_root,
    ) {
        return Err(invalid(format!(
            "store {store:?} with root {} is not in the chain root {}",
            hex::encode(&store_root),
            hex::encode(root)
        )));
    }

    Ok((leaf, store_root))
}

fn decode(data: &[u8]) -> Result<CommitmentProof, InvalidProof> {
    CommitmentProof::decode(data).map_err(|error| invalid(error.to_string()))
}
