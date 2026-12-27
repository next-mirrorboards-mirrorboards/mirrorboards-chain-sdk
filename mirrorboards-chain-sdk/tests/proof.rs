//! Dowody wpisów magazynu na wspólnych wektorach `testdata/proof/vectors.json` (prawdziwe
//! dowody magazynu Cosmos SDK, zapisane przez `go test -run TestProofVectors -update` w `proof`).

use ics23::commitment_proof::Proof;
use ics23::{
    BatchEntry, BatchProof, CommitmentProof, ExistenceProof, HostFunctionsManager,
    NonExistenceProof,
};
use mirrorboards_chain_sdk::identity;
use mirrorboards_chain_sdk::proof::{self, Op};
use prost::Message as _;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    description: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    store: String,
    root: String,
    ops: Vec<VectorOp>,
    key: String,
    value: Option<String>,
    valid: bool,
    /// Powód odrzucenia; nie ma go przy dowodzie, który przechodzi.
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorOp {
    #[serde(rename = "type")]
    kind: String,
    key: String,
    data: String,
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex w wektorach")
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/proof/vectors.json"
    );
    let data = std::fs::read(path).expect("wektory dowodów");
    serde_json::from_slice(&data).expect("wektory dowodów w ścisłym kształcie")
}

#[test]
fn verify_follows_the_vectors() {
    let vectors = vectors();
    assert!(!vectors.cases.is_empty());
    // Wpisy magazynu identity (klucze z Go, jak w `keys_are_the_keys_of_the_go_sdk`), magazyn
    // pusty, drugi magazyn łańcucha z magazynem pustym, magazyn z indeksem bez wartości i magazyn
    // z liściem, który da się przeciąć w innym miejscu.
    let stores = [
        identity::STORE_KEY,
        "empty",
        "acc",
        "index",
        "boundary",
        "foo",
    ];
    assert!(
        vectors
            .cases
            .iter()
            .all(|case| stores.contains(&case.store.as_str()))
    );
    assert!(
        vectors
            .cases
            .iter()
            .any(|case| case.store == "empty" && case.valid)
    );

    for case in &vectors.cases {
        let ops: Vec<Op> = case
            .ops
            .iter()
            .map(|op| Op {
                kind: op.kind.clone(),
                key: unhex(&op.key),
                data: unhex(&op.data),
            })
            .collect();
        let root = unhex(&case.root);
        let key = unhex(&case.key);

        let result = match &case.value {
            Some(value) => proof::verify_membership(&root, &case.store, &ops, &key, &unhex(value)),
            None => proof::verify_non_membership(&root, &case.store, &ops, &key),
        };

        assert_eq!(
            result.is_ok(),
            case.valid,
            "{}: {:?}",
            case.name,
            result.err()
        );
        assert_eq!(
            result.err().map(|invalid| invalid.reason.as_str()),
            case.reason.as_deref(),
            "{}: the reason of the refusal",
            case.name
        );
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trees {
    #[allow(dead_code)]
    description: String,
    trees: Vec<Tree>,
}

/// Losowy magazyn: wpisy rosnąco po kluczu i klucze, których w nim nie ma.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tree {
    root: String,
    store_op: String,
    entries: Vec<Entry>,
    absent: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    key: String,
    value: String,
    proof: String,
}

/// Magazyn łańcucha z losowym drzewem.
const TREE: &str = "tree";

/// Zapisane drzewa z Go.
fn trees() -> Vec<Tree> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/proof/trees.json");
    let trees: Trees = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert!(!trees.trees.is_empty());
    trees.trees
}

/// Dowód istnienia wpisu drzewa.
fn existence(entry: &Entry) -> ExistenceProof {
    let commitment = CommitmentProof::decode(&*unhex(&entry.proof)).unwrap();
    let Some(Proof::Exist(exist)) = commitment.proof else {
        panic!("{} has no existence proof", entry.key);
    };
    exist
}

/// Operacje dowodu klucza `key` w magazynie [`TREE`].
fn tree_ops(key: &[u8], data: Vec<u8>, store_op: Vec<u8>) -> [Op; 2] {
    [
        Op {
            kind: proof::OP_IAVL.to_owned(),
            key: key.to_vec(),
            data,
        },
        Op {
            kind: proof::OP_SIMPLE.to_owned(),
            key: TREE.as_bytes().to_vec(),
            data: store_op,
        },
    ]
}

/// Ten sam liść z każdą inną granicą prefiksu i klucza, jaką dają jego bajty, jak `cut` w Go: przed
/// kluczem stoi jego długość (varint), więc granica może być wszędzie tam, gdzie bajty przed nią są
/// długością tego, co po niej, w kluczu i w prefiksie.
fn cut(leaf: &ExistenceProof) -> Vec<ExistenceProof> {
    let length = |bytes: usize| {
        let mut varint = Vec::new();
        prost::encode_length_delimiter(bytes, &mut varint).unwrap();
        varint
    };
    let mut image = leaf.leaf.as_ref().unwrap().prefix.clone();
    image.extend(length(leaf.key.len()));
    let whole = image.len();
    image.extend(&leaf.key);

    (1..image.len())
        .filter(|&start| start != whole)
        .filter_map(|start| {
            let prefix = image[..start].strip_suffix(&*length(image.len() - start))?;
            let mut forged = leaf.clone();
            forged.leaf.as_mut().unwrap().prefix = prefix.to_vec();
            forged.key = image[start..].to_vec();
            (!prefix.is_empty()).then_some(forged)
        })
        .collect()
}

/// Dowód węzła dowodzi każdego braku i każdej niepustej wartości, a nigdy braku klucza, który jest.
/// Dowód braku złożony z dowolnych dwóch wpisów drzewa (albo jednego, albo żadnego) przechodzi wtedy
/// i tylko wtedy, gdy klucza nie ma, a wpisy są jego sąsiadami; z liściem przeciętym w innym miejscu
/// ([`cut`]) nie przechodzi nigdy. Drzewa zapisuje i tak samo sprawdza
/// `TestTreeVectors` w Go.
#[test]
fn only_a_missing_key_between_its_neighbours_is_proven_absent() {
    let trees = trees();
    for tree in &trees {
        let root = unhex(&tree.root);
        let ops = |key: &[u8], data: Vec<u8>| tree_ops(key, data, unhex(&tree.store_op));

        let mut entries = Vec::new();
        for entry in &tree.entries {
            let (key, value, data) = (unhex(&entry.key), unhex(&entry.value), unhex(&entry.proof));
            let ops = ops(&key, data.clone());
            let present = proof::verify_membership(&root, TREE, &ops, &key, &value);
            assert_eq!(
                present.is_ok(),
                !value.is_empty(),
                "{}: {present:?}",
                entry.key
            );
            assert!(proof::verify_non_membership(&root, TREE, &ops, &key).is_err());
            entries.push(existence(entry));
        }
        for probe in &tree.absent {
            let key = unhex(&probe.key);
            let ops = ops(&key, unhex(&probe.proof));
            proof::verify_non_membership(&root, TREE, &ops, &key).unwrap();
        }

        let cuts: Vec<ExistenceProof> = entries.iter().flat_map(cut).collect();
        let one_or_none = || std::iter::once(None).chain(entries.iter().chain(&cuts).map(Some));
        for probe in tree.entries.iter().chain(&tree.absent) {
            let key = unhex(&probe.key);
            let absent = entries.iter().all(|entry| entry.key != key);
            let before = entries.iter().rfind(|entry| entry.key < key);
            let after = entries.iter().find(|entry| entry.key > key);
            for left in one_or_none() {
                for right in one_or_none() {
                    let forged = CommitmentProof {
                        proof: Some(Proof::Nonexist(NonExistenceProof {
                            key: key.clone(),
                            left: left.cloned(),
                            right: right.cloned(),
                        })),
                    };
                    let ops = ops(&key, forged.encode_to_vec());
                    let proven = proof::verify_non_membership(&root, TREE, &ops, &key);
                    assert_eq!(
                        proven.is_ok(),
                        absent && left == before && right == after,
                        "{} between {left:?} and {right:?}: {proven:?}",
                        probe.key
                    );
                }
            }
        }
    }
}

/// Zbiór 531 dowodów ma razem ze swoim polem 532 rekordy: czyta się i odpada, bo nie jest tą postacią.
/// Większy odpada na liczbie rekordów, w dowodzie klucza i w dowodzie magazynu.
#[test]
fn an_operation_of_more_than_532_records_is_refused_for_their_number() {
    let tree = &trees()[0];
    let entry = tree
        .entries
        .iter()
        .find(|entry| !entry.value.is_empty())
        .unwrap();
    let (root, key, value) = (unhex(&tree.root), unhex(&entry.key), unhex(&entry.value));
    let (proof, store_op) = (unhex(&entry.proof), unhex(&tree.store_op));
    let batch = |entries: usize| {
        CommitmentProof {
            proof: Some(Proof::Batch(BatchProof {
                entries: vec![BatchEntry { proof: None }; entries],
            })),
        }
        .encode_to_vec()
    };
    for (entries, of_the_key, of_the_store) in [
        (531, "not_existence", "store_not_existence"),
        (532, "too_deep", "too_deep"),
        (32_768, "too_deep", "too_deep"),
    ] {
        for (data, store_op, reason) in [
            (batch(entries), store_op.clone(), of_the_key),
            (proof.clone(), batch(entries), of_the_store),
        ] {
            let ops = tree_ops(&key, data, store_op);
            let refused = proof::verify_membership(&root, TREE, &ops, &key, &value).unwrap_err();
            assert_eq!(refused.reason.as_str(), reason, "{entries} entries");
        }
    }
}

#[test]
fn keys_are_the_keys_of_the_go_sdk() {
    assert_eq!(identity::identity_key(7), unhex("010000000000000007"));
    assert_eq!(identity::name_key("mania/echo"), b"\x02mania/echo");
    assert_eq!(
        identity::revocation_key(7, &[3, 3]),
        unhex("0300000000000000070303")
    );
    assert_eq!(identity::number_value(21), [0, 0, 0, 0, 0, 0, 0, 21]);
    assert_eq!(identity::REVOKED_VALUE, [1]);
}

/// Liczby pseudolosowe z ziarna (splitmix64): przebieg jest powtarzalny.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    /// Bajty zmienione, wstawione i ucięte, najwyżej cztery razy.
    fn mutated(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut bytes = bytes.to_vec();
        for _ in 0..=self.below(4) {
            match self.below(4) {
                0 if !bytes.is_empty() => {
                    let at = self.below(bytes.len());
                    bytes[at] = self.byte();
                }
                1 if !bytes.is_empty() => {
                    let at = self.below(bytes.len());
                    bytes[at] ^= 1 << self.below(8);
                }
                2 => {
                    let at = self.below(bytes.len() + 1);
                    bytes.insert(at, self.byte());
                }
                _ => bytes.truncate(self.below(bytes.len() + 1)),
            }
        }
        bytes
    }

    /// Numer operacji ICS23, także spoza zakresu.
    fn operation(&mut self) -> i32 {
        i32::try_from(self.below(12)).unwrap() - 1
    }

    /// Dowód istnienia ze zmienionym jednym polem: kluczem, wartością, operacją liścia albo ścieżką.
    fn mutated_leaf(&mut self, exist: &ExistenceProof) -> ExistenceProof {
        let mut copied = exist.clone();
        match self.below(12) {
            0 => copied.key = self.mutated(&copied.key),
            1 => copied.value = self.mutated(&copied.value),
            2 => copied.leaf = None,
            3 => {
                let cuts = cut(exist);
                if !cuts.is_empty() {
                    copied = cuts[self.below(cuts.len())].clone();
                }
            }
            4 => copied.path.truncate(self.below(copied.path.len() + 1)),
            _ if copied.path.is_empty() || self.below(2) == 0 => {
                let leaf = copied.leaf.as_mut().unwrap();
                match self.below(5) {
                    0 => leaf.hash = self.operation(),
                    1 => leaf.prehash_key = self.operation(),
                    2 => leaf.prehash_value = self.operation(),
                    3 => leaf.length = self.operation(),
                    _ => leaf.prefix = self.mutated(&leaf.prefix),
                }
            }
            _ => {
                let at = self.below(copied.path.len());
                let other = self.below(copied.path.len());
                match self.below(5) {
                    0 => copied.path[at].hash = self.operation(),
                    1 => copied.path[at].prefix = self.mutated(&copied.path[at].prefix),
                    2 => copied.path[at].suffix = self.mutated(&copied.path[at].suffix),
                    3 => copied.path.push(copied.path[at].clone()),
                    _ => copied.path.swap(at, other),
                }
            }
        }
        copied
    }

    /// Strona dowodu braku: nic, prawdziwy liść albo zmieniony.
    fn side(&mut self, leaves: &[ExistenceProof]) -> Option<ExistenceProof> {
        let leaf = &leaves[self.below(leaves.len())];
        match self.below(4) {
            0 => None,
            1 => Some(leaf.clone()),
            _ => Some(self.mutated_leaf(leaf)),
        }
    }

    fn absence(&mut self, key: &[u8], leaves: &[ExistenceProof]) -> CommitmentProof {
        CommitmentProof {
            proof: Some(Proof::Nonexist(NonExistenceProof {
                key: key.to_vec(),
                left: self.side(leaves),
                right: self.side(leaves),
            })),
        }
    }
}

/// Korzeń łańcucha i dowód magazynu, z którymi zgadza się dowód braku `proof`: bez tego prawie każdy
/// zmieniony dowód odpadłby na korzeniu, a dalsze sprawdzenia nigdy by nie biegły.
fn own_root(proof: &CommitmentProof, store: &str) -> (Vec<u8>, Vec<u8>) {
    let Some(Proof::Nonexist(nonexist)) = &proof.proof else {
        panic!("not an absence proof");
    };
    let store_root = nonexist
        .left
        .as_ref()
        .or(nonexist.right.as_ref())
        .and_then(|leaf| ics23::calculate_existence_root::<HostFunctionsManager>(leaf).ok())
        .filter(|root| !root.is_empty())
        .unwrap_or_else(|| proof::EMPTY_STORE_ROOT.to_vec());
    let stores = ExistenceProof {
        key: store.as_bytes().to_vec(),
        value: store_root,
        leaf: ics23::tendermint_spec().leaf_spec,
        path: Vec::new(),
    };
    let root = ics23::calculate_existence_root::<HostFunctionsManager>(&stores).unwrap();
    let data = CommitmentProof {
        proof: Some(Proof::Exist(stores)),
    };
    (root, data.encode_to_vec())
}

/// Zmienione dowody prawdziwych drzew, zmienione bajty i same losowe bajty dają odpowiedź, a nie
/// panikę, i żaden nie dowodzi względem prawdziwego korzenia braku klucza, który jest. Tak samo robi
/// `TestHostileProofsNeverPanic` w Go.
#[test]
fn hostile_proofs_never_panic_and_never_hide_an_entry() {
    const ROUNDS: usize = 10_000;

    let trees = trees();
    let leaves: Vec<Vec<ExistenceProof>> = trees
        .iter()
        .map(|tree| tree.entries.iter().map(existence).collect())
        .collect();
    let verify = |root: &[u8], store_op: &[u8], key: &[u8], data: Vec<u8>| {
        let ops = tree_ops(key, data, store_op.to_vec());
        let _ = proof::verify_membership(root, TREE, &ops, key, &[1]);
        proof::verify_non_membership(root, TREE, &ops, key)
    };

    let mut rng = Rng(3);
    for round in 0..ROUNDS {
        let (tree, leaves) = (&trees[round % trees.len()], &leaves[round % trees.len()]);
        let (root, store_op) = (unhex(&tree.root), unhex(&tree.store_op));
        let present = &leaves[rng.below(leaves.len())].key;

        let encoded = rng.absence(present, leaves).encode_to_vec();
        for hostile in [encoded.clone(), rng.mutated(&encoded)] {
            let shown = hex::encode(&hostile);
            assert!(
                verify(&root, &store_op, present, hostile).is_err(),
                "round {round}: the entry {} is proven absent by {shown}",
                hex::encode(present)
            );
        }
        let _ = verify(&root, &rng.mutated(&store_op), present, encoded);
        let noise = vec![rng.byte(); rng.below(64)];
        let _ = verify(&root, &store_op, present, noise);

        let between = rng.mutated(present);
        let forged = rng.absence(&between, leaves);
        let (own, store_op) = own_root(&forged, TREE);
        let _ = verify(&own, &store_op, &between, forged.encode_to_vec());
    }
}

/// Wrogi dowód klucza w magazynie [`TREE`] z odpowiedzią Go: powodem odmowy albo pustym, gdy dowód
/// przechodzi. Bez wartości sprawdza się brak klucza.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verdict {
    root: String,
    store_op: String,
    key: String,
    data: String,
    value: Option<String>,
    reason: String,
}

/// Sprawdza przypadki z pliku, po jednym w wierszu, i zwraca ich liczbę: każdy ma w Rust tę samą
/// odpowiedź co w Go, z tym samym powodem.
fn follow_the_verdicts(path: &std::path::Path) -> usize {
    let file = std::io::BufReader::new(std::fs::File::open(path).unwrap());
    let mut cases = 0;
    for line in std::io::BufRead::lines(file) {
        let line = line.unwrap();
        let case: Verdict = serde_json::from_str(&line).unwrap();
        let (root, key) = (unhex(&case.root), unhex(&case.key));
        let ops = tree_ops(&key, unhex(&case.data), unhex(&case.store_op));
        let result = match &case.value {
            Some(value) => proof::verify_membership(&root, TREE, &ops, &key, &unhex(value)),
            None => proof::verify_non_membership(&root, TREE, &ops, &key),
        };
        let reason = result.err().map_or("", |invalid| invalid.reason.as_str());
        assert_eq!(reason, case.reason, "{line}");
        cases += 1;
    }
    cases
}

/// Przypadki zapisuje `TestVerdicts` w Go.
#[test]
fn verdicts_are_the_verdicts_of_go() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/proof/verdicts.jsonl"
    );
    assert!(follow_the_verdicts(path.as_ref()) > 0);
}

/// Przypadki pisze w tym samym czasie `TestLongVerdicts` w Go, zwykle do potoku.
#[test]
#[ignore = "needs the cases of TestLongVerdicts in the file VERDICTS"]
fn long_verdicts_are_the_verdicts_of_go() {
    let path = std::env::var_os("VERDICTS").expect("VERDICTS names the file of the cases");
    println!("{} cases", follow_the_verdicts(path.as_ref()));
}
