# mirrorboards-chain-sdk

Reguły łańcucha Mirrorboards w jednym miejscu, dla Go i Rust, z jednym zestawem wektorów
(FW-71). Usługi importują te reguły i czytają wektory stąd; nie kopiują ich.

## Układ

- `go.mod`: moduł Go `github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk`.
- `names/`: reguły nazw tożsamości w Go.
- `mirrorboards-chain-sdk/`: crate Rust z tymi samymi regułami.
- `testdata/`: wektory, czytane przez testy obu języków.

## Nazwy tożsamości

Etykieta ma od 1 do 32 znaków `a-z`, `0-9` i `-`, zaczyna się literą, nie kończy się `-`
i nie ma `--`. Nazwa najwyższego poziomu to jedna etykieta o długości co najmniej 3, np.
`mania`. Nazwa w przestrzeni tożsamości najwyższego poziomu to jej nazwa, `/` i etykieta, np.
`mania/echo`; głębiej się nie zagnieżdża. Wektory: `testdata/names/vectors.json`.

## Testy

Z korzenia workspace'u:

```
go test github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/...
cargo test -p mirrorboards-chain-sdk
```
