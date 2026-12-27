# mirrorboards-chain-sdk

Reguły łańcucha Mirrorboards w jednym miejscu, dla Go i Rust, z jednym zestawem wektorów
(FW-71). Usługi importują te reguły i czytają wektory stąd; nie kopiują ich.

## Układ

- `go.mod`: moduł Go `github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk`, z tymi
  samymi zamianami forka Cosmos SDK Akasha co węzeł (D1).
- `proto/`: proto łańcucha, pakiety `mirrorboards.<moduł>.v1` (FW-75); część jednego grafu buf.
- `mirrorboards/`: kod Go z proto (gocosmos, `buf.gen.yaml`) i kod obok niego: codec, błędy,
  klucze.
- `names/`, `services/`, `installation/`: reguły nazw tożsamości, wpisu usługi i wpisu spisu
  instalacji w Go.
- `proof/`: sprawdzanie wpisu magazynu z dowodem względem korzenia stanu w Go.
- `mirrorboards-chain-sdk/`: crate Rust z tymi samymi regułami, z weryfikacją delegacji,
  transakcjami i klientem węzła; typy proto łańcucha i Cosmos SDK generuje z grafu buf
  (`build.rs`, FW-225).
- `testdata/`: wektory, czytane przez testy obu języków; `testdata/gen/` to niezależne
  generatory wektorów (Python, sama biblioteka standardowa).

## Nazwy tożsamości

Etykieta ma od 1 do 32 znaków `a-z`, `0-9` i `-`, zaczyna się literą, nie kończy się `-`
i nie ma `--`. Nazwa najwyższego poziomu to jedna etykieta o długości co najmniej 3, np.
`mania`. Nazwa w przestrzeni tożsamości najwyższego poziomu to jej nazwa, `/` i etykieta, np.
`mania/echo`; głębiej się nie zagnieżdża. Wektory: `testdata/names/vectors.json`.

## Wpis usługi

Instalacja to chain-id aura chaina, w której działa usługa, czyli klucz jej wpisu w spisie
instalacji (FW-13): od 1 do 50 znaków tej samej gramatyki co etykieta. Typ to pełna nazwa usługi proto
`<wydawca>.<produkt>.v1.<Usługa>`, z wydawcą `xboards` albo `aura` (FW-76, FW-77), np.
`xboards.echo.v1.Echo`, najwyżej 128 znaków. Wektory: `testdata/services/vectors.json`.

## Wpis spisu instalacji

`Installation{chain_id, aura, fee_granter, gas_price}` (FW-13, FW-285): chain-id to instalacja
z reguł wpisu usługi, `aura` to adres gRPC węzła jej aura chaina, `fee_granter` to kanoniczny
adres konta aury płatnika (bech32 `akash`, małe litery, 20 bajtów), a `gas_price` to dodatnia
`DecCoin` w denominacji Cosmos, na drucie wartość × 10^18 mieszcząca się w 128 bitach
(`installation::gas_price` w Rust). Sufit ceny spisu (`Params.max_gas_price`) sprawdza
łańcuch (`installationv1.ValidateGasPrice`). Nad nim stoi sufit każdej opłaty transakcji aury,
którą podpisuje demon skarbca (FW-301): `FEE_DENOM` (`uakt`), `MOST_GAS_PRICE` (0,25 uakt za
gaz) i `MOST_GAS` (5 000 000), w Go `installation.FeeDenom`, `MostGasPrice` i `MostGas`;
`installationv1.ValidateParams` nie przyjmuje sufitu spisu w innej denominacji ani wyżej, a
rdzeń podpisu i `x` odmawiają opłaty ponad nim. Wektor: `fee_ceiling` w
`testdata/installation/vectors.json`. Adres to `http://` albo `https://`, host i opcjonalny port,
bez ścieżki, zapytania, fragmentu i userinfo, cały najwyżej 256 bajtów; host to nazwa DNS
małymi literami (etykiety od 1 do 63 znaków, ostatnia nie z samych cyfr) albo IPv4 bez zer
wiodących; port od 1 do 65535 bez zer wiodących. Go: `installation.IsEndpoint` i `installationv1.ValidateInstallation`,
Rust: `installation::is_installation`; wektory: `testdata/installation/vectors.json`.
`Chain::installation` i `Chain::installations` czytają spis. Parametry spisu (`Params`, z numerem
tożsamości operatora sieci `operator`) leżą w magazynie `installation` pod kluczem `0x01`
(`collections.NewPrefix(1)` w keeperze modułu); w Rust `installation::STORE_KEY`
i `installation::PARAMS_KEY`, którymi klient czyta je z dowodem.

## Delegacje

Tożsamość pozwala innemu kluczowi podpisywać w jej imieniu (FW-88, FW-186). `Delegation`
niesie bajty `DelegationContent` i podpis klucza tożsamości: secp256k1, 64 bajty r || s
z niskim s, nad SHA-256(`mirrorboards/identity/delegation/v2` || bajty treści). Weryfikacja
sprawdza podpis przed dekodowaniem treści, potem łańcuch, tożsamość, rodzaj, klucz, pola rodzaju
i czas; ani koperta, ani treść (razem z jej czasami) nie może mieć nieznanych pól: weryfikator,
który pomija pole, przeoczyłby ograniczenie dodane później.

Rodzaje są dwa i mają różne pola; inny zestaw to odmowa `scope`:
- `CLIENT`, klucz urządzenia: okres ważności, najwyżej 30 dni;
- `SERVICE`, klucz działającej usługi: aura (`installation`) i dokładnie jedno miejsce, `lease` albo
  `place`, a okresu nie ma. Delegacja obowiązuje, dopóki wiązanie usługi w tej aurze wskazuje to
  miejsce (FW-316).

`verify` to pierwszy etap i daje `VerifiedDelegation` (bez `Clone`). Odwołania zna łańcuch
(zapytanie `Revocation`), więc drugi etap, `unrevoked(stan, now)`, przyjmuje stan z łańcucha
i sprawdza jeszcze raz okres ważności w chwili `now`. Dla `CLIENT` daje on `ClientDelegation`, która
autoryzuje klucz. Dla `SERVICE` daje `UnboundService`, która niczego nie autoryzuje: potrzebny jest
trzeci etap, `bound(aura, miejsce)`, z miejscem z wiązania usługi, które wołający przeczytał
z dowodem, i dopiero on daje `ServiceDelegation`. Czy najem z wiązania trwa i ma środki, sprawdza
jeszcze wołający.
Weryfikacja jest tylko w Rust (`delegation`); wektory
`testdata/delegation/vectors.json` pisze `testdata/gen/delegation.py`:

```
python3 -B testdata/gen/delegation.py            # zapisuje wektory
python3 -B testdata/gen/delegation.py --check    # sprawdza, czy plik się zgadza (robi to też test Rust)
```

`claimed_identity` czyta z delegacji numer tożsamości bez żadnego sprawdzenia: strażnik
potrzebuje go tylko po to, żeby wiedzieć, o którą tożsamość zapytać łańcuch
(`Chain::identity_by_number`), zanim sprawdzi delegację jej kluczem.

## Prośba o grant

Tożsamość prosi operatora instalacji aury o grant opłat dla konta aury, którego klucz trzyma
(FW-285). `AuraGrantRequest` niesie bajty `AuraGrantRequestContent{mirrorboards_chain_id,
identity, aura_chain_id, account, account_key, issued_at, not_after}` i dwa podpisy secp256k1,
64 bajty r || s z niskim s: klucza tożsamości nad SHA-256(`mirrorboards/identity/aura-grant-request/v1`
|| bajty treści) i klucza konta aury nad SHA-256(`aura/account/grant-request/v1` || bajty
treści). `account` to kanoniczny adres `akash` klucza `account_key`, a `not_after` to dokładnie
`issued_at` + 7 dni (sekundy unix). `verify(prośba, issuer, aura_chain_id, now)` sprawdza po kolei:
kopertę (bez nieznanych pól), podpis tożsamości (przed dekodowaniem treści, FW-69), treść (bez
nieznanych pól i kanoniczną: te same bajty po ponownym zakodowaniu), łańcuch Mirrorboards, tożsamość, instalację aury, klucz konta, adres konta,
podpis konta, okno, `issued_at` najwyżej 5 minut po `now` i `now` przed `not_after`.
`VerifiedGrantRequest::hash` to SHA-256 bajtów treści, nie koperty (podpis da się przerobić):
nim operator odrzuca powtórzoną prośbę. `claimed_identity` czyta numer tożsamości bez
sprawdzenia, żeby operator wiedział, o czyj klucz zapytać łańcuch. Treść składa `content`,
podpisy `identity_signature` i `account_signature`, kopertę `envelope`. Weryfikacja jest tylko
w Rust (`grant_request`); wektory `testdata/grant_request/vectors.json` pisze
`testdata/gen/grant_request.py` (adresy kont liczy `testdata/gen/address.py`):

```
python3 -B testdata/gen/grant_request.py            # zapisuje wektory
python3 -B testdata/gen/grant_request.py --check    # sprawdza, czy plik się zgadza (robi to też test Rust)
```

## Podpis wywołania

Klucz z delegacji podpisuje jedno wywołanie usługi w imieniu tożsamości (D3, AF-Q185).
`CallSignature` niesie bajty `CallContent` i podpis: secp256k1, 64 bajty r || s z niskim s, nad
SHA-256(`mirrorboards/identity/call/v4` || bajty treści). Treść to chain-id Mirrorboards, cel
(pełna nazwa tożsamości usługi, np. `mania/echo`), miejsce, w którym działa usługa
(z jej wiązania, FW-316): najem w jedynej formie `owner/dseq/gseq/oseq/provider` albo miejsce
wspólnej usługi w jedynej formie `provider/nazwa`, dokładnie jedno z nich (`at::At`), typ usługi, wersja wpisu katalogu, którą
obsługuje strażnik (FW-311), 16-bajtowa instancja uruchomienia strażnika (FW-321), ścieżka
metody (`/<typ>/<metoda>`), SHA-256 bajtów delegacji z `Aura-Delegation`, SHA-256 ciała żądania
HTTP, czas w milisekundach Unix i 16 losowych bajtów nonce. Chain-id i cel sprawiają, że podpis
nie przechodzi do innej sieci ani do innej usługi, także tego samego typu; miejsce, że nie przechodzi
do strażnika innej komórki, także u tego samego providera (FW-321); typ, wersja
i instancja, że nie przechodzi do innego kodu usługi ani do innego uruchomienia strażnika, także
po restarcie z pustą pamięcią nonce; skrót delegacji, że nie przechodzi z inną delegacją tego
samego klucza (FW-115).

Klient wysyła podpis w nagłówku `Aura-Signature`, a delegację w `Aura-Delegation`, oba jako
standardowy base64 z dopełnieniem w postaci kanonicznej (`encode_header`, `decode_header`).
Strażnik (`call::verify`) sprawdza podpis kluczem z delegacji przed dekodowaniem treści, potem
łańcuch, cel (usługa za strażnikiem), miejsce, typ, wersję i instancję (`call::Guard`; inne to
`CallError::Guard`), metodę i skrót delegacji względem żądania, które widzi, długość skrótu ciała
i nonce i czas: od `PAST_MS` (60 s) przed zegarem strażnika do `FUTURE_MS` (5 s) po nim,
włącznie.
Ani koperta, ani treść (razem z czasem) nie może mieć nieznanych pól. Skrót ciała porównuje `VerifiedCall::check_body` na
końcu, gdy strażnik przeczyta ciało. `call::screen` robi te same sprawdzenia treści bez podpisu
i bez ciała: strażnik odrzuca nim wywołanie, zanim zapyta łańcuch o klucz, a nonce z niego
(`ScreenedCall::nonce`) tylko porównuje z zapamiętanymi, nigdy go nie zapamiętuje. Nonce wraca do
strażnika, który pamięta go do końca okna
(`VerifiedCall::expires`). Weryfikacja jest tylko w Rust (`call`); wektory
`testdata/call/vectors.json` pisze `testdata/gen/call.py`:

```
python3 -B testdata/gen/call.py            # zapisuje wektory
python3 -B testdata/gen/call.py --check    # sprawdza, czy plik się zgadza (robi to też test Rust)
```

## Gaz tożsamości

Łańcuch Mirrorboards nie ma opłat, a klient daje każdej transakcji z jedną wiadomością tożsamości stały
limit `IdentityGasLimit` (200 000), bez symulacji. Transakcja, która zakłada konto nowego klucza,
musi mieć w chwili zakładania konta jeszcze `CreateAccountGas` (100 000) gazu; zużywa w całości
mniej, więc limit z symulacji dałby odmowę. Stałe: Go `identityv1`, Rust `gas`; wartości
w `testdata/gas/vectors.json`.

## Adresy i transakcje

Adres konta to bech32 z przedrostkiem `mirrorboards` nad RIPEMD-160(SHA-256(klucz)) skompresowanego
klucza secp256k1 (`address::of_key`); `address::of_key_with` bierze przedrostek innego łańcucha
(aura: `akash`), a `address::is_account_with` sprawdza, że napis jest adresem w tym samym zapisie
(bech32, małe litery, 20 bajtów), więc porównanie adresów tekstem jest porównaniem kont.
`tx::message` pakuje wiadomość w `Any`, a `tx::response` odpakowuje odpowiedź wiadomości
z transakcji w bloku tylko z jej własnego typu. Transakcja (`tx`) ma ciało z wiadomościami
i wysokością `timeout_height`, po której nie wejdzie do bloku (0 = bez limitu), jednego
podpisującego w trybie `SIGN_MODE_DIRECT` i opłatę: na łańcuchu Mirrorboards sam limit gazu, na
aurze także jedną monetę (`tx::Payment`), którą płaci podpisujący albo, z `granter`, konto, które
dało mu przydział opłat (FW-285); `payer` zostaje pusty. `tx::is_denom` i `tx::amount` to reguły
denominacji i kwoty Cosmos, wspólne dla opłaty i ceny gazu instalacji. Konto (`chain::Account`)
niesie wysokość stanu z nagłówka `x-cosmos-block-height` odpowiedzi węzła, bez dowodu: to podstawa
`timeout_height`, nie fakt o łańcuchu. Węzeł, który zaniża wysokość, tylko opóźnia transakcję;
węzeł, który ją zawyża, wydłuża jej ważność, więc granica `timeout_height` obowiązuje dopiero
z wysokością sprawdzoną lekkim klientem (FW-296). Podpis to ECDSA secp256k1 nad
SHA-256 bajtów `SignDoc`, 64 bajty r || s z niskim s. Wektory `testdata/tx/vectors.json` buduje
i podpisuje Cosmos SDK w Go (`x/auth/tx`), a Rust musi dać te same bajty:

```
go test -run TestTxVectors ./mirrorboards/identity/v1 -update   # zapisuje wektory
```

`chain` rozmawia z węzłem przez gRPC Cosmos SDK klientami connectrpc nad dowolnym transportem:
konto, tożsamość po nazwie, wysłanie transakcji (`BROADCAST_MODE_SYNC`) i sprawdzenie, czy
weszła do bloku. Czekanie między sprawdzeniami należy do wołającego. Konta i transakcje
(`Transactions`: konto, symulacja z gazem, wysłanie, blok) oraz odczyt wpisu z dowodem
i chain-id węzła (`Node`) to te same usługi Cosmos SDK w węźle aury, więc klient aury bierze je
stąd.

## Dowody wpisów tożsamości

Aura trzyma sprawdzone nagłówki Mirrorboards, a strażnik czyta wpisy tożsamości z dowodem
względem ich korzenia (FW-11). Klucze magazynu `identity` są częścią protokołu i keeper modułu
bierze je stąd (`mirrorboards/identity/v1/store.go`, w Rust `identity`):

- tożsamość: `0x01 ‖ numer` (8 bajtów big-endian) → `Identity`;
- nazwa: `0x02 ‖ pełna nazwa` → numer (8 bajtów big-endian);
- odwołanie delegacji: `0x03 ‖ numer ‖ klucz` → `0x01`; delegacja nieodwołana to dowód
  nieobecności tego klucza. Wartość nie jest pusta, bo ICS23 nie dowodzi pustych wartości;
- następny wolny numer: `0x04` → numer (`NumbersKey`, `numbers_key`); tożsamości mają numery
  mniejsze od niego.

Najdłuższy wpis tożsamości, jaki łańcuch przyjmuje, ma `MaxIdentityBytes` = 313 bajtów (numery
`MaxUint64`, nazwa z dwóch etykiet po 32 znaki, klucz, usługa publiczna z instalacją
i najdłuższym typem). Aura
odrzuca dłuższe bajty tożsamości przy przypięciu polityki, zanim cokolwiek policzy; test
`size_test.go` buduje najdłuższą tożsamość i pilnuje stałej.

Dowód to dwie operacje z zapytania ABCI z `prove=true` (`/store/identity/key`): `ics23:iavl`
(klucz w drzewie magazynu) i `ics23:simple` (magazyn w drzewie łańcucha). `proof` w Go i Rust
przyjmuje tylko tę postać i sprawdza ją względem AppHash; dowód z wysokości H sprawdza się
korzeniem z nagłówka H+1. Wektory `testdata/proof/vectors.json` to prawdziwe dowody magazynu
Cosmos SDK (rootmulti z IAVL) i ich przeróbki, które trzeba odrzucić, każda z powodem
odrzucenia (`reason`, np. `absence_not_proven`). Zbiór powodów jest zamknięty i ten sam w Go
(`proof.Reason`) i w Rust (`proof::Reason`); oba języki muszą odrzucić przeróbkę z tym samym
powodem, więc zmiana, która odrzuca ją z innego powodu, nie przejdzie po cichu:

```
go test -run TestProofVectors ./proof -update   # zapisuje wektory
```

`proof` przyjmuje tylko kanoniczne bajty każdej operacji: te, które daje ponowne zakodowanie
dowodu. Dekodery Go i Rust różnie traktują nieznane pola, a na ten sam dowód ma być jedna odpowiedź.
Pilnuje tego test różnicowy: `TestVerdicts` w Go zapisuje w `testdata/proof/verdicts.jsonl` wrogie
dowody (zmienione pola i bajty, obcy zapis na każdym poziomie) ze swoją odpowiedzią, a test Rust
`verdicts_are_the_verdicts_of_go` musi dać tę samą, z tym samym powodem. Długi przebieg idzie przez
potok, z innym ziarnem za każdym razem:

```
mkfifo /tmp/verdicts
go test ./proof -run TestLongVerdicts -timeout 0 -verdicts /tmp/verdicts -verdict-seed 7 -verdict-rounds 1000000 &
VERDICTS=/tmp/verdicts cargo test --release -p mirrorboards-chain-sdk --test proof long_verdicts -- --ignored --nocapture
```

Klient Rust pobiera wpis z dowodem przez `cosmos.base.tendermint.v1beta1.Service/ABCIQuery`
węzła (`Chain::proven(store, key, height)`): odrzuca odpowiedź z inną wysokością albo innym
kluczem niż pytany, a dowodu nie sprawdza; to robi `proof` korzeniem z nagłówka `height + 1`.
`Chain::latest(store, key)` to to samo zapytanie bez dowodu na najnowszej wysokości węzła:
oddaje wpis z wysokością stanu, z której pochodzi (np. `x` zapisuje, od której wysokości łańcuch
pokazuje tożsamość).

Ścieżka dowodu (klucza, sąsiada w dowodzie nieobecności i magazynu) ma najwyżej `MaxDepth`
(`MAX_DEPTH`) = 64 operacje; dłuższą `proof` odrzuca z powodem `too_deep`, zanim policzy jakikolwiek
skrót. Rust liczy ponadto rekordy operacji przed dekodowaniem: najdłuższy dowód, jaki przyjmuje, ma ich
`MOST_RECORDS` = 532, a operacja z większą liczbą dostaje `too_deep`. Oba języki przyjmują te same dowody,
a powód ponad tę granicę może być w Go inny tylko dla zbioru dowodów i bajtów, które nie są
kanoniczne. Napisy odmowy węzła (`ChainError::Refused`) klient Rust przycina do 256 znaków i zapisuje w
nich znaki sterujące jako `\u{…}`: idą do dziennika czytelnika, który węzłowi nie musi ufać. Skrót
transakcji to `tx::hash` (SHA-256 bajtów wielkimi cyframi szesnastkowymi, jak w Cosmos SDK), znany
przed wysyłką: `broadcast` oddaje ten policzony z wysłanych bajtów, a odpowiedź węzła z innym
skrótem (poza wielkością liter) to odpowiedź nie do przeczytania.

## Kod Go z proto

Z korzenia workspace'u:

```
toolkit/toolkit-proto/proto-toolchain/tool buf generate \
  --template core/mirrorboards/mirrorboards-chain/mirrorboards-chain-sdk/buf.gen.yaml \
  --path core/mirrorboards/mirrorboards-chain/mirrorboards-chain-sdk/proto/mirrorboards
```

## Testy

Z korzenia workspace'u:

```
go test github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/...
cargo test -p mirrorboards-chain-sdk
```

## Opisy proto w crate'ach

Kod z proto crate'y generują w `build.rs` z gotowego zbioru w `descriptors/` crate'a
(`korea-build`, AF-Q278): `files` to pliki proto crate'a, `set.binpb` to ich
`FileDescriptorSet` z importami i komentarzami, a `sums` podaje dla każdego pliku zbioru jego
źródło i SHA-256 (`sha256 źródło nazwa`, po linii `# github.com/bufbuild/buf@v…` z wersją buf,
który zbudował zbiór). Budowanie nie potrzebuje więc buf, Go ani sieci.

Pliki z `proto/` tego repozytorium leżą obok. Importy spoza niego mają w `sums` publiczne źródło
z wersją:
- Cosmos SDK z forka Akasha: `github.com/akash-network/cosmos-sdk@<wersja>/proto/<nazwa>`;
- zależności Cosmos z BSR: `buf.build/<właściciel>/<moduł>:<commit>`, plik `<nazwa>` w module;
- typy wbudowane buf: `github.com/protocolbuffers/protobuf@v<wersja>/src/<nazwa>`.

Zbiór można odtworzyć samemu: każdy plik z `sums` poza typami wbudowanymi położyć pod jego
nazwą w jednym katalogu (np. `go mod download github.com/akash-network/cosmos-sdk@<wersja>`,
`buf export buf.build/<moduł>:<commit>`), sprawdzić `sha256sum`, dopisać `buf.yaml`
z `version: v2` i zbudować buf w wersji z pierwszej linii `sums` (typy wbudowane daje sam
buf; ich sumy sprawdza się z wydaniem protobuf):

```sh
buf build --as-file-descriptor-set --path <plik z files>… -o set.binpb
```

Wynik ma być co do bajtu `descriptors/set.binpb`. W workspace'ie robi to generator
`toolkit/toolkit-proto/proto-toolchain/tool descriptors`; test `descriptors` crate'a łapie zbiór
zapomniany po zmianie proto, a heavy sprawdza równość bajtów.
