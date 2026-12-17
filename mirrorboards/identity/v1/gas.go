package identityv1

// CreateAccountGas to gaz, który musi zostać transakcji w chwili, gdy ante zakłada konto jej
// podpisującego (transakcja z jedną wiadomością MsgCreateIdentityRequest od nowego klucza).
// Reszta ante i wiadomość zużywają mniej (ok. 71 000 dla nazwy 32 znaków), więc transakcja,
// która przejdzie ten próg, nie padnie później z braku gazu i nie zostawi konta bez tożsamości.
const CreateAccountGas = 100_000

// IdentityGasLimit to limit gazu, który klienci (x) dają każdej transakcji z jedną wiadomością
// tożsamości. Symulacja nie wystarcza: transakcja, która zakłada konto, zużywa mniej niż
// CreateAccountGas, który musi jej zostać, więc limit z symulacji dałby odmowę. Łańcuch nie ma
// opłat, więc stały limit nic nie kosztuje.
const IdentityGasLimit = 200_000
