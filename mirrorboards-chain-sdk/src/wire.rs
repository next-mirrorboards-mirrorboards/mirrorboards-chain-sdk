//! Granica odpowiedzi węzła: kształt i najwięcej rekordów, sprawdzane w surowym protobufie przed
//! dekodowaniem. Odczyt z granicą ([`Bounded`]) bierze bajty odpowiedzi, liczy je ([`count`])
//! i dekoduje dopiero odpowiedź w granicy ([`call`]).

/// Kształt wiadomości dla liczenia: jej pola z granicą wystąpień, najwyżej [`MOST_FIELDS`].
/// Liczenie wchodzi tylko w pola-wiadomości z kształtu; każde inne pole, znane czy nie, jest
/// jednym rekordem.
#[derive(Debug)]
pub struct Shape {
    fields: &'static [Field],
}

impl Shape {
    /// Kształt z polami `fields`; więcej niż [`MOST_FIELDS`] nie buduje się.
    #[must_use]
    pub const fn new(fields: &'static [Field]) -> Self {
        assert!(fields.len() <= MOST_FIELDS, "a shape of too many fields");
        Self { fields }
    }
}

/// Najwięcej pól z granicą w jednym kształcie.
pub const MOST_FIELDS: usize = 8;

/// Pole z granicą w kształcie: numer, rodzaj i najwięcej wpisów w jednej wiadomości.
#[derive(Debug)]
pub struct Field {
    /// Numer pola.
    pub number: u32,
    /// Najwięcej wpisów w jednej wiadomości.
    pub most: usize,
    /// Rodzaj pola.
    pub kind: Kind,
}

/// Rodzaj pola z granicą: co jest jego wpisem.
#[derive(Debug)]
pub enum Kind {
    /// Wiadomość o kształcie: wpisem jest każde wystąpienie, a liczenie wchodzi w jego rekordy.
    Message(&'static Shape),
    /// Napis albo bajty: wpisem jest każde wystąpienie.
    Bytes,
    /// Liczby `repeated` o szerokości: wpisem jest każda liczba, także każda liczba spakowanego
    /// rekordu; każda jest też rekordem.
    Numbers(Width),
}

/// Szerokość liczby na drucie.
#[derive(Debug, Clone, Copy)]
pub enum Width {
    /// Varint (`int32`, `uint64`, `bool`, wyliczenia i podobne).
    Varint,
    /// 4 bajty (`fixed32`, `sfixed32`, `float`).
    Fixed32,
    /// 8 bajtów (`fixed64`, `sfixed64`, `double`).
    Fixed64,
}

/// Wiadomość bez pól z granicą.
pub const FLAT: Shape = Shape::new(&[]);

/// Granica odpowiedzi: kształt wiadomości i najwięcej rekordów w całym jej drzewie.
#[derive(Debug)]
pub struct Bound {
    /// Kształt wiadomości.
    pub shape: &'static Shape,
    /// Najwięcej rekordów w całym drzewie.
    pub records: usize,
}

/// Granica jednego odczytu.
pub trait Bounded {
    /// Granica.
    const BOUND: Bound;
}

/// Odpowiedź poza granicą albo nie do przeczytania; `read` to liczba rekordów przeczytanych do
/// odmowy, razem z tym, który ją dał.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Exceeded {
    /// Więcej rekordów niż granica.
    #[error("more than {most} records (read {read})")]
    Records {
        /// Granica.
        most: usize,
        /// Rekordy przeczytane do odmowy.
        read: usize,
    },
    /// Więcej wpisów pola w jednej wiadomości niż granica.
    #[error("more than {most} entries of field {number} (read {read} records)")]
    Entries {
        /// Numer pola.
        number: u32,
        /// Granica.
        most: usize,
        /// Rekordy przeczytane do odmowy.
        read: usize,
    },
    /// Bajty, które nie są protobufem bez grup albo nie pasują do rodzaju pola z kształtu.
    #[error("not protobuf of its shape (read {read} records)")]
    Malformed {
        /// Rekordy przeczytane do odmowy.
        read: usize,
    },
}

/// Liczy rekordy wiadomości `buf` w granicy `bound` bez dekodowania i bez alokacji. Zwraca liczbę
/// rekordów całego drzewa; zatrzymuje się na pierwszym rekordzie ponad granicę.
///
/// # Errors
///
/// [`Exceeded`], gdy rekordów albo wpisów pola jest więcej niż w granicy albo bajty nie są
/// protobufem bez grup o tym kształcie.
pub fn count(buf: &[u8], bound: &Bound) -> Result<usize, Exceeded> {
    let mut read = 0;
    walk(buf, bound.shape, bound.records, &mut read)?;
    Ok(read)
}

/// Liczy rekordy jednej wiadomości o kształcie `shape` i wchodzi w jej pola-wiadomości.
/// Głębokość wywołań ogranicza kształt, nie bajty.
fn walk(mut buf: &[u8], shape: &Shape, most: usize, read: &mut usize) -> Result<(), Exceeded> {
    // Wpisy pól kształtu w tej wiadomości.
    let mut entries = [0usize; MOST_FIELDS];
    while !buf.is_empty() {
        record(read, most)?;
        let malformed = Exceeded::Malformed { read: *read };
        let tag = varint(&mut buf).ok_or(malformed)?;
        let number = u32::try_from(tag >> 3).map_err(|_| malformed)?;
        if number == 0 {
            return Err(malformed);
        }
        let wire = tag & 7;
        let payload = match wire {
            0 => {
                varint(&mut buf).ok_or(malformed)?;
                None
            }
            1 => {
                buf = buf.get(8..).ok_or(malformed)?;
                None
            }
            5 => {
                buf = buf.get(4..).ok_or(malformed)?;
                None
            }
            2 => {
                let length = varint(&mut buf).ok_or(malformed)?;
                let length = usize::try_from(length).map_err(|_| malformed)?;
                let payload = buf.get(..length).ok_or(malformed)?;
                buf = &buf[length..];
                Some(payload)
            }
            _ => return Err(malformed),
        };
        let Some(index) = shape.fields.iter().position(|field| field.number == number) else {
            continue;
        };
        let field = &shape.fields[index];
        let entry = |entries: &mut [usize; MOST_FIELDS], read: usize| {
            entries[index] += 1;
            if entries[index] > field.most {
                return Err(Exceeded::Entries {
                    number,
                    most: field.most,
                    read,
                });
            }
            Ok(())
        };
        match (&field.kind, payload) {
            (Kind::Message(inner), Some(payload)) => {
                entry(&mut entries, *read)?;
                walk(payload, inner, most, read)?;
            }
            (Kind::Bytes, Some(_)) => entry(&mut entries, *read)?,
            (Kind::Numbers(width), Some(mut packed)) => {
                // Spakowane liczby: pierwsza to już przeczytany rekord, każda następna to rekord.
                let mut first = true;
                while !packed.is_empty() {
                    if !first {
                        record(read, most)?;
                    }
                    first = false;
                    let malformed = Exceeded::Malformed { read: *read };
                    match width {
                        Width::Varint => {
                            varint(&mut packed).ok_or(malformed)?;
                        }
                        Width::Fixed32 => packed = packed.get(4..).ok_or(malformed)?,
                        Width::Fixed64 => packed = packed.get(8..).ok_or(malformed)?,
                    }
                    entry(&mut entries, *read)?;
                }
            }
            (Kind::Numbers(Width::Varint), None) if wire == 0 => entry(&mut entries, *read)?,
            (Kind::Numbers(Width::Fixed32), None) if wire == 5 => entry(&mut entries, *read)?,
            (Kind::Numbers(Width::Fixed64), None) if wire == 1 => entry(&mut entries, *read)?,
            _ => return Err(malformed),
        }
    }
    Ok(())
}

/// Jeden rekord więcej; ponad `most` to odmowa.
fn record(read: &mut usize, most: usize) -> Result<(), Exceeded> {
    *read += 1;
    if *read > most {
        return Err(Exceeded::Records { most, read: *read });
    }
    Ok(())
}

/// Varint z początku `buf` (najwyżej 10 bajtów); `None`, gdy go tam nie ma.
fn varint(buf: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for (index, byte) in buf.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            *buf = &buf[index + 1..];
            return Some(value);
        }
    }
    None
}

/// Odpowiedź `bytes` dekodowana do widoku `V`, jeśli jest w granicy `B` ([`count`]).
///
/// # Errors
///
/// [`Refusal::Bound`], gdy odpowiedź jest poza granicą, i [`Refusal::Decode`], gdy w granicy nie
/// daje się zdekodować.
pub fn decode<V, B>(bytes: buffa::bytes::Bytes) -> Result<buffa::view::OwnedView<V>, Refusal>
where
    V: buffa::MessageView<'static>,
    B: Bounded,
{
    count(&bytes, &B::BOUND).map_err(Refusal::Bound)?;
    buffa::view::OwnedView::decode(bytes).map_err(Refusal::Decode)
}

/// Odmowa odczytu z granicą.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// Wywołanie nie przeszło.
    #[cfg(feature = "rpc")]
    #[error(transparent)]
    Call(#[from] connectrpc::ConnectError),
    /// Odpowiedź poza granicą.
    #[error("an answer over the bound of its read: {0}")]
    Bound(Exceeded),
    /// Odpowiedź w granicy, której nie da się zdekodować.
    #[error("an answer that cannot be decoded: {0}")]
    Decode(buffa::DecodeError),
}

/// Odpowiedź odczytu z granicą: nagłówki i widok.
#[cfg(feature = "rpc")]
#[derive(Debug)]
pub struct Answer<V> {
    /// Nagłówki odpowiedzi.
    pub headers: connectrpc::http::HeaderMap,
    /// Widok odpowiedzi nad jej bajtami.
    pub view: buffa::view::OwnedView<V>,
}

/// Wywołanie unarne `spec` z odpowiedzią w granicy `B`: klient bierze bajty odpowiedzi bez
/// dekodowania, a [`decode`] liczy je i dekoduje do widoku `V`. Tylko kodowanie proto.
///
/// # Errors
///
/// [`Refusal`]: wywołanie, granica albo dekodowanie; konfiguracja z kodowaniem innym niż proto to
/// [`Refusal::Call`] bez wywołania.
#[cfg(feature = "rpc")]
pub async fn call<T, Req, V, B>(
    transport: &T,
    config: &connectrpc::client::ClientConfig,
    spec: connectrpc::Spec,
    request: Req,
    options: connectrpc::client::CallOptions,
) -> Result<Answer<V>, Refusal>
where
    T: connectrpc::client::ClientTransport,
    <T::ResponseBody as http_body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    Req: buffa::Message + connectrpc::codec::JsonSerialize,
    V: buffa::MessageView<'static> + Send,
    V::Owned: buffa::Message + connectrpc::codec::JsonDeserialize,
    B: Bounded,
{
    if config.codec_format() != connectrpc::CodecFormat::Proto {
        return Err(Refusal::Call(connectrpc::ConnectError::unimplemented(
            "a read with a bound takes only proto answers",
        )));
    }
    let (headers, raw, _) = connectrpc::client::call_unary::<_, _, Raw<'static>>(
        transport, config, spec, request, options,
    )
    .await?
    .into_parts();
    let view = decode::<V, B>(raw.bytes().clone())?;
    Ok(Answer { headers, view })
}

/// Bajty odpowiedzi bez dekodowania: widok, który nic nie czyta. Własną postacią jest pusta
/// wiadomość; [`call`] jej nie bierze.
#[cfg(feature = "rpc")]
#[derive(Debug, Default)]
struct Raw<'a>(core::marker::PhantomData<&'a ()>);

#[cfg(feature = "rpc")]
impl<'a> buffa::MessageView<'a> for Raw<'a> {
    type Owned = buffa_types::google::protobuf::Empty;

    fn decode_view(_: &'a [u8]) -> Result<Self, buffa::DecodeError> {
        Ok(Self::default())
    }

    fn decode_view_with_ctx(
        _: &'a [u8],
        _: buffa::DecodeContext<'_>,
    ) -> Result<Self, buffa::DecodeError> {
        Ok(Self::default())
    }

    fn merge_view_field(
        &mut self,
        _: buffa::encoding::Tag,
        cur: &'a [u8],
        _: &'a [u8],
        _: buffa::DecodeContext<'_>,
    ) -> Result<&'a [u8], buffa::DecodeError> {
        Ok(cur)
    }

    fn to_owned_message(&self) -> Result<Self::Owned, buffa::DecodeError> {
        Ok(Self::Owned::default())
    }
}
