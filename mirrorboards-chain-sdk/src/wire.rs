//! Liczenie rekordów odpowiedzi węzła w surowym protobufie, zanim się ją zdekoduje. Bajty na
//! drucie nie mówią, ile pamięci zajmie odpowiedź po dekodowaniu: pusty element pola `repeated`
//! to 2 bajty, a w pamięci cała struktura, i tak samo każde nieznane pole. Odczyt z granicą
//! ([`Bound`]) najpierw liczy rekordy całego drzewa i wystąpienia pól-wiadomości, a dekoduje
//! dopiero odpowiedź w granicy, więc pamięć dekodowania rośnie z granicą, nie z bajtami.

use core::marker::PhantomData;

use buffa::{DecodeError, MessageView};

/// Kształt wiadomości dla liczenia: jej pola-wiadomości, najwyżej [`MOST_FIELDS`]. Liczenie
/// wchodzi tylko w nie; każde inne pole, znane czy nie, jest jednym rekordem.
#[derive(Debug)]
pub struct Shape {
    fields: &'static [Field],
}

impl Shape {
    /// Kształt z polami-wiadomościami `fields`; więcej niż [`MOST_FIELDS`] nie buduje się.
    #[must_use]
    pub const fn new(fields: &'static [Field]) -> Self {
        assert!(fields.len() <= MOST_FIELDS, "a shape of too many fields");
        Self { fields }
    }
}

/// Najwięcej pól-wiadomości jednego kształtu.
pub const MOST_FIELDS: usize = 8;

/// Pole-wiadomość w kształcie: numer, najwięcej wystąpień w jednej wiadomości i kształt.
#[derive(Debug)]
pub struct Field {
    /// Numer pola.
    pub number: u32,
    /// Najwięcej wystąpień w jednej wiadomości.
    pub most: usize,
    /// Kształt wiadomości w polu.
    pub shape: &'static Shape,
}

/// Wiadomość bez pól-wiadomości.
pub const FLAT: Shape = Shape::new(&[]);

/// Granica odpowiedzi: kształt wiadomości i najwięcej rekordów w całym jej drzewie.
#[derive(Debug)]
pub struct Bound {
    /// Kształt wiadomości.
    pub shape: &'static Shape,
    /// Najwięcej rekordów w całym drzewie.
    pub records: usize,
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
    /// Więcej wystąpień pola-wiadomości w jednej wiadomości niż granica.
    #[error("more than {most} entries of field {number} (read {read} records)")]
    Entries {
        /// Numer pola.
        number: u32,
        /// Granica.
        most: usize,
        /// Rekordy przeczytane do odmowy.
        read: usize,
    },
    /// Bajty, które nie są protobufem bez grup.
    #[error("not protobuf (read {read} records)")]
    Malformed {
        /// Rekordy przeczytane do odmowy.
        read: usize,
    },
}

/// Opis odmowy odczytu z granicą w błędzie dekodowania; ten sam tekst niesie błąd wywołania.
pub const OVER_BOUND: &str = "a response over the bound of its read";

/// Liczy rekordy wiadomości `buf` w granicy `bound` bez dekodowania i bez alokacji. Zwraca liczbę
/// rekordów całego drzewa; zatrzymuje się na pierwszym rekordzie ponad granicę.
///
/// # Errors
///
/// [`Exceeded`], gdy rekordów albo wystąpień pola jest więcej niż w granicy albo bajty nie są
/// protobufem bez grup.
pub fn count(buf: &[u8], bound: &Bound) -> Result<usize, Exceeded> {
    let mut read = 0;
    walk(buf, bound.shape, bound.records, &mut read)?;
    Ok(read)
}

/// Liczy rekordy jednej wiadomości o kształcie `shape` i wchodzi w jej pola-wiadomości.
/// Głębokość wywołań ogranicza kształt, nie bajty.
fn walk(mut buf: &[u8], shape: &Shape, most: usize, read: &mut usize) -> Result<(), Exceeded> {
    // Wystąpienia pól-wiadomości kształtu; kształty mają ich kilka.
    let mut entries = [0usize; MOST_FIELDS];
    while !buf.is_empty() {
        *read += 1;
        if *read > most {
            return Err(Exceeded::Records { most, read: *read });
        }
        let malformed = Exceeded::Malformed { read: *read };
        let tag = varint(&mut buf).ok_or(malformed)?;
        let number = u32::try_from(tag >> 3).map_err(|_| malformed)?;
        if number == 0 {
            return Err(malformed);
        }
        match tag & 7 {
            0 => {
                varint(&mut buf).ok_or(malformed)?;
            }
            1 => buf = buf.get(8..).ok_or(malformed)?,
            5 => buf = buf.get(4..).ok_or(malformed)?,
            2 => {
                let length = varint(&mut buf).ok_or(malformed)?;
                let length = usize::try_from(length).map_err(|_| malformed)?;
                let payload = buf.get(..length).ok_or(malformed)?;
                buf = &buf[length..];
                let field = shape.fields.iter().position(|field| field.number == number);
                if let Some(index) = field {
                    let field = &shape.fields[index];
                    entries[index] += 1;
                    if entries[index] > field.most {
                        return Err(Exceeded::Entries {
                            number,
                            most: field.most,
                            read: *read,
                        });
                    }
                    walk(payload, field.shape, most, read)?;
                }
            }
            _ => return Err(malformed),
        }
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

/// Granica jednego odczytu.
pub trait Bounded {
    /// Granica.
    const BOUND: Bound;
}

/// Widok odpowiedzi `V`, który przed dekodowaniem liczy rekordy w granicy `B` ([`count`]);
/// odpowiedź poza granicą to błąd dekodowania z opisem [`OVER_BOUND`].
pub struct Counted<V, B> {
    view: V,
    bound: PhantomData<fn() -> B>,
}

impl<V: core::fmt::Debug, B> core::fmt::Debug for Counted<V, B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.view.fmt(f)
    }
}

impl<V, B> core::ops::Deref for Counted<V, B> {
    type Target = V;

    fn deref(&self) -> &V {
        &self.view
    }
}

impl<'a, V: MessageView<'a>, B: Bounded> MessageView<'a> for Counted<V, B> {
    type Owned = V::Owned;

    fn decode_view(buf: &'a [u8]) -> Result<Self, DecodeError> {
        count(buf, &B::BOUND).map_err(|_| DecodeError::Custom(OVER_BOUND))?;
        Ok(Self {
            view: V::decode_view(buf)?,
            bound: PhantomData,
        })
    }

    fn decode_view_with_ctx(
        buf: &'a [u8],
        ctx: buffa::DecodeContext<'_>,
    ) -> Result<Self, DecodeError> {
        count(buf, &B::BOUND).map_err(|_| DecodeError::Custom(OVER_BOUND))?;
        Ok(Self {
            view: V::decode_view_with_ctx(buf, ctx)?,
            bound: PhantomData,
        })
    }

    fn merge_view_field(
        &mut self,
        tag: buffa::encoding::Tag,
        cur: &'a [u8],
        before_tag: &'a [u8],
        ctx: buffa::DecodeContext<'_>,
    ) -> Result<&'a [u8], DecodeError> {
        self.view.merge_view_field(tag, cur, before_tag, ctx)
    }

    fn to_owned_message(&self) -> Result<Self::Owned, DecodeError> {
        self.view.to_owned_message()
    }
}

/// Czy błąd wywołania to odmowa odczytu z granicą ([`Counted`]).
#[cfg(feature = "rpc")]
#[must_use]
pub fn over_bound(error: &connectrpc::ConnectError) -> bool {
    error
        .message
        .as_deref()
        .is_some_and(|message| message.contains(OVER_BOUND))
}
