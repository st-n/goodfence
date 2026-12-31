//! Lists of a statement or a test that are read once and then only compared. Each is one block of memory, which both
//! sides of a comparison share: a project has millions of tokens, and most of them are the same on both sides.

use serde::{Deserialize, Deserializer};
use std::sync::Arc;

/// Normalized tokens, each behind its length. Two lists are equal exactly if their bytes are.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Tokens(Arc<[u8]>);

const LENGTH: usize = size_of::<u32>();

/// The first token and what stands behind it.
fn split_first(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<LENGTH>()?;
    let (token, rest) = rest.split_at_checked(u32::from_le_bytes(*length) as usize)?;
    Some((str::from_utf8(token).ok()?, rest))
}

impl Tokens {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = bytes;
        while !rest.is_empty() {
            rest = split_first(rest)?.1;
        }
        Some(Self(bytes.into()))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> + Clone {
        let mut rest = &self.0[..];
        std::iter::from_fn(move || {
            let (token, behind) = split_first(rest)?;
            rest = behind;
            Some(token)
        })
    }
}

impl<T: AsRef<str>> FromIterator<T> for Tokens {
    fn from_iter<I: IntoIterator<Item = T>>(tokens: I) -> Self {
        // Most normalized tokens are one-byte placeholders or operators.
        let tokens = tokens.into_iter();
        let mut bytes = Vec::with_capacity(tokens.size_hint().0 * (LENGTH + 1));
        for token in tokens {
            let token = token.as_ref();
            bytes.extend_from_slice(&(token.len() as u32).to_le_bytes());
            bytes.extend_from_slice(token.as_bytes());
        }
        Self(bytes.into())
    }
}

impl<'de> Deserialize<'de> for Tokens {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Ok(Vec::<String>::deserialize(input)?.into_iter().collect())
    }
}

/// The hashes of the tokens of one test.
pub(crate) fn hashes<'de, D: Deserializer<'de>>(input: D) -> Result<Arc<[u64]>, D::Error> {
    Ok(Vec::deserialize(input)?.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_come_back_as_they_were_and_no_two_lists_are_mixed_up() {
        for list in [&[][..], &[""], &["a", "bc"], &["ab", "c"], &["abc"], &["", "ä", "", "=="]] {
            let tokens: Tokens = list.iter().collect();
            assert_eq!(tokens.iter().collect::<Vec<_>>(), list);
            assert_eq!(tokens.is_empty(), list.is_empty());
            assert_eq!(Tokens::from_bytes(tokens.as_bytes()), Some(tokens));
        }
        assert_ne!(["a", "bc"].iter().collect::<Tokens>(), ["ab", "c"].iter().collect());
    }

    #[test]
    fn damaged_bytes_are_no_tokens() {
        for bytes in [&b"\x01"[..], b"\x02\0\0\0a", b"\x01\0\0\0\xff", b"\x01\0\0\0ab", b"\xff\xff\xff\xffa"] {
            assert_eq!(Tokens::from_bytes(bytes), None);
        }
    }
}
