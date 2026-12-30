//! The rows of `compile_commands.json`: strict JSON with limits, because another program wrote the file.
use super::{command::MAX_WORDS, folders::{MAX_PATH, ensure}};
use crate::{graph::invalid, policy_values::is_control_or_format, types::FenceResult};
use serde::{Deserialize, Deserializer, de};
use std::{collections::BTreeMap, fmt};

const MAX_ROW: usize = 256 << 10;
const MAX_COMMAND: usize = 64 << 10;
/// Of objects and lists in one row, the row counted too.
const MAX_DEPTH: usize = 31;

#[derive(Debug, PartialEq, Eq)]
pub enum Call {
    Words(Vec<String>),
    /// As for a shell.
    Line(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    pub directory: String,
    pub file: String,
    pub call: Call,
    /// Whether it has a key that the format does not know.
    pub unknown: bool,
}

/// Cuts the list into its rows, at most `most`, without reading them.
pub fn split(data: &[u8], most: usize) -> FenceResult<Vec<&[u8]>> {
    let after_space = |at: usize| at + data[at..].iter().take_while(|byte| matches!(byte, b' ' | b'\r' | b'\n' | b'\t')).count();
    let mut at = after_space(0);
    ensure(data.get(at) == Some(&b'['), "a database that is no list")?;
    at = after_space(at + 1);
    let mut rows = Vec::new();
    while data.get(at) != Some(&b']') || !rows.is_empty() {
        ensure(data.get(at) == Some(&b'{') && rows.len() < most, "a row that is no object, or too many rows")?;
        let end = at + row_length(&data[at..])?;
        rows.push(&data[at..end]);
        at = after_space(end);
        match data.get(at) {
            Some(b',') => at = after_space(at + 1),
            Some(b']') => break,
            _ => return Err(invalid("rows without `,` between them")),
        }
    }
    ensure(after_space(at + 1) == data.len(), "text behind the list")?;
    Ok(rows)
}

fn row_length(data: &[u8]) -> FenceResult<usize> {
    let (mut depth, mut quoted, mut escaped) = (0, false, false);
    for (at, byte) in data.iter().enumerate().take(MAX_ROW) {
        if quoted {
            quoted = escaped || *byte != b'"';
            escaped = !escaped && *byte == b'\\';
            continue;
        }
        match byte {
            b'"' => quoted = true,
            b'{' | b'[' => {
                depth += 1;
                ensure(depth <= MAX_DEPTH, "a row that is nested too deep")?;
            }
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(at + 1);
                }
            }
            _ => {}
        }
    }
    Err(invalid("a row that is too long or has no end"))
}

/// A value of the file. The reader of `serde_json` keeps the last of two equal keys, and a compiler could take the first.
pub enum Item {
    Text(String),
    List(Vec<Item>),
    Table(BTreeMap<String, Item>),
    Other,
}

struct Reader;

impl Item {
    /// Whether every text in it can be shown as it is.
    fn is_plain(&self) -> bool {
        let is_plain = |text: &str| !text.contains(is_control_or_format);
        match self {
            Self::Text(text) => is_plain(text),
            Self::List(items) => items.iter().all(Self::is_plain),
            Self::Table(items) => items.iter().all(|(key, item)| is_plain(key) && item.is_plain()),
            Self::Other => true,
        }
    }
}

impl<'de> de::Visitor<'de> for Reader {
    type Value = Item;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a value")
    }
    fn visit_str<E: de::Error>(self, text: &str) -> Result<Item, E> {
        Ok(Item::Text(text.to_owned()))
    }
    fn visit_unit<E>(self) -> Result<Item, E> {
        Ok(Item::Other)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Item, E> {
        Ok(Item::Other)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Item, E> {
        Ok(Item::Other)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Item, E> {
        Ok(Item::Other)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Item, E> {
        Ok(Item::Other)
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, mut items: A) -> Result<Item, A::Error> {
        let mut list = Vec::new();
        while let Some(item) = items.next_element()? {
            list.push(item);
        }
        Ok(Item::List(list))
    }
    fn visit_map<A: de::MapAccess<'de>>(self, mut items: A) -> Result<Item, A::Error> {
        let mut table = BTreeMap::new();
        while let Some((key, item)) = items.next_entry::<String, Item>()? {
            if table.insert(key, item).is_some() {
                return Err(de::Error::custom("a key that is there twice"));
            }
        }
        Ok(Item::Table(table))
    }
}

impl<'de> Deserialize<'de> for Item {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        input.deserialize_any(Reader)
    }
}

pub fn parse(row: &[u8]) -> FenceResult<Row> {
    let item = serde_json::from_slice(row).ok().filter(Item::is_plain);
    let Some(Item::Table(mut table)) = item else {
        return Err(invalid("a row that is no JSON object, or has an invisible character"));
    };
    let mut path = |key: &str| match table.remove(key) {
        Some(Item::Text(path)) if path.len() <= MAX_PATH => Ok(Some(path)),
        None => Ok(None),
        _ => Err(invalid("a path of a row that is no text or too long")),
    };
    let (directory, file) = (path("directory")?.unwrap_or_default(), path("file")?.unwrap_or_default());
    path("output")?;
    ensure(!directory.is_empty() && !file.is_empty(), "a row without `directory` or `file`")?;
    let call = match (table.remove("arguments"), table.remove("command")) {
        (Some(Item::List(items)), None) => {
            let words = items.into_iter().map(|item| if let Item::Text(word) = item { Some(word) } else { None });
            let words = words.collect::<Option<Vec<_>>>().ok_or_else(|| invalid("arguments that are no text"))?;
            let bytes: usize = words.iter().map(|word| word.len() + 1).sum();
            let named = words.first().is_some_and(|program| !program.is_empty());
            ensure(named && words.len() <= MAX_WORDS && bytes <= MAX_COMMAND, "too many arguments, or no program")?;
            Call::Words(words)
        }
        (None, Some(Item::Text(line))) if !line.is_empty() && line.len() <= MAX_COMMAND => Call::Line(line),
        _ => return Err(invalid("a row needs either `arguments` or `command`")),
    };
    Ok(Row { directory, file, call, unknown: !table.is_empty() })
}
