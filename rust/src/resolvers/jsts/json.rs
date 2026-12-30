//! JSON as npm and the compiler read it. Of two equal keys a usual reader takes the last one without a word.
use std::collections::BTreeMap;

const MAX_DEPTH: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Value {
    Text(String),
    List(Vec<Value>),
    Object(Object),
    /// A number, `true`, `false` or `null`.
    Other,
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        if let Self::Text(text) = self { Some(text) } else { None }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        if let Self::List(list) = self { Some(list) } else { None }
    }

    pub fn as_object(&self) -> Option<&Object> {
        if let Self::Object(object) = self { Some(object) } else { None }
    }
}

/// Keeps the order of the text, because the first entry that fits often wins.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Object {
    keys: Vec<String>,
    values: BTreeMap<String, Value>,
}

impl Object {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.values.get(key)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.keys.iter().filter_map(|key| self.values.get_key_value(key))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Broken {
    pub cause: &'static str,
    pub line: Option<u32>,
}

impl From<&'static str> for Broken {
    fn from(cause: &'static str) -> Self {
        Self { cause, line: None }
    }
}

/// `relaxed` allows comments and a comma behind the last item, as `tsconfig.json` does.
pub(super) fn object(text: &str, relaxed: bool) -> Result<Object, Broken> {
    let mut reader = Reader { text, at: 0, relaxed };
    let value = reader.value(0)?;
    reader.space()?;
    if reader.at < text.len() {
        return Err(reader.syntax());
    }
    match value {
        Value::Object(object) => Ok(object),
        _ => Err("manifest-object".into()),
    }
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
    relaxed: bool,
}

impl Reader<'_> {
    fn rest(&self) -> &str {
        &self.text[self.at..]
    }

    fn next(&self) -> u8 {
        self.text.as_bytes().get(self.at).copied().unwrap_or(0)
    }

    fn syntax(&self) -> Broken {
        let line = self.text.as_bytes()[..self.at].iter().filter(|&&b| b == b'\n').count() as u32 + 1;
        Broken { cause: "manifest-syntax", line: Some(line) }
    }

    fn space(&mut self) -> Result<(), Broken> {
        loop {
            self.at += self.rest().len() - self.rest().trim_start_matches([' ', '\t', '\n', '\r']).len();
            if self.relaxed && self.rest().starts_with("//") {
                self.at += self.rest().find('\n').unwrap_or(self.rest().len());
            } else if self.relaxed && self.rest().starts_with("/*") {
                self.at += self.rest().find("*/").ok_or_else(|| self.syntax())? + 2;
            } else {
                return Ok(());
            }
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Broken> {
        self.space()?;
        let first = self.next();
        if matches!(first, b'{' | b'[') && depth >= MAX_DEPTH {
            return Err("manifest-depth-cap".into());
        }
        match first {
            b'{' => {
                let mut object = Object::default();
                self.items(b'}', |reader| {
                    let key = reader.string()?;
                    reader.space()?;
                    if reader.next() != b':' {
                        return Err(reader.syntax());
                    }
                    reader.at += 1;
                    let value = reader.value(depth + 1)?;
                    object.keys.push(key.clone());
                    match object.values.insert(key, value) {
                        Some(_) => Err("manifest-duplicate-key".into()),
                        None => Ok(()),
                    }
                })?;
                Ok(Value::Object(object))
            }
            b'[' => {
                let mut list = Vec::new();
                self.items(b']', |reader| {
                    list.push(reader.value(depth + 1)?);
                    Ok(())
                })?;
                Ok(Value::List(list))
            }
            b'"' => self.string().map(Value::Text),
            _ => {
                let end = self.rest().find([',', ']', '}', ' ', '\t', '\n', '\r', '/']).unwrap_or(self.rest().len());
                serde_json::from_str::<serde_json::Value>(&self.rest()[..end]).map_err(|_| self.syntax())?;
                self.at += end;
                Ok(Value::Other)
            }
        }
    }

    fn items(&mut self, close: u8, mut item: impl FnMut(&mut Self) -> Result<(), Broken>) -> Result<(), Broken> {
        self.at += 1;
        let mut first = true;
        loop {
            self.space()?;
            if self.next() == close && (first || self.relaxed) {
                break;
            }
            item(self)?;
            first = false;
            self.space()?;
            match self.next() {
                b',' => self.at += 1,
                next if next == close => break,
                _ => return Err(self.syntax()),
            }
        }
        self.at += 1;
        Ok(())
    }

    fn string(&mut self) -> Result<String, Broken> {
        let bytes = self.rest().as_bytes();
        let mut end = 1;
        while end < bytes.len() && bytes[end] != b'"' {
            end += 1 + usize::from(bytes[end] == b'\\');
        }
        let text = self.rest().get(..=end).and_then(|raw| serde_json::from_str(raw).ok()).ok_or_else(|| self.syntax())?;
        self.at += end + 1;
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_and_last_commas_are_allowed_only_in_a_configuration() {
        let text = "{ // a\n \"a\": [1, /* , */ ], \"b//\": \"/*\\\"\", }";
        let read = object(text, true).unwrap();
        let entries: Vec<_> = read.iter().map(|(key, value)| (key.as_str(), value)).collect();
        assert_eq!(entries, [("a", &Value::List(vec![Value::Other])), ("b//", &Value::Text("/*\"".into()))]);
        assert_eq!(object(text, false), Err(Broken { cause: "manifest-syntax", line: Some(1) }));
    }

    #[test]
    fn a_broken_text_has_a_cause_and_its_line() {
        let nested = |n: usize| format!("{{\"x\":{}0{}}}", "[".repeat(n), "]".repeat(n));
        let cause = |text: &str| object(text, true).map(|_| ()).map_err(|broken| (broken.cause, broken.line));
        let syntax = |line| Err(("manifest-syntax", Some(line)));
        for text in ["", "{,}", "{ /* a */ , }", "{\"a\":[ /* a */ , ]}", "{\"a\":1,,}", "{\"a\"", "{\"a", "{\"é", "{} x", "{\"a\":NaN}", "{/*", "{\"a\":}"] {
            assert_eq!(cause(text), syntax(1), "{text}");
        }
        assert_eq!(cause("{\n\"a\": 1\n\"b\": 2}"), syntax(3));
        assert_eq!(cause("{\"a\":1,\"a\":1}"), Err(("manifest-duplicate-key", None)));
        assert_eq!(cause("[]"), Err(("manifest-object", None)));
        assert_eq!(cause(&nested(63)), Ok(()));
        assert_eq!(cause(&nested(64)), Err(("manifest-depth-cap", None)));
        assert_eq!(cause(&"[".repeat(200_000)), Err(("manifest-depth-cap", None)));
    }
}
