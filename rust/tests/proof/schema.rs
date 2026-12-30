//! Reads a report as another tool does: strictly, and against the public schema of SARIF 2.1.0. The schema is the file
//! that every report names in `$schema`, unchanged.

use serde_json::Value;

/// The first place that breaks the schema of SARIF.
pub fn sarif_fault(report: &Value) -> Option<String> {
    let root: Value = serde_json::from_str(include_str!("sarif-schema-2.1.0.json")).expect("the schema");
    fault(&root, &root, report, "report")
}

/// The first place where `value` breaks `schema`. A keyword that nobody checks here ends the test.
fn fault(root: &Value, schema: &Value, value: &Value, at: &str) -> Option<String> {
    let below = |schema: &Value, value: &Value, at: &str| fault(root, schema, value, at);
    let fits = |schemas: &Value| list(schemas).iter().filter(|schema| below(schema, value, at).is_none()).count();
    schema.as_object().expect("a schema").iter().find_map(|(keyword, wanted)| {
        let is_met = match keyword.as_str() {
            "$schema" | "id" | "title" | "description" | "default" | "definitions" => true,
            "$ref" => {
                let named = wanted.as_str().and_then(|name| root.pointer(name.strip_prefix('#')?));
                return below(named.unwrap_or_else(|| panic!("{wanted} is not there")), value, at);
            }
            "properties" => {
                let known = wanted.as_object().expect("properties").iter();
                return known.filter_map(|(key, schema)| Some((key, schema, value.get(key)?)))
                    .find_map(|(key, schema, value)| below(schema, value, &format!("{at}.{key}")));
            }
            "additionalProperties" => {
                let known = |key: &String| schema["properties"].get(key).is_some();
                let mut others = value.as_object().into_iter().flatten().filter(|(key, _)| !known(key));
                return others.find_map(|(key, value)| match wanted {
                    Value::Bool(true) => None,
                    Value::Bool(false) => Some(format!("{at}: `{key}` is unknown")),
                    schema => below(schema, value, &format!("{at}.{key}")),
                });
            }
            "items" => {
                let mut items = list(value).iter().enumerate();
                return items.find_map(|(i, value)| below(wanted, value, &format!("{at}[{i}]")));
            }
            "type" => wanted == kind(value) || list(wanted).iter().any(|wanted| wanted == kind(value)),
            "enum" => list(wanted).contains(value),
            "required" => !value.is_object() || list(wanted).iter().all(|key| value.get(key.as_str().expect("a name")).is_some()),
            "anyOf" => fits(wanted) > 0,
            "oneOf" => fits(wanted) == 1,
            "minItems" => !value.is_array() || list(value).len() as u64 >= wanted.as_u64().expect("a number"),
            "uniqueItems" => wanted == false || list(value).iter().enumerate().all(|(i, item)| !list(value)[..i].contains(item)),
            "minimum" => value.as_f64().is_none_or(|value| value >= wanted.as_f64().expect("a number")),
            "maximum" => value.as_f64().is_none_or(|value| value <= wanted.as_f64().expect("a number")),
            "format" if wanted == "uri" || wanted == "uri-reference" => value.as_str().is_none_or(is_address),
            // No report has a date or an identifier with a pattern. One that gets it has to be checked here.
            "format" | "pattern" => !value.is_string(),
            _ => panic!("the keyword `{keyword}` is not checked"),
        };
        (!is_met).then(|| format!("{at}: `{keyword}` of the schema is not met"))
    })
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_f64() => "number",
        Value::Number(_) => "integer",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Only what RFC 3986 allows, and behind each `%` two digits.
fn is_address(text: &str) -> bool {
    let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&byte);
    let mut parts = text.split('%').skip(1);
    text.bytes().all(is_plain) && parts.all(|part| part.len() >= 2 && part.bytes().take(2).all(|byte| byte.is_ascii_hexdigit()))
}
